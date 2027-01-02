package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/EForce11/WatchTower/internal/testenv/fakecore"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func stateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func options(c *fakecore.Core, dir string) Options {
	return Options{
		Address:       c.Address(),
		Token:         c.Token(),
		CAFingerprint: c.Fingerprint(),
		StateDir:      dir,
		Version:       "v-test",
	}
}

// entries lists everything below dir but the lock file, which stays.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err == nil && path != dir && path != filepath.Join(dir, lockName) {
			names = append(names, strings.TrimPrefix(path, dir+"/"))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func wantNothingSaved(t *testing.T, dir string) {
	t.Helper()
	if got := entries(t, dir); len(got) != 0 {
		t.Fatalf("saved: %v", got)
	}
}

func wantNoCall(t *testing.T, c *fakecore.Core) {
	t.Helper()
	if calls := c.Calls(); len(calls) != 0 {
		t.Fatalf("Core saw the calls %v", calls)
	}
}

// wantError fails unless err says all of parts and not the token.
func wantError(t *testing.T, err error, token string, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("error %q does not say %q", err, p)
		}
	}
	if token != "" && strings.Contains(err.Error(), token) {
		t.Errorf("error %q holds the token", err)
	}
}

func mustEnroll(t *testing.T, o Options) Identity { //nolint:gocritic // a copy per call
	t.Helper()
	id, err := Enroll(testContext(t), o)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// heartbeat proves that Core accepts the identity.
func heartbeat(t *testing.T, c *fakecore.Core, id Identity) {
	t.Helper()
	conn, err := grpc.NewClient(c.Address(), grpc.WithTransportCredentials(credentials.NewTLS(id.TLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, err = synapsev1.NewAgentServiceClient(conn).Heartbeat(testContext(t), &synapsev1.HeartbeatRequest{AgentId: id.AgentID})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnroll(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	dir := stateDir(t)
	o := options(c, dir)
	id := mustEnroll(t, o)

	if id.AgentID != "agent-1" || id.TLS.MinVersion != tls.VersionTLS13 || id.TLS.ServerName != "127.0.0.1" ||
		id.TLS.RootCAs == nil || id.TLS.InsecureSkipVerify || len(id.TLS.Certificates) != 1 {
		t.Fatalf("identity %+v", id)
	}
	folder, err := os.Readlink(filepath.Join(dir, "identity"))
	if err != nil || !strings.HasPrefix(folder, "identity-") || folder != id.Generation {
		t.Fatalf("link %q, %v, generation %q", folder, err, id.Generation)
	}
	if got, err := Generation(dir); err != nil || got != folder {
		t.Fatalf("Generation = %q, %v", got, err)
	}
	checkFiles(t, dir, folder)
	key, ok := id.TLS.Certificates[0].PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		t.Fatalf("key %T", id.TLS.Certificates[0].PrivateKey)
	}
	checkLoaded(t, c, dir, id)
}

// checkLoaded checks the saved identity and what Core was sent to get it.
func checkLoaded(t *testing.T, c *fakecore.Core, dir string, id Identity) {
	t.Helper()
	loaded, err := LoadIdentity(dir)
	if err != nil || loaded.AgentID != id.AgentID || loaded.Generation != id.Generation || loaded.TLS.ServerName != "127.0.0.1" {
		t.Fatalf("LoadIdentity: %+v, %v", loaded, err)
	}
	heartbeat(t, c, loaded)
	sent := c.Enrollments()
	host, _ := os.Hostname()
	if len(sent) != 1 || sent[0].GetAgentVersion() != "v-test" || sent[0].GetHostname() != host {
		t.Fatalf("request %v", sent)
	}
}

// checkFiles checks the names and modes of what an enrollment saves.
func checkFiles(t *testing.T, dir, folder string) {
	t.Helper()
	want := []string{"identity", folder}
	for _, name := range []string{"agent.crt", "agent.id", "agent.key", "ca.crt", "server.name"} {
		want = append(want, folder+"/"+name)
	}
	slices.Sort(want)
	got := entries(t, dir)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("files %v, want %v", got, want)
	}
	for _, name := range want[1:] {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		mode := fs.FileMode(0o600)
		if info.IsDir() {
			mode = 0o700
		}
		if info.Mode().Perm() != mode {
			t.Errorf("%s has mode %v, want %v", name, info.Mode().Perm(), mode)
		}
	}
}

func TestEnrollWithAName(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	o := options(c, stateDir(t))
	o.ServerName = "localhost"
	id := mustEnroll(t, o)
	loaded, err := LoadIdentity(o.StateDir)
	if err != nil || id.TLS.ServerName != "localhost" || loaded.TLS.ServerName != "localhost" {
		t.Fatalf("names %q, %+v, %v", id.TLS.ServerName, loaded, err)
	}
	heartbeat(t, c, loaded)
}

// The handshake refuses these, so Core sees no call and gets no token.
func TestRefusedInTheHandshake(t *testing.T) {
	other := fakecore.Start(t, fakecore.Options{})
	now := time.Now().Format("2006-01-02")
	for _, tc := range []struct {
		name  string
		core  fakecore.Options
		set   func(*Options)
		parts []string
	}{
		{name: "wrong fingerprint", set: func(o *Options) { o.CAFingerprint = other.Fingerprint() }},
		{name: "CA not sent", core: fakecore.Options{Chain: func(c [][]byte) [][]byte { return c[:1] }}},
		{name: "fingerprint of the leaf", core: fakecore.Options{}},
		{name: "foreign leaf with the pinned CA", core: fakecore.Options{Chain: func(c [][]byte) [][]byte {
			return [][]byte{c[0], other.CA()}
		}}, set: func(o *Options) { o.CAFingerprint = other.Fingerprint() }, parts: []string{"unknown authority"}},
		{name: "wrong server name", set: func(o *Options) { o.ServerName = "core.example" }, parts: []string{"core.example"}},
		{name: "no server certificate", core: fakecore.Options{ServerCert: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}}},
		{name: "no key usage at all", core: fakecore.Options{ServerCert: func(c *x509.Certificate) {
			c.ExtKeyUsage = nil
		}}, parts: []string{"server certificate"}},
		{name: "leaf is a CA", core: fakecore.Options{ServerCert: func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid = true, true
		}}, parts: []string{"server certificate"}},
		{name: "expired", core: fakecore.Options{ServerCert: func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}}, parts: []string{"expired", "this host", now}},
		{name: "not yet valid", core: fakecore.Options{ServerCert: func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(time.Hour)
		}}, parts: []string{"this host", now}},
		{name: "TLS 1.2", core: fakecore.Options{MaxTLSVersion: tls.VersionTLS12}, parts: []string{"protocol version"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fakecore.Start(t, tc.core)
			dir := stateDir(t)
			o := options(c, dir)
			if tc.set != nil {
				tc.set(&o)
			}
			if tc.name == "fingerprint of the leaf" {
				o.CAFingerprint = leafFingerprint(t, c)
			}
			_, err := Enroll(testContext(t), o)
			wantError(t, err, o.Token, tc.parts...)
			if strings.Contains(err.Error(), "new token") {
				t.Errorf("the token was not sent, but the error says %q", err)
			}
			wantNoCall(t, c)
			wantNothingSaved(t, dir)
		})
	}
}

func TestWrongFingerprintNamesBoth(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	o := options(c, stateDir(t))
	o.CAFingerprint = [32]byte{0xab, 0xcd}
	_, err := Enroll(testContext(t), o)
	wantError(t, err, o.Token, "abcd0000", hexOf(c.Fingerprint()))
	wantNoCall(t, c)
}

// The answer is refused after the token was used, and nothing is saved.
func TestRefusedAnswer(t *testing.T) {
	other := fakecore.Start(t, fakecore.Options{})
	var c *fakecore.Core
	reissue := func(key any, core **fakecore.Core, change func(*x509.Certificate)) func(*synapsev1.EnrollAgentRequest, *synapsev1.EnrollAgentResponse) error {
		return func(r *synapsev1.EnrollAgentRequest, resp *synapsev1.EnrollAgentResponse) error {
			csr, err := x509.ParseCertificateRequest(r.GetCsrDer())
			if err != nil {
				return err
			}
			pub := csr.PublicKey
			if key != nil {
				pub = key
			}
			resp.CertificateDer, err = (*core).Issue(pub, resp.AgentId, change)
			return err
		}
	}
	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type answer = func(*synapsev1.EnrollAgentRequest, *synapsev1.EnrollAgentResponse) error
	set := func(f func(*synapsev1.EnrollAgentResponse)) answer {
		return func(_ *synapsev1.EnrollAgentRequest, r *synapsev1.EnrollAgentResponse) error { f(r); return nil }
	}
	for _, tc := range []struct {
		name   string
		answer answer
		parts  []string
	}{
		{"another key", reissue(&foreignKey.PublicKey, &c, nil), []string{"another key"}},
		{"another CA", reissue(nil, &other, nil), []string{"unknown authority"}},
		{"expired", reissue(nil, &c, func(x *x509.Certificate) {
			x.NotBefore, x.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}), []string{"expired", "this host"}},
		{"not yet valid", reissue(nil, &c, func(x *x509.Certificate) { x.NotBefore = time.Now().Add(time.Hour) }), []string{"this host"}},
		{"server certificate", reissue(nil, &c, func(x *x509.Certificate) {
			x.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}), nil},
		{"no key usage", reissue(nil, &c, func(x *x509.Certificate) { x.ExtKeyUsage = nil }), []string{"client"}},
		{"a CA", reissue(nil, &c, func(x *x509.Certificate) { x.IsCA, x.BasicConstraintsValid = true, true }), nil},
		{"no certificate", set(func(r *synapsev1.EnrollAgentResponse) { r.CertificateDer = nil }), nil},
		{"two certificates", set(func(r *synapsev1.EnrollAgentResponse) {
			r.CertificateDer = append(r.CertificateDer, r.CertificateDer...)
		}), nil},
		{"empty agent ID", set(func(r *synapsev1.EnrollAgentResponse) { r.AgentId = "" }), []string{"agent_id"}},
		{"agent ID with a path", set(func(r *synapsev1.EnrollAgentResponse) { r.AgentId = "../a" }), []string{"agent_id"}},
		{"agent ID with a new line", set(func(r *synapsev1.EnrollAgentResponse) { r.AgentId = "a\n" }), []string{"agent_id"}},
		{"long agent ID", set(func(r *synapsev1.EnrollAgentResponse) { r.AgentId = strings.Repeat("a", 65) }), []string{"agent_id"}},
		{"no CA chain", set(func(r *synapsev1.EnrollAgentResponse) { r.CaChainDer = nil }), []string{"ca_chain_der"}},
		{"chain without the pinned CA", set(func(r *synapsev1.EnrollAgentResponse) { r.CaChainDer = other.CA() }), []string{"ca_chain_der"}},
		{"broken chain", set(func(r *synapsev1.EnrollAgentResponse) { r.CaChainDer = []byte("x") }), []string{"ca_chain_der"}},
		{"too large", set(func(r *synapsev1.EnrollAgentResponse) { r.CaChainDer = make([]byte, 128<<10) }), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c = fakecore.Start(t, fakecore.Options{Answer: tc.answer})
			dir := stateDir(t)
			o := options(c, dir)
			_, err := Enroll(testContext(t), o)
			wantError(t, err, o.Token, append(tc.parts, "new")...)
			wantNothingSaved(t, dir)
		})
	}
}

func TestUsedToken(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	o := options(c, stateDir(t))
	mustEnroll(t, o)
	o.StateDir = stateDir(t)
	_, err := Enroll(testContext(t), o)
	wantError(t, err, o.Token, "was used", "new")
	wantNothingSaved(t, o.StateDir)
}

// Core may have used the token although no answer arrived, and what Core says
// must not bring the token into the log.
func TestLostAnswer(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{Answer: func(r *synapsev1.EnrollAgentRequest, _ *synapsev1.EnrollAgentResponse) error {
		return status.Errorf(codes.Unavailable, "gone %s \x1b[2J", r.GetToken())
	}})
	o := options(c, stateDir(t))
	_, err := Enroll(testContext(t), o)
	wantError(t, err, o.Token, "new")
	if strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("control characters in %q", err)
	}
	wantNothingSaved(t, o.StateDir)
}

func TestNoCore(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	o := Options{Address: address, Token: "t0ken-value", StateDir: stateDir(t)}
	_, err = Enroll(testContext(t), o)
	wantError(t, err, o.Token)
	if strings.Contains(err.Error(), "new token") {
		t.Errorf("nothing was sent, but the error says %q", err)
	}
	wantNothingSaved(t, o.StateDir)
}

// A Core that never answers the handshake must not hold the call.
func TestSilentCore(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	o := Options{Address: l.Addr().String(), Token: "t0ken-value", StateDir: stateDir(t)}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = Enroll(ctx, o)
	wantError(t, err, o.Token)
	wantNothingSaved(t, o.StateDir)
}

func TestBadOptions(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	for name, set := range map[string]func(*Options){
		"no address":             func(o *Options) { o.Address = "" },
		"no port":                func(o *Options) { o.Address = "127.0.0.1" },
		"no host":                func(o *Options) { o.Address = ":50051" },
		"no token":               func(o *Options) { o.Token = "" },
		"token with a new line":  func(o *Options) { o.Token += "\n" },
		"token too long":         func(o *Options) { o.Token = strings.Repeat("a", 600) },
		"bad server name":        func(o *Options) { o.ServerName = "a b" },
		"no state folder":        func(o *Options) { o.StateDir = "" },
		"missing state folder":   func(o *Options) { o.StateDir += "/missing" },
		"state folder is a file": func(o *Options) { o.StateDir = file(t) },
		"others can write it": func(o *Options) {
			if err := os.Chmod(o.StateDir, 0o777); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := stateDir(t)
			o := options(c, dir)
			token := o.Token
			set(&o)
			_, err := Enroll(testContext(t), o)
			wantError(t, err, token)
			wantNoCall(t, c)
			wantNothingSaved(t, dir)
		})
	}
}

func file(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestForeignStateDir(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	o := options(c, stateDir(t))
	saved := geteuid
	t.Cleanup(func() { geteuid = saved })
	geteuid = func() int { return saved() + 1 }
	_, err := Enroll(testContext(t), o)
	wantError(t, err, o.Token, "sudo -u ", userName(uint32(saved())))
	wantNoCall(t, c)
	wantNothingSaved(t, o.StateDir)
}

func TestReadToken(t *testing.T) {
	got, err := ReadToken(strings.NewReader("  0a1b2c \r\n"))
	if err != nil || got != "0a1b2c" {
		t.Fatalf("%q, %v", got, err)
	}
	for _, in := range []string{"", "\n", "se cret", "secret\nsecret", strings.Repeat("s", 600), strings.Repeat("s", 500) + strings.Repeat(" ", 5000) + "x", "s\x00"} {
		got, err := ReadToken(strings.NewReader(in))
		if err == nil || got != "" {
			t.Errorf("%q: accepted as %q", in, got)
		} else if strings.Contains(err.Error(), "cret") || strings.Contains(err.Error(), "sss") {
			t.Errorf("error %q holds the token", err)
		}
	}
}

func TestSecondEnrollmentNeedsForce(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	o := options(c, stateDir(t))
	first := mustEnroll(t, o)
	before := entries(t, o.StateDir)

	o.Token = c.Token()
	calls := len(c.Calls())
	_, err := Enroll(testContext(t), o)
	wantError(t, err, o.Token, "--force")
	if len(c.Calls()) != calls || !slices.Equal(entries(t, o.StateDir), before) {
		t.Fatalf("calls %v, files %v", c.Calls(), entries(t, o.StateDir))
	}

	o.Force = true
	second := mustEnroll(t, o)
	if second.AgentID == first.AgentID || second.Generation == first.Generation {
		t.Fatalf("not replaced: %+v", second)
	}
	if _, err := os.Lstat(filepath.Join(o.StateDir, first.Generation)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the old folder is there: %v", err)
	}
	if got := entries(t, o.StateDir); len(got) != len(before) {
		t.Fatalf("files %v", got)
	}
}

// A damaged identity counts as one, and something that is no link cannot be
// replaced at all: both are found before the token is sent.
func TestWhatLiesInTheWay(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	for _, tc := range []struct {
		name  string
		make  func(path string) error
		force bool
	}{
		{"dangling link", func(p string) error { return os.Symlink("identity-gone", p) }, false},
		{"folder", func(p string) error { return os.Mkdir(p, 0o700) }, true},
		{"folder without force", func(p string) error { return os.Mkdir(p, 0o700) }, false},
		{"file", func(p string) error { return os.WriteFile(p, nil, 0o600) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := options(c, stateDir(t))
			o.Force = tc.force
			if err := tc.make(filepath.Join(o.StateDir, "identity")); err != nil {
				t.Fatal(err)
			}
			before := entries(t, o.StateDir)
			_, err := Enroll(testContext(t), o)
			wantError(t, err, o.Token)
			wantNoCall(t, c)
			if !slices.Equal(entries(t, o.StateDir), before) {
				t.Fatalf("files %v", entries(t, o.StateDir))
			}
		})
	}
}

// Two enrollments at once could remove each other's folder.
func TestOneAtATime(t *testing.T) {
	var second error
	o := Options{}
	c := fakecore.Start(t, fakecore.Options{Answer: func(*synapsev1.EnrollAgentRequest, *synapsev1.EnrollAgentResponse) error {
		other := o
		other.Token = "another-token"
		_, second = Enroll(context.Background(), other)
		return nil
	}})
	o = options(c, stateDir(t))
	mustEnroll(t, o)
	wantError(t, second, "another-token", "running")
	if len(c.Enrollments()) != 1 {
		t.Fatalf("%d requests", len(c.Enrollments()))
	}
}

func leafFingerprint(t *testing.T, c *fakecore.Core) [32]byte {
	t.Helper()
	dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
	conn, err := dialer.DialContext(testContext(t), "tcp", c.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return sha256.Sum256(conn.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw)
}

// Anyone on the network chooses the names in a certificate before it is
// checked, and they must not reach a terminal as they are.
func TestNamesInTheErrorAreHarmless(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{ServerCert: func(x *x509.Certificate) {
		x.IPAddresses = nil
		x.DNSNames = []string{"a\x1b[2J", strings.Repeat("b", 5000)}
	}})
	o := options(c, stateDir(t))
	o.ServerName = "localhost"
	_, err := Enroll(testContext(t), o)
	wantError(t, err, o.Token, "not trusted")
	if strings.ContainsRune(err.Error(), 0x1b) || len(err.Error()) > 1000 {
		t.Errorf("%d bytes: %q", len(err.Error()), err)
	}
	wantNoCall(t, c)
}

// The identity keeps trusting only the pinned CA, and an agent certificate of
// that CA does not pass for Core.
func TestIdentityTLS(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	id := mustEnroll(t, options(c, stateDir(t)))
	other := fakecore.Start(t, fakecore.Options{})
	for _, tc := range []struct {
		name   string
		core   *fakecore.Core
		usage  []x509.ExtKeyUsage
		max    uint16
		accept bool
	}{
		{"server", c, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, 0, true},
		{"agent", c, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, 0, false},
		{"no usage", c, nil, 0, false},
		{"another CA", other, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, 0, false},
		{"TLS 1.2", c, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, tls.VersionTLS12, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := tc.core.Issue(&key.PublicKey, "a", func(x *x509.Certificate) {
				x.ExtKeyUsage, x.IPAddresses = tc.usage, []net.IP{net.IPv4(127, 0, 0, 1)}
			})
			if err != nil {
				t.Fatal(err)
			}
			l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MaxVersion: tc.max,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			go func() {
				if conn, err := l.Accept(); err == nil {
					_ = conn.(*tls.Conn).HandshakeContext(context.Background())
					_ = conn.Close()
				}
			}()
			dialer := tls.Dialer{Config: id.TLS}
			conn, err := dialer.DialContext(testContext(t), "tcp", l.Addr().String())
			if err == nil {
				_ = conn.Close()
			}
			if (err == nil) != tc.accept {
				t.Fatalf("error %v", err)
			}
		})
	}
}

func TestNoProxyFromTheEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1") // nothing listens there
	core := fakecore.Start(t, fakecore.Options{})
	// This is this host too, but not for the rule that it needs no proxy.
	address := strings.Replace(core.Address(), "127.0.0.1", "0.0.0.0", 1)
	if _, err := Enroll(t.Context(), Options{
		Address: address, ServerName: "localhost", Token: core.Token(), CAFingerprint: core.Fingerprint(), StateDir: stateDir(t),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAddressWithZone(t *testing.T) {
	const address = "[fe80::1%wlan0]:50051"
	o := Options{Address: address, Token: "t"}
	if name, err := o.check(); err != nil || name != "fe80::1" {
		t.Errorf("name %q, %v", name, err)
	}
	dialed := make(chan string, 1)
	c, err := NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(_ context.Context, to string) (net.Conn, error) {
			select {
			case dialed <- to:
			default:
			}
			return nil, errors.New("no")
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	c.Connect()
	if to := <-dialed; to != address {
		t.Errorf("dialed %q", to)
	}
}

// The chain is read over a connection of its own. Whoever lets that one through
// to Core and answers the next one must not get the token.
func TestAnotherServerAfterTheProbe(t *testing.T) {
	core, impostor := fakecore.Start(t, fakecore.Options{}), fakecore.Start(t, fakecore.Options{})
	relay, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	go func() {
		for target := core.Address(); ; target = impostor.Address() {
			in, err := relay.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	dir := stateDir(t)
	o := options(core, dir)
	o.Address = relay.Addr().String()
	_, err = Enroll(testContext(t), o)
	wantError(t, err, o.Token, "the token was not sent")
	wantNoCall(t, core)
	wantNoCall(t, impostor)
	wantNothingSaved(t, dir)
}
