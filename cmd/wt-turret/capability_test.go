package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func pass() error { return nil }

func stubProber(t *testing.T, p capability.Prober) {
	t.Helper()
	old := newProber
	newProber = func() capability.Prober { return p }
	t.Cleanup(func() { newProber = old })
}

func stubFirewall(t *testing.T, fn func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error)) {
	t.Helper()
	old := newFirewall
	newFirewall = fn
	t.Cleanup(func() { newFirewall = old })
}

func TestDoctor(t *testing.T) {
	bad := func() error { return errors.New("boom") }
	tests := []struct {
		name string
		p    capability.Prober
		code int
		out  string
	}{
		{"full", capability.Prober{NFT: pass, Flood: pass, Pidfd: pass}, 0,
			"✔ nf_tables\n✔ flood_exprs\n✔ pidfd\n"},
		{"flood degraded", capability.Prober{NFT: pass, Flood: bad, Pidfd: pass}, 1,
			"✔ nf_tables\n✖ flood_exprs: boom\n✔ pidfd\n"},
		{"pidfd degraded", capability.Prober{NFT: pass, Flood: pass, Pidfd: bad}, 1,
			"✔ nf_tables\n✔ flood_exprs\n✖ pidfd: boom\n"},
		{"cannot run", capability.Prober{NFT: bad, Flood: pass, Pidfd: pass}, 2,
			"✖ nf_tables: boom\n✖ flood_exprs: not checked: nf_tables unavailable: boom\n✔ pidfd\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubProber(t, tt.p)
			t.Chdir(t.TempDir()) // no config anywhere
			code, stdout, stderr := runCmd(t, "doctor")
			if code != tt.code || stdout != tt.out || stderr != "" {
				t.Fatalf("code=%d want %d\nstdout=%q\nwant   %q\nstderr=%q", code, tt.code, stdout, tt.out, stderr)
			}
		})
	}
}

func TestDoctorRejectsArguments(t *testing.T) {
	bad := func() error { t.Error("probe ran"); return nil }
	stubProber(t, capability.Prober{NFT: bad, Flood: bad, Pidfd: bad})
	code, stdout, stderr := runCmd(t, "doctor", "extra")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "usage:") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestServeObserveOnly(t *testing.T) {
	const reason = "needs CAP_NET_ADMIN: operation not permitted"
	stubProber(t, capability.Prober{NFT: func() error { return errors.New(reason) }, Flood: pass, Pidfd: pass})
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) {
		t.Error("firewall created in observe-only mode")
		return nil, errors.New("must not be called")
	})
	resp, logs := serveOnce(t)
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_FAILED ||
		resp.GetDetail() != "enforcement unavailable: "+reason {
		t.Fatalf("resp = %v\n%s", resp, logs)
	}
	assertWarns(t, logs, "observe-only", reason)
	// A table from an earlier run is still there and still drops.
	assertWarns(t, logs, "observe-only", "an earlier run")
	assertWarns(t, logs, "observe-only", "panic-flush")
	assertWarns(t, logs, "flood guard forced off", reason)
}

func TestServeWithoutFloodExprs(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: func() error { return errors.New("no connlimit") }, Pidfd: pass})
	fw := nft.NewFake()
	var policy nft.FloodPolicy
	stubFirewall(t, func(p nft.FloodPolicy, _ *slog.Logger) (nft.Firewall, error) { policy = p; return fw, nil })
	resp, logs := serveOnce(t)
	if policy.Mode != config.FloodOff || !policy.NoRateLimit {
		t.Fatalf("firewall opened with %+v, want off without rate limiting", policy)
	}
	assertWarns(t, logs, "rate limiting unavailable", "no connlimit")
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("bans must still work: %v\n%s", resp, logs)
	}
	assertWarns(t, logs, "flood guard forced off", "no connlimit")
}

func TestServePassesFloodPolicy(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass})
	var policy nft.FloodPolicy
	stubFirewall(t, func(p nft.FloodPolicy, _ *slog.Logger) (nft.Firewall, error) { policy = p; return nft.NewFake(), nil })
	serveOnce(t)
	want := nft.FloodPolicy{
		Mode: config.FloodAudit, SynRate: 100, SynBurst: 200, PktRate: 5000, PktBurst: 10000,
		ConnLimit: 512, BlockFor: time.Minute,
	}
	if policy != want {
		t.Fatalf("policy = %+v, want the config defaults %+v", policy, want)
	}
}

func TestApplyCapabilitiesFloodMode(t *testing.T) {
	bad := func() error { return errors.New("no connlimit") }
	tests := []struct {
		name  string
		flood func() error
		mode  config.FloodMode
		want  config.FloodMode
		warns bool
	}{
		{"available keeps enforce", pass, config.FloodEnforce, config.FloodEnforce, false},
		{"unavailable forces enforce off", bad, config.FloodEnforce, config.FloodOff, true},
		{"unavailable forces audit off", bad, config.FloodAudit, config.FloodOff, true},
		{"already off is not forced", bad, config.FloodOff, config.FloodOff, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			cfg := config.Config{FloodGuard: config.FloodGuard{Mode: tt.mode}}
			caps := capability.Prober{NFT: pass, Flood: tt.flood, Pidfd: pass}.Run()
			applyCapabilities(&cfg, &caps, textLogger(&logs))
			if cfg.FloodGuard.Mode != tt.want {
				t.Fatalf("mode = %q, want %q", cfg.FloodGuard.Mode, tt.want)
			}
			if got := strings.Contains(logs.String(), "flood guard forced off"); got != tt.warns {
				t.Fatalf("forced-off warning = %v, want %v\n%s", got, tt.warns, logs.String())
			}
		})
	}
}

func TestApplyCapabilitiesNamesEveryDegradedCheck(t *testing.T) {
	var logs bytes.Buffer
	cfg := config.Config{}
	caps := capability.Prober{NFT: pass, Flood: pass, Pidfd: func() error { return errors.New("no pidfd") }}.Run()
	applyCapabilities(&cfg, &caps, textLogger(&logs))
	assertWarns(t, logs.String(), "check=pidfd", "no pidfd")
	if !strings.Contains(logs.String(), "check=nf_tables status=ok") {
		t.Fatalf("passing checks must be logged too:\n%s", logs.String())
	}
}

// assertWarns requires one WARN line containing both strings.
func assertWarns(t *testing.T, logs, what, reason string) {
	t.Helper()
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "level=WARN") && strings.Contains(l, what) && strings.Contains(l, reason) {
			return
		}
	}
	t.Fatalf("no warning with %q and %q in:\n%s", what, reason, logs)
}

// syncBuffer is a log destination that can be read while the daemon runs.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// serveOnce runs "serve" in this process, sends one signed ban, stops the
// daemon with SIGTERM and returns the response and everything it logged.
func serveOnce(t *testing.T) (resp *synapsev1.TurretResponse, logs string) {
	t.Helper()
	return serveUntil(t, t.TempDir(), func(string) bool { return true })
}

// serveUntil is serveOnce in dir, but stops the daemon only when done, which
// gets the log so far, returns true.
func serveUntil(t *testing.T, dir string, done func(logs string) bool) (resp *synapsev1.TurretResponse, logs string) {
	t.Helper()
	// Keeps a SIGTERM that arrives after serve returned from killing the test.
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)

	cfgPath, sock, key := writeServeConfig(t, dir)
	var stderr syncBuffer
	exited := make(chan int, 1)
	go func() { exited <- run([]string{"serve", "--config", cfgPath}, &stderr, &stderr) }()

	resp = send(t, sock, signedBan(t, key, "203.0.113.9"))
	waitFor(t, 5*time.Second, "the daemon to get there", func() bool { return done(stderr.String()) })
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exited:
		if code != 0 {
			t.Fatalf("serve exit code %d\n%s", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop on SIGTERM")
	}
	return resp, stderr.String()
}

// send delivers one request to the daemon and returns its answer.
func send(t *testing.T, sock string, req *synapsev1.TurretRequest) *synapsev1.TurretResponse {
	t.Helper()
	c := dialRetry(t, sock)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := synapsev1.WriteFrame(c, req); err != nil {
		t.Fatal(err)
	}
	resp := &synapsev1.TurretResponse{}
	if err := synapsev1.ReadFrame(c, resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func waitFor(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(d); !f(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// ownGroup names the test process's group, which it may always chown to.
func ownGroup(t *testing.T) string {
	t.Helper()
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		testenv.Skip(t, "the gid has no group name: "+err.Error())
	}
	return g.Name
}

// signedBan is an automation-signed BAN_TEMP of target for the smoke agent.
func signedBan(t *testing.T, key ed25519.PrivateKey, target string) *synapsev1.TurretRequest {
	t.Helper()
	now := time.Now().Unix()
	payload, err := proto.Marshal(&synapsev1.CommandPayload{
		CommandId: "smoke-1", AgentId: "smoke", IssuedAt: now, ExpiresAt: now + 60,
		Action: synapsev1.Action_ACTION_BAN_TEMP, Target: target, TtlSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("not an ed25519 key")
	}
	return &synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{
		Payload: payload, Signature: ed25519.Sign(key, payload), KeyId: verify.KeyID(pub),
		Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519,
	}}}
}

func writeServeConfig(t *testing.T, dir string) (cfgPath, sock string, key ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "automation.pub")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	sock = filepath.Join(dir, "run", "turret.sock")
	cfg := "agent_id: smoke\ncore_endpoint: 10.0.0.1:50051\n" +
		"state_dir: " + filepath.Join(dir, "state") + "\n" +
		"socket_path: " + sock + "\nsocket_group: " + ownGroup(t) + "\n" +
		"automation_key: " + keyPath + "\n" +
		"admin_keys_dir: " + filepath.Join(dir, "admin") + "\n" +
		"whitelist_file: " + filepath.Join(dir, "none") + "\n" +
		"allowed_uids: [" + strconv.Itoa(os.Getuid()) + "]\n"
	cfgPath = filepath.Join(dir, "turret.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, sock, key
}

func dialRetry(t *testing.T, sock string) net.Conn {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		c, err := net.Dial("unix", sock)
		if err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", sock, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
