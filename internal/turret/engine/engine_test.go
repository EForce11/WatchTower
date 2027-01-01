package engine

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/ioc"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const agent = "agent-1"

type clock struct{ ns atomic.Int64 }

func newClock() *clock {
	c := &clock{}
	c.ns.Store(time.Unix(1_800_000_000, 0).UnixNano())
	return c
}
func (c *clock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *clock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

type killCall struct {
	pid   int
	exe   string
	start uint64
}

type env struct {
	t        *testing.T
	clk      *clock
	fw       *nft.Fake
	eng      *Engine
	deps     Deps
	autoKey  ed25519.PrivateKey
	admKey   ed25519.PrivateKey
	autoPub  ed25519.PublicKey
	admPub   ed25519.PublicKey
	kills    []killCall
	temps    []int
	killErr  error
	killNote string
	mu       sync.Mutex
	state    string
	replayP  string
	marker   string // of panic-flush
}

func pemOf(t *testing.T, pub ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func testProtected(t *testing.T, cfg *config.Config) *safety.Protected {
	t.Helper()
	p, err := safety.Discover(*cfg, safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("192.168.1.23/24")}, nil
		},
		Gateways:   func() ([]netip.Addr, error) { return nil, nil },
		ResolvConf: "/nonexistent/resolv.conf", ResolvedConf: "/nonexistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fullCaps() capability.Report {
	ok := capability.Check{Status: capability.StatusOK}
	return capability.Report{NFTables: ok, FloodExprs: ok, Pidfd: ok, Isolation: ok, Procfs: ok, KillRights: ok}
}

func openMarker(t *testing.T, path string) *panicflag.Flag {
	t.Helper()
	f, err := panicflag.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := testenv.KeyDir(t)
	e := &env{t: t, clk: newClock(), state: filepath.Join(dir, "state"), replayP: filepath.Join(dir, "replay.json"), marker: filepath.Join(dir, "panic-flush")}
	var err error
	e.autoPub, e.autoKey, _ = ed25519.GenerateKey(rand.Reader)
	e.admPub, e.admKey, _ = ed25519.GenerateKey(rand.Reader)
	autoPath := filepath.Join(dir, "automation.pub")
	if err = os.WriteFile(autoPath, pemOf(t, e.autoPub), 0o600); err != nil {
		t.Fatal(err)
	}
	adminDir := filepath.Join(dir, "admin")
	if err = os.Mkdir(adminDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(adminDir, "alice.pub"), pemOf(t, e.admPub), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := verify.LoadKeyring(autoPath, adminDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		AgentID:       agent,
		StateDir:      e.state,
		CoreEndpoint:  "192.0.2.10:7443",
		WireGuardCIDR: "10.8.0.0/24",
	}
	e.fw = nft.NewFakeAt(e.clk.Now)
	e.deps = Deps{
		Cfg:       cfg,
		Keys:      keys,
		Protected: testProtected(t, &cfg),
		FW:        e.fw,
		Caps:      fullCaps(),
		IOC:       func() (*ioc.Set, error) { return &ioc.Set{}, nil },
		Kill: func(pid int, exe string, start uint64, begin func() error) error {
			if err := begin(); err != nil {
				return err
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			e.kills = append(e.kills, killCall{pid, exe, start})
			return e.killErr
		},
		KillTemp: func(pid int, _ *ioc.Set, begin func() error) (exe, note string, err error) {
			if err := begin(); err != nil {
				return "", "", err
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			e.temps = append(e.temps, pid)
			return "/tmp/x", e.killNote, e.killErr
		},
		Now: e.clk.Now, Panic: openMarker(t, e.marker),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	e.start()
	return e
}

// start (re)creates the replay cache and the engine on the same state.
func (e *env) start() {
	e.t.Helper()
	rc, err := replay.Open(e.replayP, e.clk.Now, e.deps.Log)
	if err != nil {
		e.t.Fatal(err)
	}
	e.deps.Replay = rc
	e.eng, err = New(e.deps)
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) sign(priv ed25519.PrivateKey, pub ed25519.PublicKey, p *synapsev1.CommandPayload) *synapsev1.TurretRequest {
	e.t.Helper()
	b, err := proto.Marshal(p)
	if err != nil {
		e.t.Fatal(err)
	}
	return &synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{
		Payload: b, Signature: ed25519.Sign(priv, b), KeyId: verify.KeyID(pub),
		Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519,
	}}}
}

func (e *env) payload(id string, a synapsev1.Action, target string, ttl, life int64) *synapsev1.CommandPayload {
	return &synapsev1.CommandPayload{
		CommandId: id, AgentId: agent, IssuedAt: e.clk.Now().Unix(), ExpiresAt: e.clk.Now().Unix() + life,
		Action: a, Target: target, TtlSeconds: ttl,
	}
}

func (e *env) auto(id string, a synapsev1.Action, target string, ttl int64) *synapsev1.TurretRequest {
	return e.sign(e.autoKey, e.autoPub, e.payload(id, a, target, ttl, 60))
}

func (e *env) admin(id string, a synapsev1.Action, target string, ttl int64) *synapsev1.TurretRequest {
	return e.sign(e.admKey, e.admPub, e.payload(id, a, target, ttl, 600))
}

const (
	okRes     = synapsev1.TurretResult_TURRET_RESULT_APPLIED
	safetyRef = synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY
	sigRef    = synapsev1.TurretResult_TURRET_RESULT_REFUSED_SIGNATURE
	replayRef = synapsev1.TurretResult_TURRET_RESULT_REFUSED_REPLAY
	failedRes = synapsev1.TurretResult_TURRET_RESULT_FAILED
)

func (e *env) expect(req *synapsev1.TurretRequest, want synapsev1.TurretResult) *synapsev1.TurretResponse {
	e.t.Helper()
	got := e.eng.Handle(req)
	if got.GetResult() != want {
		e.t.Fatalf("result = %s (%q), want %s", got.GetResult(), got.GetDetail(), want)
	}
	return got
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestSignedBanTempExpiry(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600), okRes)
	if exp, _ := e.fw.Expiry(nft.KindBan, netip.MustParseAddr("203.0.113.9")); !exp.Equal(e.clk.Now().Add(600 * time.Second)) {
		t.Fatalf("expiry = %v", exp)
	}
}

func TestSignedBanRefusals(t *testing.T) {
	e := newEnv(t)
	ban := synapsev1.Action_ACTION_BAN_TEMP
	for name, req := range map[string]*synapsev1.TurretRequest{
		"wireguard subnet": e.auto("a", ban, "10.8.0.4", 60),
		"core endpoint":    e.auto("b", ban, "192.0.2.10", 60),
		"ttl too long":     e.auto("d", ban, "203.0.113.9", 7*24*3600+1),
		"perm":             e.auto("e", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.9", 0),
		"kill process":     e.auto("g", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0),
		"garbage":          e.auto("h", ban, "not-an-ip", 60),
		"huge ttl":         e.auto("i", ban, "203.0.113.9", 1<<62),
		"negative ttl":     e.auto("j", ban, "203.0.113.9", -5),
	} {
		t.Run(name, func(t *testing.T) { e.expect(req, safetyRef) })
	}
	if n := len(e.fw.Calls()); n != 2 { // Ensure + SetAllow only
		t.Fatalf("firewall calls = %d, want 2", n)
	}
}

func testProtectedWith(t *testing.T, base *config.Config, whitelisted string) *safety.Protected {
	t.Helper()
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte(whitelisted+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := *base
	cfg.WhitelistFile = wl
	return testProtected(t, &cfg)
}

func TestSignedAutomationBanAndReplay(t *testing.T) {
	e := newEnv(t)
	req := e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 3600)
	r := e.expect(req, okRes)
	if r.GetId() != "c1" {
		t.Fatalf("id = %q", r.GetId())
	}
	if !e.fw.Has(nft.KindBan, pfx("203.0.113.5/32")) {
		t.Fatal("not banned")
	}
	e.expect(req, replayRef)
}

func TestSignedCIDRAndRateLimit(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.0/24", 3600), okRes)
	if !e.fw.Has(nft.KindBan, pfx("203.0.113.0/24")) {
		t.Fatal("cidr ban missing")
	}
	e.expect(e.auto("c2", synapsev1.Action_ACTION_RATE_LIMIT, "203.0.113.0/24", 60), safetyRef)
	e.expect(e.auto("c3", synapsev1.Action_ACTION_RATE_LIMIT, "203.0.113.7", 60), okRes)
	e.expect(e.auto("c4", synapsev1.Action_ACTION_BAN_TEMP, "192.168.0.0/16", 60), safetyRef)
	e.expect(e.auto("c5", synapsev1.Action_ACTION_BAN_TEMP, "10.0.0.0/8", 60), safetyRef) // too broad
}

func TestSignedRefusals(t *testing.T) {
	e := newEnv(t)
	forged := e.auto("f1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60)
	forged.GetSigned().Signature[0] ^= 0xff
	if r := e.expect(forged, sigRef); r.GetId() != "" {
		t.Fatalf("id on failed verification = %q", r.GetId())
	}

	p := e.payload("x1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60, 60)
	p.IssuedAt -= 1000
	p.ExpiresAt -= 1000
	e.expect(e.sign(e.autoKey, e.autoPub, p), sigRef) // expired

	p = e.payload("x2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60, 60)
	p.AgentId = "other"
	e.expect(e.sign(e.autoKey, e.autoPub, p), sigRef)

	e.expect(e.sign(e.autoKey, e.autoPub, e.payload("", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60, 60)), sigRef)

	e.expect(e.auto("k1", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0), safetyRef)
	e.expect(e.auto("k2", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), safetyRef)
	e.expect(e.auto("k3", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 8*24*3600), safetyRef)
	if len(e.kills) != 0 {
		t.Fatal("kill called")
	}
	// Policy refusals do not burn the command id.
	e.expect(e.admin("k1", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), okRes)
}

// The ids are written to the disk with every command, and targets to the log.
func TestLongFieldsAreRefused(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	long := strings.Repeat("x", 65)
	for name, req := range map[string]*synapsev1.TurretRequest{
		"command_id": e.auto(long, synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60),
		"target":     e.auto("t", synapsev1.Action_ACTION_BAN_TEMP, long, 60),
	} {
		r := e.expect(req, sigRef)
		if r.GetId() != "" || !strings.Contains(r.GetDetail(), name) || strings.Contains(r.GetDetail(), long) {
			t.Errorf("%s: %v", name, r)
		}
	}
	if strings.Contains(logs.String(), long) {
		t.Errorf("log:\n%s", logs.String())
	}
	if b, err := os.ReadFile(e.replayP); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("replay cache: %s, %v", b, err)
	}
	e.expect(e.auto(long[:64], synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60), okRes)
	e.expect(e.auto("v6", synapsev1.Action_ACTION_BAN_TEMP, "2001:0db8:1111:2222:3333:4444:5555:6666/128", 60), okRes)
}

// A kill that found no place has done nothing, so its id is not used up.
func TestBusyKillCanBeSentAgain(t *testing.T) {
	e := newEnv(t)
	kill, killTemp := e.deps.Kill, e.deps.KillTemp
	e.deps.Kill = func(int, string, uint64, func() error) error { return proc.ErrBusy }
	e.deps.KillTemp = func(int, *ioc.Set, func() error) (exe, note string, err error) { return "", "", proc.ErrBusy }
	e.start()
	reqs := []*synapsev1.TurretRequest{
		e.admin("k1", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0),
		e.auto("k2", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:4243", 0),
	}
	for _, req := range reqs {
		if r := e.expect(req, failedRes); !strings.Contains(r.GetDetail(), "busy") {
			t.Errorf("detail = %q", r.GetDetail())
		}
	}
	e.deps.Kill, e.deps.KillTemp = kill, killTemp
	e.start()
	for _, req := range reqs {
		e.expect(req, okRes)
		e.expect(req, replayRef)
	}
	if len(e.kills) != 1 || len(e.temps) != 1 {
		t.Errorf("kills = %v, temp kills = %v", e.kills, e.temps)
	}
}

func TestAdminKillProcess(t *testing.T) {
	e := newEnv(t)
	p := e.payload("k1", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0, 600)
	p.TargetExec, p.TargetStartTime = "/usr/bin/evil", 987654
	e.expect(e.sign(e.admKey, e.admPub, p), okRes)
	if len(e.kills) != 1 || e.kills[0] != (killCall{4242, "/usr/bin/evil", 987654}) {
		t.Fatalf("kills = %+v", e.kills)
	}
	p = e.payload("k2", synapsev1.Action_ACTION_KILL_PROCESS, "pid:1", 0, 600)
	e.expect(e.sign(e.admKey, e.admPub, p), safetyRef)
	p = e.payload("k3", synapsev1.Action_ACTION_KILL_PROCESS, "pid:abc", 0, 600)
	e.expect(e.sign(e.admKey, e.admPub, p), safetyRef)
	p = e.payload("k4", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0, 600)
	p.TargetStartTime = -1
	e.expect(e.sign(e.admKey, e.admPub, p), safetyRef)
}

func TestKillErrorMapping(t *testing.T) {
	e := newEnv(t)
	for i, tc := range []struct {
		err  error
		want synapsev1.TurretResult
	}{
		{proc.ErrImmune, safetyRef},
		{fmt.Errorf("wrap: %w", proc.ErrMismatch), safetyRef},
		{proc.ErrNotTempPath, safetyRef},
		{proc.ErrNotInIOC, safetyRef},
		{proc.ErrMemfdOrDeleted, safetyRef},
		{errors.New("boom"), failedRes},
	} {
		e.killErr = tc.err
		e.expect(e.admin(fmt.Sprintf("k%d", i), synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0), tc.want)
	}
}

func TestKillTempMalware(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("a1", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:777", 0), okRes)
	e.expect(e.auto("k1", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:888", 0), okRes)
	if len(e.temps) != 2 || e.temps[0] != 777 || e.temps[1] != 888 {
		t.Fatalf("temps = %v", e.temps)
	}
	e.expect(e.auto("k0", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:1", 0), safetyRef)
	e.deps.IOC = func() (*ioc.Set, error) { return nil, errors.New("no bundle") }
	e.start()
	e.expect(e.auto("k2", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:888", 0), failedRes)
	e.expect(e.auto("k1", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:888", 0), replayRef)
}

// The mode of the file is left alone in some cases; the answer must say so.
func TestKillTempMalwareNote(t *testing.T) {
	e := newEnv(t)
	e.killNote = "the mode of the file was not changed: it has 2 hard links"
	r := e.expect(e.auto("k", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:888", 0), okRes)
	if want := "killed pid 888 (/tmp/x); the mode of the file was not changed: it has 2 hard links"; r.GetDetail() != want {
		t.Fatalf("detail = %q, want %q", r.GetDetail(), want)
	}
}

// A path is any bytes, but a protobuf string must be valid UTF-8: the answer to
// a kill would be lost.
func TestAnswerWithInvalidUTF8(t *testing.T) {
	e := newEnv(t)
	e.killErr = errors.New("open /tmp/\xff")
	r := e.expect(e.auto("k", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:888", 0), failedRes)
	if _, err := proto.Marshal(r); err != nil {
		t.Fatal(err)
	}
	if want := "kill: open /tmp/\uFFFD"; r.GetDetail() != want {
		t.Fatalf("detail = %q, want %q", r.GetDetail(), want)
	}
}

func TestIsolateNotImplemented(t *testing.T) {
	e := newEnv(t)
	for _, a := range []synapsev1.Action{synapsev1.Action_ACTION_ISOLATE_HOST, synapsev1.Action_ACTION_RELEASE_HOST} {
		r := e.expect(e.admin("i-"+a.String(), a, "", 0), failedRes)
		if r.GetDetail() != "not implemented" {
			t.Fatalf("detail = %q", r.GetDetail())
		}
	}
	e.expect(e.auto("i3", synapsev1.Action_ACTION_ISOLATE_HOST, "", 0), safetyRef)
}

func TestUnban(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("p1", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), okRes)
	e.expect(e.auto("u1", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), safetyRef)
	if !e.fw.Has(nft.KindPerm, pfx("203.0.113.5/32")) {
		t.Fatal("perm ban lifted by automation")
	}
	e.expect(e.admin("u2", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), okRes)
	if e.fw.Has(nft.KindPerm, pfx("203.0.113.5/32")) {
		t.Fatal("perm ban still present")
	}
	// Record removed: a restart must not resurrect it.
	e.start()
	if e.fw.Has(nft.KindPerm, pfx("203.0.113.5/32")) {
		t.Fatal("perm ban resurrected")
	}

	// Automation may lift a temp ban.
	e.expect(e.auto("t1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.6", 600), okRes)
	e.expect(e.auto("u3", synapsev1.Action_ACTION_UNBAN, "203.0.113.6", 0), okRes)
	if e.fw.Blocked(nft.KindBan, netip.MustParseAddr("203.0.113.6")) {
		t.Fatal("temp ban still present")
	}
	e.expect(e.auto("u4", synapsev1.Action_ACTION_UNBAN, "bogus", 0), safetyRef)
}

func TestRestartReappliesUnexpiredBans(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("long", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.1", 600), okRes)
	e.expect(e.auto("short", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.2", 100), okRes)
	e.expect(e.admin("perm", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.0/28", 0), okRes)
	e.expect(e.auto("rl", synapsev1.Action_ACTION_RATE_LIMIT, "203.0.113.50", 300), okRes)
	replayed := e.auto("again", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.3", 60)
	e.expect(replayed, okRes)

	e.clk.Advance(200 * time.Second)
	e.fw = nft.NewFakeAt(e.clk.Now)
	e.deps.FW = e.fw
	e.start()

	if exp, ok := e.fw.Expiry(nft.KindBan, netip.MustParseAddr("203.0.113.1")); !ok || !exp.Equal(e.clk.Now().Add(400*time.Second)) {
		t.Fatalf("long ban = %v %v", exp, ok)
	}
	if e.fw.Blocked(nft.KindBan, netip.MustParseAddr("203.0.113.2")) {
		t.Fatal("expired ban re-okRes")
	}
	if !e.fw.Has(nft.KindPerm, pfx("203.0.113.0/28")) {
		t.Fatal("perm ban missing after restart")
	}
	if exp, ok := e.fw.Expiry(nft.KindRateLimit, netip.MustParseAddr("203.0.113.50")); !ok || !exp.Equal(e.clk.Now().Add(100*time.Second)) {
		t.Fatalf("ratelimit = %v %v", exp, ok)
	}
	// Expired record was dropped from the file.
	b, _ := os.ReadFile(filepath.Join(e.state, stateFile))
	if len(b) == 0 || strings.Contains(string(b), "203.0.113.2/32") {
		t.Fatalf("state not pruned: %s", b)
	}
	// Replay survives a restart.
	p := e.payload("again2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.3", 60, 60)
	req := e.sign(e.autoKey, e.autoPub, p)
	e.expect(req, okRes)
	e.start()
	e.expect(req, replayRef)
}

// A command can wait for the engine after its signature and time were checked.
// By then its id may be forgotten.
func TestCommandThatExpiresWhileItWaits(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("b0", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 3600), okRes)
	late := false
	now := e.deps.Now
	e.deps.Now = func() time.Time {
		t := now()
		if late {
			late = false
			e.clk.Advance(2 * time.Hour)
		}
		return t
	}
	e.start()
	for i, c := range []struct {
		action synapsev1.Action
		target string
	}{
		{synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5"},
		{synapsev1.Action_ACTION_UNBAN, "203.0.113.9"},
		{synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242"},
	} {
		req := e.admin(fmt.Sprint("used", i), c.action, c.target, 600)
		e.expect(req, okRes)
		unused := e.admin(fmt.Sprint("unused", i), c.action, c.target, 600)
		calls, kills := len(e.fw.Calls()), len(e.kills)
		late = true
		e.expect(req, sigRef)
		e.clk.Advance(-2 * time.Hour)
		late = true
		e.expect(unused, sigRef)
		e.clk.Advance(-2 * time.Hour)
		for _, call := range e.fw.Calls()[calls:] {
			if call.Op == "Add" || call.Op == "Remove" {
				t.Errorf("%s: %+v", c.action, call)
			}
		}
		if len(e.kills) != kills {
			t.Errorf("%s: killed again", c.action)
		}
	}
}

func TestRestartKeepsReplayedIDRefused(t *testing.T) {
	e := newEnv(t)
	req := e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60)
	e.expect(req, okRes)
	e.start()
	e.expect(req, replayRef)
}

func TestStateFileModeAndMerge(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 600), okRes)
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60), okRes) // shorter: must not shorten
	fi, err := os.Stat(filepath.Join(e.state, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode())
	}
	e.clk.Advance(10 * time.Second)
	e.start()
	if exp, _ := e.fw.Expiry(nft.KindBan, netip.MustParseAddr("203.0.113.5")); !exp.Equal(e.clk.Now().Add(590 * time.Second)) {
		t.Fatalf("merged expiry = %v", exp)
	}
}

func TestCorruptStateFailsClosed(t *testing.T) {
	e := newEnv(t)
	for _, body := range []string{"{not json", "null", `[{"prefix":"bad","kind":"ban"}]`, `[{"prefix":"1.2.3.4/32","kind":"weird"}]`,
		// Nothing enforces these, and nothing would ever remove them.
		`[{"prefix":"203.0.113.0/24","kind":"ban"}]`, `[{"prefix":"203.0.113.9/32","kind":"ratelimit","expires_at":0}]`,
		`[{"prefix":"203.0.113.0/24","kind":"perm","expires_at":9999999999}]`, `[{"prefix":"203.0.113.0/24","kind":"perm","expires_at":1}]`} {
		if err := os.WriteFile(filepath.Join(e.state, stateFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(e.deps); err == nil {
			t.Fatalf("New accepted corrupt state %q", body)
		}
	}
}

func TestNewRequiresDeps(t *testing.T) {
	e := newEnv(t)
	d := e.deps
	d.FW = nil
	if _, err := New(d); err == nil {
		t.Fatal("expected error")
	}
}

func TestCrashSafetyRecordBeforeFirewall(t *testing.T) {
	e := newEnv(t)
	e.fw.FailNext(errors.New("nft down"))
	req := e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60)
	e.expect(req, failedRes)
	e.expect(req, replayRef)
	if e.fw.Has(nft.KindBan, pfx("203.0.113.5/32")) {
		t.Fatal("ban okRes despite firewall failure")
	}
	// Failed ban leaves no state record.
	if b, _ := os.ReadFile(filepath.Join(e.state, stateFile)); strings.Contains(string(b), "203.0.113.5") {
		t.Fatalf("state has failed ban: %s", b)
	}
}

func TestReplayRecordFailureIsFailedAndDoesNotAct(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Dir(e.replayP)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root ignores directory permissions")
	}
	e.expect(e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60), failedRes)
	if e.fw.Has(nft.KindBan, pfx("203.0.113.5/32")) {
		t.Fatal("acted without recording")
	}
}

func TestAllowWinsOverExistingBan(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.77", 600), okRes)
	e.deps.Protected = testProtectedWith(t, &e.deps.Cfg, "203.0.113.77")
	e.start()
	found := false
	for _, p := range e.fw.Allow() {
		if p.Contains(netip.MustParseAddr("203.0.113.77")) {
			found = true
		}
	}
	if !found {
		t.Fatalf("allow = %v", e.fw.Allow())
	}
	// And new bans of it are refused outright.
	e.expect(e.auto("c2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.77", 600), safetyRef)
}

func TestSetProtected(t *testing.T) {
	e := newEnv(t)
	p := testProtectedWith(t, &e.deps.Cfg, "203.0.113.90")
	if err := e.eng.SetProtected(p); err != nil {
		t.Fatal(err)
	}
	e.expect(e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.90", 60), safetyRef)
	if len(e.fw.Allow()) != len(p.Prefixes()) {
		t.Fatalf("allow not refreshed: %v", e.fw.Allow())
	}
	if err := e.eng.SetProtected(nil); err == nil {
		t.Fatal("nil accepted")
	}
}

// TestBanNotAppliedAfterProtectedRefresh interleaves a ban with a refresh
// that protects its target: the ban must either be refused or be applied
// while the old protected set is still installed, never after the new one.
func TestBanNotAppliedAfterProtectedRefresh(t *testing.T) {
	e := newEnv(t)
	const target = "203.0.113.90"
	old := e.eng.prot.Load()
	newSet := testProtectedWith(t, &e.deps.Cfg, target)

	gate := make(chan struct{})
	blocked := make(chan struct{})
	var once sync.Once
	var lateBan atomic.Bool
	e.fw.OnCall(func(c nft.Call) {
		if c.Op != "Add" {
			return
		}
		if c.P.Addr() == netip.MustParseAddr("198.51.100.1") {
			once.Do(func() { close(blocked) })
			<-gate // hold request A inside the firewall
			return
		}
		if c.P.Contains(netip.MustParseAddr(target)) && e.eng.prot.Load() != old {
			lateBan.Store(true)
		}
	})

	var wg sync.WaitGroup
	res := make(chan synapsev1.TurretResult, 2)
	wg.Add(1)
	go func() { // A: an unrelated ban that blocks in Add
		defer wg.Done()
		res <- e.eng.Handle(e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "198.51.100.1", 60)).GetResult()
	}()
	<-blocked
	var bRes synapsev1.TurretResult
	wg.Add(2)
	// The refresh waits for the engine first, then B does: a check of B outside
	// the lock would see the old set, and its ban would follow the new one.
	go func() { // the refresh that adds the target's range
		defer wg.Done()
		if err := e.eng.SetProtected(newSet); err != nil {
			t.Error(err)
		}
	}()
	time.Sleep(50 * time.Millisecond) // let the refresh wait
	go func() {                       // B: ban of the target, issued while the old set is current
		defer wg.Done()
		bRes = e.eng.Handle(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, target, 60)).GetResult()
	}()
	time.Sleep(50 * time.Millisecond) // let B wait
	close(gate)
	wg.Wait()
	if r := <-res; r != okRes {
		t.Fatalf("request A = %s", r)
	}
	if lateBan.Load() {
		t.Fatal("ban of a protected target applied after the refresh installed the new set")
	}
	if bRes != okRes && bRes != safetyRef {
		t.Fatalf("request B = %s", bRes)
	}
	if bRes == safetyRef && e.fw.Blocked(nft.KindBan, netip.MustParseAddr(target)) {
		t.Fatal("refused ban is in the firewall")
	}
}

// oldReflexFrame is the body a pre-v0.5.0 Sentry sent for a local reflex ban:
// TurretRequest field 1, which is now reserved.
func oldReflexFrame() []byte {
	var m []byte
	m = protowire.AppendTag(m, 1, protowire.BytesType) // request_id
	m = protowire.AppendString(m, "r1")
	m = protowire.AppendTag(m, 2, protowire.VarintType) // action
	m = protowire.AppendVarint(m, uint64(synapsev1.Action_ACTION_BAN_TEMP))
	m = protowire.AppendTag(m, 3, protowire.BytesType) // target
	m = protowire.AppendString(m, "203.0.113.9")
	m = protowire.AppendTag(m, 4, protowire.VarintType) // ttl_seconds
	m = protowire.AppendVarint(m, 60)
	b := protowire.AppendTag(nil, 1, protowire.BytesType)
	return protowire.AppendBytes(b, m)
}

func TestUnsignedRequestRefused(t *testing.T) {
	e := newEnv(t)
	old := &synapsev1.TurretRequest{}
	if err := proto.Unmarshal(oldReflexFrame(), old); err != nil {
		t.Fatal(err)
	}
	before := len(e.fw.Calls())
	for name, req := range map[string]*synapsev1.TurretRequest{
		"no kind":          {},
		"old reflex frame": old,
	} {
		t.Run(name, func(t *testing.T) {
			r := e.eng.Handle(req)
			if r.GetResult() != safetyRef || r.GetDetail() != "unsigned requests are not accepted" {
				t.Fatalf("resp = %s %q", r.GetResult(), r.GetDetail())
			}
		})
	}
	if n := len(e.fw.Calls()); n != before {
		t.Fatalf("firewall touched: %v", e.fw.Calls()[before:])
	}
}

// A frame can carry both the removed field 1 and a signed command: only the
// signed command counts, wherever the other one is.
func TestOldReflexFieldBesideSignedCommand(t *testing.T) {
	const reflexTarget, signedTarget = "203.0.113.9", "198.51.100.7" // the first is in oldReflexFrame
	combine := func(signed *synapsev1.TurretRequest, reflexFirst bool) *synapsev1.TurretRequest {
		t.Helper()
		b, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		if reflexFirst {
			b = append(oldReflexFrame(), b...)
		} else {
			b = append(b, oldReflexFrame()...)
		}
		req := &synapsev1.TurretRequest{}
		if err := proto.Unmarshal(b, req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	for name, reflexFirst := range map[string]bool{"reflex first": true, "signed first": false} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			before := len(e.fw.Calls())
			forged := e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, signedTarget, 60)
			forged.GetSigned().Signature[0] ^= 1
			e.expect(combine(forged, reflexFirst), sigRef)
			if calls := e.fw.Calls()[before:]; len(calls) != 0 {
				t.Fatalf("forged command reached the firewall: %v", calls)
			}

			e.expect(combine(e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, signedTarget, 60), reflexFirst), okRes)
			if !e.fw.Blocked(nft.KindBan, netip.MustParseAddr(signedTarget)) {
				t.Fatal("the signed ban is missing")
			}
			if e.fw.Blocked(nft.KindBan, netip.MustParseAddr(reflexTarget)) {
				t.Fatal("the unsigned target was banned")
			}
			if calls := e.fw.Calls()[before:]; len(calls) != 1 {
				t.Fatalf("firewall calls = %v, want only the signed ban", calls)
			}
		})
	}
}

func TestHandleNeverPanics(t *testing.T) {
	e := newEnv(t)
	for name, req := range map[string]*synapsev1.TurretRequest{
		"nil":           nil,
		"empty":         {},
		"nil signed":    {Kind: &synapsev1.TurretRequest_Signed{}},
		"empty signed":  {Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{}}},
		"garbage proto": {Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{Payload: []byte{0xff, 0xff}, Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519}}},
	} {
		t.Run(name, func(t *testing.T) {
			if r := e.eng.Handle(req); r == nil || r.GetResult() == okRes {
				t.Fatalf("resp = %v", r)
			}
		})
	}
}

func TestHandleRecoversFromPanic(t *testing.T) {
	e := newEnv(t)
	e.deps.Kill = func(int, string, uint64, func() error) error { panic("boom") }
	e.start()
	r := e.eng.Handle(e.admin("k1", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0))
	if r.GetResult() != failedRes || r.GetDetail() != "internal error" {
		t.Fatalf("resp = %v", r)
	}
}

func TestConcurrentSameCommand(t *testing.T) {
	e := newEnv(t)
	req := e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60)
	var wg sync.WaitGroup
	var nApplied, nReplay atomic.Int32
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch e.eng.Handle(req).GetResult() {
			case okRes:
				nApplied.Add(1)
			case replayRef:
				nReplay.Add(1)
			}
		}()
	}
	wg.Wait()
	if nApplied.Load() != 1 || nReplay.Load() != 15 {
		t.Fatalf("okRes=%d replay=%d", nApplied.Load(), nReplay.Load())
	}
}

func TestStateFilePrunesExpiredRecords(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.1", 60), okRes)
	e.clk.Advance(100 * time.Second)
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.2", 60), okRes)
	b, _ := os.ReadFile(filepath.Join(e.state, stateFile))
	if strings.Contains(string(b), "203.0.113.1/32") || !strings.Contains(string(b), "203.0.113.2/32") {
		t.Fatalf("state = %s", b)
	}
}

func TestTTLClampReported(t *testing.T) {
	e := newEnv(t)
	r := e.expect(e.admin("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 1<<62), okRes)
	if !strings.Contains(r.GetDetail(), "ttl clamped to 100y") {
		t.Fatalf("detail = %q", r.GetDetail())
	}
	r = e.expect(e.admin("c2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.6", 3600), okRes)
	if strings.Contains(r.GetDetail(), "clamped") {
		t.Fatalf("unexpected clamp note: %q", r.GetDetail())
	}
}

func TestPanicResponseKeepsID(t *testing.T) {
	e := newEnv(t)
	e.deps.Kill = func(int, string, uint64, func() error) error { panic("boom") }
	e.start()
	if r := e.eng.Handle(e.admin("k1", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0)); r.GetId() != "k1" {
		t.Fatalf("id = %q", r.GetId())
	}
}

func TestKillNotExecutedWhenRecordFails(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Dir(e.replayP)
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root ignores directory permissions")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	e.expect(e.admin("k1", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0), failedRes)
	if len(e.kills) != 0 {
		t.Fatalf("kill executed without a replay record: %v", e.kills)
	}
}

func TestConcurrentMixedFinalState(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bans := map[string]bool{}
	for i := range 32 {
		ip := fmt.Sprintf("203.0.%d.9", i)
		req := e.auto(fmt.Sprintf("c%d", i), synapsev1.Action_ACTION_BAN_TEMP, ip, 60)
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.eng.Handle(req)
			mu.Lock()
			bans[ip] = r.GetResult() == okRes
			mu.Unlock()
			_ = e.eng.SetProtected(e.deps.Protected)
		}()
	}
	wg.Wait()
	b, _ := os.ReadFile(filepath.Join(e.state, stateFile))
	for ip, ok := range bans {
		if !ok {
			t.Fatalf("%s not applied", ip)
		}
		if !e.fw.Has(nft.KindBan, pfx(ip+"/32")) || !strings.Contains(string(b), ip+"/32") {
			t.Fatalf("%s missing from firewall or state", ip)
		}
	}
}

func TestPersistFailureRetriedOnNextMutationAndClose(t *testing.T) {
	e := newEnv(t)
	away := e.state + ".away"
	if err := os.Rename(e.state, away); err != nil {
		t.Fatal(err)
	}
	r := e.expect(e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.1", 600), okRes)
	if !strings.Contains(r.GetDetail(), "state not persisted") {
		t.Fatalf("detail = %q", r.GetDetail())
	}
	if err := os.Rename(away, e.state); err != nil {
		t.Fatal(err)
	}
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.2", 600), okRes)
	b, _ := os.ReadFile(filepath.Join(e.state, stateFile))
	if !strings.Contains(string(b), "203.0.113.1/32") || !strings.Contains(string(b), "203.0.113.2/32") {
		t.Fatalf("next mutation did not write the full state: %s", b)
	}

	// Close alone flushes a pending write.
	if err := os.Rename(e.state, away); err != nil {
		t.Fatal(err)
	}
	e.expect(e.auto("c", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.3", 600), okRes)
	if err := e.eng.Close(); err == nil {
		t.Fatal("Close must report the pending persist failure")
	}
	if err := os.Rename(away, e.state); err != nil {
		t.Fatal(err)
	}
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(e.state, stateFile))
	if !strings.Contains(string(b), "203.0.113.3/32") {
		t.Fatalf("Close did not flush: %s", b)
	}
}

// An UNBAN whose state save fails must not lift the ban: otherwise the next
// restart re-applies bans.json and the ban comes back while the caller was
// told it was removed.
func TestUnbanNotAppliedWhenStateSaveFails(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("p1", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), okRes)
	away := e.state + ".away"
	if err := os.Rename(e.state, away); err != nil {
		t.Fatal(err)
	}
	e.expect(e.admin("u1", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), failedRes)
	if !e.fw.Has(nft.KindPerm, pfx("203.0.113.5/32")) {
		t.Fatal("firewall ban lifted although the state save failed")
	}
	if err := os.Rename(away, e.state); err != nil {
		t.Fatal(err)
	}
	// Firewall and state agree: a retry with a new command unbans cleanly.
	e.expect(e.admin("u2", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), okRes)
	if e.fw.Has(nft.KindPerm, pfx("203.0.113.5/32")) {
		t.Fatal("perm ban still present after a successful unban")
	}
	b, _ := os.ReadFile(filepath.Join(e.state, stateFile))
	if strings.Contains(string(b), "203.0.113.5/32") {
		t.Fatalf("unbanned record still in state: %s", b)
	}
}

// If the firewall rejects the UNBAN after the state was saved, the record is
// restored so state and kernel keep agreeing.
func TestUnbanFirewallFailureRestoresState(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("p1", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), okRes)
	e.fw.FailNext(errors.New("netlink down"))
	e.expect(e.admin("u1", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), failedRes)
	if !e.fw.Has(nft.KindPerm, pfx("203.0.113.5/32")) {
		t.Fatal("ban missing after failed firewall remove")
	}
	b, _ := os.ReadFile(filepath.Join(e.state, stateFile))
	if !strings.Contains(string(b), "203.0.113.5/32") {
		t.Fatalf("record dropped from state although the firewall still bans it: %s", b)
	}
}

func TestRestartUnbanOfMergedImportedSpan(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("p1", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.1", 0), okRes)
	e.expect(e.admin("p2", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.2", 0), okRes)
	// Restart: the kernel table holds the two perms merged into one interval.
	e.fw = nft.NewFakeFrom(e.fw)
	e.deps.FW = e.fw
	e.start()
	e.expect(e.admin("u1", synapsev1.Action_ACTION_UNBAN, "203.0.113.1", 0), okRes)
	if e.fw.Blocked(nft.KindPerm, netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("unbanned address still dropped")
	}
	if !e.fw.Blocked(nft.KindPerm, netip.MustParseAddr("203.0.113.2")) {
		t.Fatal("other perm ban lost")
	}
}

func TestRestartWithoutStateFileKeepsImportedKernelState(t *testing.T) {
	e := newEnv(t)
	e.fw.Add(nft.KindPerm, pfx("198.18.0.0/15"), 0) //nolint:errcheck // fake
	e.fw = nft.NewFakeFrom(e.fw)
	e.deps.FW = e.fw
	e.start() // no bans.json exists
	if !e.fw.Blocked(nft.KindPerm, netip.MustParseAddr("198.18.0.1")) {
		t.Fatal("imported state must be kept when bans.json is absent")
	}
}

func TestEmptyStateFileIsAuthoritative(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("p1", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.1", 0), okRes)
	e.expect(e.admin("u1", synapsev1.Action_ACTION_UNBAN, "203.0.113.1", 0), okRes)
	f := nft.NewFakeAt(e.clk.Now)
	f.Add(nft.KindPerm, pfx("198.18.0.0/15"), 0) //nolint:errcheck // fake
	e.fw, e.deps.FW = f, f
	e.start() // bans.json exists with zero records
	if f.Blocked(nft.KindPerm, netip.MustParseAddr("198.18.0.1")) {
		t.Fatal("an empty bans.json must clear stale kernel bans")
	}
}

func TestIOCSetCachedUntilBundleChanges(t *testing.T) {
	e := newEnv(t)
	bundle := filepath.Join(t.TempDir(), "ioc.bin")
	if err := os.WriteFile(bundle, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	loads := 0
	e.deps.Cfg.IOCBundlePath = bundle
	e.deps.IOC = func() (*ioc.Set, error) { loads++; return &ioc.Set{}, nil }
	e.start()
	e.expect(e.auto("k1", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:888", 0), okRes)
	e.expect(e.auto("k2", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:889", 0), okRes)
	if loads != 1 {
		t.Fatalf("unchanged bundle loaded %d times, want 1", loads)
	}
	if err := os.WriteFile(bundle, []byte("version-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.expect(e.auto("k3", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:890", 0), okRes)
	if loads != 2 {
		t.Fatalf("modified bundle loaded %d times, want 2", loads)
	}
}

// On a full disk Turret still starts and enforces what it has recorded.
// Commands fail until there is room.
func TestStartWithUnwritableState(t *testing.T) {
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root ignores directory permissions")
	}
	e := newEnv(t)
	e.expect(e.auto("short", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.4", 60), okRes)
	e.expect(e.auto("long", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 3600), okRes)
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(20 * time.Minute) // past the short ban and both command ids
	for _, dir := range []string{e.state, filepath.Dir(e.replayP)} {
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	}
	logs := e.restartFresh(nft.NewFakeAt(e.clk.Now))
	if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, stateFile) {
		t.Fatalf("log = %s", logs)
	}
	if e.blocked("203.0.113.4") || !e.blocked("203.0.113.5") {
		t.Fatal("want only the unexpired ban")
	}
	e.expect(e.auto("new", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.6", 60), failedRes)
	if e.blocked("203.0.113.6") {
		t.Fatal("acted without recording")
	}
	e.expect(e.auto("u", unbanAction, "203.0.113.5", 0), failedRes)
	if !e.blocked("203.0.113.5") {
		t.Fatal("lifted without recording")
	}
}

// A copy of a command that was applied is a replay, however busy Turret is.
func TestBusyDoesNotHideReplay(t *testing.T) {
	for name, a := range map[string]synapsev1.Action{
		"KILL_TEMP_MALWARE": synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "KILL_PROCESS": synapsev1.Action_ACTION_KILL_PROCESS,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			busy := false
			kill, temp := e.deps.Kill, e.deps.KillTemp
			e.deps.Kill = func(pid int, exe string, start uint64, begin func() error) error {
				if busy {
					return proc.ErrBusy
				}
				return kill(pid, exe, start, begin)
			}
			e.deps.KillTemp = func(pid int, s *ioc.Set, begin func() error) (exe, note string, err error) {
				if busy {
					return "", "", proc.ErrBusy
				}
				return temp(pid, s, begin)
			}
			e.start()
			e.expect(e.admin("k1", a, "pid:4242", 0), okRes)
			busy = true
			e.expect(e.admin("k1", a, "pid:4242", 0), replayRef)
			e.expect(e.admin("k2", a, "pid:4242", 0), failedRes)
			busy = false
			e.expect(e.admin("k2", a, "pid:4242", 0), okRes) // it was not used up
		})
	}
}

// While the bundle does not answer, the last verified one counts.
func TestIOCBundleThatHangs(t *testing.T) {
	e := newEnv(t)
	e.deps.Cfg.IOCBundlePath = filepath.Join(t.TempDir(), "bundle")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(e.deps.Cfg.IOCBundlePath, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var hang atomic.Bool
	release := make(chan struct{})
	sets := make(chan *ioc.Set, 10)
	e.deps.IOC = func() (*ioc.Set, error) {
		if hang.Load() {
			<-release
		}
		s := &ioc.Set{Version: 1}
		sets <- s
		return s, nil
	}
	var used *ioc.Set
	e.deps.KillTemp = func(_ int, s *ioc.Set, begin func() error) (exe, note string, err error) {
		used = s
		return "/tmp/x", "", begin()
	}
	e.start()
	kill := synapsev1.Action_ACTION_KILL_TEMP_MALWARE
	hang.Store(true)
	r := e.expect(e.auto("k0", kill, "pid:4242", 0), failedRes)
	if !strings.Contains(r.GetDetail(), "no answer") {
		t.Fatalf("detail = %q", r.GetDetail())
	}
	hang.Store(false)
	release <- struct{}{}
	<-sets

	write("a")
	// The released read gives its place back only after IOC has returned; a kill
	// before that gets no answer. The id is not used up by it.
	req := e.auto("k0", kill, "pid:4242", 0)
	for end := time.Now().Add(10 * time.Second); strings.Contains(e.eng.Handle(req).GetDetail(), "no answer"); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the released read did not give its place back")
		}
	}
	if used == nil {
		t.Fatal("no kill after the read")
	}
	first := <-sets
	if used != first {
		t.Fatal("another set")
	}
	write("other")
	hang.Store(true)
	for i := range 3 {
		used = nil
		e.expect(e.auto(fmt.Sprintf("k%d", i+1), kill, "pid:4242", 0), okRes)
		if used != first {
			t.Fatal("not the last verified set")
		}
	}
	close(release)
}

// An address may be a protected one that Turret does not know of yet.
func TestNoNewBansWhileProtectedSetIsIncomplete(t *testing.T) {
	e := newEnv(t)
	whole := testProtected(t, &e.deps.Cfg)
	e.expect(e.admin("b1", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), okRes)
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	e.deps.Protected = safety.Incomplete(whole, "/etc/resolv.conf")
	e.start()
	if !e.blocked("203.0.113.5") {
		t.Fatal("a recorded ban is not enforced")
	}
	for i, a := range []synapsev1.Action{synapsev1.Action_ACTION_BAN_TEMP, synapsev1.Action_ACTION_BAN_PERM, synapsev1.Action_ACTION_RATE_LIMIT} {
		r := e.expect(e.admin(fmt.Sprintf("n%d", i), a, "203.0.113.9", 60), safetyRef)
		if !strings.Contains(r.GetDetail(), "/etc/resolv.conf") {
			t.Fatalf("detail = %q", r.GetDetail())
		}
	}
	e.expect(e.admin("u", unbanAction, "203.0.113.5", 0), okRes)
	if err := e.eng.SetProtected(whole); err != nil {
		t.Fatal(err)
	}
	e.expect(e.admin("n0", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 60), okRes)
}
