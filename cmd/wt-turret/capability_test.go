package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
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

// stubStart makes serve take started for the start of its process.
func stubStart(t *testing.T, started time.Duration) {
	t.Helper()
	old := processStart
	processStart = func() time.Duration { return started }
	t.Cleanup(func() { processStart = old })
}

func stubFirewall(t *testing.T, fn func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error)) {
	t.Helper()
	old := newFirewall
	newFirewall = fn
	t.Cleanup(func() { newFirewall = old })
}

func fullProber() capability.Prober {
	return capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass}
}

const fullChecks = "✔ nf_tables\n✔ flood_exprs\n✔ pidfd\n✔ thread_isolation\n✔ private_procfs\n✔ kill_rights\n"

// isolateDoctor keeps doctor away from a Turret on this machine.
func isolateDoctor(t *testing.T) {
	t.Helper()
	oldSocket, oldState, oldExists, oldProc := daemonSocket, doctorStateDir, tableExists, readProc
	t.Cleanup(func() { daemonSocket, doctorStateDir, tableExists, readProc = oldSocket, oldState, oldExists, oldProc })
	dir := testenv.KeyDir(t)
	daemonSocket = filepath.Join(dir, "turret.sock")
	doctorStateDir = filepath.Join(dir, "state")
	stubMarker(t)
}

func TestDoctor(t *testing.T) {
	bad := func() error { return errors.New("boom") }
	tests := []struct {
		name string
		p    capability.Prober
		code int
		out  string
	}{
		{"full", capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass}, 0,
			"✔ nf_tables\n✔ flood_exprs\n✔ pidfd\n✔ thread_isolation\n✔ private_procfs\n✔ kill_rights\n"},
		{"flood degraded", capability.Prober{NFT: pass, Flood: bad, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass}, 1,
			"✔ nf_tables\n✖ flood_exprs: boom\n✔ pidfd\n✔ thread_isolation\n✔ private_procfs\n✔ kill_rights\n"},
		{"pidfd degraded", capability.Prober{NFT: pass, Flood: pass, Pidfd: bad, Isolation: pass, Procfs: pass, KillRights: pass}, 1,
			"✔ nf_tables\n✔ flood_exprs\n✖ pidfd: boom\n✔ thread_isolation\n✔ private_procfs\n✔ kill_rights\n"},
		{"isolation degraded", capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: bad, Procfs: pass, KillRights: pass}, 1,
			"✔ nf_tables\n✔ flood_exprs\n✔ pidfd\n✖ thread_isolation: boom\n✔ private_procfs\n✔ kill_rights\n"},
		{"procfs degraded", capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: bad, KillRights: pass}, 1,
			"✔ nf_tables\n✔ flood_exprs\n✔ pidfd\n✔ thread_isolation\n✖ private_procfs: boom\n✔ kill_rights\n"},
		{"cannot run", capability.Prober{NFT: bad, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass}, 2,
			"✖ nf_tables: boom\n✖ flood_exprs: not checked: nf_tables unavailable: boom\n✔ pidfd\n✔ thread_isolation\n✔ private_procfs\n✔ kill_rights\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubProber(t, tt.p)
			isolateDoctor(t)
			t.Chdir(t.TempDir()) // no config anywhere
			code, stdout, stderr := runCmd(t, "doctor")
			if code != tt.code || stdout != tt.out || stderr != "" {
				t.Fatalf("code=%d want %d\nstdout=%q\nwant   %q\nstderr=%q", code, tt.code, stdout, tt.out, stderr)
			}
		})
	}
}

// doctor beside a daemon that listens on the default socket.
func TestDoctorNamesDisabledDaemon(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	isolateDoctor(t)
	oldProc := readProc
	const checks = "✔ nf_tables\n✔ flood_exprs\n✔ pidfd\n✔ thread_isolation\n✔ private_procfs\n✔ kill_rights\n"
	for _, tt := range []struct {
		name                   string
		running, table, marker bool
		err, procErr           error
		foreign                bool   // something else is at the place of the marker
		want                   string // in the extra line, "" for none
	}{
		{name: "no daemon"},
		{name: "no daemon, old marker", marker: true},
		{name: "enforcing", running: true, table: true},
		{name: "table missing", running: true, want: "its firewall table is missing"},
		{name: "panic-flushed", running: true, marker: true, want: "because of panic-flush"},
		{name: "marker beside a table", running: true, table: true, marker: true, want: "panic-flush"},
		{name: "cannot look, no daemon", err: errors.New("no permission")},
		{name: "cannot list the sockets", running: true, table: true, procErr: errors.New("no permission"), want: "is unknown: list the sockets: no permission"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stubMarker(t)
			tableExists = func() (bool, error) { return tt.table, tt.err }
			readProc = oldProc
			if tt.procErr != nil {
				readProc = func(string) ([]byte, error) { return nil, tt.procErr }
			}
			if tt.marker {
				if err := panicflag.Set(panicMarker); err != nil {
					t.Fatal(err)
				}
			}
			if tt.foreign {
				if err := os.MkdirAll(panicMarker, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tt.running {
				l, err := net.Listen("unix", daemonSocket)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
			}
			code, stdout, stderr := runCmd(t, "doctor")
			extra, ok := strings.CutPrefix(stdout, checks)
			if code != 0 || stderr != "" || !ok {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if (extra == "") != (tt.want == "") || !strings.Contains(extra, tt.want) || strings.Count(extra, "\n") > 1 {
				t.Fatalf("extra output %q, want one line with %q", extra, tt.want)
			}
		})
	}
}

// What doctor cannot read of a running daemon is a problem, not a note.
func TestDoctorShowsTableError(t *testing.T) {
	for name, tc := range map[string]struct {
		prober capability.Prober
		table  bool
		err    error // of the look for the table
		marker bool  // something else is at the place of the marker
		code   int
		want   string // the line after the checks begins like this
		reason string
	}{
		"table": {err: errors.New("no permission"), code: 1,
			want: "✖ whether a running wt-turret enforces is unknown: ", reason: "look for its firewall table: no permission"},
		"marker": {table: true, marker: true, code: 1,
			want: "✖ whether a running wt-turret enforces is unknown: ", reason: "panic-flush marker"},
		"marker, and no table": {marker: true, code: 1,
			want: "✖ wt-turret is running, but its firewall table is missing", reason: "is unknown: panic-flush marker"},
		// This stays what it was: a note.
		"no table": {want: "! wt-turret is running, but its firewall table is missing", reason: "restores the table"},
		"table, and degraded": {prober: capability.Prober{NFT: pass, Flood: pass, Pidfd: func() error { return errors.New("boom") }, Isolation: pass, Procfs: pass, KillRights: pass},
			err: errors.New("no permission"), code: 1, want: "✖ whether", reason: "no permission"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.prober.NFT == nil {
				tc.prober = fullProber()
			}
			stubProber(t, tc.prober)
			isolateDoctor(t)
			tableExists = func() (bool, error) { return tc.table, tc.err }
			if tc.marker {
				if err := os.MkdirAll(panicMarker, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			l := listenAsDaemon(t)
			defer l.Close()
			code, stdout, stderr := runCmd(t, "doctor")
			i := strings.Index(stdout, tc.want)
			if code != tc.code || stderr != "" || i < 0 || !strings.Contains(stdout[i:], tc.reason) || strings.Count(stdout[i:], "\n") != 1 {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		})
	}
}

// listenAsDaemon listens where doctor looks for a daemon.
func listenAsDaemon(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", daemonSocket)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestServeRemovesMarker(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	fw := nft.NewFake()
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) {
		if markerPresent(t) {
			t.Error("the marker is still there when the firewall is set up")
		}
		return fw, nil
	})
	dir := t.TempDir()
	stubMarker(t)
	panicMarker = filepath.Join(dir, "run", "panic-flush") // beside the socket, like the real one
	if err := panicflag.Set(panicMarker); err != nil {
		t.Fatal(err)
	}
	// Without the marker the daemon restores the table, and the poll of the
	// Flood Guard notices within a second that it is gone.
	broken := false
	resp, logs := serveUntil(t, dir, func(logs string) bool {
		if !broken {
			broken = true
			fw.Break(nft.ErrNoTable)
		}
		return strings.Contains(logs, "firewall table reinstalled")
	})
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("resp = %v\n%s", resp, logs)
	}
	if fi, err := os.Stat(filepath.Dir(panicMarker)); err != nil || fi.Mode().Perm() != 0o710 {
		t.Fatalf("socket directory: %v %v", fi, err)
	}
}

// A panic-flush that comes after the start began is not an old one.
func TestServeHeedsPanicFlushDuringStart(t *testing.T) {
	stubProber(t, capability.Prober{NFT: func() error { return panicflag.Set(panicMarker) }, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	fw := nft.NewFake()
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return fw, nil })
	resp, logs := serveOnce(t)
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_FAILED || !strings.Contains(resp.GetDetail(), "panic-flush") {
		t.Fatalf("resp = %v\n%s", resp, logs)
	}
	if err := fw.Verify(); !errors.Is(err, nft.ErrNoTable) {
		t.Fatalf("there is a table: %v\n%s", err, logs)
	}
	assertWarns(t, logs, "enforcement is off because of panic-flush", "")
}

// The same between the beginning of serve and the removal of an old marker.
func TestServeKeepsMarkerNewerThanItsStart(t *testing.T) {
	stubMarker(t)
	stubStart(t, panicflag.Now())
	if err := panicflag.Set(panicMarker); err != nil {
		t.Fatal(err)
	}
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	cfgPath, _, _ := writeServeConfig(t, t.TempDir())
	if err := os.Remove(filepath.Join(filepath.Dir(cfgPath), "automation.pub")); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCmd(t, "serve", "--config", cfgPath); code != 1 || !strings.Contains(stderr, "keyring") {
		t.Fatalf("code=%d stderr=%q", code, stderr) // fails after the marker, for want of a key
	}
	if !markerPresent(t) {
		t.Fatal("the start took the marker away")
	}
}

// Under load a process can wait long before its first statement runs. Its start
// is when it was created.
func TestProcessStart(t *testing.T) {
	before := panicflag.Now()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	after := panicflag.Now()
	const tick = 10 * time.Millisecond
	if got := startOf(cmd.Process.Pid); got < before-tick || got > after {
		t.Fatalf("started at %v, want between %v and %v", got, before, after)
	}
	if got := processStart(); got >= before || got < before-time.Hour {
		t.Fatalf("this process started at %v, now is %v", got, before)
	}
}

func TestSinceBoot(t *testing.T) {
	const most = math.MaxInt64 / uint64(clockTick)
	for ticks, want := range map[uint64]time.Duration{0: 0, 123: 1230 * time.Millisecond, most: time.Duration(most) * clockTick} {
		if got, ok := sinceBoot(ticks); !ok || got != want {
			t.Errorf("%d ticks = %v, %v, want %v", ticks, got, ok, want)
		}
	}
	for _, ticks := range []uint64{most + 1, math.MaxInt64, math.MaxUint64} {
		if got, ok := sinceBoot(ticks); ok {
			t.Errorf("%d ticks = %v, want an error", ticks, got)
		}
	}
}

func TestDoctorRejectsArguments(t *testing.T) {
	bad := func() error { t.Error("probe ran"); return nil }
	stubProber(t, capability.Prober{NFT: bad, Flood: bad, Pidfd: bad, Isolation: pass, Procfs: pass, KillRights: pass})
	code, stdout, stderr := runCmd(t, "doctor", "extra")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "usage:") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestServeObserveOnly(t *testing.T) {
	const reason = "needs CAP_NET_ADMIN: operation not permitted"
	stubProber(t, capability.Prober{NFT: func() error { return errors.New(reason) }, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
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

// The threads for calls that can hang look only for descriptors below 1024.
func TestServeLimitsOpenFiles(t *testing.T) {
	var old, now unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	if old.Max < 2048 {
		testenv.Skip(t, "the hard limit of open files is below 2048")
	}
	t.Cleanup(func() { _ = unix.Setrlimit(unix.RLIMIT_NOFILE, &old) })
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 2048, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return nft.NewFake(), nil })
	serveOnce(t)
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &now); err != nil || now.Cur != 1024 {
		t.Errorf("limit = %d, %v", now.Cur, err)
	}
}

func TestServeWithoutFloodExprs(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: func() error { return errors.New("no connlimit") }, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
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
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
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
			caps := capability.Prober{NFT: pass, Flood: tt.flood, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass}.Run()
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
	caps := capability.Prober{NFT: pass, Flood: pass, Pidfd: func() error { return errors.New("no pidfd") }, Isolation: pass, Procfs: pass, KillRights: pass}.Run()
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
	if panicMarker == panicflag.DefaultPath {
		stubMarker(t)
	}
	// Keeps a SIGTERM that arrives after serve returned from killing the test.
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)

	stubStart(t, panicflag.Now())
	cfgPath, sock, key := writeServeConfig(t, dir)
	var stderr testenv.LogBuffer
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
	return signedBanWithID(t, key, "smoke-1", target)
}

func signedBanWithID(t *testing.T, key ed25519.PrivateKey, id, target string) *synapsev1.TurretRequest {
	t.Helper()
	now := time.Now().Unix()
	return signed(t, key, &synapsev1.CommandPayload{
		CommandId: id, AgentId: "smoke", IssuedAt: now, ExpiresAt: now + 60,
		Action: synapsev1.Action_ACTION_BAN_TEMP, Target: target, TtlSeconds: 600,
	})
}

func signed(t *testing.T, key ed25519.PrivateKey, p *synapsev1.CommandPayload) *synapsev1.TurretRequest {
	t.Helper()
	payload, err := proto.Marshal(p)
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
	if err := os.Chmod(dir, 0o755); err != nil { // see testenv.KeyDir
		t.Fatal(err)
	}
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

// A forgotten --config must not start the daemon with another configuration.
func TestServeRejectsArguments(t *testing.T) {
	for _, args := range [][]string{{"serve", "/nonexistent.yaml"}, {"serve", "--config", "/nonexistent.yaml", "extra"}} {
		code, _, stderr := runCmd(t, args...)
		if code != 2 || !strings.Contains(stderr, "unexpected argument") || !strings.Contains(stderr, "usage:") {
			t.Errorf("%v: code=%d stderr=%q", args, code, stderr)
		}
	}
}

// A daemon with another socket_path is found with --socket.
func TestDoctorSocketFlag(t *testing.T) {
	stubProber(t, fullProber())
	isolateDoctor(t)
	tableExists = func() (bool, error) { return false, nil }
	other := filepath.Join(filepath.Dir(daemonSocket), "other.sock")
	l, err := net.Listen("unix", other)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if code, stdout, stderr := runCmd(t, "doctor"); code != 0 || stdout != fullChecks || stderr != "" {
		t.Fatalf("without the flag: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr := runCmd(t, "doctor", "--socket", other)
	if code != 0 || !strings.HasPrefix(stdout, fullChecks+"! wt-turret is running, but its firewall table is missing") || stderr != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// A path that was asked for and has no daemon must not look like all is well.
func TestDoctorSocketWithoutDaemon(t *testing.T) {
	stubProber(t, fullProber())
	isolateDoctor(t)
	tableExists = func() (bool, error) { return false, nil }
	other := filepath.Join(filepath.Dir(daemonSocket), "other.sock")
	const nobody = "! no wt-turret listens on "
	code, stdout, stderr := runCmd(t, "doctor", "--socket", other)
	if code != 0 || stdout != fullChecks+nobody+other+"\n" || stderr != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	l, err := net.Listen("unix", other)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// As a person types it.
	untidy := filepath.Dir(other) + "//./other.sock"
	code, stdout, stderr = runCmd(t, "doctor", "--socket", untidy)
	if code != 0 || !strings.HasPrefix(stdout, fullChecks+"! wt-turret is running, but") || stderr != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// It is said also where the kernel does not let doctor look at the firewall.
	stubProber(t, capability.Prober{NFT: func() error { return errors.New("boom") }, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	code, stdout, _ = runCmd(t, "doctor", "--socket", other+".none")
	if code != 2 || !strings.Contains(stdout, nobody+other+".none\n") {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}
