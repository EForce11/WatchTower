package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/safety"
)

func runCmd(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func stubFlush(t *testing.T, fn func() error) {
	t.Helper()
	old := flush
	flush = fn
	t.Cleanup(func() { flush = old })
	stubMarker(t)
}

// stubMarker moves the panic-flush marker to a directory that does not exist yet.
func stubMarker(t *testing.T) {
	t.Helper()
	old := panicMarker
	panicMarker = filepath.Join(t.TempDir(), "run", "panic-flush")
	t.Cleanup(func() { panicMarker = old })
}

// clearMarker does what a daemon does at its start.
func clearMarker(started time.Duration) error {
	f, err := panicflag.Open(panicMarker)
	if err != nil {
		return err
	}
	return errors.Join(f.Clear(started), f.Close())
}

func markerPresent(t *testing.T) bool {
	t.Helper()
	ok, err := panicflag.Present(panicMarker)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// The marker must be there before the table goes: the daemon would restore it.
func TestPanicFlushLeavesMarkerFirst(t *testing.T) {
	first := false
	stubFlush(t, func() error { first = markerPresent(t); return nil })
	code, stdout, stderr := runCmd(t, "panic-flush")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "removed") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !first || !markerPresent(t) {
		t.Fatalf("marker before the flush: %v, after: %v", first, markerPresent(t))
	}
}

// A script can start the daemon at once. The kernel rounds the time of that start
// down, and the marker must be older nevertheless, or enforcement stays off.
func TestStartRightAfterPanicFlush(t *testing.T) {
	stubMarker(t)
	stubFlush(t, func() error { return nil })
	for range 20 {
		if code, _, stderr := runCmd(t, "panic-flush"); code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		if err := clearMarker(panicflag.Now().Truncate(clockTick)); err != nil {
			t.Fatal(err)
		}
		if markerPresent(t) {
			t.Fatal("the marker counts as written after the start")
		}
	}
}

// A daemon that started just before panic-flush can take the marker for an old one.
func TestPanicFlushRepeatsIfMarkerDisappears(t *testing.T) {
	flushes := 0
	stubFlush(t, func() error {
		flushes++
		if flushes == 1 {
			return clearMarker(panicflag.Now())
		}
		return nil
	})
	code, stdout, stderr := runCmd(t, "panic-flush")
	if code != 0 || flushes != 2 || !markerPresent(t) {
		t.Fatalf("code %d, %d flushes, marker %v\n%s%s", code, flushes, markerPresent(t), stdout, stderr)
	}
	if strings.Count(stdout, "removed") != 1 {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestPanicFlushWithoutMarkerStillFlushes(t *testing.T) {
	called := false
	stubFlush(t, func() error { called = true; return nil })
	if err := os.WriteFile(filepath.Dir(panicMarker), nil, 0o600); err != nil { // no directory can be here
		t.Fatal(err)
	}
	code, _, stderr := runCmd(t, "panic-flush")
	if code != 0 || !called || !strings.Contains(stderr, "a running wt-turret may restore the table") || !strings.Contains(stderr, "stop it") {
		t.Fatalf("code=%d called=%v stderr=%q", code, called, stderr)
	}
}

func TestPanicFlushWarnsAboutLiveDaemon(t *testing.T) {
	stubFlush(t, func() error { return nil })
	dir := testenv.KeyDir(t) // see checkStateDir
	lock, err := acquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	const warning = "wt-turret is running"
	if code, _, stderr := runCmd(t, "panic-flush", "--clear-state", "--state-dir", dir); code != 0 || !strings.Contains(stderr, warning) || !strings.Contains(stderr, "bans.json") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCmd(t, "panic-flush", "--clear-state", "--state-dir", dir); code != 0 || stderr != "" {
		t.Fatalf("without a daemon: code=%d stderr=%q", code, stderr)
	}
	// Looking must not take the lock from a daemon that starts afterwards.
	again, err := acquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
}

func TestPanicFlushNeedsNoConfig(t *testing.T) {
	called := false
	stubFlush(t, func() error { called = true; return nil })
	t.Chdir(t.TempDir()) // no config anywhere
	code, _, stderr := runCmd(t, "panic-flush")
	if code != 0 || !called {
		t.Fatalf("code=%d called=%v stderr=%q", code, called, stderr)
	}
}

func TestPanicFlushError(t *testing.T) {
	stubFlush(t, func() error { return errors.New("netlink boom") })
	code, _, stderr := runCmd(t, "panic-flush")
	if code != 1 || !strings.Contains(stderr, "netlink boom") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestServeMissingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nope.yaml")
	code, _, stderr := runCmd(t, "serve", "--config", path)
	if code != 2 || !strings.Contains(stderr, path) {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestServeNoAllowedPeers(t *testing.T) {
	if _, err := user.Lookup("watchtower"); err == nil {
		testenv.Skip(t, "there is a user watchtower, whose uid is the default for allowed_uids")
	}
	stubMarker(t) // should serve go on, nothing real may change
	dir := t.TempDir()
	cfg := filepath.Join(dir, "turret.yaml")
	body := "agent_id: a1\ncore_endpoint: 10.0.0.1:50051\nstate_dir: " + dir + "\nsocket_path: " + filepath.Join(dir, "run", "turret.sock") + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCmd(t, "serve", "--config", cfg)
	if code != 2 || !strings.Contains(stderr, "no allowed socket peers") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestUnknownSubcommandAndUsage(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {}} {
		code, _, stderr := runCmd(t, args...)
		if code != 2 || !strings.Contains(stderr, "usage:") || !strings.Contains(stderr, "| doctor [--socket PATH] |") {
			t.Fatalf("args=%v code=%d stderr=%q", args, code, stderr)
		}
	}
}

func TestVersion(t *testing.T) {
	code, stdout, _ := runCmd(t, "version")
	if code != 0 || stdout != "wt-turret "+Version+"\n" {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}

func TestStateLockIsExclusive(t *testing.T) {
	dir := filepath.Join(testenv.KeyDir(t), "state") // created 0700 on demand
	first, err := acquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir: %v %v", fi, err)
	}
	if _, err := acquireLock(dir); !errors.Is(err, errLocked) {
		t.Fatalf("second lock err = %v, want errLocked", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := acquireLock(dir)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	_ = again.Close()
}

// mode returns the permissions of a file.
func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// Whoever can read the state directory can keep it locked.
func TestStateDirIsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		file string // in the directory
		ok   bool
	}{
		"empty": {"", true}, "used before": {"turret.lock", true}, "of something else": {"data", false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(dir, tc.file), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f, err := acquireLock(dir)
			if err == nil {
				_ = f.Close()
			}
			want := os.FileMode(0o755)
			if tc.ok {
				want = 0o700
			}
			if (err == nil) != tc.ok || mode(t, dir) != want {
				t.Fatalf("err = %v, mode = %v", err, mode(t, dir))
			}
		})
	}
}

// Only the directory that is Turret's alone is changed.
func TestRuntimeDirs(t *testing.T) {
	stubMarker(t)
	run := filepath.Dir(panicMarker)
	open := func(sock string) {
		t.Helper()
		f, err := openRuntimeDirs(sock, os.Getgid())
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	open(filepath.Join(run, "turret.sock"))
	if m := mode(t, run); m != 0o710 {
		t.Fatalf("created with mode %v", m)
	}
	if err := os.Chmod(run, 0o755); err != nil { // by an earlier version, for example
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := os.Chmod(other, 0o755); err != nil {
		t.Fatal(err)
	}
	open(filepath.Join(other, "turret.sock"))
	if mode(t, run) != 0o710 || mode(t, other) != 0o755 {
		t.Fatalf("modes: %v for the marker, %v for the socket", mode(t, run), mode(t, other))
	}
	open(filepath.Join(other, "a", "b", "turret.sock"))
	if m := mode(t, filepath.Join(other, "a", "b")); m != 0o710 {
		t.Fatalf("socket directory created with mode %v", m)
	}
}

func TestServeSecondInstanceExits2(t *testing.T) {
	stubMarker(t)
	cfg, _, _ := writeServeConfig(t, t.TempDir())
	held, err := acquireLock(filepath.Join(filepath.Dir(cfg), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	// The running one heeds the marker of a panic-flush, so it must stay.
	if err := panicflag.Set(panicMarker); err != nil {
		t.Fatal(err)
	}
	stubStart(t, panicflag.Now())
	code, _, stderr := runCmd(t, "serve", "--config", cfg)
	if code != 2 || !strings.Contains(stderr, "another wt-turret is running") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if !markerPresent(t) {
		t.Fatal("a second daemon removed the marker of the running one")
	}
}

func textLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

func discardLogger() *slog.Logger { return textLogger(io.Discard) }

func testCfg() config.Config {
	return config.Config{CoreEndpoint: "10.0.0.1:50051", WireGuardCIDR: "10.8.0.0/24"}
}

func TestTableIsCheckedOften(t *testing.T) {
	var n atomic.Int32
	stop, finished := make(chan struct{}), make(chan struct{})
	go func() {
		checkTable(stop, time.Millisecond, func() error { n.Add(1); return errors.New("logged by the engine") })
		close(finished)
	}()
	waitFor(t, 5*time.Second, "a few checks", func() bool { return n.Load() >= 3 })
	close(stop)
	<-finished
}

type fakeSetter struct {
	mu   sync.Mutex
	sets [][]netip.Prefix
	done chan struct{}
}

func (f *fakeSetter) SetProtected(p *safety.Protected) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets = append(f.sets, p.Prefixes())
	select {
	case f.done <- struct{}{}:
	default:
	}
	return nil
}

func TestRefreshProtectedKeepsOldSetOnError(t *testing.T) {
	cfgFn := func(a string) func() (*safety.Protected, error) {
		return func() (*safety.Protected, error) {
			return safety.Discover(testCfg(), safety.Sources{
				InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix(a)}, nil },
				Gateways:       func() ([]netip.Addr, error) { return nil, nil },
				ResolvConf:     "/nonexistent", ResolvedConf: "/nonexistent",
			})
		}
	}
	first, err := cfgFn("10.1.0.5/24")()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	discover := func() (*safety.Protected, error) {
		calls++
		switch calls {
		case 1:
			return first, nil // unchanged: no SetProtected
		case 2:
			return nil, errors.New("transient")
		default:
			return cfgFn("10.2.0.5/24")()
		}
	}
	set := &fakeSetter{done: make(chan struct{}, 1)}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		refreshProtected(stop, time.Millisecond, nil, first, discover, set, discardLogger())
		close(finished)
	}()
	select {
	case <-set.done:
	case <-time.After(5 * time.Second):
		t.Fatal("no SetProtected after change")
	}
	close(stop)
	<-finished
	set.mu.Lock()
	defer set.mu.Unlock()
	if len(set.sets) != 1 {
		t.Fatalf("SetProtected calls = %d, want 1 (unchanged and error ticks must not call it)", len(set.sets))
	}
}

type flakySetter struct {
	mu    sync.Mutex
	calls int
	last  []netip.Prefix
	ok    chan struct{}
	at    [2]time.Time // of the first two calls
}

// between returns the time from the first call, which failed, to the second. The
// wait before the first one does not count: under load it can take long.
func (f *flakySetter) between() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.at[1].Sub(f.at[0])
}

func (f *flakySetter) SetProtected(p *safety.Protected) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= len(f.at) {
		f.at[f.calls-1] = time.Now()
	}
	if f.calls == 1 {
		return errors.New("setallow failed")
	}
	f.last = p.Prefixes()
	select {
	case f.ok <- struct{}{}:
	default:
	}
	return nil
}

func TestRefreshProtectedRetriesFailedApply(t *testing.T) {
	mk := func(a string) *safety.Protected {
		p, err := safety.Discover(testCfg(), safety.Sources{
			InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix(a)}, nil },
			Gateways:       func() ([]netip.Addr, error) { return nil, nil },
			ResolvConf:     "/nonexistent", ResolvedConf: "/nonexistent",
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	old, next := mk("10.1.0.5/24"), mk("10.2.0.5/24")
	set := &flakySetter{ok: make(chan struct{}, 1)}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		refreshProtected(stop, time.Millisecond, nil, old, func() (*safety.Protected, error) { return next, nil }, set, discardLogger())
		close(finished)
	}()
	select {
	case <-set.ok:
	case <-time.After(5 * time.Second):
		t.Fatal("failed SetProtected was never retried")
	}
	close(stop)
	<-finished
	set.mu.Lock()
	defer set.mu.Unlock()
	if !slices.Equal(set.last, next.Prefixes()) {
		t.Fatalf("last applied = %v, want %v", set.last, next.Prefixes())
	}
}

// A failed allow-list apply is retried after protectedRetryMin, not after a
// full refresh interval.
func TestRefreshProtectedRetriesFailedApplySoon(t *testing.T) {
	mk := func(a string) *safety.Protected {
		p, err := safety.Discover(testCfg(), safety.Sources{
			InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix(a)}, nil },
			Gateways:       func() ([]netip.Addr, error) { return nil, nil },
			ResolvConf:     "/nonexistent", ResolvedConf: "/nonexistent",
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	prev := protectedRetryMin
	protectedRetryMin = 5 * time.Millisecond
	t.Cleanup(func() { protectedRetryMin = prev })

	const interval = time.Second
	old, next := mk("10.1.0.5/24"), mk("10.2.0.5/24")
	set := &flakySetter{ok: make(chan struct{}, 1)}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		refreshProtected(stop, interval, nil, old, func() (*safety.Protected, error) { return next, nil }, set, discardLogger())
		close(finished)
	}()
	select {
	case <-set.ok:
	case <-time.After(5 * time.Second):
		t.Fatal("failed SetProtected was never retried")
	}
	close(stop)
	<-finished
	if d := set.between(); d >= interval {
		t.Fatalf("retry after %v, want about %v", d, protectedRetryMin)
	}
}

// protectedOf is the protected set of a host with the address a.
func protectedOf(t *testing.T, a string) *safety.Protected {
	t.Helper()
	p, err := safety.Discover(testCfg(), safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix(a)}, nil },
		Gateways:       func() ([]netip.Addr, error) { return nil, nil },
		ResolvConf:     "/nonexistent", ResolvedConf: "/nonexistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The engine has a set whose apply failed, so going back to the one before is a
// change for it, although not for the refresh.
func TestRefreshProtectedAppliesAfterAFailureAndARevert(t *testing.T) {
	old, next := protectedOf(t, "10.1.0.5/24"), protectedOf(t, "10.2.0.5/24")
	set := &flakySetter{ok: make(chan struct{}, 1)}
	calls := 0
	discover := func() (*safety.Protected, error) {
		calls++
		if calls == 1 {
			return next, nil
		}
		return old, nil
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		refreshProtected(stop, time.Millisecond, nil, old, discover, set, discardLogger())
		close(finished)
	}()
	defer func() { close(stop); <-finished }()
	select {
	case <-set.ok:
	case <-time.After(5 * time.Second):
		t.Fatal("the old set was not applied again")
	}
	set.mu.Lock()
	defer set.mu.Unlock()
	if !slices.Equal(set.last, old.Prefixes()) {
		t.Fatalf("last applied = %v, want %v", set.last, old.Prefixes())
	}
}

// While an apply is due, a discover that fails is tried again soon.
func TestRefreshProtectedRetriesSoonWhileAnApplyIsDue(t *testing.T) {
	prev := protectedRetryMin
	protectedRetryMin = 5 * time.Millisecond
	t.Cleanup(func() { protectedRetryMin = prev })

	const interval = time.Second
	old, next := protectedOf(t, "10.1.0.5/24"), protectedOf(t, "10.2.0.5/24")
	set := &flakySetter{ok: make(chan struct{}, 1)}
	calls := 0
	discover := func() (*safety.Protected, error) {
		calls++
		if calls == 2 {
			return nil, errors.New("transient")
		}
		return next, nil
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		refreshProtected(stop, interval, nil, old, discover, set, discardLogger())
		close(finished)
	}()
	defer func() { close(stop); <-finished }()
	select {
	case <-set.ok:
	case <-time.After(5 * time.Second):
		t.Fatal("failed SetProtected was never retried")
	}
	if d := set.between(); d >= interval {
		t.Fatalf("retry after %v, want about %v", d, 2*protectedRetryMin)
	}
}

// The same while addresses are missing: until they are known, bans are refused.
func TestRefreshProtectedRetriesSoonWhileAddressesAreMissing(t *testing.T) {
	prev := protectedRetryMin
	protectedRetryMin = 5 * time.Millisecond
	t.Cleanup(func() { protectedRetryMin = prev })

	next := protectedOf(t, "10.1.0.5/24")
	set := &fakeSetter{done: make(chan struct{}, 1)}
	calls := 0
	discover := func() (*safety.Protected, error) {
		calls++
		if calls <= 2 {
			return nil, errors.New("transient")
		}
		return next, nil
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		refreshProtected(stop, time.Hour, nil, safety.Incomplete(next, "a file"), discover, set, discardLogger())
		close(finished)
	}()
	defer func() { close(stop); <-finished }()
	select {
	case <-set.done:
	case <-time.After(5 * time.Second):
		t.Fatal("not tried again soon")
	}
}

// A damaged whitelist or resolv.conf must not keep refreshProtected from
// applying a new gateway and interface address.
func TestRefreshProtectedAppliesNetworkChangeWithDamagedFile(t *testing.T) {
	dir := t.TempDir()
	wl := filepath.Join(dir, "whitelist.txt")
	rc := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(wl, []byte("203.0.113.50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rc, []byte("nameserver 9.9.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.WhitelistFile = wl
	var mu sync.Mutex
	own, gw := "10.1.0.5/24", "10.1.0.1"
	var last *safety.Protected
	discover := func() (*safety.Protected, error) {
		mu.Lock()
		a, g := own, gw
		mu.Unlock()
		p, err := safety.Discover(cfg, safety.Sources{
			InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix(a)}, nil },
			Gateways:       func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(g)}, nil },
			ResolvConf:     rc, ResolvedConf: "/nonexistent",
			Previous: last, Log: discardLogger(),
		})
		if err == nil {
			last = p
		}
		return p, err
	}
	first, err := discover()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wl, []byte("not-an-ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	own, gw = "10.2.0.5/24", "10.2.0.1"
	mu.Unlock()

	set := &fakeSetter{done: make(chan struct{}, 1)}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		refreshProtected(stop, time.Millisecond, nil, first, discover, set, discardLogger())
		close(finished)
	}()
	defer func() { close(stop); <-finished }()
	select {
	case <-set.done:
	case <-time.After(2 * time.Second):
		t.Fatal("new gateway and interface address were not applied while whitelist was damaged")
	}
	set.mu.Lock()
	defer set.mu.Unlock()
	got := set.sets[len(set.sets)-1]
	for _, want := range []string{"203.0.113.50/32", "10.2.0.5/32", "10.2.0.1/32"} {
		if !slices.Contains(got, netip.MustParsePrefix(want)) {
			t.Errorf("applied set %v misses %s", got, want)
		}
	}
}

func TestPanicFlushClearStateMovesBans(t *testing.T) {
	stubFlush(t, func() error { return nil })
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bans.json"), []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCmd(t, "panic-flush", "--clear-state", "--state-dir", dir)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "bans.json")); !os.IsNotExist(err) {
		t.Fatalf("bans.json still present: %v", err)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "bans.json.flushed-*"))
	if len(m) != 1 || !strings.Contains(stdout, m[0]) {
		t.Fatalf("flushed files=%v stdout=%q", m, stdout)
	}
}

// The name of a copy has the time in seconds, and no copy may be lost to a second
// one within the same second.
func TestPanicFlushClearStateNeverOverwrites(t *testing.T) {
	stubFlush(t, func() error { return nil })
	dir := t.TempDir()
	bans := filepath.Join(dir, "bans.json")
	taken := map[string]bool{}
	for now, i := time.Now().Unix(), int64(0); i < 10; i++ {
		name := fmt.Sprintf("%s.flushed-%d", bans, now+i)
		taken[name] = true
		if err := os.WriteFile(name, []byte("earlier"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, content := range []string{"first", "second"} {
		if err := os.WriteFile(bans, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := runCmd(t, "panic-flush", "--clear-state", "--state-dir", dir); code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
	}
	m, _ := filepath.Glob(filepath.Join(dir, "bans.json.flushed-*"))
	got := map[string]int{}
	for _, name := range m {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if taken[name] && string(b) != "earlier" {
			t.Errorf("%s was overwritten with %q", name, b)
		}
		got[string(b)]++
	}
	if got["earlier"] != 10 || got["first"] != 1 || got["second"] != 1 {
		t.Errorf("copies = %v", got)
	}
}

func TestPanicFlushClearStateMissingFileIsFine(t *testing.T) {
	stubFlush(t, func() error { return nil })
	code, _, stderr := runCmd(t, "panic-flush", "--clear-state", "--state-dir", t.TempDir())
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestPanicFlushWithoutClearStateKeepsBans(t *testing.T) {
	stubFlush(t, func() error { return nil })
	dir := t.TempDir()
	p := filepath.Join(dir, "bans.json")
	_ = os.WriteFile(p, []byte(`[]`), 0o600)
	if code, _, stderr := runCmd(t, "panic-flush", "--state-dir", dir); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("bans.json must stay without --clear-state")
	}
}

func TestPanicFlushFailureLeavesState(t *testing.T) {
	stubFlush(t, func() error { return errors.New("netlink boom") })
	dir := t.TempDir()
	p := filepath.Join(dir, "bans.json")
	_ = os.WriteFile(p, []byte(`[]`), 0o600)
	if code, _, _ := runCmd(t, "panic-flush", "--clear-state", "--state-dir", dir); code != 1 {
		t.Fatalf("code=%d", code)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("state must not be cleared when the flush failed")
	}
}

func TestPanicFlushBadFlag(t *testing.T) {
	stubFlush(t, func() error { t.Fatal("must not flush"); return nil })
	if code, _, _ := runCmd(t, "panic-flush", "--nope"); code != 2 {
		t.Fatalf("code=%d", code)
	}
}
