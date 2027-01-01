package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/safety"
)

// world is a host whose network and whitelist file a test can change.
type world struct {
	t    *testing.T
	mu   sync.Mutex
	own  string
	gw   []netip.Addr
	wl   string
	last *safety.Protected
	at   []time.Time // when discover was called
}

func newWorld(t *testing.T, gateways ...string) *world {
	t.Helper()
	w := &world{t: t, own: "10.1.0.5/24", wl: filepath.Join(t.TempDir(), "whitelist.txt")}
	for _, g := range gateways {
		w.gw = append(w.gw, netip.MustParseAddr(g))
	}
	return w
}

func (w *world) move(own string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.own = own
}

func (w *world) whitelist(lines ...string) {
	w.t.Helper()
	tmp := w.wl + ".new"
	if err := errors.Join(os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), 0o600), os.Rename(tmp, w.wl)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) discover() (*safety.Protected, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.at = append(w.at, time.Now())
	own, cfg := netip.MustParsePrefix(w.own), testCfg()
	cfg.WhitelistFile = w.wl
	p, err := safety.Discover(cfg, safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{own}, nil },
		Gateways:       func() ([]netip.Addr, error) { return w.gw, nil },
		ResolvConf:     "/nonexistent", ResolvedConf: "/nonexistent",
		Previous: w.last, Log: discardLogger(),
	})
	if err == nil {
		w.last = p
	}
	return p, err
}

func (w *world) first() *safety.Protected {
	w.t.Helper()
	p, err := w.discover()
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

// calls returns when discover was called, without the call of first.
func (w *world) calls() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.at[1:])
}

// recorder is a protectedSetter that fails as long as broken is set.
type recorder struct {
	mu     sync.Mutex
	broken bool
	sets   [][]netip.Prefix
}

func (r *recorder) SetProtected(p *safety.Protected) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sets = append(r.sets, p.Prefixes())
	if r.broken {
		return errors.New("setallow failed")
	}
	return nil
}

func (r *recorder) setBroken(b bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.broken = b
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sets)
}

func (r *recorder) lastHas(s string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sets) > 0 && slices.Contains(r.sets[len(r.sets)-1], netip.MustParsePrefix(s))
}

// refreshing runs refreshProtected until the end of the test or a call of stop.
func refreshing(t *testing.T, interval time.Duration, changed <-chan struct{}, cur *safety.Protected,
	discover func() (*safety.Protected, error), set protectedSetter, log *slog.Logger) (stop func()) {
	t.Helper()
	end, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		refreshProtected(end, interval, changed, cur, discover, set, log)
	}()
	stop = sync.OnceFunc(func() {
		close(end)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("refreshProtected did not end")
		}
	})
	t.Cleanup(stop)
	return stop
}

func signalChange(changed chan struct{}) {
	select {
	case changed <- struct{}{}:
	default:
	}
}

// storm signals changes until the returned function is called.
func storm(changed chan struct{}) (stop func()) {
	end, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-end:
				return
			case changed <- struct{}{}:
			}
		}
	}()
	return func() { close(end); <-done }
}

// A burst causes few refreshes, and what changed last is seen without the interval.
func TestBurstOfChangesEndsWithARefresh(t *testing.T) {
	const gap = 30 * time.Millisecond
	stubTimeout(t, &changeGap, gap)
	w, set, changed := newWorld(t, "10.1.0.1"), &recorder{}, make(chan struct{}, 1)
	refreshing(t, time.Hour, changed, w.first(), w.discover, set, discardLogger())
	for burst := range 5 {
		for i := range 200 {
			w.move(fmt.Sprintf("10.%d.0.%d/24", 20+burst, i+1))
			signalChange(changed)
			time.Sleep(200 * time.Microsecond)
		}
		waitFor(t, 10*time.Second, "the last address of the burst", func() bool {
			return set.lastHas(fmt.Sprintf("10.%d.0.200/32", 20+burst))
		})
	}
	at := w.calls()
	for i := 1; i < len(at); i++ {
		if d := at[i].Sub(at[i-1]); d < gap {
			t.Errorf("two refreshes within %v", d)
		}
	}
}

// Events neither use up the retries of a failed update nor put them off, and a new
// address does not wait for them.
func TestChangesDuringABackoff(t *testing.T) {
	const first = 40 * time.Millisecond
	stubTimeout(t, &protectedRetryMin, first)
	stubTimeout(t, &changeGap, time.Millisecond)
	var logs testenv.LogBuffer
	w, set, changed := newWorld(t, "10.1.0.1"), &recorder{broken: true}, make(chan struct{}, 1)
	cur := w.first()
	w.move("10.2.0.5/24")
	defer storm(changed)()
	began := time.Now()
	refreshing(t, time.Hour, changed, cur, w.discover, set, slog.New(slog.NewTextHandler(&logs, nil)))
	waitFor(t, 20*time.Second, "many refreshes", func() bool { return len(w.calls()) >= 20 && set.count() >= 4 })
	// Tried at 0, 1, 3, 7, ... times the first delay.
	n := set.count()
	if most := bits.Len64(uint64(time.Since(began)/first) + 1); n > most {
		t.Errorf("tried %d times, want at most %d", n, most)
	}
	if l := strings.Count(logs.String(), "\n"); l > set.count() {
		t.Errorf("%d log lines for %d tries", l, set.count())
	}

	w.move("10.3.0.5/24")
	waitFor(t, 10*time.Second, "the newest address", func() bool { return set.lastHas("10.3.0.5/32") })
	set.setBroken(false)
	waitFor(t, 20*time.Second, "the retry", func() bool { return strings.Contains(logs.String(), "protected set updated") })
}

// The same while a source has not answered yet: its retries are an hour away here.
func TestChangeWhileAddressesAreMissing(t *testing.T) {
	stubTimeout(t, &protectedRetryMin, time.Hour)
	stubTimeout(t, &changeGap, time.Millisecond)
	w, set, changed := newWorld(t, "10.1.0.1"), &recorder{}, make(chan struct{}, 1)
	cur := safety.Incomplete(w.first(), "a file")
	discover := func() (*safety.Protected, error) {
		p, err := w.discover()
		return safety.Incomplete(p, "a file"), err
	}
	refreshing(t, time.Hour, changed, cur, discover, set, discardLogger())
	signalChange(changed)
	waitFor(t, 10*time.Second, "a refresh", func() bool { return len(w.calls()) >= 1 })
	w.move("10.2.0.5/24")
	signalChange(changed)
	waitFor(t, 10*time.Second, "the new address", func() bool { return set.lastHas("10.2.0.5/32") })
}

// Without a gateway the next one is looked for often, and quietly: a host can be
// like this for ever.
func TestWithoutGateway(t *testing.T) {
	stubTimeout(t, &noGatewayRefresh, 2*time.Millisecond)
	var logs testenv.LogBuffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	w, set := newWorld(t), &recorder{}
	refreshing(t, time.Hour, nil, w.first(), w.discover, set, log)
	waitFor(t, 10*time.Second, "many refreshes", func() bool { return len(w.calls()) >= 15 })
	if logs.String() != "" || set.count() != 0 {
		t.Errorf("%d updates, log:\n%s", set.count(), logs.String())
	}
	w.mu.Lock()
	w.gw = []netip.Addr{netip.MustParseAddr("10.1.0.1")}
	w.mu.Unlock()
	waitFor(t, 10*time.Second, "the gateway", func() bool { return set.lastHas("10.1.0.1/32") })
	n := len(w.calls())
	time.Sleep(100 * time.Millisecond)
	if more := len(w.calls()) - n; more > 1 {
		t.Errorf("%d refreshes with a gateway", more)
	}
}

// While an update fails, looking for a gateway does not repeat it more often.
func TestWithoutGatewayDuringABackoff(t *testing.T) {
	stubTimeout(t, &noGatewayRefresh, time.Millisecond)
	stubTimeout(t, &protectedRetryMin, time.Hour)
	w, set := newWorld(t), &recorder{broken: true}
	cur := w.first()
	w.move("10.2.0.5/24")
	refreshing(t, 2*time.Hour, nil, cur, w.discover, set, discardLogger())
	waitFor(t, 10*time.Second, "many refreshes", func() bool { return len(w.calls()) >= 15 })
	if n := set.count(); n != 1 {
		t.Errorf("tried %d times, want 1", n)
	}
}

const shrinkWarning = "removed from the whitelist file"

func TestWhitelistWarnsOncePerChange(t *testing.T) {
	stubTimeout(t, &protectedRetryMin, time.Millisecond)
	var logs testenv.LogBuffer
	w, set := newWorld(t, "10.1.0.1"), &recorder{broken: true}
	w.whitelist("203.0.113.50", "203.0.113.51", "10.1.0.1")
	refreshing(t, 5*time.Millisecond, nil, w.first(), w.discover, set, slog.New(slog.NewTextHandler(&logs, nil)))
	warnings := func() (out []string) {
		for line := range strings.Lines(logs.String()) {
			if strings.Contains(line, shrinkWarning) {
				out = append(out, line)
			}
		}
		return out
	}

	w.whitelist("203.0.113.51") // 10.1.0.1 is still the gateway
	waitFor(t, 10*time.Second, "a few retries", func() bool { return set.count() >= 5 })
	set.setBroken(false)
	waitFor(t, 10*time.Second, "the update", func() bool { return strings.Contains(logs.String(), "protected set updated") })
	if got := warnings(); len(got) != 1 || !strings.Contains(got[0], "level=WARN") || !strings.Contains(got[0], "203.0.113.50/32") ||
		strings.Contains(got[0], "203.0.113.51") || strings.Contains(got[0], "10.1.0.1") {
		t.Fatalf("warnings: %q", got)
	}
	w.whitelist()
	waitFor(t, 10*time.Second, "the second warning", func() bool { return len(warnings()) >= 2 })
	n := len(w.calls())
	waitFor(t, 10*time.Second, "a few refreshes", func() bool { return len(w.calls()) >= n+5 })
	if got := warnings(); len(got) != 2 || !strings.Contains(got[1], "203.0.113.51/32") {
		t.Fatalf("warnings: %q", got)
	}
}

// A file with very many entries does not make the log entries large.
func TestLargeWhitelistAndTheLog(t *testing.T) {
	var logs testenv.LogBuffer
	w, set := newWorld(t, "10.1.0.1"), &recorder{}
	lines := make([]string, 20000)
	for i := range lines {
		lines[i] = fmt.Sprintf("20.0.%d.%d", i>>8, i&255)
	}
	w.whitelist(lines...)
	refreshing(t, 5*time.Millisecond, nil, w.first(), w.discover, set, slog.New(slog.NewTextHandler(&logs, nil)))
	w.whitelist(lines[:10000]...)
	waitFor(t, 30*time.Second, "the update", func() bool { return strings.Contains(logs.String(), "protected set updated") })
	if s := logs.String(); !strings.Contains(s, "count=10000") || len(s) > 10000 {
		t.Errorf("%d bytes: %.300s", len(s), s)
	}
}

// The end does not wait for anything, whatever is pending.
func TestRefreshEndsWhileAChangeWaits(t *testing.T) {
	var n atomic.Int64
	changed := make(chan struct{}, 1)
	w := newWorld(t, "10.1.0.1")
	stop := refreshing(t, time.Hour, changed, w.first(), func() (*safety.Protected, error) { n.Add(1); return w.discover() }, &recorder{}, discardLogger())
	signalChange(changed)
	waitFor(t, 10*time.Second, "the signal to be taken", func() bool { return len(changed) == 0 })
	stop()
	if n.Load() > 1 {
		t.Errorf("%d refreshes", n.Load())
	}
}

// Reading very many routes takes long. Changes must not keep a CPU core busy with it.
func TestNextRefreshAfterASlowOne(t *testing.T) {
	now := time.Now()
	with, without := newWorld(t, "10.1.0.1").first(), newWorld(t).first()
	for _, tc := range []struct {
		took       time.Duration
		seen       *safety.Protected
		change     bool
		want       time.Duration
		unanswered bool // a source did not answer, which is why it took long
	}{
		{0, with, false, time.Minute, false},
		{0, with, true, time.Second, false},
		{100 * time.Millisecond, with, true, time.Second, false},
		{300 * time.Millisecond, with, true, 3 * time.Second, false},
		{20 * time.Second, with, true, time.Minute, false},
		{300 * time.Millisecond, without, false, 5 * time.Second, false},
		{2 * time.Second, without, false, 20 * time.Second, false},
		{300 * time.Millisecond, without, true, 3 * time.Second, false},
		{2 * time.Second, with, true, time.Second, true},
		{2 * time.Second, without, true, time.Second, true},
		{2 * time.Second, without, false, 5 * time.Second, true},
	} {
		r := refresher{interval: time.Minute, seen: tc.seen, sent: tc.seen, ended: now, took: tc.took, unanswered: tc.unanswered}
		if got := r.next(tc.change).Sub(now); got != tc.want {
			t.Errorf("took %v, gateway %v, change %v, unanswered %v: %v, want %v", tc.took, tc.seen.HasGateway(), tc.change, tc.unanswered, got, tc.want)
		}
		r.retryAt = now.Add(time.Millisecond) // a retry does not wait for that
		if got := r.next(tc.change).Sub(now); got != time.Millisecond {
			t.Errorf("a retry after %v", got)
		}
	}
}

func TestSlowRefreshesAreRarer(t *testing.T) {
	stubTimeout(t, &changeGap, time.Millisecond)
	const slow = 20 * time.Millisecond
	w, changed := newWorld(t, "10.1.0.1"), make(chan struct{}, 1)
	cur := w.first()
	defer storm(changed)()
	refreshing(t, time.Hour, changed, cur, func() (*safety.Protected, error) { time.Sleep(slow); return w.discover() }, &recorder{}, discardLogger())
	waitFor(t, 20*time.Second, "a few refreshes", func() bool { return len(w.calls()) >= 4 })
	at := w.calls()
	for i := 1; i < len(at); i++ {
		if d := at[i].Sub(at[i-1]); d < 10*slow {
			t.Errorf("two refreshes within %v", d)
		}
	}
}

// A refresh that only waited for a source that did not answer does not keep the
// next change waiting ten times as long. A source that never answers again causes
// at most one refresh per changeGap, and is logged once.
func TestChangeAfterAnUnansweredRefresh(t *testing.T) {
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	var logs testenv.LogBuffer
	var mu sync.Mutex
	own, hanging := "10.1.0.5/24", false
	var last *safety.Protected
	var began []time.Time
	var ended atomic.Int64
	discover := func() (*safety.Protected, error) {
		mu.Lock()
		a, h := netip.MustParsePrefix(own), hanging
		began = append(began, time.Now())
		mu.Unlock()
		defer ended.Add(1)
		p, err := safety.Discover(testCfg(), safety.Sources{
			InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{a}, nil },
			Gateways: func() ([]netip.Addr, error) {
				if h {
					<-hang
				}
				return []netip.Addr{netip.MustParseAddr("10.1.0.1")}, nil
			},
			ResolvConf: "/nonexistent", ResolvedConf: "/nonexistent",
			Previous: last, Log: slog.New(slog.NewTextHandler(&logs, nil)),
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
	set, changed := &recorder{}, make(chan struct{}, 1)
	mu.Lock()
	hanging = true
	mu.Unlock()
	refreshing(t, time.Hour, changed, first, discover, set, discardLogger())
	signalChange(changed)
	waitFor(t, 30*time.Second, "the refresh without an answer", func() bool { return ended.Load() >= 2 })
	mu.Lock()
	own = "10.2.0.5/24"
	mu.Unlock()
	signalChange(changed)
	// Ten times as long as the refresh before would be 20 s.
	waitFor(t, 8*time.Second, "the new address", func() bool { return set.lastHas("10.2.0.5/32") })

	defer storm(changed)()
	n := ended.Load()
	waitFor(t, 20*time.Second, "a few more refreshes", func() bool { return ended.Load() >= n+3 })
	mu.Lock()
	defer mu.Unlock()
	for i := 2; i < len(began); i++ {
		if d := began[i].Sub(began[i-1]); d < changeGap {
			t.Errorf("two refreshes within %v", d)
		}
	}
	if n := strings.Count(logs.String(), "level=ERROR"); n != 1 {
		t.Errorf("logged %d errors, want 1:\n%s", n, logs.String())
	}
}

// Whatever the listener does, the daemon ends and saves its state.
func TestListenerThatHangsDoesNotDelayTheEnd(t *testing.T) {
	floodingFake(t)
	stubTimeout(t, &closeTimeout, time.Minute)
	hang, entered := make(chan struct{}), make(chan struct{})
	old := watchNetwork
	t.Cleanup(func() { close(hang); watchNetwork = old })
	watchNetwork = func(context.Context, *slog.Logger, chan<- struct{}) { close(entered); <-hang }
	within(t, 30*time.Second, func() {
		_, logs := serveUntil(t, t.TempDir(), func(string) bool {
			select {
			case <-entered:
				return true
			default:
				return false
			}
		})
		if strings.Contains(logs, "persisting ban state") {
			t.Errorf("log:\n%s", logs)
		}
	})
}

// The same addresses in another order are no update: the firewall does not care.
func TestReorderedResolversAreNoUpdate(t *testing.T) {
	rc := filepath.Join(t.TempDir(), "resolv.conf")
	var last *safety.Protected
	var calls atomic.Int64
	var reordered atomic.Bool
	discover := func() (*safety.Protected, error) {
		servers := "nameserver 9.9.9.9\nnameserver 8.8.8.8\n"
		if calls.Add(1)%2 == 0 {
			servers = "nameserver 8.8.8.8\nnameserver 9.9.9.9\n"
		}
		if err := os.WriteFile(rc, []byte(servers), 0o600); err != nil {
			return nil, err
		}
		p, err := safety.Discover(testCfg(), safety.Sources{
			InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.1.0.5/24")}, nil },
			Gateways:       func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("10.1.0.1")}, nil },
			ResolvConf:     rc, ResolvedConf: "/nonexistent",
			Previous: last, Log: discardLogger(),
		})
		if err == nil {
			if last != nil && !slices.Equal(p.Prefixes(), last.Prefixes()) {
				reordered.Store(true)
			}
			last = p
		}
		return p, err
	}
	first, err := discover()
	if err != nil {
		t.Fatal(err)
	}
	set := &recorder{}
	var logs testenv.LogBuffer
	stop := refreshing(t, time.Millisecond, nil, first, discover, set, slog.New(slog.NewTextHandler(&logs, nil)))
	waitFor(t, 10*time.Second, "a few refreshes", func() bool { return calls.Load() >= 6 })
	stop()
	if set.count() != 0 || logs.String() != "" {
		t.Errorf("%d updates, log:\n%s", set.count(), logs.String())
	}
	if !reordered.Load() {
		t.Error("no set differed in order, so this test shows nothing")
	}
}
