package flood

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/nft"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type recSink struct {
	events []Event
	err    error
}

func (s *recSink) Write(e Event) error { //nolint:gocritic // Sink takes events by value
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, e)
	return nil
}

func (s *recSink) take() []Event {
	ev := s.events
	s.events = nil
	return ev
}

type fixture struct {
	w    *Watcher
	sink *recSink
	logs *bytes.Buffer
	list []nft.Offender
	err  error
	now  time.Time
}

func newFixture(extra ...Sink) *fixture {
	f := &fixture{sink: &recSink{}, logs: &bytes.Buffer{}, now: t0}
	f.w = NewWatcher(
		func(context.Context) ([]nft.Offender, error) { return f.list, f.err },
		config.FloodAudit,
		append([]Sink{f.sink}, extra...),
		slog.New(slog.NewTextHandler(f.logs, nil)),
		func() time.Time { return f.now },
	)
	return f
}

// poll advances the clock by one second, sets the listing and polls.
func (f *fixture) poll(t *testing.T, list ...nft.Offender) []Event {
	t.Helper()
	f.now = f.now.Add(time.Second)
	f.list, f.err = list, nil
	if err := f.w.Poll(); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	return f.sink.take()
}

func off(m nft.Meter, addr string) nft.Offender {
	return nft.Offender{Meter: m, Addr: netip.MustParseAddr(addr)}
}

func manyOffenders(n int) []nft.Offender {
	out := make([]nft.Offender, n)
	for i := range out {
		out[i] = nft.Offender{Meter: nft.MeterSYN, Addr: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})}
	}
	return out
}

func TestWatcherLifecycle(t *testing.T) {
	f := newFixture()
	a := off(nft.MeterSYN, "192.0.2.1")
	first := t0.Add(time.Second)

	got := f.poll(t, a)
	want := Event{Time: first, Kind: KindStarted, Meter: nft.MeterSYN, Source: a.Addr, Mode: config.FloodAudit, FirstSeen: first, LastSeen: first}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("first poll: got %+v, want %+v", got, want)
	}
	for range 2 {
		if got := f.poll(t, a); len(got) != 0 {
			t.Fatalf("unchanged listing emitted %+v", got)
		}
	}
	got = f.poll(t)
	want = Event{Time: t0.Add(4 * time.Second), Kind: KindEnded, Meter: nft.MeterSYN, Source: a.Addr, Mode: config.FloodAudit, FirstSeen: first, LastSeen: t0.Add(3 * time.Second)}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("expiry: got %+v, want %+v", got, want)
	}
	if got := f.poll(t); len(got) != 0 {
		t.Fatalf("ended twice: %+v", got)
	}
	got = f.poll(t, a)
	if len(got) != 1 || got[0].Kind != KindStarted || !got[0].FirstSeen.Equal(f.now) {
		t.Fatalf("return must start a new lifecycle, got %+v", got)
	}
}

func TestWatcherMetersAreIndependent(t *testing.T) {
	f := newFixture()
	syn, pkt := off(nft.MeterSYN, "2001:db8::1"), off(nft.MeterPkt, "2001:db8::1")
	if got := f.poll(t, syn, pkt); len(got) != 2 {
		t.Fatalf("got %+v, want two started", got)
	}
	got := f.poll(t, pkt)
	if len(got) != 1 || got[0].Kind != KindEnded || got[0].Meter != nft.MeterSYN {
		t.Fatalf("got %+v, want only syn ended", got)
	}
}

func TestWatcherDuplicatesAndOrder(t *testing.T) {
	f := newFixture()
	a, b := off(nft.MeterSYN, "192.0.2.1"), off(nft.MeterSYN, "192.0.2.2")
	dup := a
	dup.Expires = t0.Add(time.Hour)
	if got := f.poll(t, b, a, dup, b); len(got) != 2 {
		t.Fatalf("duplicates: got %+v", got)
	}
	if got := f.poll(t, a, b); len(got) != 0 {
		t.Fatalf("reordered listing emitted %+v", got)
	}
}

func TestWatcherListError(t *testing.T) {
	f := newFixture()
	a := off(nft.MeterSYN, "192.0.2.1")
	f.poll(t, a)
	f.logs.Reset()

	f.list, f.err = nil, errors.New("netlink boom")
	for range 5 {
		f.now = f.now.Add(time.Second)
		if err := f.w.Poll(); err == nil {
			t.Fatal("Poll must return the list error")
		}
	}
	if got := f.sink.take(); len(got) != 0 {
		t.Fatalf("list error emitted %+v", got)
	}
	if n := strings.Count(f.logs.String(), "netlink boom"); n != 1 {
		t.Fatalf("error logged %d times, want 1:\n%s", n, f.logs)
	}

	f.logs.Reset()
	if got := f.poll(t, a); len(got) != 0 {
		t.Fatalf("recovery emitted %+v", got)
	}
	f.poll(t, a)
	if n := strings.Count(f.logs.String(), "recovered"); n != 1 {
		t.Fatalf("recovery logged %d times, want 1:\n%s", n, f.logs)
	}
}

func TestWatcherSinkErrorDoesNotStopOrSpam(t *testing.T) {
	bad := &recSink{err: errors.New("disk full")}
	f := newFixture(bad)
	for i := range 3 {
		got := f.poll(t, manyOffenders((i+1)*5)...)
		if len(got) != 5 {
			t.Fatalf("poll %d: healthy sink got %d events, want 5", i, len(got))
		}
	}
	if n := strings.Count(f.logs.String(), "disk full"); n != 1 {
		t.Fatalf("sink error logged %d times, want 1:\n%s", n, f.logs)
	}

	bad.err = nil
	f.logs.Reset()
	f.poll(t) // ends everything, the sink works again
	f.poll(t, manyOffenders(1)...)
	if n := strings.Count(f.logs.String(), "recovered"); n != 1 {
		t.Fatalf("recovery logged %d times, want 1:\n%s", n, f.logs)
	}
	if len(bad.events) != 16 {
		t.Fatalf("recovered sink got %d events, want 16", len(bad.events))
	}
}

func TestWatcherLogLimit(t *testing.T) {
	f := newFixture()
	lines := func() (individual, summary int) {
		for _, l := range strings.Split(f.logs.String(), "\n") {
			switch {
			case strings.Contains(l, "source="):
				individual++
			case strings.Contains(l, "suppressed_"):
				summary++
			}
		}
		f.logs.Reset()
		return individual, summary
	}

	f.poll(t, manyOffenders(maxLoggedPerPoll)...)
	if i, s := lines(); i != maxLoggedPerPoll || s != 0 {
		t.Fatalf("at the limit: %d individual, %d summary", i, s)
	}
	f.poll(t)
	lines()

	f.poll(t, manyOffenders(maxLoggedPerPoll+7)...)
	if !strings.Contains(f.logs.String(), "suppressed_started=7 suppressed_ended=0") {
		t.Fatalf("missing suppressed count:\n%s", f.logs)
	}
	if i, s := lines(); i != maxLoggedPerPoll || s != 1 {
		t.Fatalf("over the limit: %d individual, %d summary", i, s)
	}
	f.poll(t) // ended events are limited too
	if !strings.Contains(f.logs.String(), "suppressed_started=0 suppressed_ended=7") {
		t.Fatalf("missing suppressed count:\n%s", f.logs)
	}
	if i, s := lines(); i != maxLoggedPerPoll || s != 1 {
		t.Fatalf("expiry: %d individual, %d summary", i, s)
	}
}

func TestWatcherExpiriesDoNotHideNewOffenders(t *testing.T) {
	f := newFixture()
	all := manyOffenders(maxLoggedPerPoll + 5)
	f.poll(t, all[:maxLoggedPerPoll]...)
	f.logs.Reset()

	f.poll(t, all[maxLoggedPerPoll:]...)
	out := f.logs.String()
	if n := strings.Count(out, "msg=\"flood guard: offender_started\""); n != 5 {
		t.Fatalf("%d new offenders logged, want 5:\n%s", n, out)
	}
	if !strings.Contains(out, "suppressed_started=0 suppressed_ended=5") {
		t.Fatalf("summary:\n%s", out)
	}
}

func TestWatcherRunStopsWithoutEndedEvents(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	sink := &recSink{}
	w := NewWatcher(func(context.Context) ([]nft.Offender, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 3 {
			cancel()
		}
		return []nft.Offender{off(nft.MeterConn, "192.0.2.9")}, nil
	}, config.FloodEnforce, []Sink{sink}, slog.New(slog.DiscardHandler), time.Now)

	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx, time.Millisecond) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if len(sink.events) != 1 || sink.events[0].Kind != KindStarted || sink.events[0].Mode != config.FloodEnforce {
		t.Fatalf("got %+v, want exactly one started event", sink.events)
	}
}

// Shutdown must not wait for a long poll: an interrupted listing is neither a
// failure nor a set without offenders.
func TestWatcherRunStopsDuringListing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs bytes.Buffer
	sink := &recSink{}
	calls := 0
	w := NewWatcher(func(ctx context.Context) ([]nft.Offender, error) {
		calls++
		if calls == 1 {
			return []nft.Offender{off(nft.MeterSYN, "192.0.2.9")}, nil
		}
		cancel()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			t.Error("the listing was not canceled")
			return nil, nil
		}
	}, config.FloodAudit, []Sink{sink}, slog.New(slog.NewTextHandler(&logs, nil)), time.Now)
	w.Run(ctx, time.Millisecond)
	if len(sink.events) != 1 || sink.events[0].Kind != KindStarted {
		t.Fatalf("events = %+v, want only the start from the first poll", sink.events)
	}
	if strings.Contains(logs.String(), "listing offenders failed") {
		t.Fatalf("shutdown logged as a failure:\n%s", logs.String())
	}
}

// cancelSink cancels the poll while it writes the third event.
type cancelSink struct {
	recSink
	cancel context.CancelFunc
}

func (s *cancelSink) Write(e Event) error { //nolint:gocritic // Sink takes events by value
	if len(s.events) == 2 {
		s.cancel()
	}
	return s.recSink.Write(e)
}

func TestWatcherRunStopsBetweenEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs bytes.Buffer
	sink := &cancelSink{cancel: cancel}
	w := NewWatcher(func(context.Context) ([]nft.Offender, error) { return manyOffenders(1000), nil },
		config.FloodAudit, []Sink{sink}, slog.New(slog.NewTextHandler(&logs, nil)), time.Now)
	w.Run(ctx, time.Millisecond)
	if len(sink.events) != 3 {
		t.Fatalf("%d events written, want 3", len(sink.events))
	}
	if !strings.Contains(logs.String(), "unwritten=997") {
		t.Fatalf("the skipped events are not logged:\n%s", logs.String())
	}
}

// Listing very large offenders sets takes long, and doing it again at once would
// keep a CPU core busy.
func TestSlowPollsAreSpacedOut(t *testing.T) {
	const took = 30 * time.Millisecond
	var starts []time.Time
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	w := NewWatcher(func(context.Context) ([]nft.Offender, error) {
		starts = append(starts, time.Now())
		if len(starts) == 3 {
			cancel()
		}
		time.Sleep(took)
		return nil, nil
	}, config.FloodAudit, nil, slog.New(slog.DiscardHandler), time.Now)
	w.Run(ctx, time.Millisecond)
	if len(starts) != 3 {
		t.Fatalf("%d polls", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < 10*took {
			t.Errorf("poll %d came %s after the one before, which took %s", i, gap, took)
		}
	}
}

func TestPause(t *testing.T) {
	for _, tc := range []struct{ took, want time.Duration }{
		{time.Millisecond, time.Second},
		{100 * time.Millisecond, time.Second},
		{time.Second, 10 * time.Second},
		{time.Minute, maxPause},
	} {
		if got := pause(time.Second, tc.took); got != tc.want {
			t.Errorf("after %s: pause = %s, want %s", tc.took, got, tc.want)
		}
	}
	if got := pause(2*maxPause, time.Minute); got != 2*maxPause {
		t.Errorf("an interval above the maximum: pause = %s", got)
	}
}
