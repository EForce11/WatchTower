// Package flood reports what the kernel Flood Guard does: it polls the
// offenders sets and turns appearances and expiries into events
// (docs/architecture.md §3.4.3). It never decides what is dropped.
package flood

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/nft"
)

// maxLoggedPerPoll bounds the offender events one poll logs individually. The
// rest are counted in one summary line; every sink still gets every event.
const maxLoggedPerPoll = 20

// Listing very large offenders sets takes a second or so. So the pause after a
// poll is at least pauseFactor times as long as the poll took, which leaves the
// polls a small part of one CPU core, but not longer than maxPause.
const (
	pauseFactor = 10
	maxPause    = 30 * time.Second
)

// pause returns how long to wait after a poll that took this long.
func pause(every, took time.Duration) time.Duration {
	return max(every, min(pauseFactor*took, maxPause))
}

// sourceID identifies one lifecycle: the same address on two meters is two.
type sourceID struct {
	meter nft.Meter
	addr  netip.Addr
}

type sighting struct {
	first, last time.Time
}

// Watcher diffs successive listings of the offenders sets. It holds one
// fixed-size entry per source currently listed, so it is bounded by the size of
// the kernel sets. Poll and Run must not be called concurrently.
type Watcher struct {
	list  func(context.Context) ([]nft.Offender, error)
	mode  config.FloodMode
	sinks []Sink
	log   *slog.Logger
	now   func() time.Time

	seen       map[sourceID]sighting
	listFailed bool
	sinkFailed []bool // parallel to sinks
}

// NewWatcher returns a Watcher reporting the sources list returns. Events are
// always logged to log, in addition to being written to sinks.
func NewWatcher(list func(context.Context) ([]nft.Offender, error), mode config.FloodMode, sinks []Sink, log *slog.Logger, now func() time.Time) *Watcher {
	return &Watcher{
		list:       list,
		mode:       mode,
		sinks:      sinks,
		log:        log,
		now:        now,
		seen:       map[sourceID]sighting{},
		sinkFailed: make([]bool, len(sinks)),
	}
}

// Run polls immediately and then, after a pause of at least every, again and
// again until ctx is done; see pause. It emits no
// ended events on shutdown: the kernel entries are still there. A poll in
// flight is cut short, so its remaining events may be missing from the sinks.
func (w *Watcher) Run(ctx context.Context, every time.Duration) {
	for ctx.Err() == nil {
		start := time.Now()
		_ = w.poll(ctx) // logs its own failures
		select {
		case <-ctx.Done():
		case <-time.After(pause(every, time.Since(start))):
		}
	}
}

// Poll lists the offenders once and emits the changes since the last
// successful poll. A list error changes nothing and is returned.
func (w *Watcher) Poll() error { return w.poll(context.Background()) }

func (w *Watcher) poll(ctx context.Context) error {
	offenders, err := w.list(ctx)
	if ctx.Err() != nil {
		return ctx.Err() // shutting down: neither a failure nor a result
	}
	if err != nil {
		if !w.listFailed {
			w.log.Error("flood guard: listing offenders failed", "error", err)
			w.listFailed = true
		}
		return err
	}
	if w.listFailed {
		w.log.Info("flood guard: listing offenders recovered")
		w.listFailed = false
	}
	w.emit(ctx, w.diff(offenders, w.now()))
	return nil
}

// diff replaces the tracked sources with the listed ones and returns the
// resulting events, expiries first. The map is rebuilt so that memory follows
// the current number of offenders, not the largest flood ever seen.
func (w *Watcher) diff(offenders []nft.Offender, now time.Time) []Event {
	next := make(map[sourceID]sighting, len(offenders))
	var started []sourceID
	for _, o := range offenders {
		id := sourceID{o.Meter, o.Addr}
		if _, dup := next[id]; dup {
			continue
		}
		s, known := w.seen[id]
		if !known {
			s.first = now
			started = append(started, id)
		}
		s.last = now
		next[id] = s
	}
	ended := slices.DeleteFunc(slices.Collect(maps.Keys(w.seen)), func(id sourceID) bool {
		_, still := next[id]
		return still
	})
	slices.SortFunc(ended, compareSources)
	slices.SortFunc(started, compareSources)

	events := make([]Event, 0, len(ended)+len(started))
	for _, id := range ended {
		events = append(events, w.event(KindEnded, id, w.seen[id], now))
	}
	for _, id := range started {
		events = append(events, w.event(KindStarted, id, next[id], now))
	}
	w.seen = next
	return events
}

func compareSources(a, b sourceID) int {
	return cmp.Or(cmp.Compare(a.meter, b.meter), a.addr.Compare(b.addr))
}

func (w *Watcher) event(k Kind, id sourceID, s sighting, now time.Time) Event {
	return Event{Time: now, Kind: k, Meter: id.meter, Source: id.addr, Mode: w.mode, FirstSeen: s.first, LastSeen: s.last}
}

func (w *Watcher) emit(ctx context.Context, events []Event) {
	if len(events) == 0 {
		return
	}
	w.logEvents(events)
	for i := range w.sinks {
		w.write(ctx, i, events)
	}
}

// logEvents logs up to maxLoggedPerPoll events. New offenders go first, so a
// batch of expiries cannot hide them.
func (w *Watcher) logEvents(events []Event) {
	logged := 0
	suppressed := map[Kind]int{}
	for _, k := range [...]Kind{KindStarted, KindEnded} {
		for i := range events {
			switch {
			case events[i].Kind != k:
			case logged < maxLoggedPerPoll:
				w.logEvent(&events[i])
				logged++
			default:
				suppressed[k]++
			}
		}
	}
	if len(suppressed) > 0 {
		w.log.Warn("flood guard: more offender events not logged individually",
			"suppressed_started", suppressed[KindStarted], "suppressed_ended", suppressed[KindEnded])
	}
}

func (w *Watcher) logEvent(e *Event) {
	level := slog.LevelWarn
	if e.Kind == KindEnded {
		level = slog.LevelInfo
	}
	w.log.Log(context.Background(), level, "flood guard: "+string(e.Kind),
		"source", e.Source, "meter", e.Meter, "mode", e.Mode, "first_seen", e.FirstSeen, "last_seen", e.LastSeen)
}

// write sends one poll's events to sink i. Failures are judged per poll, so a
// broken sink logs once when it breaks and once when it works again.
func (w *Watcher) write(ctx context.Context, i int, events []Event) {
	var firstErr error
	failed := 0
	for j := range events {
		if ctx.Err() != nil {
			w.log.Warn("flood guard: stopping before every event is written", "unwritten", len(events)-j)
			break
		}
		if err := w.sinks[i].Write(events[j]); err != nil {
			firstErr = cmp.Or(firstErr, err)
			failed++
		}
	}
	switch {
	case failed > 0 && !w.sinkFailed[i]:
		w.log.Error("flood guard: writing events failed", "error", firstErr, "lost", failed)
	case failed == 0 && w.sinkFailed[i] && ctx.Err() == nil:
		w.log.Info("flood guard: writing events recovered")
	}
	w.sinkFailed[i] = failed > 0
}
