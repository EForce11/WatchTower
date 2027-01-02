package spool

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// modelSeedsEnv says which seeds TestModel tries: a number, or first:count.
const modelSeedsEnv = "WT_SPOOL_SEEDS"

type modelEvent struct {
	class     synapsev1.EventClass
	at        time.Time
	stored    bool // Append returned nil
	synced    bool
	risk      bool // a power failure came before the sync
	unsure    bool // the kill came during Append
	delivered bool
	acked     bool
}

// model compares a spool with what it was given. Every seed has its own limits
// and its own kinds of trouble.
type model struct {
	t    *testing.T
	rng  *rand.Rand
	d    *memDisk
	s    *Spool
	boot int
	now  time.Time

	maxBytes, segment                  int64
	kills, power, faults, flips, loses bool // what this seed does

	events  []modelEvent
	dropped map[synapsev1.EventClass]uint64
	last    int // the last event of this pass
	lastSeq uint64
	open    []uint64 // batches that are not acknowledged
	bySeq   map[uint64]string
	gaps    []*synapsev1.Health
	failed  bool // a fault happened since the last good sync
	noGaps  bool // the process ended while the disk did not take the state
	// What was counted in all, when it was synced, and what was not at a power
	// failure: the gap says that this part is not known.
	countSynced, unsynced uint64
	noState               bool // the disk could not read the state, and the gaps in it are lost
	again                 bool // acknowledged events may come again
}

func TestModel(t *testing.T) {
	first, count := 0, 200
	if v := os.Getenv(modelSeedsEnv); v != "" {
		if _, err := fmt.Sscanf(v, "%d:%d", &first, &count); err != nil {
			if count, err = strconv.Atoi(v); err != nil {
				t.Fatal(err)
			}
		}
	}
	for seed := first; seed < first+count && !t.Failed(); seed++ {
		runModel(t, int64(seed))
	}
}

func runModel(t *testing.T, seed int64) {
	rng := rand.New(rand.NewSource(seed))
	m := &model{
		t: t, rng: rng, now: testTime, d: newMemDisk(seed), dropped: map[synapsev1.EventClass]uint64{}, bySeq: map[uint64]string{}, last: -1,
		segment: 1000 + rng.Int63n(4000), maxBytes: stateSize + 5000 + rng.Int63n(40000),
		kills: rng.Intn(2) == 0, power: rng.Intn(2) == 0, faults: rng.Intn(2) == 0, flips: rng.Intn(4) == 0,
	}
	m.d.onWrite = m.sawWrite
	m.guard(m.start)
	for range 150 + rng.Intn(300) {
		m.guard(m.step)
		// A power failure can bring back a file that then cannot be removed.
		if size := m.d.size(); size > m.maxBytes && len(m.s.trash) == 0 {
			t.Errorf("%d bytes on disk, limit %d", size, m.maxBytes)
		}
		if t.Failed() {
			break
		}
	}
	m.finish()
	if t.Failed() {
		t.Logf("seed %d: kills %v, power %v, faults %v, flips %v", seed, m.kills, m.power, m.faults, m.flips)
	}
}

// sawWrite checks the sequence of each record that goes to disk.
func (m *model) sawWrite(rec []byte) {
	sc := scanner{buf: rec, end: int64(len(rec))}
	got, seq, err := sc.next()
	if err != nil {
		return // the mark of a damaged record
	}
	var ev synapsev1.Event
	if err := proto.Unmarshal(got[headSize:], &ev); err != nil {
		m.t.Error(err)
	}
	m.sawSeq(seq, ev.EventId)
}

func (m *model) sawSeq(seq uint64, id string) {
	if old, ok := m.bySeq[seq]; ok && old != id {
		m.t.Errorf("sequence %d was used for events %s and %s", seq, old, id)
	}
	m.bySeq[seq] = id
}

// guard runs f. If the disk kills the process in it, the spool starts again.
func (m *model) guard(f func()) {
	defer func() {
		if r := recover(); r != nil {
			if err, ok := r.(error); !ok || !errors.Is(err, errKilled) {
				panic(r)
			}
			m.again = m.again || m.failed
			m.noGaps = m.noGaps || (m.s != nil && m.s.unsaved && m.faults)
			m.guard(m.start)
		}
	}()
	f()
}

func (m *model) start() {
	m.now = m.now.Add(2 * time.Second) // a start takes a million numbers
	s, err := memSpoolAt(m.now, m.d, m.maxBytes, m.segment, strconv.Itoa(m.boot), nil)
	if err != nil {
		m.t.Fatalf("open: %v", err)
	}
	m.s = s
	m.rewound()
	m.open = nil
	for i := range s.gaps {
		if s.gaps[i].Reason == reasonState && m.d.failRead != nil {
			m.noState, m.again = true, true
		}
	}
}

func (m *model) rewound() { m.last, m.lastSeq = -1, 0 }

func (m *model) step() {
	n := m.rng.Intn(100)
	for _, do := range []struct {
		below int
		on    bool
		f     func()
	}{
		{60, true, func() {
			for range 1 + m.rng.Intn(8) {
				m.append()
			}
		}},
		{75, true, m.next},
		{82, true, m.ack},
		{84, true, func() { m.s.Rewind(); m.rewound() }},
		{90, true, m.sync},
		{92, true, m.report},
		{94, true, func() { m.close(); m.start() }},
		{96, m.kills, func() { m.d.killIn = 1 + m.rng.Intn(40) }},
		{97, m.power, m.cutPower},
		{98, m.faults, m.fault},
		{100, m.flips, m.flip},
	} {
		if n < do.below {
			if do.on {
				do.f()
			}
			return
		}
	}
}

func (m *model) append() {
	id := len(m.events)
	ev := event(id, synapsev1.Severity(m.rng.Intn(6)), m.rng.Intn(500))
	ev.Class = synapsev1.EventClass(m.rng.Intn(4))
	at := testTime.Add(time.Duration(m.rng.Intn(2_000_000)-1_000_000) * time.Second) // the clock jumps
	ev.Time = timestamppb.New(at)
	if m.rng.Intn(20) == 0 {
		ev.Time, at = nil, m.now
	}
	m.events = append(m.events, modelEvent{class: ev.Class, at: at, unsure: true})
	check := m.watchRemovals(queueOf(ev.Severity), int64(proto.Size(ev)+headSize))
	err := m.s.Append(ev)
	check(err)
	e := &m.events[id]
	e.unsure, e.stored = false, err == nil
	if err != nil {
		m.dropped[ev.Class]++
	}
}

// watchRemovals returns a check of what an Append removed because the disk was
// full: at most one segment, and only of a lower severity.
func (m *model) watchRemovals(queue int, size int64) func(error) {
	if m.d.space == 0 || m.s.used+size > m.maxBytes || len(m.s.trash) > 0 {
		return func(error) {}
	}
	var before [queues]int
	lower := 0
	for i := range m.s.queues {
		before[i] = len(m.s.queues[i].segs)
		if i < queue {
			lower += before[i]
		}
	}
	return func(err error) {
		removed := 0
		for i := range m.s.queues {
			gone := before[i] - len(m.s.queues[i].segs)
			if i < queue {
				removed += gone
			} else if gone > 0 {
				m.t.Errorf("an event of queue %d removed a segment of queue %d", queue, i)
			}
		}
		if removed > 1 {
			m.t.Errorf("one event removed %d segments", removed)
		}
		if err != nil && errors.Is(err, errFullD) && lower > 0 && removed == 0 {
			m.t.Errorf("an event of queue %d was dropped, and %d segments of lower ones are there", queue, lower)
		}
	}
}

func (m *model) next() {
	m.s.mu.Lock()
	defer m.s.mu.Unlock()
	batch, err := m.s.collect(1+m.rng.Intn(10), maxBatch)
	if err != nil && m.d.failRead == nil {
		m.t.Errorf("next: %v", err)
	}
	if batch == nil {
		return
	}
	m.deliver(batch)
	m.open = append(m.open, batch.BatchSeq)
}

func (m *model) deliver(batch *synapsev1.EventBatch) {
	if batch.BatchSeq <= m.lastSeq {
		m.t.Errorf("batch %d after %d", batch.BatchSeq, m.lastSeq)
	}
	m.lastSeq = batch.BatchSeq
	for _, ev := range batch.Events {
		id, _ := strconv.Atoi(ev.EventId)
		if id <= m.last {
			m.t.Errorf("event %d after %d", id, m.last)
		}
		m.last = id
		e := &m.events[id]
		if e.acked && !m.again {
			m.t.Errorf("event %d came again after its acknowledgment", id)
		}
		e.delivered = true
	}
	m.sawSeq(batch.BatchSeq, batch.Events[len(batch.Events)-1].EventId)
}

func (m *model) ack() {
	if len(m.open) == 0 {
		return
	}
	i := m.rng.Intn(len(m.open))
	seq := m.open[i]
	if err := m.s.Ack(seq); err != nil {
		m.t.Errorf("ack %d: %v", seq, err)
	}
	m.open = m.open[i+1:]
	last, _ := strconv.Atoi(m.bySeq[seq])
	for id := range last + 1 {
		if m.events[id].delivered {
			m.events[id].acked = true
		}
	}
	// After Rewind the next event is the first behind the acknowledged ones.
	m.last, m.lastSeq = max(m.last, last), max(m.lastSeq, seq)
}

func (m *model) sync() {
	if m.s.sync() != nil {
		if m.d.failSync == nil && m.d.space == 0 && m.d.failWrite == nil && m.d.failRemove == nil {
			m.t.Error("sync failed on a good disk")
		}
		return
	}
	m.nowSynced()
}

// counted returns how many events are in gaps, reported or not.
func (m *model) counted() (n uint64) {
	for _, g := range m.gaps {
		n += g.Lost
	}
	for _, g := range slices.Concat(m.s.gaps, m.s.sending) {
		n += g.Lost
	}
	return n
}

func (m *model) nowSynced() {
	m.countSynced = m.counted()
	m.failed = m.d.failWrite != nil || m.d.failSync != nil || m.d.space != 0
	for i := range m.events {
		m.events[i].synced = m.events[i].stored
	}
}

func (m *model) report() {
	_ = m.s.ReportGaps(func(h *synapsev1.Health) error {
		if m.rng.Intn(4) == 0 {
			return errors.New("no connection")
		}
		m.gaps = append(m.gaps, h)
		if m.rng.Intn(4) == 0 {
			m.append() // send may use the spool
		}
		return nil
	})
}

func (m *model) close() {
	if err := m.s.Close(); err != nil {
		if m.d.failSync == nil && m.d.space == 0 && m.d.failWrite == nil {
			m.t.Errorf("close: %v", err)
		}
		m.again = true
		m.noGaps = m.noGaps || m.s.unsaved
		return
	}
	m.nowSynced()
}

func (m *model) cutPower() {
	m.unsynced += m.counted() - min(m.counted(), m.countSynced)
	m.d.powerFailure()
	m.boot++
	m.again, m.power = true, true
	for i := range m.events {
		if e := &m.events[i]; !e.synced {
			e.risk = true
		}
	}
	m.start()
}

// fault lets the disk fail until the next fault ends it.
func (m *model) fault() {
	m.heal()
	m.failed = true
	switch m.rng.Intn(8) {
	case 0:
		m.d.failWrite = errFullD
	case 1:
		m.d.failWrite, m.d.failTruncate = errIO, errIO
	case 2:
		m.d.failSync = errIO
	case 3:
		m.d.failRead = errIO
	case 4:
		m.d.failRemove = errIO
	case 5, 6: // somebody else fills the disk
		m.d.space = m.d.size() + m.rng.Int63n(2000)
	}
}

func (m *model) heal() {
	m.d.space = 0
	m.d.failWrite, m.d.failSync, m.d.failRead, m.d.failRemove, m.d.failTruncate = nil, nil, nil, nil, nil
}

// flip changes a byte of a segment.
func (m *model) flip() {
	dir := folder(m.rng.Intn(queues))
	names := m.d.names(dir)
	if len(names) == 0 {
		return
	}
	f := m.d.files[dir+"/"+names[m.rng.Intn(len(names))]]
	if len(f.data) > 0 {
		f.data[m.rng.Intn(len(f.data))] ^= byte(1 + m.rng.Intn(255))
		m.loses = true
	}
}

// finish repairs the disk, takes everything out, and checks that each event was
// delivered or is covered by a gap.
func (m *model) finish() {
	m.d.killIn = 0
	m.heal()
	m.close()
	m.start()
	for range 10000 {
		m.s.mu.Lock()
		batch, err := m.s.collect(10, maxBatch)
		m.s.mu.Unlock()
		if err != nil {
			m.t.Errorf("next: %v", err)
		}
		if batch == nil {
			break
		}
		m.deliver(batch)
		if err := m.s.Ack(batch.BatchSeq); err != nil {
			m.t.Error(err)
		}
	}
	if err := m.s.ReportGaps(func(h *synapsev1.Health) error { m.gaps = append(m.gaps, h); return nil }); err != nil {
		m.t.Error(err)
	}
	m.close()
	m.check()
}

func (m *model) check() {
	r := m.sum()
	missing, unacked := m.missing(r)
	m.compare(r, missing, unacked)
}

// missing returns by class what was stored and did not come, and what was not
// acknowledged.
func (m *model) missing(r *reported) (missing, unacked map[synapsev1.EventClass]uint64) {
	missing = map[synapsev1.EventClass]uint64{}
	unacked = map[synapsev1.EventClass]uint64{}
	for id := range m.events {
		e := &m.events[id]
		if !e.acked {
			unacked[e.class]++
		}
		if e.delivered || e.unsure {
			continue
		}
		if e.risk {
			if !r.power {
				m.t.Errorf("event %d was lost at a power failure, and no gap says so", id)
			}
			continue
		}
		if e.stored {
			missing[e.class]++
		}
		if !m.loses && !m.power && !m.faults && (e.at.Before(r.from[e.class]) || e.at.After(r.to[e.class])) {
			m.t.Errorf("event %d of %v is outside the gap from %v to %v", id, e.at, r.from[e.class], r.to[e.class])
		}
	}
	return missing, unacked
}

func (m *model) compare(r *reported, missing, unacked map[synapsev1.EventClass]uint64) {
	exact := !m.kills && !m.power && !m.faults && !m.loses
	short := uint64(0)
	for class := range synapsev1.EventClass(4) {
		if gone := missing[class] + m.dropped[class]; gone > r.counted[class] {
			short += gone - r.counted[class]
		} else if exact && r.counted[class] > m.dropped[class]+unacked[class]+m.evictable(class) {
			m.t.Errorf("class %v: %d lost, but %d counted", class, gone, r.counted[class])
		}
	}
	if short > r.damaged+m.unsynced && !r.cut {
		m.t.Errorf("%d events are missing without a count (damaged: %d)\nmissing %v dropped %v counted %v", short, r.damaged, missing, m.dropped, r.counted)
	}
	if exact && (r.damaged > 0 || r.cut) {
		m.t.Errorf("damage on a good disk: %d, %v", r.damaged, r.cut)
	}
}

// reported is what the gaps say.
type reported struct {
	counted    map[synapsev1.EventClass]uint64
	from, to   [4]time.Time // by class
	damaged    uint64
	cut, power bool // a number is not known
}

func (m *model) sum() *reported {
	r := &reported{counted: map[synapsev1.EventClass]uint64{}, cut: m.noGaps}
	for _, g := range m.gaps {
		if g.From.AsTime().After(g.To.AsTime()) || g.From.AsTime().IsZero() || g.Source == "" {
			m.t.Errorf("gap %v", g)
		}
		switch g.Reason {
		case reasonFull, reasonDisk, reasonWrite:
			r.counted[g.LostClass] += g.Lost
			span(&r.from[g.LostClass], &r.to[g.LostClass], g.From.AsTime())
			span(&r.from[g.LostClass], &r.to[g.LostClass], g.To.AsTime())
		case reasonDamaged:
			r.damaged += g.Lost
		case reasonCut:
			r.cut = true
		case reasonPower:
			r.power = true
		case reasonState:
			if !m.noState {
				m.t.Error("the state was lost")
			}
			r.cut, r.power = true, true
		default:
			m.t.Errorf("gap with the reason %q", g.Reason)
		}
	}
	return r
}

// evictable: events that were handed out, removed, and acknowledged later.
func (m *model) evictable(class synapsev1.EventClass) (n uint64) {
	for i := range m.events {
		if m.events[i].acked && m.events[i].class == class {
			n++
		}
	}
	return n
}
