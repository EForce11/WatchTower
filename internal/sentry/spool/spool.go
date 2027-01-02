// Package spool keeps events on disk until Core has them. It is bounded: if it
// is full, events of the lowest severity go first. Every event is either handed
// out in order or counted in a gap.
package spool

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	queues      = 5 // one per severity
	segmentSize = 1 << 20
	minBytes    = 2 << 20
	maxBatch    = 1 << 20
	// What a batch needs besides its events: the sequence and the agent ID.
	batchRoom  = 1 << 10
	bootIDPath = "/proc/sys/kernel/random/boot_id"
)

// ErrClosed is returned after Close.
var ErrClosed = errors.New("the spool is closed")

// Spool is a queue of events on disk. All methods can be called at the same
// time.
type Spool struct {
	d           disk
	log         *slog.Logger
	now         func() time.Time
	boot        string
	maxBytes    int64
	segmentSize int64
	unlock      func()

	reporting sync.Mutex // held during ReportGaps; taken before mu

	mu       sync.Mutex // protects the fields below; never held during a sync
	queues   [queues]queue
	state    stateFile
	used     int64 // bytes of all files
	trash    []trash
	gaps     []gap
	sending  []gap // gaps that ReportGaps has taken
	troubles [troubles]trouble
	unsaved  bool // the state file is behind
	closed   bool
	mem      []byte

	next   uint64 // sequence of the next event
	bound  uint64 // no sequence above it is used
	usable uint64 // the bound that is synced
	acked  uint64
	sent   uint64 // the last one handed out since the start or Rewind
	handed uint64 // the highest one ever handed out since the start

	wake    chan struct{} // closed when Next should look again
	waiting bool          // somebody waits for wake

	changed    chan struct{}
	stop, done chan struct{}
}

// Open opens the spool in dir, which takes at most maxBytes, and reads all of
// it once. What is damaged is counted. Only one process can have it open.
func Open(dir string, maxBytes int64, log *slog.Logger) (*Spool, error) {
	if maxBytes < minBytes {
		return nil, fmt.Errorf("open spool: the limit of %d bytes is below %d", maxBytes, minBytes)
	}
	if log == nil {
		log = slog.Default()
	}
	unlock, err := prepare(dir)
	if err != nil {
		return nil, fmt.Errorf("open spool: %w", err)
	}
	boot, _ := os.ReadFile(bootIDPath) // without it, a kill counts as a power failure
	s := &Spool{
		d: osDisk(dir), log: log, now: time.Now, boot: strings.TrimSpace(string(boot)),
		maxBytes: maxBytes, segmentSize: segmentSize, unlock: unlock,
	}
	if err := s.load(); err != nil {
		unlock()
		return nil, fmt.Errorf("open spool: %w", err)
	}
	go s.run()
	return s, nil
}

// Append stores an event. It waits neither for a sync nor for Core. After an
// error other than ErrClosed the event is dropped and counted, so do not try it
// again.
func (s *Spool) Append(ev *synapsev1.Event) error {
	now := s.now()
	at := timeOf(ev.GetTime())
	if at.IsZero() {
		at = now
	}
	rec, reason, err := encode(ev)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	i := queueOf(ev.GetSeverity())
	if err == nil {
		reason, err = s.put(i, rec, at)
	}
	if err != nil {
		if reason == reasonWrite {
			s.troubles[troubleWrite].dropped++
		}
		s.lose(lost(reason, ev.GetClass(), at))
		return fmt.Errorf("event dropped: %w", err)
	}
	if s.waiting {
		s.wakeUp()
	}
	return nil
}

// encode returns the record of ev with an empty head, or why there is none.
func encode(ev *synapsev1.Event) (rec []byte, reason string, err error) {
	size := proto.Size(ev)
	if size > maxEvent {
		return nil, reasonTooLarge, fmt.Errorf("it has %d bytes, more than %d", size, maxEvent)
	}
	rec, err = proto.MarshalOptions{UseCachedSize: true}.MarshalAppend(make([]byte, headSize, headSize+size), ev)
	if err != nil {
		return nil, reasonInvalid, err
	}
	return rec, "", nil
}

// put stores a record in queue i. s.mu is held.
func (s *Spool) put(i int, rec []byte, at time.Time) (reason string, err error) {
	if s.next > s.usable {
		err = errors.New("no sequence number is reserved")
		s.fail(troubleWrite, err)
		return reasonWrite, err
	}
	if !s.makeRoom(i, int64(len(rec))) {
		s.fail(troubleFull, errFull)
		return reasonFull, errFull
	}
	err = s.writeNext(i, rec, at)
	if isFull(err) && s.next <= s.usable && s.giveWay(i) {
		err = s.writeNext(i, rec, at)
	}
	if err != nil {
		return reasonWrite, err
	}
	s.succeed(troubleWrite)
	s.kick()
	return "", nil
}

// writeNext writes a record with the next sequence. The number is used up even
// if that fails, because it may be on disk.
func (s *Spool) writeNext(i int, rec []byte, at time.Time) error {
	seq := s.next
	s.next++
	seal(rec, seq)
	err := s.write(&s.queues[i], seq, rec, at)
	if err != nil {
		s.fail(troubleWrite, err)
	}
	return err
}

func queueOf(sev synapsev1.Severity) int {
	return int(min(max(sev, synapsev1.Severity_SEVERITY_INFO), synapsev1.Severity_SEVERITY_CRITICAL)) - 1
}

// Next returns the events that follow those of the last call: at most limit, and
// at most size bytes (never more than 1 MiB), but at least one. It waits until there is one. The batch
// has no agent ID. After an error that is neither ErrClosed nor that of ctx, the
// disk could not be read: wait a moment and call it again.
func (s *Spool) Next(ctx context.Context, limit, size int) (*synapsev1.EventBatch, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, ErrClosed
		}
		batch, err := s.collect(limit, min(size, maxBatch))
		if err == nil && batch == nil {
			s.waiting = true
		}
		wake := s.wake
		s.mu.Unlock()
		if err != nil || batch != nil {
			return batch, err
		}
		select {
		case <-ctx.Done():
		case <-wake:
		}
	}
}

// collect returns the next batch, or nil if there is nothing. s.mu is held.
func (s *Spool) collect(limit, most int) (*synapsev1.EventBatch, error) {
	batch := &synapsev1.EventBatch{}
	size := batchRoom
	for len(batch.Events) < max(limit, 1) {
		q, err := s.first()
		if err != nil && len(batch.Events) == 0 {
			return nil, err
		}
		if err != nil || q == nil {
			break // an error shows again at the next call
		}
		event := q.cur.rec[headSize:]
		size += protowire.SizeTag(3) + protowire.SizeBytes(len(event))
		if size > most && len(batch.Events) > 0 {
			break
		}
		ev := &synapsev1.Event{}
		s.sent = q.cur.seq
		if err := proto.Unmarshal(event, ev); err != nil {
			class, _ := describe(event)
			s.lose(gap{Reason: reasonDamaged, Class: class, Lost: 1, From: q.cur.seg.from, To: q.cur.seg.to})
			continue
		}
		batch.Events = append(batch.Events, ev)
		batch.BatchSeq = s.sent
	}
	if len(batch.Events) == 0 {
		return nil, nil
	}
	s.handed = max(s.handed, batch.BatchSeq)
	return batch, nil
}

// first returns the queue with the lowest sequence that was not handed out, or
// nil.
func (s *Spool) first() (*queue, error) {
	var best *queue
	for i := range s.queues {
		q := &s.queues[i]
		ok, err := s.peek(q)
		if err != nil {
			return nil, err // the order is not known without this queue
		}
		if ok && (best == nil || q.cur.seq < best.cur.seq) {
			best = q
		}
	}
	return best, nil
}

func (s *Spool) wakeUp() {
	close(s.wake)
	s.wake = make(chan struct{})
	s.waiting = false
}

// Ack says that Core has every event up to batchSeq. An old number is no error.
// One that Next did not return since the spool was opened is, and changes
// nothing.
func (s *Spool) Ack(batchSeq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if batchSeq > s.handed {
		return fmt.Errorf("acknowledged sequence %d was not sent; the highest is %d", batchSeq, s.handed)
	}
	if batchSeq <= s.acked {
		return nil
	}
	s.acked = batchSeq
	s.sent = max(s.sent, batchSeq) // an answer can come after Rewind
	// If this fails, the segments go all the same: on a full disk nothing else
	// makes room, and the worst is that Core gets some events twice.
	s.save()
	for i := range s.queues {
		q := &s.queues[i]
		// The newest segment stays until it is full, or every batch would
		// make and remove a file.
		for len(q.segs) > 0 && q.segs[0].last <= s.acked && (len(q.segs) > 1 || q.segs[0].sealed) {
			s.discard(q, 0)
		}
	}
	return nil
}

// Rewind lets Next begin again with the first event that is not acknowledged.
func (s *Spool) Rewind() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = s.acked
	for i := range s.queues {
		c := &s.queues[i].cur
		*c = cursor{scan: scanner{mem: c.scan.mem}}
	}
	if !s.closed {
		s.wakeUp()
	}
}

// Close syncs everything and ends the spool. A Next that waits returns.
func (s *Spool) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.wakeUp()
	s.mu.Unlock()
	close(s.stop)
	<-s.done

	// Only if all events are on disk, the end is a clean one.
	err := s.finish()
	for i := range s.queues {
		s.queues[i].seal()
	}
	if s.state.f != nil {
		err = errors.Join(err, s.state.f.Close())
	}
	s.unlock()
	if err != nil {
		return fmt.Errorf("close spool: %w", err)
	}
	return nil
}

func (s *Spool) finish() error {
	s.mu.Lock()
	s.unsaved = true // the newest gaps
	s.mu.Unlock()
	if err := s.sync(); err != nil {
		return err
	}
	s.mu.Lock()
	s.bound = s.next - 1
	s.unsaved = true
	s.store(true)
	s.mu.Unlock()
	return s.syncState()
}

// load reads the spool and prepares it for new events.
func (s *Spool) load() error {
	s.wake = make(chan struct{})
	s.changed = make(chan struct{}, 1)
	s.stop, s.done = make(chan struct{}), make(chan struct{})
	s.state.d = s.d

	st, found, stateErr := s.state.load()
	if stateErr != nil && !errors.Is(stateErr, errNoState) && !errors.Is(stateErr, unix.EIO) {
		return stateErr
	}
	for i := range st.Gaps {
		s.gaps = add(s.gaps, &st.Gaps[i])
	}
	s.acked, s.sent = st.Acked, st.Acked
	s.used = stateSize
	damage := map[*segment]*scanner{}
	for i := range s.queues {
		if err := s.loadQueue(&s.queues[i], i, damage); err != nil {
			return err
		}
	}
	if !st.Clean {
		s.unsynced()
	}
	s.logUnknown()
	s.resume(&st, found, stateErr)

	// The gaps are saved before the damage is removed, and the bound is synced
	// before the first event. Without space for that, the spool can still be
	// read, and new events are dropped until it works.
	s.bound += lead
	s.unsaved = true
	s.store(false)
	_ = s.syncState() // it is logged and tried again
	for seg, sc := range damage {
		s.repair(seg, sc)
	}
	s.tidy()
	s.kick()
	return nil
}

// resume sets the next sequence, and notes what may be missing since the last
// end.
func (s *Spool) resume(st *state, found bool, stateErr error) {
	now := s.now()
	last, lastTime := s.newest()
	s.bound = max(st.Bound, st.Acked, last)
	if !found {
		// Core drops a number that it has seen. Without the old state only the
		// clock can give one that is most likely new.
		s.bound = max(last+2*lead, uint64(max(now.UnixMicro(), 0))) //nolint:gosec // not negative
	}
	s.next = s.bound + 1
	switch {
	case stateErr != nil || (!found && last > 0):
		s.log.Error("spool: the state is lost; stored events are sent again", "err", stateErr)
		s.gaps = add(s.gaps, &gap{Reason: reasonState, From: now, To: now})
	case found && !st.Clean && (st.Boot != s.boot || s.boot == ""):
		// After a kill the kernel still writes everything, so there only
		// another boot means a loss.
		if lastTime.IsZero() || lastTime.After(now) {
			lastTime = now
		}
		s.gaps = add(s.gaps, &gap{Reason: reasonPower, From: lastTime, To: now})
	}
}

// unsynced marks everything as not synced. After a kill it may be in memory
// only.
func (s *Spool) unsynced() {
	for i := range s.queues {
		s.queues[i].dirty = true
		for _, seg := range s.queues[i].segs {
			seg.dirty = true
		}
	}
}

// tidy removes what is acknowledged, empty or over the limit, which may be
// lower than before.
func (s *Spool) tidy() {
	for i := range s.queues {
		q := &s.queues[i]
		for j := len(q.segs) - 1; j >= 0; j-- {
			seg := q.segs[j]
			if seg.last <= s.acked && seg.size == seg.disk || seg.disk == 0 {
				s.discard(q, j)
			}
		}
	}
	s.makeRoom(queues-1, 0)
}

// loadQueue reads all segments of a queue and counts what is damaged.
func (s *Spool) loadQueue(q *queue, i int, damage map[*segment]*scanner) error {
	q.dir = folder(i)
	files, others, err := s.d.list(q.dir)
	if err != nil {
		return err
	}
	slices.Sort(files) // by sequence
	last := uint64(0)
	for _, name := range files {
		if !isSegmentName(name) {
			others = append(others, name)
			continue
		}
		seg, sc, err := s.examine(q.dir+"/"+name, last)
		if err != nil {
			return err
		}
		last = seg.last
		q.segs = append(q.segs, seg)
		s.used += seg.disk
		if sc.lost > 0 || seg.size < seg.disk {
			damage[seg] = sc
			s.countLoaded(seg, sc)
		}
	}
	for j := range len(q.segs) - 1 {
		q.segs[j].sealed = true
	}
	if len(others) > 0 {
		s.log.Warn("spool: unknown files are left alone", "folder", q.dir, "files", others[:min(len(others), 10)], "count", len(others))
	}
	return nil
}

// countLoaded counts the damage that examine found.
func (s *Spool) countLoaded(seg *segment, sc *scanner) {
	g := gap{Reason: reasonDamaged, Lost: uint64(len(sc.bad)), From: seg.from, To: seg.to}
	if sc.broken {
		s.gaps = add(s.gaps, &gap{Reason: reasonCut, From: seg.from, To: seg.to})
		g.Lost = sc.lost // the others belong to the end
	}
	if g.Lost > 0 {
		s.gaps = add(s.gaps, &g)
	}
	s.log.Warn("spool: a stored file was damaged", "file", seg.name, "lost", g.Lost, "cut", seg.disk-seg.size)
}

func (s *Spool) logUnknown() {
	files, others, err := s.d.list(".")
	unknown := slices.DeleteFunc(append(files, others...), func(name string) bool {
		return name == stateName || (len(name) == 1 && name[0] >= '1' && name[0] <= '5')
	})
	if err != nil || len(unknown) > 0 {
		s.log.Warn("spool: unknown files are left alone", "files", unknown[:min(len(unknown), 10)], "count", len(unknown), "err", err)
	}
}

// newest returns the highest stored sequence and the latest time of an event.
func (s *Spool) newest() (last uint64, at time.Time) {
	for i := range s.queues {
		for _, seg := range s.queues[i].segs {
			last = max(last, seg.last)
			if seg.to.After(at) {
				at = seg.to
			}
		}
	}
	return last, at
}
