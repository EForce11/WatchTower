package spool

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"time"
)

const (
	syncInterval = time.Second
	// The bound of the sequences rises in steps and far ahead, because Append
	// does not wait for its sync. An event that finds no number left is lost.
	step = 10_000
	lead = 100 * step
)

// kick tells the goroutine that something is to be synced.
func (s *Spool) kick() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// run syncs what changed, at most once per interval.
func (s *Spool) run() {
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		case <-s.changed:
		}
		select {
		case <-s.stop:
			return
		case <-time.After(syncInterval):
		}
		_ = s.sync() // it is logged and tried again
	}
}

// save writes the state without a sync, so that it survives a kill. s.mu is
// held.
func (s *Spool) save() {
	if s.closed {
		return
	}
	s.unsaved = true
	s.store(false)
	s.kick()
}

func (s *Spool) store(clean bool) {
	st := state{Bound: s.bound, Acked: s.acked, Clean: clean, Boot: s.boot}
	st.Gaps = slices.Clone(s.gaps)
	for i := range s.sending {
		st.Gaps = add(st.Gaps, &s.sending[i])
	}
	if err := s.state.write(&st); err != nil {
		s.fail(troubleSync, err)
		return
	}
	s.unsaved = false
}

// sync makes everything durable that was done before the call.
func (s *Spool) sync() error {
	s.settle()
	s.mu.Lock()
	s.review()
	if len(s.trash) > 0 {
		s.emptyTrash()
		s.makeRoom(queues-1, 0) // the start may have failed to
	}
	if want := (s.next + lead + step - 1) / step * step; want > s.bound && !s.closed {
		s.bound, s.unsaved = want, true
	}
	if s.unsaved {
		s.store(false)
	}
	var segs []*segment
	var dirs []*queue
	for i := range s.queues {
		q := &s.queues[i]
		if q.dirty {
			q.dirty = false
			dirs = append(dirs, q)
		}
		for _, seg := range q.segs {
			if seg.dirty {
				seg.dirty = false
				segs = append(segs, seg)
			}
		}
	}
	s.mu.Unlock()

	// First the state: Append waits for nothing, but needs numbers.
	err := s.syncState()
	for _, seg := range segs {
		err = errors.Join(err, s.synced(s.syncFile(seg.name), &seg.dirty))
	}
	for _, q := range dirs {
		err = errors.Join(err, s.synced(s.d.syncDir(q.dir), &q.dirty))
	}
	return err
}

// settle tries again what failed when the state was loaded.
func (s *Spool) settle() {
	s.mu.Lock()
	sf := &s.state
	unsettled := sf.unsettled
	s.mu.Unlock()
	if unsettled && sf.settle() == nil {
		s.mu.Lock()
		sf.unsettled = false
		s.mu.Unlock()
	}
}

// syncState syncs the newest state. Only then its bound can be used.
func (s *Spool) syncState() error {
	s.mu.Lock()
	sf := &s.state
	slot, bound, dirFix := sf.newest, s.bound, sf.needDirFix
	if s.unsaved || sf.f == nil {
		s.mu.Unlock()
		return errors.New("the state of the spool is not written")
	}
	if slot == sf.synced && !dirFix {
		s.mu.Unlock()
		return nil
	}
	sf.syncing = slot
	s.mu.Unlock()

	err := sf.f.Sync()
	if err == nil && dirFix {
		err = s.d.syncDir(".")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sf.syncing = noSlot
	if err != nil {
		s.unsaved = true // a second sync of the same bytes proves nothing
		s.fail(troubleSync, err)
		return err
	}
	s.succeed(troubleSync)
	sf.synced, sf.needDirFix = slot, false
	s.usable = bound
	return nil
}

func (s *Spool) syncFile(name string) error {
	f, err := s.d.open(name, os.O_WRONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // removed in the meantime
	}
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// synced notes the result of a sync. After an error the events stay: they can
// still be read and sent. If they cannot, that is found and counted then.
func (s *Spool) synced(err error, dirty *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		*dirty = true
		s.fail(troubleSync, err)
		return err
	}
	s.succeed(troubleSync)
	return nil
}
