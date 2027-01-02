package spool

import "errors"

// A kind of trouble is logged when it begins and when it is over.
const (
	troubleWrite = iota
	troubleSync
	troubleRead
	troubleRemove
	troubleFull
	troubles
)

var troubleNames = [troubles]string{
	troubleWrite:  "events cannot be written",
	troubleSync:   "events cannot be synced, and a power failure would lose them",
	troubleRead:   "stored events cannot be read",
	troubleRemove: "old files cannot be removed",
	troubleFull:   "the spool is full, and events are dropped",
}

var errFull = errors.New("the limit is reached")

type trouble struct {
	logged, failed, worked bool
	dropped                int // events that were lost meanwhile
}

// fail notes a trouble. s.mu is held.
func (s *Spool) fail(kind int, err error) {
	t := &s.troubles[kind]
	t.failed = true
	if !t.logged {
		t.logged = true
		s.log.Error("spool: "+troubleNames[kind], "err", err)
	}
	s.kick()
}

// succeed notes that something works. s.mu is held.
func (s *Spool) succeed(kind int) { s.troubles[kind].worked = true }

// review says which troubles are over: those that did not show since the last
// review, while the same thing worked. A disk that fails every other time would
// otherwise fill the log. s.mu is held.
func (s *Spool) review() {
	if s.used < s.maxBytes/8*7 {
		s.succeed(troubleFull)
	}
	for kind := range s.troubles {
		t := &s.troubles[kind]
		if t.logged && !t.failed && t.worked {
			if kind == troubleWrite { // an event that took another place is not dropped
				s.log.Info("spool: this is over: "+troubleNames[kind], "dropped", t.dropped)
			} else {
				s.log.Info("spool: this is over: " + troubleNames[kind])
			}
			t.logged, t.dropped = false, 0
		}
		t.failed, t.worked = false, false
	}
}
