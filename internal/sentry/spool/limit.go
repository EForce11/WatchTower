package spool

import (
	"errors"
	"io/fs"
	"time"

	"golang.org/x/sys/unix"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// trash is a file that could not be removed. Its events are counted or
// acknowledged, and it still takes space.
type trash struct {
	name string
	disk int64
	q    *queue
}

// makeRoom removes segments until need more bytes fit. An event of queue i
// removes nothing of a higher severity. s.mu is held.
func (s *Spool) makeRoom(i int, need int64) bool {
	if s.used+need > s.maxBytes && !s.canFit(i, need) {
		return false // removing something would be for nothing
	}
	for s.used+need > s.maxBytes {
		if len(s.trash) > 0 {
			if !s.emptyTrash() {
				return false // or every event would remove one more segment
			}
			continue
		}
		q := s.acknowledged()
		for j := 0; q == nil && j <= i; j++ {
			if len(s.queues[j].segs) > 0 {
				q = &s.queues[j]
			}
		}
		if q == nil {
			return false
		}
		if q.segs[0].last > s.acked {
			s.fail(troubleFull, errFull)
		}
		s.evict(q, reasonFull)
	}
	return true
}

func isFull(err error) bool { return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) }

// giveWay makes room on a full disk for an event of queue i. It removes one
// segment, the oldest of the lowest severity, but none of severity i or higher.
// It returns whether a file is gone. Without this, a local user who fills the
// disk could make the spool drop critical events while it is full of others.
func (s *Spool) giveWay(i int) bool {
	if len(s.trash) > 0 {
		return s.emptyTrash() // or every event would give up one more segment
	}
	for j := range i {
		if q := &s.queues[j]; len(q.segs) > 0 {
			s.evict(q, reasonDisk)
			return len(s.trash) == 0
		}
	}
	return false
}

// canFit returns whether need bytes fit if everything goes that may go.
func (s *Spool) canFit(i int, need int64) bool {
	used := s.used
	for j := range s.queues {
		for _, seg := range s.queues[j].segs {
			if j <= i || seg.last <= s.acked {
				used -= seg.disk
			}
		}
	}
	return used+need <= s.maxBytes
}

// acknowledged returns a queue whose oldest segment has nothing left to send.
func (s *Spool) acknowledged() *queue {
	for i := range s.queues {
		if q := &s.queues[i]; len(q.segs) > 0 && q.segs[0].last <= s.acked {
			return q
		}
	}
	return nil
}

// evict removes the oldest segment of q and counts what was not acknowledged.
func (s *Spool) evict(q *queue, reason string) {
	seg := q.segs[0]
	if seg.last > s.acked {
		s.lose(s.tally(seg, reason)...)
	}
	s.discard(q, 0)
}

// tally counts the events of seg that were not acknowledged, by class.
func (s *Spool) tally(seg *segment, reason string) []gap {
	var gaps []gap
	sc := scanner{r: reader{s.d, seg.name}, end: seg.size, mem: s.window()}
	whole := uint64(0)
	for {
		rec, seq, err := sc.next()
		if err != nil {
			break // what is left is counted as unreadable
		}
		whole++
		if seq <= s.acked {
			continue
		}
		class, at := describe(rec[headSize:])
		g := gap{Reason: reason, Class: class, Lost: 1, From: at, To: at}
		if at.IsZero() {
			g.From, g.To = seg.from, seg.to
		}
		gaps = add(gaps, &g)
	}
	if bad := seg.records - whole; bad > seg.bad {
		gaps = add(gaps, &gap{Reason: reasonDamaged, Lost: bad - seg.bad, From: seg.from, To: seg.to})
	}
	return gaps
}

// discard removes segment i of q.
func (s *Spool) discard(q *queue, i int) {
	seg := q.segs[i]
	if i == len(q.segs)-1 {
		q.seal()
	}
	if q.cur.seg == seg {
		q.cur = cursor{scan: scanner{mem: q.cur.scan.mem}}
	}
	q.segs = append(q.segs[:i], q.segs[i+1:]...)
	s.trash = append(s.trash, trash{seg.name, seg.disk, q})
	s.emptyTrash()
}

// emptyTrash tries to remove all files of the trash, and returns whether it
// could remove one.
func (s *Spool) emptyTrash() bool {
	left := s.trash[:0]
	for _, t := range s.trash {
		if err := s.d.remove(t.name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.fail(troubleRemove, err)
			left = append(left, t)
			continue
		}
		s.succeed(troubleRemove)
		s.used -= t.disk
		t.q.dirty = true
	}
	removed := len(left) < len(s.trash)
	s.trash = left
	return removed
}

// lost is a gap of one event that was not stored.
func lost(reason string, class synapsev1.EventClass, at time.Time) gap {
	return gap{Reason: reason, Class: class, Lost: 1, From: at, To: at}
}
