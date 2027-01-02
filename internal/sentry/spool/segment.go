package spool

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	suffix    = ".seg"
	nameWidth = 20 // digits of the largest sequence
	readTries = 3  // for a segment with an I/O error, before it is given up
)

// segment is one file of records. Its name is its first sequence.
type segment struct {
	name     string // with the folder
	last     uint64
	records  uint64 // also those found damaged later
	bad      uint64 // how many of records are counted as damaged
	size     int64  // where the last whole record ends
	disk     int64  // what the file takes
	from, to time.Time
	sealed   bool // nothing more is written to it
	dirty    bool // not synced
	failures int  // of reading
}

// queue holds the events of one severity, the oldest segment first.
type queue struct {
	dir   string
	segs  []*segment
	w     file // the last segment, if it is open for writing
	cur   cursor
	dirty bool // the folder is not synced
}

// cursor is how far Next has read a queue.
type cursor struct {
	seg   *segment // nil: look for the first event that was not handed out
	scan  scanner
	whole uint64 // whole records read from seg
	rec   []byte // the next event to hand out; nil: read on
	seq   uint64
}

func folder(i int) string { return strconv.Itoa(i + 1) }

func segmentName(dir string, first uint64) string {
	return fmt.Sprintf("%s/%0*d%s", dir, nameWidth, first, suffix)
}

func isSegmentName(name string) bool {
	digits, ok := strings.CutSuffix(name, suffix)
	if !ok || len(digits) != nameWidth {
		return false
	}
	_, err := strconv.ParseUint(digits, 10, 63)
	return err == nil && digits[0] != '+'
}

// examine reads a whole segment that was there at the start. Its sequences must
// be above after. The scanner says what is to be repaired.
func (s *Spool) examine(name string, after uint64) (*segment, *scanner, error) {
	f, err := s.d.open(name, os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	size, modified, err := f.info()
	if err != nil {
		return nil, nil, err
	}
	seg := &segment{name: name, last: after, disk: size}
	sc := &scanner{r: f, end: size, after: after, most: maxSequence, mem: s.window()}
	for {
		rec, seq, err := sc.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, unix.EIO) {
			// One bad block must not keep the spool closed for good. The file
			// stays as it is: perhaps the next start can read it.
			s.fail(troubleRead, err)
			sc.broken, seg.failures = true, 1
			break
		}
		if err != nil {
			return nil, nil, err
		}
		seg.last = seq
		seg.records++
		_, at := describe(rec[headSize:])
		if at.IsZero() {
			at = modified // about when it arrived
		}
		span(&seg.from, &seg.to, at)
	}
	if seg.records == 0 {
		span(&seg.from, &seg.to, modified)
	}
	seg.size = sc.good
	seg.records += sc.lost
	seg.bad = sc.lost
	return seg, sc, nil
}

// repair makes sure that the damage in a segment is not counted again after the
// next start. If that fails, it is.
func (s *Spool) repair(seg *segment, sc *scanner) {
	if s.unsaved || seg.failures > 0 {
		seg.sealed = true // the damage is not recorded, or may not be one
		return
	}
	f, err := s.d.open(seg.name, os.O_WRONLY)
	if err != nil {
		seg.sealed = true
		s.fail(troubleWrite, err)
		return
	}
	defer func() { _ = f.Close() }()
	for _, off := range sc.bad[:sc.lost] {
		if _, err := f.WriteAt(voidMark, off+4); err != nil {
			s.fail(troubleWrite, err)
		}
	}
	if seg.size < seg.disk {
		if err := f.Truncate(seg.size); err != nil {
			seg.sealed = true
			s.fail(troubleWrite, err)
		} else {
			s.used -= seg.disk - seg.size
			seg.disk = seg.size
		}
	}
	seg.dirty = true
}

// write appends a record to the newest segment, or to a new one. After an error
// the segment ends with its last whole record. s.mu is held.
func (s *Spool) write(q *queue, seq uint64, rec []byte, at time.Time) error {
	if err := s.openWriter(q, seq, int64(len(rec))); err != nil {
		return err
	}
	seg := q.segs[len(q.segs)-1]
	if _, err := q.w.WriteAt(rec, seg.size); err != nil {
		if cut := q.w.Truncate(seg.size); cut != nil {
			s.used += int64(len(rec))
			seg.disk += int64(len(rec))
			q.seal()
		}
		if seg.records == 0 {
			s.discard(q, len(q.segs)-1)
		}
		return err
	}
	seg.last = seq
	seg.records++
	seg.size += int64(len(rec))
	seg.disk += int64(len(rec))
	s.used += int64(len(rec))
	span(&seg.from, &seg.to, at)
	seg.dirty = true
	return nil
}

func (s *Spool) openWriter(q *queue, seq uint64, size int64) error {
	if n := len(q.segs); n > 0 && !q.segs[n-1].sealed {
		seg := q.segs[n-1]
		if seg.size+size <= s.segmentSize {
			if q.w != nil {
				return nil
			}
			w, err := s.d.open(seg.name, os.O_WRONLY)
			if err != nil {
				seg.sealed = true // perhaps a new one works
				return err
			}
			q.w = w
			return nil
		}
		q.seal()
	}
	name := segmentName(q.dir, seq)
	w, err := s.d.open(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	q.w = w
	q.segs = append(q.segs, &segment{name: name})
	q.dirty = true
	return nil
}

// seal ends the newest segment.
func (q *queue) seal() {
	if n := len(q.segs); n > 0 {
		q.segs[n-1].sealed = true
	}
	if q.w != nil {
		_ = q.w.Close() // the next sync opens it again and sees its errors
		q.w = nil
	}
}

// peek makes q.cur.rec the first event of q that was not handed out. It
// returns false if there is none. s.mu is held.
func (s *Spool) peek(q *queue) (bool, error) {
	c := &q.cur
	for {
		if c.rec != nil && c.seq > s.sent {
			return true, nil
		}
		c.rec = nil
		if c.seg == nil && !s.seek(q) {
			return false, nil
		}
		c.scan.end = c.seg.size
		rec, seq, err := c.scan.next()
		if err == nil {
			c.seg.failures = 0
			c.whole++
			c.rec, c.seq = rec, seq
			s.countDamaged(c.seg, c.scan.lost)
			continue
		}
		if !errors.Is(err, io.EOF) {
			c.seg.failures++
			if !errors.Is(err, unix.EIO) || c.seg.failures < readTries {
				return false, fmt.Errorf("read the spool: %w", err)
			}
			s.fail(troubleRead, err)
			c.scan.broken = true // as if it ended here
		}
		s.countDamaged(c.seg, c.seg.records-c.whole)
		last := c.seg == q.segs[len(q.segs)-1]
		if last && !c.scan.broken {
			return false, nil // what is appended later is read from here
		}
		if last {
			q.seal()
		}
		if !s.seekAfter(q, c.seg) {
			return false, nil
		}
	}
}

// seek points the cursor at the first segment with events to hand out.
func (s *Spool) seek(q *queue) bool {
	for _, seg := range q.segs {
		if seg.last > s.sent {
			q.cur.start(s.d, seg)
			return true
		}
	}
	return false
}

// seekAfter points the cursor at the segment behind seg. Without one it stays,
// because looking from the start would find seg again.
func (s *Spool) seekAfter(q *queue, seg *segment) bool {
	for i := range q.segs[:len(q.segs)-1] {
		if q.segs[i] == seg {
			q.cur.start(s.d, q.segs[i+1])
			return true
		}
	}
	return false
}

func (c *cursor) start(d disk, seg *segment) {
	*c = cursor{seg: seg, scan: scanner{r: reader{d, seg.name}, mem: c.scan.mem}}
}

// countDamaged counts the damaged records of seg once. n is how many were seen.
func (s *Spool) countDamaged(seg *segment, n uint64) {
	if n > seg.bad {
		lost := n - seg.bad
		seg.bad = n
		s.lose(gap{Reason: reasonDamaged, Lost: lost, From: seg.from, To: seg.to})
	}
}

// window is a buffer for reading one segment at a time.
func (s *Spool) window() []byte {
	if s.mem == nil {
		s.mem = make([]byte, windowSize)
	}
	return s.mem
}
