package source

import (
	"slices"
	"time"
)

const (
	settleTime  = 5 * time.Second // an entry may come this much after one with a higher number
	gapInterval = time.Minute     // at most one gap for missing numbers in this time
	maxHoles    = 1024
	maxSeqIDs   = 16
	// maxJump limits the difference of numbers that an unknown s may have.
	maxJump = 10_000
	// maxLow is after how many low numbers in a row journald must have started
	// to count anew.
	maxLow = 100
)

// holes finds missing entries by their numbers. A number that is left out is
// assumed to be lost; if its entry comes within settleTime, it is not. What is
// lost is reported as one gap per gapInterval.
type holes struct {
	prev    cursor   // the entry with the highest number
	seqIDs  []string // of the files that share the counter of prev
	low     int      // entries in a row with a number below prev that filled no hole
	open    []hole   // assumed, oldest first
	handled string   // cursor of the last entry

	lost       Gap // not reported yet
	lastReport time.Time
}

// hole is a range of missing numbers, with the times of the entries around it.
type hole struct {
	lo, hi   uint64
	from, to int64
	noticed  time.Time
}

func (h *holes) add(c cursor, now time.Time) { //nolint:gocritic // a copy is kept
	h.handled = c.raw
	if c.isMark() {
		return
	}
	defer h.remember(c.seqID)
	switch {
	case !h.comparable(&c):
		h.prev, h.low, h.seqIDs = c, 0, nil
	case c.seq > h.prev.seq:
		if c.seq > h.prev.seq+1 {
			if len(h.open) >= maxHoles {
				h.settle(1)
			}
			h.open = append(h.open, hole{h.prev.seq + 1, c.seq - 1, h.prev.usec, c.usec, now})
		}
		h.prev, h.low = c, 0
	case !h.fill(c.seq):
		h.low++
		if h.low >= maxLow {
			h.prev, h.low = c, 0
		}
	}
}

// comparable reports whether the number of c comes from the counter of prev.
// journald counts the entries of all its files together, but a file of a user
// can have an s of its own, so another s in the same boot counts too. Early in
// a boot, however, journald can write to /run with a counter of its own before
// it goes on in /var. An s that is new and far away is taken for that.
func (h *holes) comparable(c *cursor) bool {
	if h.prev.isMark() || c.isMark() {
		return false
	}
	if c.seqID == h.prev.seqID || slices.Contains(h.seqIDs, c.seqID) {
		return true
	}
	return c.boot != "" && c.boot == h.prev.boot && max(c.seq, h.prev.seq)-min(c.seq, h.prev.seq) <= maxJump
}

func (h *holes) remember(seqID string) {
	if slices.Contains(h.seqIDs, seqID) {
		return
	}
	if len(h.seqIDs) >= maxSeqIDs {
		h.seqIDs = h.seqIDs[1:]
	}
	h.seqIDs = append(h.seqIDs, seqID)
}

// fill takes back that seq is missing.
func (h *holes) fill(seq uint64) bool {
	for i := range h.open {
		o := &h.open[i]
		if seq < o.lo || seq > o.hi {
			continue
		}
		rest := *o
		switch {
		case o.lo == o.hi:
			h.open = append(h.open[:i], h.open[i+1:]...)
		case seq == o.lo:
			o.lo++
		case seq == o.hi:
			o.hi--
		default:
			o.hi, rest.lo = seq-1, seq+1
			h.open = append(h.open, hole{})
			copy(h.open[i+2:], h.open[i+1:])
			h.open[i+1] = rest
		}
		return true
	}
	return false
}

// settle counts the n oldest holes as lost.
func (h *holes) settle(n int) {
	for _, o := range h.open[:n] {
		from, to := time.UnixMicro(o.from), time.UnixMicro(o.to)
		if h.lost.Lost == 0 || from.Before(h.lost.From) {
			h.lost.From = from
		}
		if h.lost.Lost == 0 || to.After(h.lost.To) {
			h.lost.To = to
		}
		h.lost.Lost += o.hi - o.lo + 1
	}
	h.open = append(h.open[:0], h.open[n:]...)
}

// due returns a gap if one is to be reported now. all: also what is not
// settled, because Sentry stops.
func (h *holes) due(now time.Time, all bool) (Gap, bool) {
	n := 0
	for n < len(h.open) && (all || now.Sub(h.open[n].noticed) >= settleTime) {
		n++
	}
	h.settle(n)
	first := h.lastReport.IsZero()
	if h.lost.Lost == 0 || (!all && !first && now.Sub(h.lastReport) < gapInterval) {
		return Gap{}, false
	}
	g := h.lost
	g.Source = journaldSource
	g.Reason = "entries were removed from the journal before they were read"
	if !first && now.Sub(h.lastReport) < 5*gapInterval {
		g.Reason += ", or they are in a journal file that Sentry may not read"
	}
	h.lost, h.lastReport = Gap{}, now
	return g, true
}
