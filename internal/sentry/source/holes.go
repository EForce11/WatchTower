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
	maxChains   = 16
	// maxJump limits the difference of numbers that an unknown s may have.
	maxJump = 10_000
	// earlyBoot is the time after a boot in which the counter can jump without a
	// loss: journald opens its files one by one, and goes on after the highest
	// number in them. The file of a user is opened at the first login, so a later
	// first login after journald counted anew looks like a possible loss.
	earlyBoot = 5 * time.Minute
	// maxLow is after how many low numbers in a row journald must have started
	// to count anew.
	maxLow = 100
)

// holes finds missing entries by their numbers. A number that is left out is
// assumed to be lost; if its entry comes within settleTime, it is not. What is
// lost is reported as one gap per gapInterval.
type holes struct {
	chains  []chain // the last used one is at the end
	made    int     // chains so far
	open    []hole  // assumed, oldest first
	handled string  // cursor of the last entry

	lost       loss // not reported yet
	lastReport time.Time
}

// chain is a sequence of entries that one counter of journald numbered. Older
// boots with overlapping clocks are read mixed, so several can be in use.
type chain struct {
	id     int
	prev   cursor   // the entry with the highest number
	seqIDs []string // of the files that share the counter
	low    int      // entries in a row with a number below prev that filled no hole
}

func newHoles(last cursor) holes { //nolint:gocritic // a copy is kept
	h := holes{handled: last.raw}
	h.restart(&last)
	return h
}

// last returns the entry with the highest number of the last used chain.
func (h *holes) last() *cursor {
	if len(h.chains) == 0 {
		return &cursor{}
	}
	c := h.chains[len(h.chains)-1].prev
	return &c
}

// restart forgets all chains and starts one at c, or at the entry before it if
// c is a mark.
func (h *holes) restart(c *cursor) {
	h.chains = nil
	if c.prev != nil {
		c = c.prev
	}
	if !c.isMark() {
		h.start(c)
	}
}

func (h *holes) start(c *cursor) {
	if len(h.chains) >= maxChains {
		h.chains = h.chains[1:]
	}
	h.made++
	h.chains = append(h.chains, chain{id: h.made, prev: *c, seqIDs: []string{c.seqID}})
}

// loss sums up holes.
type loss struct {
	any      bool
	count    uint64
	unsure   bool // the numbers of some do not tell how many
	noTime   bool // the clock was set back in one of them
	from, to int64
}

// hole is a range of missing numbers, with the times of the entries around it.
// If hi is below lo, it is not known whether and how many entries are missing.
type hole struct {
	chain    int
	lo, hi   uint64
	from, to int64
	noticed  time.Time
}

func (h *holes) add(c cursor, now time.Time) { //nolint:gocritic // a copy is kept
	h.handled = c.raw
	if c.isMark() {
		return
	}
	i := h.find(&c)
	if i < 0 {
		k := h.ofBoot(&c)
		if k < 0 {
			h.start(&c)
			return
		}
		// A boot has one counter, so it jumped. Early on that is normal.
		if c.mono <= 0 || c.mono >= earlyBoot.Microseconds() {
			h.push(hole{0, 1, 0, h.chains[k].prev.usec, c.usec, now})
		}
		h.chains[k].prev, h.chains[k].low = c, 0
		i = k
	}
	ch := h.chains[i]
	h.chains = append(slices.Delete(h.chains, i, i+1), ch)
	h.next(&h.chains[len(h.chains)-1], &c, now)
}

// next adds c to its chain.
func (h *holes) next(ch *chain, c *cursor, now time.Time) {
	if !slices.Contains(ch.seqIDs, c.seqID) {
		ch.seqIDs = append(ch.seqIDs[max(0, len(ch.seqIDs)-maxSeqIDs+1):], c.seqID)
	}
	switch {
	case c.seq > ch.prev.seq:
		if c.seq > ch.prev.seq+1 {
			h.push(hole{ch.id, ch.prev.seq + 1, c.seq - 1, ch.prev.usec, c.usec, now})
		}
		ch.prev, ch.low = *c, 0
	case !h.fill(ch.id, c.seq):
		ch.low++
		if ch.low >= maxLow {
			ch.prev, ch.low = *c, 0
		}
	}
}

func (h *holes) push(o hole) {
	if len(h.open) >= maxHoles {
		h.settle(1)
	}
	h.open = append(h.open, o)
}

// find returns the chain whose counter numbered c, or -1. journald counts the
// entries of all its files together, but a file of a user can have an s of its
// own, so another s in the same boot counts too, unless it is new and far away:
// add handles such a jump. Another s in another boot says nothing, and a loss
// there cannot be recognized.
func (h *holes) find(c *cursor) int {
	if c.isMark() {
		return -1
	}
	if i := h.ofBoot(c); i >= 0 {
		p := &h.chains[i].prev
		if slices.Contains(h.chains[i].seqIDs, c.seqID) || max(c.seq, p.seq)-min(c.seq, p.seq) <= maxJump {
			return i
		}
		return -1
	}
	for i := len(h.chains) - 1; i >= 0; i-- {
		if slices.Contains(h.chains[i].seqIDs, c.seqID) {
			return i
		}
	}
	return -1
}

// ofBoot returns the chain that is in the boot of c, or -1.
func (h *holes) ofBoot(c *cursor) int {
	return slices.IndexFunc(h.chains, func(ch chain) bool { return c.boot != "" && ch.prev.boot == c.boot })
}

// fill takes back that seq is missing.
func (h *holes) fill(chain int, seq uint64) bool {
	for i := range h.open {
		o := &h.open[i]
		if o.chain != chain || seq < o.lo || seq > o.hi {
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
	l := &h.lost
	for _, o := range h.open[:n] {
		if !l.any {
			l.from, l.to = o.from, o.to
		}
		l.any = true
		l.from, l.to = min(l.from, o.from), max(l.to, o.to)
		l.noTime = l.noTime || o.from > o.to
		if o.hi < o.lo {
			l.unsure = true
		} else {
			l.count += o.hi - o.lo + 1
		}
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
	l, first := h.lost, h.lastReport.IsZero()
	if !l.any || (!all && !first && now.Sub(h.lastReport) < gapInterval) {
		return Gap{}, false
	}
	g := Gap{Source: journaldSource, Lost: l.count}
	g.Reason = "the numbers of the entries show that some are missing: removed from the journal before they were read, or damaged"
	switch {
	case l.count == 0:
		g.Reason = "entries may be missing: the journal goes on with numbers that do not fit"
	case l.unsure:
		g.Reason += ", and more may be missing"
	}
	if !first && now.Sub(h.lastReport) < 5*gapInterval {
		g.Reason += ", or they are in a journal file that Sentry may not read"
	}
	if l.noTime {
		g.Reason += "; the clock was set back, so the time is not known"
	} else {
		g.From, g.To = span(l.from, l.to)
	}
	h.lost, h.lastReport = loss{}, now
	return g, true
}

// span returns the times of a gap, given in µs; 0 means unknown. If the clock
// was set back in between, they say nothing, and both are left empty.
func span(from, to int64) (f, t time.Time) {
	if from > 0 && to > 0 && from > to {
		return f, t
	}
	if from > 0 {
		f = time.UnixMicro(from)
	}
	if to > 0 {
		t = time.UnixMicro(to)
	}
	return f, t
}
