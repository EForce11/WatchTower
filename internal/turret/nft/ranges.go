package nft

import (
	"bytes"
	"container/heap"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/google/nftables"
)

// span is a half-open address range [lo, hi). open means hi lies beyond the
// end of the address space (no end element exists); hi is then the zero Addr,
// so equal spans compare equal with ==.
type span struct {
	lo, hi netip.Addr
	open   bool
}

func prefixSpan(p netip.Prefix) span {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ := netip.AddrFromSlice(b)
	hi := last.Next() // the zero Addr after the last address
	return span{lo: p.Addr(), hi: hi, open: !hi.IsValid()}
}

func (s span) covers(a netip.Addr) bool {
	return s.lo.Compare(a) <= 0 && (s.open || s.hi.Compare(a) > 0)
}

// contains reports whether every address of o is in s.
func (s span) contains(o span) bool {
	return s.lo.Compare(o.lo) <= 0 && (s.open || (!o.open && o.hi.Compare(s.hi) <= 0))
}

func (s span) overlaps(o span) bool { return s.covers(o.lo) || o.covers(s.lo) }

// prefixes returns the fewest prefixes that cover exactly s.
func (s span) prefixes() []netip.Prefix {
	var out []netip.Prefix
	for {
		p := netip.PrefixFrom(s.lo, s.lo.BitLen())
		for p.Bits() > 0 {
			wider := netip.PrefixFrom(s.lo, p.Bits()-1)
			if wider.Masked() != wider || !s.contains(prefixSpan(wider)) {
				break
			}
			p = wider
		}
		out = append(out, p)
		next := prefixSpan(p)
		if next.open || next.hi == s.hi {
			return out
		}
		s.lo = next.hi
	}
}

// elems returns the interval start (carrying ttl) and end elements.
func (s span) elems(ttl time.Duration) []nftables.SetElement {
	el := []nftables.SetElement{{Key: s.lo.AsSlice(), Timeout: ttl}}
	if !s.open {
		el = append(el, nftables.SetElement{Key: s.hi.AsSlice(), IntervalEnd: true})
	}
	return el
}

// spanElem is one imported interval with its remaining lifetime.
type spanElem struct {
	span
	expires   time.Duration
	noTimeout bool // the element never expires
}

// parseSpans pairs interval start/end elements into ranges. An end element
// without a start is an error (the set is not something this package wrote)
// unless orphanEnds is set: in a timeout set the kernel expires a start
// element but leaves its end element behind, so such leftovers are skipped.
// The nft tool adds an end element at the all-zero address to any interval set
// it edits; without a start it means nothing and is always skipped.
func parseSpans(elems []nftables.SetElement, orphanEnds bool) ([]spanElem, error) {
	es := slices.Clone(elems)
	sort.SliceStable(es, func(i, j int) bool {
		if c := bytes.Compare(es[i].Key, es[j].Key); c != 0 {
			return c < 0
		}
		return es[i].IntervalEnd && !es[j].IntervalEnd // an end closes the previous range first
	})
	var out []spanElem
	var cur *spanElem
	for i := range es {
		e := &es[i]
		a, ok := netip.AddrFromSlice(e.Key)
		if !ok {
			return nil, errors.New("nft: malformed set element key")
		}
		switch {
		case !e.IntervalEnd:
			if cur != nil { // previous range ran to the end of the address space
				cur.open = true
				out = append(out, *cur)
			}
			cur = &spanElem{span: span{lo: a}, expires: e.Expires, noTimeout: e.Timeout == 0}
		case cur != nil:
			cur.hi = a
			out = append(out, *cur)
			cur = nil
		case orphanEnds, a.IsUnspecified():
			// leftover of a kernel-expired interval, or of the nft tool
		default:
			return nil, errors.New("nft: interval end element without a start")
		}
	}
	if cur != nil {
		cur.open = true
		out = append(out, *cur)
	}
	return out, nil
}

// later returns the later of two deadlines, zero (never) winning.
func later(a, b time.Time) time.Time {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	}
	if b.After(a) {
		return b
	}
	return a
}

func live(deadline, now time.Time) bool {
	return deadline.IsZero() || deadline.After(now)
}

// recordSet is the requested content of one set, by exact span: effective
// coverage is the union of the live records, each address living until the
// latest deadline of any record covering it (bans are never shortened). A zero
// deadline means the record never expires (perm sets only).
type recordSet map[span]time.Time

// add inserts sp, keeping the later deadline if it already exists.
func (rs recordSet) add(sp span, deadline time.Time) {
	if old, ok := rs[sp]; ok {
		deadline = later(old, deadline)
	}
	rs[sp] = deadline
}

// without returns the records that are not in out.
func (rs recordSet) without(out recordSet) recordSet {
	rest := maps.Clone(rs)
	for sp := range out {
		delete(rest, sp)
	}
	return rest
}

func (rs recordSet) prune(now time.Time) {
	maps.DeleteFunc(rs, func(_ span, deadline time.Time) bool { return !live(deadline, now) })
}

func (rs recordSet) has(sp span, now time.Time) bool {
	deadline, ok := rs[sp]
	return ok && live(deadline, now)
}

// coverage returns the latest deadline over live records covering a
// (zero time = never expires) and whether any covers it.
func (rs recordSet) coverage(a netip.Addr, now time.Time) (time.Time, bool) {
	var latest time.Time
	found := false
	for sp, deadline := range rs {
		switch {
		case !live(deadline, now) || !sp.covers(a):
		case !found:
			latest, found = deadline, true
		default:
			latest = later(latest, deadline)
		}
	}
	return latest, found
}

// segment is a span with one deadline.
type segment struct {
	span
	deadline time.Time
}

// byDeadline is a heap of segments with the latest deadline (never = zero
// first) on top.
type byDeadline []segment

func (h byDeadline) Len() int { return len(h) }
func (h byDeadline) Less(i, j int) bool {
	a, b := h[i].deadline, h[j].deadline
	return !b.IsZero() && (a.IsZero() || a.After(b))
}
func (h byDeadline) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *byDeadline) Push(x any)   { *h = append(*h, x.(segment)) }
func (h *byDeadline) Pop() any {
	last := len(*h) - 1
	x := (*h)[last]
	*h = (*h)[:last]
	return x
}

// segments sweeps all record boundaries and returns disjoint, ordered
// ranges whose deadline is the latest of the records covering them.
// Adjacent ranges with equal deadlines are merged. It takes O(n log n).
func (rs recordSet) segments(now time.Time) []segment {
	todo := make([]segment, 0, len(rs)) // live records by first address
	bounds := make([]netip.Addr, 0, 2*len(rs))
	for sp, deadline := range rs {
		if !live(deadline, now) {
			continue
		}
		todo = append(todo, segment{sp, deadline})
		bounds = append(bounds, sp.lo)
		if !sp.open {
			bounds = append(bounds, sp.hi)
		}
	}
	slices.SortFunc(todo, func(a, b segment) int { return a.lo.Compare(b.lo) })
	slices.SortFunc(bounds, netip.Addr.Compare)
	bounds = slices.Compact(bounds)
	out := make([]segment, 0, len(bounds))
	var reached byDeadline // records starting at or before b; the top one covers b
	for i, b := range bounds {
		for len(todo) > 0 && todo[0].lo == b {
			heap.Push(&reached, todo[0])
			todo = todo[1:]
		}
		for len(reached) > 0 && !reached[0].covers(b) {
			heap.Pop(&reached) // ended before b, so it covers no later bound either
		}
		if len(reached) == 0 {
			continue
		}
		seg := segment{span: span{lo: b, open: true}, deadline: reached[0].deadline}
		if i+1 < len(bounds) {
			seg.hi, seg.open = bounds[i+1], false
		}
		if n := len(out); n > 0 && !out[n-1].open && out[n-1].hi == seg.lo && out[n-1].deadline.Equal(seg.deadline) {
			out[n-1].hi, out[n-1].open = seg.hi, seg.open
			continue
		}
		out = append(out, seg)
	}
	return out
}

// deadlineSlack is how much earlier than wanted an enforced deadline may be to
// count as the same: bans.json rounds up to a second, the kernel's timers round
// down a little.
const deadlineSlack = time.Second + 20*time.Millisecond

// maxSegments returns a bound for the number of segments that rs, or any part
// of it that is left after removals and expiries, can have. A record adds one
// segment, or two if it can stand out inside one that ends earlier. Records
// that are hidden now count too: they show once the ban over them is gone.
func (rs recordSet) maxSegments(now time.Time) int {
	todo := make([]segment, 0, len(rs))
	for sp, deadline := range rs {
		if live(deadline, now) {
			todo = append(todo, segment{sp, deadline})
		}
	}
	slices.SortFunc(todo, func(a, b segment) int {
		if c := a.lo.Compare(b.lo); c != 0 || a.span == b.span {
			return c
		}
		if a.contains(b.span) {
			return -1
		}
		return 1
	})
	n := 0
	around := make([]segment, 0, 8) // records around the current one, each with the earliest deadline up to it
	for _, r := range todo {
		for len(around) > 0 && !around[len(around)-1].covers(r.lo) {
			around = around[:len(around)-1]
		}
		n++
		if len(around) > 0 {
			outer := around[len(around)-1]
			if !outer.contains(r.span) || endsBefore(outer.deadline, r.deadline) {
				n++
			}
			if endsBefore(outer.deadline, r.deadline) {
				r.deadline = outer.deadline
			}
		}
		around = append(around, r)
	}
	return n
}

// endsBefore compares deadlines, zero being never.
func endsBefore(a, b time.Time) bool { return !a.IsZero() && (b.IsZero() || a.Before(b)) }

// longest returns the live records, the ones that last longest first.
func (rs recordSet) longest(now time.Time) []segment {
	out := make([]segment, 0, len(rs))
	for sp, deadline := range rs {
		if live(deadline, now) {
			out = append(out, segment{sp, deadline})
		}
	}
	slices.SortFunc(out, func(a, b segment) int {
		switch {
		case endsBefore(b.deadline, a.deadline):
			return -1
		case endsBefore(a.deadline, b.deadline):
			return 1
		case a.contains(b.span) && a.span != b.span:
			return -1
		}
		return a.lo.Compare(b.lo)
	})
	return out
}

// covered reports whether segs, as returned by segments, block all of sp until
// the given deadline (zero = forever).
func covered(segs []segment, sp span, until time.Time) bool {
	i, _ := slices.BinarySearchFunc(segs, sp.lo, func(s segment, a netip.Addr) int {
		if s.covers(a) {
			return 0
		}
		return s.lo.Compare(a)
	})
	for ; i < len(segs) && segs[i].covers(sp.lo); i++ {
		if end := segs[i].deadline; !end.IsZero() && (until.IsZero() || end.Add(deadlineSlack).Before(until)) {
			return false
		}
		if segs[i].contains(sp) {
			return true
		}
		sp.lo = segs[i].hi // the rest must be in the segments right after it
	}
	return false
}

// expiredOver reports whether a record that is over, but not pruned yet,
// overlaps sp.
func (rs recordSet) expiredOver(sp span, now time.Time) bool {
	for s, deadline := range rs {
		if !live(deadline, now) && s.overlaps(sp) {
			return true
		}
	}
	return false
}

// overlap adds the live records that affect sp to o.
func (rs recordSet) overlap(o *Overlap, k Kind, sp span, now time.Time) {
	for s, deadline := range rs {
		switch {
		case !live(deadline, now) || !s.overlaps(sp):
		case s.contains(sp):
			o.Covering = append(o.Covering, Covering{Kind: k, Prefixes: s.prefixes(), Deadline: deadline})
		default:
			o.Inside++
		}
	}
}

// entries returns the live records as prefixes for k.
func (rs recordSet) entries(k Kind, now time.Time) []Entry {
	out := make([]Entry, 0, len(rs))
	for sp, deadline := range rs {
		if !live(deadline, now) {
			continue
		}
		for _, p := range sp.prefixes() {
			if np, err := normalize(p); err == nil {
				p = np // an IPv4-mapped address means the IPv4 one
			}
			out = append(out, Entry{Kind: k, Prefix: p, Deadline: deadline})
		}
	}
	return out
}

// elements renders the live records for the kernel: disjoint intervals, or one
// key per record for a set of single addresses.
func (rs recordSet) elements(interval bool, now time.Time) []nftables.SetElement {
	if interval {
		segs := rs.segments(now)
		el := make([]nftables.SetElement, 0, 2*len(segs))
		for _, seg := range segs {
			el = append(el, seg.elems(timeoutFor(seg.deadline, now))...)
		}
		return el
	}
	el := make([]nftables.SetElement, 0, len(rs))
	for sp, deadline := range rs {
		if live(deadline, now) {
			el = append(el, nftables.SetElement{Key: sp.lo.AsSlice(), Timeout: timeoutFor(deadline, now)})
		}
	}
	return el
}

// timeoutFor converts a deadline to a kernel element timeout (0 = none),
// including expiryMargin: Turret's expiry rewrite removes the element first.
func timeoutFor(deadline, now time.Time) time.Duration {
	if deadline.IsZero() {
		return 0
	}
	return max(deadline.Sub(now), time.Millisecond) + expiryMargin
}
