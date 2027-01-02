package rules

import (
	"encoding/binary"
	"encoding/hex"
	"hash/maphash"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The values of events come from attackers, so the state of correlations has
// three limits: groups, times over all groups, and event IDs in a group. It
// keeps no text of an event, only hashes with a random seed.
const (
	maxGroups = 50_000
	// maxTimes lets every group have 20 times. Without it, groups with a
	// threshold of 1000 could together take 400 MB.
	maxTimes      = 20 * maxGroups
	maxIDs        = 20
	maxGroupValue = 256 // bytes of a value in Finding.Group

	// never is before every window.
	never = math.MinInt64
)

// correlator is a correlation with its groups.
type correlator struct {
	kind    string
	refs    []int    // indexes of the referenced rules
	groupBy []string // paths
	value   string   // path of the field of value_count
	span    int64    // of the window, in nanoseconds
	need    int

	// The groups in the order of their last event. As all have the same window,
	// they also end in this order.
	newest, oldest *group
}

// groupKey is a hash of the rule, the trust and the values of a group.
type groupKey [2]uint64

// group is the state of a correlation for one group: only what is needed to
// decide whether its condition is true.
type group struct {
	corr         *correlator
	key          groupKey
	newer, older *group
	used         uint64 // number of its last use, over all rules
	last         int64  // arrival of its last event
	fired        bool   // gave its finding, and had no window without events since

	// event_count: the latest times, at most need, as a ring that begins at next.
	// value_count: the latest time of each of the latest values, at most need.
	// temporal: the latest time of each rule.
	// temporal_ordered: for each rule, when the latest sequence began that
	// reaches from the first rule to this one.
	times  []int64
	hashes []uint64   // value_count: the values
	ids    []binaryID // of the events of times[0] to times[19], until it fires
	next   int
}

type binaryID [16]byte

func newCorrelator(c *correlation, mapping map[string]string, index map[string]int) *correlator {
	out := &correlator{kind: c.kind, value: mapping[c.field], span: int64(c.timespan), need: c.need}
	for _, id := range c.rules {
		out.refs = append(out.refs, index[id])
	}
	for _, name := range c.groupBy {
		out.groupBy = append(out.groupBy, mapping[name])
	}
	return out
}

// correlate counts an event for the correlations that reference a rule it is an
// occurrence of, and adds to occurs which of these it is one of itself.
func (e *Engine) correlate(now, at time.Time, id string, f Fields, occurs []bool) []Finding {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.start.IsZero() {
		e.start = now
	}
	// Another goroutine can have been faster with a later event.
	e.latest = max(e.latest, int64(now.Sub(e.start)))
	t := e.latest
	e.expire(t)
	var age int64
	if !at.IsZero() {
		age = int64(now.Sub(at))
	}
	uuid := parseID(id)
	var findings []Finding
	for i, r := range e.rules {
		c := r.corr
		if c == nil || age > c.span || !c.concerns(occurs) {
			continue
		}
		key, ok := e.keyOf(i, c, f)
		if !ok {
			continue
		}
		g := e.use(c, key, t)
		e.add(g, t, uuid, f[c.value], occurs)
		first := g.first()
		if first < t-c.span {
			continue
		}
		// While the condition is true, every event is an occurrence for the
		// rules that reference this one, although there is only one finding. So
		// they see the end of an attack, not only its start.
		occurs[i] = true
		if g.fired {
			continue
		}
		g.fired = true
		if !r.silent {
			fd := r.finding(f)
			fd.Group, fd.Count, fd.EventIDs = c.groupOf(f), c.need, g.eventIDs()
			fd.First, fd.Last = now.Add(-time.Duration(t-first)), now
			findings = append(findings, fd)
		}
		g.ids = nil
	}
	return findings
}

// concerns reports whether one of the referenced rules occurred.
func (c *correlator) concerns(occurs []bool) bool {
	return slices.ContainsFunc(c.refs, func(ref int) bool { return occurs[ref] })
}

// keyOf returns the group of an event, or false if it lacks a field that the
// correlation needs.
func (e *Engine) keyOf(rule int, c *correlator, f Fields) (key groupKey, ok bool) {
	if c.value != "" && f[c.value] == "" {
		return key, false
	}
	for i, seed := range e.seeds {
		var h maphash.Hash
		h.SetSeed(seed)
		writeUint(&h, rule)
		writeText(&h, f[trustPath])
		for _, path := range c.groupBy {
			v := f[path]
			if v == "" {
				return key, false
			}
			writeText(&h, v)
		}
		key[i] = h.Sum64()
	}
	return key, true
}

func writeUint(h *maphash.Hash, n int) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(n)) //nolint:gosec // an index or a length
	_, _ = h.Write(b[:])
}

// writeText writes the length too, so that no two lists of texts are the same.
func writeText(h *maphash.Hash, s string) {
	writeUint(h, len(s))
	_, _ = h.WriteString(s)
}

func (c *correlator) groupOf(f Fields) map[string]string {
	out := make(map[string]string, len(c.groupBy))
	for _, path := range c.groupBy {
		v := f[path]
		if len(v) > maxGroupValue {
			n := maxGroupValue
			for n > 0 && !utf8.RuneStart(v[n]) {
				n--
			}
			v = strings.Clone(v[:n])
		}
		out[path] = v
	}
	return out
}

// use returns the group with the key as the one used last. It is a new one if
// there is none, or if its window is over.
func (e *Engine) use(c *correlator, key groupKey, t int64) *group {
	g := e.groups[key]
	if g != nil && g.last < t-c.span {
		e.remove(g)
		g = nil
	}
	if g == nil {
		g = &group{corr: c, key: key}
		e.groups[key] = g
	} else {
		c.unlink(g)
	}
	c.link(g)
	e.uses++
	g.used, g.last = e.uses, t
	return g
}

func (c *correlator) link(g *group) {
	g.newer, g.older = nil, c.newest
	if c.newest != nil {
		c.newest.newer = g
	} else {
		c.oldest = g
	}
	c.newest = g
}

func (c *correlator) unlink(g *group) {
	if g.newer != nil {
		g.newer.older = g.older
	} else {
		c.newest = g.older
	}
	if g.older != nil {
		g.older.newer = g.newer
	} else {
		c.oldest = g.newer
	}
}

func (e *Engine) remove(g *group) {
	g.corr.unlink(g)
	delete(e.groups, g.key)
	e.times -= cap(g.times)
}

// expire removes groups whose window is over. An event adds at most one group
// for each rule, so two at a time are enough to keep up.
func (e *Engine) expire(t int64) {
	for _, r := range e.rules {
		if r.corr == nil {
			continue
		}
		for range 2 {
			if g := r.corr.oldest; g != nil && g.last < t-r.corr.span {
				e.remove(g)
			}
		}
	}
}

// makeRoom removes groups until the limits hold: first those whose window is
// over, then the one that was used least recently. The group of the current
// event was used last, and fits alone.
func (e *Engine) makeRoom(t int64) {
	for len(e.groups) > e.maxGroups || e.times > e.maxTimes {
		var victim *group
		over := false
		for _, r := range e.rules {
			if r.corr == nil || r.corr.oldest == nil {
				continue
			}
			g := r.corr.oldest
			if over = g.last < t-r.corr.span; over {
				victim = g
				break
			}
			if victim == nil || g.used < victim.used {
				victim = g
			}
		}
		e.remove(victim)
		if !over {
			e.evicted++
		}
	}
}

// add counts an event.
func (e *Engine) add(g *group, t int64, id binaryID, value string, occurs []bool) {
	before := cap(g.times)
	switch c := g.corr; c.kind {
	case eventCount:
		if len(g.times) < c.need {
			g.times = grow(g.times, c.need)
			g.set(len(g.times)-1, t, id)
		} else {
			g.set(g.next, t, id)
			g.next = (g.next + 1) % c.need
		}
	case valueCount:
		h := maphash.String(e.seeds[0], value)
		i := slices.Index(g.hashes, h)
		switch {
		case i >= 0:
		case len(g.times) < c.need:
			i = len(g.times)
			g.times, g.hashes = grow(g.times, c.need), grow(g.hashes, c.need)
		default:
			i = slices.Index(g.times, slices.Min(g.times))
		}
		g.hashes[i] = h
		g.set(i, t, id)
	default:
		if g.times == nil {
			g.times = slices.Repeat([]int64{never}, c.need)
		}
		g.addRules(t, id, occurs)
	}
	e.times += cap(g.times) - before
	e.makeRoom(t)
}

// addRules counts an event for temporal and temporal_ordered.
func (g *group) addRules(t int64, id binaryID, occurs []bool) {
	// From the last rule to the first, so that one event is not two of a
	// sequence.
	for i, ref := range slices.Backward(g.corr.refs) {
		switch {
		case !occurs[ref]:
		case i == 0 || g.corr.kind == temporal:
			g.set(i, t, id)
		case g.times[i-1] > g.times[i]:
			g.set(i, g.times[i-1], id)
		}
	}
}

// grow makes s longer by one, with room for at most limit.
func grow[T any](s []T, limit int) []T {
	if len(s) == cap(s) {
		s = append(make([]T, 0, min(max(1, 2*len(s)), limit)), s...)
	}
	return s[:len(s)+1]
}

// set stores a time, and the ID of its event if that can still be needed.
func (g *group) set(i int, t int64, id binaryID) {
	g.times[i] = t
	if g.fired || i >= maxIDs {
		return
	}
	for len(g.ids) <= i {
		g.ids = grow(g.ids, min(g.corr.need, maxIDs))
	}
	g.ids[i] = id
}

// first returns the time of the oldest event that the condition needs, or never
// if there are too few.
func (g *group) first() int64 {
	switch {
	case len(g.times) < g.corr.need:
		return never
	case g.corr.kind == eventCount:
		return g.times[g.next]
	case g.corr.kind == temporalOrdered:
		return g.times[len(g.times)-1]
	}
	return slices.Min(g.times)
}

// eventIDs returns the IDs of events that the condition needed.
func (g *group) eventIDs() []string {
	order := make([]int, len(g.ids))
	for i := range order {
		order[i] = (g.next + i) % len(g.times)
	}
	order = slices.DeleteFunc(order, func(i int) bool { return i >= len(g.ids) || g.ids[i] == binaryID{} })
	slices.SortStableFunc(order, func(a, b int) int { return int(min(1, max(-1, g.times[a]-g.times[b]))) })
	out := make([]string, 0, len(order))
	for _, i := range order {
		out = append(out, g.ids[i].String())
	}
	return out
}

// parseID returns zeros if s is not a UUID in its usual form.
func parseID(s string) (id binaryID) {
	if len(s) != 36 {
		return id
	}
	b, err := hex.DecodeString(s[:8] + s[9:13] + s[14:18] + s[19:23] + s[24:])
	if err != nil || len(b) != len(id) || binaryID(b).String() != s {
		return id
	}
	return binaryID(b)
}

func (id binaryID) String() string {
	h := hex.EncodeToString(id[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
