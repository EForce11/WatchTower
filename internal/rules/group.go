package rules

import (
	"cmp"
	"hash/maphash"
	"slices"
)

// group is the state of a correlation for one group.
type group struct {
	list         *groupList
	key          groupKey
	newer, older *group
	last         int64 // arrival of its last event
	newest       int64 // latest own time of its events

	found        bool  // gave a finding, and had no window without events since
	foundAt      int64 // latest own time of its events when it gave the last one
	foundArrived int64 // arrival of the last one that did

	entries []occurrence // of all types but temporal_ordered
	steps   []step       // of temporal_ordered
}

// size returns how many times the group has room for. A step is as large as two
// entries.
func (g *group) size() int { return cap(g.entries) + 2*cap(g.steps) }

// due reports whether a condition that is true gives a finding. An hour counts by
// own times, for a backlog, or by arrivals, for a clock that was set back. Events
// with older times than the last finding do not give one, or two sources with a
// different delay would give one with each event.
func (g *group) due(m *moment) bool {
	return !g.found || m.at-g.foundAt >= int64(repeatAfter) || m.arrived-g.foundArrived >= int64(repeatAfter)
}

func (g *group) setFound(m *moment) {
	g.found, g.foundAt, g.foundArrived = true, g.newest, m.arrived
}

// occurrence is an event of a group. key is the value of value_count as a hash, or
// the place of the rule in the list of temporal.
type occurrence struct {
	at, arrived int64
	key         uint64
	id          binaryID
}

// evidence is what makes a condition true.
type evidence struct {
	first, last int64 // own times
	events      []occurrence
}

func (ev *evidence) eventIDs() []string {
	slices.SortStableFunc(ev.events, func(a, b occurrence) int {
		return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.arrived, b.arrived))
	})
	var ids []binaryID
	for _, e := range slices.Backward(ev.events) {
		if e.id != (binaryID{}) && len(ids) < maxIDs && !slices.Contains(ids, e.id) {
			ids = append(ids, e.id)
		}
	}
	out := make([]string, 0, len(ids))
	for _, id := range slices.Backward(ids) {
		out = append(out, id.String())
	}
	return out
}

// add counts an event and reports whether the condition is true. ev gets what
// makes it true, unless it is nil.
func (e *Engine) add(g *group, m *moment, value string, occurs []bool, ev *evidence) bool {
	before := g.size()
	c := g.list.corr
	w := c.window(m)
	var holds bool
	if c.kind == temporalOrdered {
		holds = g.addSteps(m, w, occurs, ev)
	} else {
		e.keys = e.keys[:0]
		switch c.kind {
		case eventCount:
			e.keys = append(e.keys, 0)
		case valueCount:
			e.keys = append(e.keys, maphash.String(e.seeds[0], value))
		case temporal:
			for i, ref := range c.refs {
				if occurs[ref] {
					e.keys = append(e.keys, uint64(i)) //nolint:gosec // an index
				}
			}
		}
		if holds = e.enough(g, w); holds && ev != nil {
			ev.collect(g, m, w)
		}
		for _, key := range e.keys {
			g.store(occurrence{at: m.at, arrived: m.arrived, key: key, id: m.id}, w.alive)
		}
	}
	e.account(g, g.size()-before)
	e.makeRoom(g)
	return holds
}

// enough decides whether the event, which has e.keys, and those in its window
// are enough.
func (e *Engine) enough(g *group, w window) bool {
	c := g.list.corr
	n := len(e.keys)
	for i := range g.entries {
		if w.has(&g.entries[i]) {
			n++
		}
	}
	if n < c.need || c.kind == eventCount {
		return n >= c.need
	}
	clear(e.seen)
	for _, key := range e.keys {
		e.seen[key] = struct{}{}
	}
	for i := range g.entries {
		if o := &g.entries[i]; w.has(o) {
			e.seen[o.key] = struct{}{}
		}
	}
	return len(e.seen) >= c.need
}

func (ev *evidence) collect(g *group, m *moment, w window) {
	*ev = evidence{first: m.at, last: m.at, events: []occurrence{{at: m.at, arrived: m.arrived, id: m.id}}}
	for i := range g.entries {
		if o := &g.entries[i]; w.has(o) {
			ev.first, ev.last = min(ev.first, o.at), max(ev.last, o.at)
			ev.events = append(ev.events, *o)
		}
	}
}

func (w window) has(e *occurrence) bool {
	return e.arrived >= w.alive && e.at >= w.from && e.at <= w.to
}

// store keeps an event. A group has room for twice as many as keep, for two kinds
// of events: those at most a window older than the newest, of which the newest
// count, and all others, of which those that arrived last count. So events with
// old times, which a client can cause with slow requests, cannot push out the
// live ones, and a backlog is counted beside them.
func (g *group) store(n occurrence, alive int64) {
	c := g.list.corr
	live := n.at
	for i := range g.entries {
		if e := &g.entries[i]; e.arrived >= alive {
			live = max(live, e.at)
		}
	}
	live -= c.span

	free, lives := -1, 0
	for i := range g.entries {
		e := &g.entries[i]
		if e.arrived < alive {
			free = i
			continue
		}
		isLive := e.at >= live
		if c.kind != eventCount && e.key == n.key && isLive == (n.at >= live) {
			// Each value needs its best time only.
			if !isLive || n.at >= e.at {
				*e = n
			}
			return
		}
		if isLive {
			lives++
		}
	}
	switch {
	case free >= 0:
		g.entries[free] = n
	case len(g.entries) < 2*c.keep:
		limit := 2 * c.keep
		if len(g.entries) < c.need {
			limit = c.need // most groups never need the rest
		}
		g.entries = grow(g.entries, limit)
		g.entries[len(g.entries)-1] = n
	default:
		if n.at >= live {
			lives++
		}
		g.replace(n, live, lives > c.keep)
	}
}

// replace stores an event in place of the least useful one of its kind, which
// can be the event itself.
func (g *group) replace(n occurrence, live int64, ofLive bool) {
	victim := &n
	if (n.at >= live) != ofLive {
		victim = nil
	}
	for i := range g.entries {
		e := &g.entries[i]
		switch {
		case (e.at >= live) != ofLive:
		case victim == nil,
			ofLive && (e.at < victim.at || e.at == victim.at && e.arrived < victim.arrived),
			!ofLive && e.arrived < victim.arrived:
			victim = e
		}
	}
	*victim = n
}

// grow makes s longer by one, with room for at most limit.
func grow[T any](s []T, limit int) []T {
	if len(s) == cap(s) {
		s = append(make([]T, 0, min(max(1, 2*len(s)), limit)), s...)
	}
	return s[:len(s)+1]
}
