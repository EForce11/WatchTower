package rules

import (
	"encoding/binary"
	"hash/maphash"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxIDs        = 20  // in a Finding
	minKeep       = 8   // room for events out of order if the threshold is low
	maxGroupValue = 256 // bytes of a value in Finding.Group

	// repeatAfter is when a finding is given again while its condition holds.
	repeatAfter = time.Hour
)

// correlator is a correlation with its groups.
type correlator struct {
	kind    string
	refs    []int    // indexes of the referenced rules
	groupBy []string // paths
	value   string   // path of the field of value_count
	span    int64    // of the window, in nanoseconds
	need    int
	// keep is how many events of each kind a group keeps (see store).
	keep  int
	lists [trustClasses]groupList
}

func newCorrelator(c *correlation, mapping map[string]string, index map[string]int) *correlator {
	out := &correlator{kind: c.kind, value: mapping[c.field], span: int64(c.timespan), need: c.need, keep: max(c.need, minKeep)}
	for _, id := range c.rules {
		out.refs = append(out.refs, index[id])
	}
	for _, name := range c.groupBy {
		out.groupBy = append(out.groupBy, mapping[name])
	}
	for i := range out.lists {
		out.lists[i].corr = out
	}
	return out
}

// moment is an event, as correlations see it.
type moment struct {
	at      int64  // its own time, since 1970
	arrived int64  // since the first event, on a monotonic clock
	seq     uint64 // tells events apart that arrived at once
	id      binaryID
}

// window says what counts together. The own times decide, so that a backlog is
// judged like live events. The arrivals only limit for how long something is
// kept, and that a clock that was set back does not join what is hours apart.
type window struct {
	from, to int64 // own times
	alive    int64 // the earliest arrival
}

// around has all that can count together with an event. It is two timespans long,
// so not all in it counts together: that must lie in one timespan.
func (c *correlator) around(m *moment) window {
	return window{from: m.at - c.span, to: m.at + c.span, alive: m.arrived - 2*c.span}
}

// unixNano returns t in nanoseconds since 1970, so bounded that differences
// cannot overflow.
func unixNano(t time.Time) int64 {
	return min(max(0, int64(t.Sub(time.Unix(0, 0)))), 1<<62)
}

// correlate counts an event for the correlations that reference a rule it is an
// occurrence of, and adds to occurs which of these it is one of itself.
func (e *Engine) correlate(now, at time.Time, id string, f Fields, occurs []bool) (findings []Finding) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.start.IsZero() {
		e.start = now
	}
	// Another goroutine can have been faster with a later event.
	e.latest = max(e.latest, int64(now.Sub(e.start)))
	e.seq++
	m := moment{at: unixNano(at), arrived: e.latest, seq: e.seq, id: parseID(id)}
	e.expire(m.arrived)

	for i, r := range e.rules {
		c := r.corr
		if c == nil || !c.concerns(occurs) {
			continue
		}
		key, ok := e.keyOf(i, c, f)
		if !ok {
			continue
		}
		g := e.use(c, key, f[trustPath], &m)
		var ev *evidence
		if !r.silent && g.due(&m) {
			ev = &evidence{}
		}
		if !e.add(g, &m, f[c.value], occurs, ev) {
			continue
		}
		// While the condition is true, every event is an occurrence for the
		// rules that reference this one, although findings are rare. So they see
		// the end of an attack, not only its start.
		occurs[i] = true
		if ev == nil {
			continue
		}
		g.setFound(&m)
		fd := r.finding(f)
		fd.Group, fd.Count, fd.EventIDs = c.groupOf(f), c.need, ev.eventIDs()
		fd.First, fd.Last = time.Unix(0, ev.first).UTC(), time.Unix(0, ev.last).UTC()
		findings = append(findings, fd)
	}
	return findings
}

// concerns reports whether one of the referenced rules occurred.
func (c *correlator) concerns(occurs []bool) bool {
	return slices.ContainsFunc(c.refs, func(ref int) bool { return occurs[ref] })
}

// containerOf returns the container that wrote an event of the trust container:
// by its ID, or else its name. Other events have no path. One container must
// not add to the counts of another.
func containerOf(f Fields) (path, value string) {
	if f[trustPath] != trustContainer {
		return "", ""
	}
	if f[containerID] == "" && f[containerName] != "" {
		return containerName, f[containerName]
	}
	return containerID, f[containerID]
}

// keyOf returns the group of an event, or false if it lacks a field that the
// correlation needs.
func (e *Engine) keyOf(rule int, c *correlator, f Fields) (key groupKey, ok bool) {
	if c.value != "" && f[c.value] == "" {
		return key, false
	}
	containerPath, container := containerOf(f)
	for i, seed := range e.seeds {
		var h maphash.Hash
		h.SetSeed(seed)
		writeUint(&h, rule)
		writeText(&h, f[trustPath])
		writeText(&h, containerPath)
		writeText(&h, container)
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
	out := make(map[string]string, len(c.groupBy)+1)
	if path, v := containerOf(f); path != "" {
		out[path] = bounded(v)
	}
	for _, path := range c.groupBy {
		out[path] = bounded(f[path])
	}
	return out
}

func bounded(v string) string {
	if len(v) <= maxGroupValue {
		return v
	}
	n := maxGroupValue
	for n > 0 && !utf8.RuneStart(v[n]) {
		n--
	}
	return strings.Clone(v[:n])
}
