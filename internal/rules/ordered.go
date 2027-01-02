package rules

import (
	"math"
	"slices"
)

// temporal_ordered goes by the own times of the events, and for equal times by
// their arrival, as the times of many logs are whole seconds. So an event that is
// delivered a little late still finds its place.

// never is the start of a sequence that there is not.
const never = math.MinInt64

// step is an event of a rule, with the best sequence of different events that
// leads to it from the first rule: the one that began last.
type step struct {
	moment
	rule   int
	start  int64 // own time of the first event, or never
	oldest int64 // earliest arrival in the sequence
}

// before reports whether b can follow a.
func (a *step) before(b *step) bool {
	return a.at < b.at || a.at == b.at && a.seq < b.seq
}

// addSteps counts an event for temporal_ordered.
func (g *group) addSteps(m *moment, around window, occurs []bool, ev *evidence) bool {
	c := g.list.corr
	g.steps = slices.DeleteFunc(g.steps, func(s step) bool { return s.arrived < around.alive })
	for i := range g.steps {
		if s := &g.steps[i]; s.oldest < around.alive {
			s.start, s.oldest = never, s.arrived
		}
	}
	for i, ref := range c.refs {
		if occurs[ref] {
			s := step{moment: *m, rule: i, start: never, oldest: m.arrived}
			if i == 0 {
				s.start = m.at
			}
			g.steps = grow(g.steps, len(c.refs)*(2*minKeep+1))
			g.steps[len(g.steps)-1] = s
		}
	}
	g.connect(len(c.refs))
	holds := g.sequence(m, c.span, len(c.refs)-1, ev)
	g.trim(c)
	return holds
}

// connect finds the best sequence to each step. What came late can be a part of
// those that were there before.
func (g *group) connect(rules int) {
	for rule := 1; rule < rules; rule++ {
		for i := range g.steps {
			s := &g.steps[i]
			if s.rule != rule {
				continue
			}
			for j := range g.steps {
				p := &g.steps[j]
				if p.rule == rule-1 && p.start > s.start && p.before(s) {
					s.start, s.oldest = p.start, min(p.oldest, s.arrived)
				}
			}
		}
	}
}

// sequence looks for the sequence to the last rule that began last and that lies,
// together with the event, in one timespan.
func (g *group) sequence(m *moment, span int64, last int, ev *evidence) bool {
	var best *step
	for i := range g.steps {
		s := &g.steps[i]
		if s.rule == last && s.start != never && max(s.at, m.at)-min(s.start, m.at) <= span && (best == nil || s.start > best.start) {
			best = s
		}
	}
	if best != nil && ev != nil {
		ev.collectSteps(g, best, last)
	}
	return best != nil
}

// collectSteps takes one step of each rule, of the sequence to best.
func (ev *evidence) collectSteps(g *group, best *step, last int) {
	*ev = evidence{first: best.start, last: best.at}
	for rule := range last + 1 {
		for i := range g.steps {
			s := &g.steps[i]
			if s.rule == rule && s.start == best.start && (s == best || rule < last && s.before(best)) {
				ev.events = append(ev.events, occurrence{at: s.at, arrived: s.arrived, id: s.id})
				break
			}
		}
	}
}

// trim removes the least useful step of each rule that has more than twice
// minKeep. One is enough while events arrive in order. It is, of the live
// ones the one whose sequence began first, of the others the one that arrived
// first.
func (g *group) trim(c *correlator) {
	live := int64(never)
	for i := range g.steps {
		live = max(live, g.steps[i].at-c.span)
	}
	for rule := range c.refs {
		n, lives := 0, 0
		for i := range g.steps {
			if s := &g.steps[i]; s.rule == rule {
				n++
				if s.at >= live {
					lives++
				}
			}
		}
		if n <= 2*minKeep {
			continue
		}
		victim := -1
		for i := range g.steps {
			s := &g.steps[i]
			if s.rule != rule || (s.at >= live) != (lives > minKeep) {
				continue
			}
			if victim < 0 || lives > minKeep && s.start < g.steps[victim].start || lives <= minKeep && s.arrived < g.steps[victim].arrived {
				victim = i
			}
		}
		g.steps = slices.Delete(g.steps, victim, victim+1)
	}
}
