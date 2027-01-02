package rules

// The values of events come from attackers, so the state of correlations is
// limited in groups, and in times over all groups. It keeps no text of an
// event, only hashes with a random seed.
const (
	maxGroups = 50_000
	// maxTimes lets every group have 20 times. Without it, groups with a
	// threshold of 1000 could together take gigabytes. A full engine has about
	// 50 MB.
	maxTimes = 20 * maxGroups
)

// Each trust has lists of its own, so that whoever can forge events cannot push
// out the groups of real ones. What the parsers do not know shares one class.
const (
	trustForgeable = "forgeable"
	trustContainer = "container"
	trustClasses   = 4
)

func trustClass(trust string) int {
	switch trust {
	case "":
		return 0
	case trustForgeable:
		return 1
	case trustContainer:
		return 2
	}
	return 3
}

// groupKey is a hash of the rule, the trust and the values of a group.
type groupKey [2]uint64

// groupList has the groups of one rule and one trust in the order of their last
// event. As all have the same window, they also end in this order.
type groupList struct {
	corr           *correlator
	newest, oldest *group
	groups, times  int
}

func (l *groupList) link(g *group) {
	g.newer, g.older = nil, l.newest
	if l.newest != nil {
		l.newest.newer = g
	} else {
		l.oldest = g
	}
	l.newest = g
}

func (l *groupList) unlink(g *group) {
	if g.newer != nil {
		g.newer.older = g.older
	} else {
		l.newest = g.older
	}
	if g.older != nil {
		g.older.newer = g.newer
	} else {
		l.oldest = g.newer
	}
}

// over reports whether nothing that arrives now can count together with an event
// of the group.
func (g *group) over(arrived int64) bool { return g.last < arrived-2*g.list.corr.span }

// use returns the group with the key as the one used last. It is a new one if
// there is none, or if that is over.
func (e *Engine) use(c *correlator, key groupKey, trust string, m *moment) *group {
	g := e.groups[key]
	if g != nil && g.over(m.arrived) {
		e.remove(g)
		g = nil
	}
	if g == nil {
		g = &group{list: &c.lists[trustClass(trust)], key: key}
		e.groups[key] = g
		g.list.groups++
	} else {
		g.list.unlink(g)
	}
	g.list.link(g)
	// A window without an event: what comes now is another attack.
	if m.at > g.newest+c.span {
		g.found = false
	}
	g.last, g.newest = m.arrived, max(g.newest, m.at)
	return g
}

func (e *Engine) remove(g *group) {
	g.list.unlink(g)
	g.list.groups--
	delete(e.groups, g.key)
	e.account(g, -g.size())
}

// account changes the number of times that are kept.
func (e *Engine) account(g *group, n int) {
	g.list.times += n
	e.times += n
}

// expire removes groups that are over. An event adds at most one group for each
// rule, so two at a time are enough to keep up.
func (e *Engine) expire(arrived int64) {
	for _, l := range e.lists {
		for range 2 {
			if l.oldest != nil && l.oldest.over(arrived) {
				e.remove(l.oldest)
			}
		}
	}
}

// makeRoom removes groups until the limits hold: first those that are over, then
// the one used least recently of the rule and trust that have the most groups,
// or the most times if there are too many of these. So a flood pushes out its
// own groups. The group in use stays.
func (e *Engine) makeRoom(inUse *group) {
	for len(e.groups) > e.maxGroups || e.times > e.maxTimes {
		tooManyGroups := len(e.groups) > e.maxGroups
		var victim *groupList
		over := false
		for _, l := range e.lists {
			if l.oldest == nil || l.oldest == inUse {
				continue
			}
			if over = l.oldest.over(inUse.last); over {
				victim = l
				break
			}
			if victim == nil || tooManyGroups && l.groups > victim.groups || !tooManyGroups && l.times > victim.times {
				victim = l
			}
		}
		if victim == nil {
			return
		}
		e.remove(victim.oldest)
		if !over {
			e.evicted++
		}
	}
}
