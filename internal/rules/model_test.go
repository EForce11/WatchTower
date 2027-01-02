package rules

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// model does what the engine does in the plainest way: it keeps every event and
// looks at all of them each time.
type model struct {
	rules []modelRule // what is referenced comes first
	past  [][]hit     // for each rule
	found []map[string]hit
}

type modelRule struct {
	outcome string // of a detection
	kind    string
	refs    []int
	groupBy []string
	field   string
	span    time.Duration
	need    int
}

// hit is an event that counted for a correlation.
type hit struct {
	now, at time.Duration
	group   string
	value   string
	refs    []bool // the referenced rules that occurred
}

// eval returns which rules the event is an occurrence of, and which give a
// finding.
func (m *model) eval(now, at time.Duration, f Fields) (occurs, found []bool) {
	occurs, found = make([]bool, len(m.rules)), make([]bool, len(m.rules))
	for i := range m.rules {
		r := &m.rules[i]
		if r.outcome != "" {
			occurs[i] = f["auth.outcome"] == r.outcome
			continue
		}
		h, counts := r.hit(now, at, f, occurs)
		if !counts {
			continue
		}
		window := []hit{h}
		pause := true // a window without an event, by own times or by arrivals
		for _, p := range m.past[i] {
			if p.group != h.group || now-p.now > 2*r.span {
				continue
			}
			if at-p.at <= r.span {
				pause = false
			}
			if max(at-p.at, p.at-at) <= r.span {
				window = append(window, p)
			}
		}
		m.past[i] = append(m.past[i], h)
		if pause {
			delete(m.found[i], h.group)
		}
		if occurs[i] = r.holdsInSpan(window); !occurs[i] {
			continue
		}
		last, ok := m.found[i][h.group]
		if found[i] = !ok || at-last.at >= time.Hour || now-last.now >= time.Hour; found[i] {
			m.found[i][h.group] = h
		}
	}
	return occurs, found
}

// hit returns an event as it counts for a correlation, if it does.
func (r *modelRule) hit(now, at time.Duration, f Fields, occurs []bool) (h hit, counts bool) {
	trust := f["attrs.source_trust"]
	h = hit{now: now, at: at, group: fmt.Sprintf("%q", trust), value: f[r.field]}
	if trust == "container" {
		h.group += fmt.Sprintf(" in %q", f["container.id"])
	}
	counts = r.field == "" || h.value != ""
	for _, name := range r.groupBy {
		counts = counts && f[name] != ""
		h.group += fmt.Sprintf(" %q", f[name])
	}
	for _, ref := range r.refs {
		h.refs = append(h.refs, occurs[ref])
	}
	return h, counts && slices.Contains(h.refs, true)
}

// holdsInSpan gets what is at most a span away from the newest event, which is
// the first. What counts together must lie in one span that has the newest event
// too. If there is such a span, there is one that begins with an event.
func (r *modelRule) holdsInSpan(near []hit) bool {
	return slices.ContainsFunc(near, func(first hit) bool {
		if first.at > near[0].at {
			return false
		}
		var span []hit
		for _, h := range near {
			if h.at >= first.at && h.at <= first.at+r.span {
				span = append(span, h)
			}
		}
		return r.holds(span)
	})
}

// holds gets the newest event first, and then the others as they arrived.
func (r *modelRule) holds(window []hit) bool {
	switch r.kind {
	case "event_count":
		return len(window) >= r.need
	case "value_count":
		values := map[string]bool{}
		for _, h := range window {
			values[h.value] = true
		}
		return len(values) >= r.need
	case "temporal":
		for i := range r.refs {
			if !slices.ContainsFunc(window, func(h hit) bool { return h.refs[i] }) {
				return false
			}
		}
		return true
	default: // temporal_ordered
		window = append(window[1:], window[0])
		slices.SortStableFunc(window, func(a, b hit) int { return cmp.Compare(a.at, b.at) })
		next := 0
		for _, h := range window {
			if next < len(r.refs) && h.refs[next] {
				next++
			}
		}
		return next == len(r.refs)
	}
}

func (r *modelRule) text(n int) string {
	if r.outcome != "" {
		return outcome(n, r.outcome) + "custom: { generate: true }\n"
	}
	body := fmt.Sprintf("type: %s, group-by: [%s], timespan: %ds", r.kind, strings.Join(r.groupBy, ", "), int(r.span.Seconds()))
	switch r.kind {
	case "event_count":
		body += fmt.Sprintf(", condition: { gte: %d }", r.need)
	case "value_count":
		body += fmt.Sprintf(", condition: { field: %s, gt: %d }", r.field, r.need-1)
	}
	return corr(n, body, r.refs...) + "custom: { generate: true }\n"
}

func randomRules(r *rand.Rand, unit time.Duration) []modelRule {
	rules := []modelRule{{outcome: "a"}, {outcome: "b"}, {outcome: "c"}}
	for range 1 + r.IntN(5) {
		m := modelRule{
			kind: []string{"event_count", "value_count", "temporal", "temporal_ordered"}[r.IntN(4)],
			span: time.Duration(1+r.IntN(20)) * unit, need: 2 + r.IntN(5),
			groupBy: [][]string{{"src.ip"}, {"user.name"}, {"user.name", "src.ip"}}[r.IntN(3)],
		}
		m.refs = r.Perm(len(rules))[:2+r.IntN(2)]
		if m.kind == "value_count" {
			m.field = "http.path"
		}
		rules = append(rules, m)
	}
	return rules
}

// modelRun feeds 400 random events to a random set of rules and to the model.
// next gives the arrival and the own time of each event.
func modelRun(t *testing.T, r *rand.Rand, unit time.Duration, next func() (now, at time.Duration), compare func(rule *modelRule, engine, model, found, wantFound bool) bool) {
	t.Helper()
	m := &model{rules: randomRules(r, unit)}
	texts := make([]string, 0, len(m.rules))
	for i := range m.rules {
		texts = append(texts, m.rules[i].text(i))
		m.found = append(m.found, map[string]hit{})
	}
	m.past = make([][]hit, len(m.rules))
	// A file is read in the order of its name, which need not be that of the
	// references.
	r.Shuffle(len(texts), func(i, j int) { texts[i], texts[j] = texts[j], texts[i] })
	e := mustCompile(t, texts...)

	pick := func(values ...string) string { return values[r.IntN(len(values))] }
	for step := range 400 {
		now, at := next()
		f := Fields{
			"auth.outcome": pick("a", "b", "c"), "src.ip": pick("i", "i", "j", ""), "user.name": pick("u", "u", "v", ""),
			"http.path": pick("1", "2", "3", "4", "5", "6", ""), "attrs.source_trust": pick("", "", "", "forgeable", "container"),
			"container.id": pick("", "4f"),
		}
		wantOccurs, wantFound := m.eval(now, at, f)
		findings, occurs := e.eval(t0.Add(now), t0.Add(at), uid(step), f)
		for i, a := range e.rules {
			var id int
			if _, err := fmt.Sscanf(a.Title[1:], "%d", &id); err != nil {
				t.Fatal(err)
			}
			if a.corr == nil {
				continue
			}
			found := slices.ContainsFunc(findings, func(fd Finding) bool { return fd.RuleID == a.ID })
			if !compare(&m.rules[id], occurs[i], wantOccurs[id], found, wantFound[id]) {
				t.Fatalf("step %d, %s at %s %v, %s: occurs %v, finding %v, but the model says %v, %v\n%s",
					step, now, at, f, a.Title, occurs[i], found, wantOccurs[id], wantFound[id], strings.Join(texts, "\n"))
			}
		}
		checkState(t, e)
	}
}

// While a source delivers in order, however late, the engine is exact.
func TestCorrelationAgainstModel(t *testing.T) {
	findings := map[string]int{}
	for seed := range uint64(150) {
		r := rand.New(rand.NewPCG(seed, 1))
		// Some are so slow that findings are repeated after an hour.
		unit := []time.Duration{time.Second, 2 * time.Minute}[seed%2]
		pace, late := 1+r.IntN(8), r.IntN(3)
		now, at := time.Duration(0), time.Duration(0)
		modelRun(t, r, unit, func() (time.Duration, time.Duration) {
			d := time.Duration(r.IntN(pace)) * unit
			if r.IntN(50) == 0 {
				d += 20 * unit
			}
			at += d
			switch {
			case late == 0, r.IntN(2) == 0: // live, or as far apart as it was
				now += d
			case late == 1 || r.IntN(2) == 0: // a backlog is read faster
			default: // and a flood slower
				now += 3 * d
			}
			return now, at
		}, func(rule *modelRule, engine, model, found, wantFound bool) bool {
			if found {
				findings[rule.kind]++
			}
			return engine == model && found == wantFound
		})
	}
	t.Log(findings)
	for _, kind := range []string{"event_count", "value_count", "temporal", "temporal_ordered"} {
		if findings[kind] < 100 {
			t.Errorf("only %d findings of %s: the test proves little", findings[kind], kind)
		}
	}
}

// With events in any order the engine keeps too little to see everything. What
// it says must still be true, it must miss almost nothing at the newest events,
// where an attack is going on, and little if the disorder is small.
func TestDisorderAgainstModel(t *testing.T) {
	type count struct{ held, missed int }
	for _, jitter := range []int{3, 15, 60} {
		var all, live count
		for seed := range uint64(60) {
			r := rand.New(rand.NewPCG(seed, 2))
			pace := 1 + r.IntN(4)
			now, at, newest := time.Duration(0), time.Duration(0), -time.Hour
			modelRun(t, r, sec, func() (time.Duration, time.Duration) {
				newest = max(newest, at)
				now += time.Duration(r.IntN(pace)) * sec
				at = now - time.Duration(r.IntN(jitter))*sec
				return now, at
			}, func(_ *modelRule, engine, model, _, _ bool) bool {
				for _, c := range []*count{&all, &live} {
					if model && (c == &all || at >= newest) {
						c.held++
						if !engine {
							c.missed++
						}
					}
				}
				return model || !engine
			})
		}
		t.Logf("jitter of %d s: %d of %d missed, of the newest %d of %d", jitter, all.missed, all.held, live.missed, live.held)
		if live.held < 100 || live.missed*100 > live.held || jitter == 3 && all.missed*100 > all.held {
			t.Error("that is too much")
		}
	}
}
