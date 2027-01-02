package rules

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// model does what the engine does in the plainest way: it keeps every event
// and looks at all of them each time.
type model struct {
	rules []modelRule // what is referenced comes first
	past  [][]hit     // for each rule
	fired []map[string]bool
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
	t     time.Duration
	group string
	value string
	refs  []bool // the referenced rules that occurred
}

func (m *model) eval(now, at time.Duration, f Fields) []int {
	var found []int
	occurs := make([]bool, len(m.rules))
	for i := range m.rules {
		r := &m.rules[i]
		if r.outcome != "" {
			occurs[i] = f["auth.outcome"] == r.outcome
			continue
		}
		h, counts := r.hit(now, f, occurs)
		if !counts || now-at > r.span {
			continue
		}
		var window []hit
		for _, p := range m.past[i] {
			if p.group == h.group && now-p.t <= r.span {
				window = append(window, p)
			}
		}
		if len(window) == 0 {
			m.fired[i][h.group] = false
		}
		m.past[i] = append(m.past[i], h)
		if occurs[i] = r.holds(append(window, h)); occurs[i] && !m.fired[i][h.group] {
			m.fired[i][h.group] = true
			found = append(found, i)
		}
	}
	return found
}

// hit returns an event as it counts for a correlation, if it does.
func (r *modelRule) hit(now time.Duration, f Fields, occurs []bool) (h hit, counts bool) {
	h = hit{t: now, group: fmt.Sprintf("%q", f["attrs.source_trust"]), value: f[r.field]}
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
		return outcome(n, r.outcome)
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

func randomRules(r *rand.Rand) []modelRule {
	rules := []modelRule{{outcome: "a"}, {outcome: "b"}, {outcome: "c"}}
	for range 1 + r.IntN(5) {
		m := modelRule{
			kind: []string{"event_count", "value_count", "temporal", "temporal_ordered"}[r.IntN(4)],
			span: time.Duration(1+r.IntN(20)) * sec, need: 2 + r.IntN(5),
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

func TestCorrelationAgainstModel(t *testing.T) {
	findings := map[string]int{}
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 1))
		m := &model{rules: randomRules(r)}
		var texts []string
		for i := range m.rules {
			texts = append(texts, m.rules[i].text(i))
			m.fired = append(m.fired, map[string]bool{})
		}
		m.past = make([][]hit, len(m.rules))
		// A file is read in the order of its name, which need not be that of
		// the references.
		r.Shuffle(len(texts), func(i, j int) { texts[i], texts[j] = texts[j], texts[i] })
		s := feed{e: mustCompile(t, texts...)}

		pick := func(values ...string) string { return values[r.IntN(len(values))] }
		pace := 1 + r.IntN(8) // seconds
		now := time.Duration(0)
		for step := range 400 {
			now += time.Duration(r.IntN(pace)) * sec
			if r.IntN(50) == 0 {
				now += 20 * sec
			}
			at := now
			if r.IntN(5) == 0 {
				at += time.Duration(r.IntN(50)-40) * sec
			}
			f := Fields{
				"auth.outcome": pick("a", "b", "c"), "src.ip": pick("i", "i", "j", ""), "user.name": pick("u", "u", "v", ""),
				"http.path": pick("1", "2", "3", "4", "5", "6", ""), "attrs.source_trust": pick("", "", "", "forgeable"),
			}
			want := map[string]bool{}
			for _, i := range m.eval(now, at, f) {
				want[fmt.Sprintf("C%d", i)] = true
				findings[m.rules[i].kind]++
			}
			got := map[string]bool{}
			for _, fd := range s.full(now, at, f) {
				if strings.HasPrefix(fd.Title, "C") {
					got[fd.Title] = true
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("seed %d, step %d, %v: got %v, want %v\n%s", seed, step, f, got, want, strings.Join(texts, "\n"))
			}
			checkState(t, s.e)
		}
	}
	t.Log(findings)
	for _, kind := range []string{"event_count", "value_count", "temporal", "temporal_ordered"} {
		if findings[kind] < 100 {
			t.Errorf("only %d findings of %s: the test proves little", findings[kind], kind)
		}
	}
}
