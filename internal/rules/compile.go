package rules

import (
	"fmt"
	"hash/maphash"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Engine evaluates rules over events. Several goroutines can use it.
type Engine struct {
	rules []*activeRule // what a correlation references comes before it
	slots []string      // path of each value of an event that detections look at

	seeds     [2]maphash.Seed
	maxGroups int
	maxTimes  int

	mu      sync.Mutex
	start   time.Time // arrival of the first event
	latest  int64     // latest arrival, since start
	seq     uint64
	groups  map[groupKey]*group
	lists   []*groupList // of all correlations
	times   int          // that the groups have room for, together
	keys    []uint64     // for add
	near    []sighting   // for enough
	seen    map[uint64]int
	evicted uint64
}

// activeRule is a rule that the engine evaluates.
type activeRule struct {
	*Rule
	silent bool        // gives no finding of its own
	corr   *correlator // of a correlation
}

// Inactive is a rule that cannot work on this machine, or that only feeds
// correlations of which none works here.
type Inactive struct{ Title, Reason string }

// Finding is what a rule found.
type Finding struct {
	RuleID, Title string
	Level         synapsev1.Severity
	// Trust is attrs.source_trust of the events, which is the same for all of
	// them. Empty: nobody but the service itself can have written them.
	Trust string
	// Group has the values that the events of a correlation share, by WES path,
	// each at most 256 bytes long. An attacker can choose them. If Trust is
	// "container", container.id is there too, or container.name without an ID.
	Group map[string]string
	// Count is the number of events, of different values for value_count, and of
	// rules for temporal and temporal_ordered, that made the condition true. It
	// is not the size of an attack.
	Count int
	// First and Last are the own times of the events.
	First, Last time.Time
	Response    *Response // nil: none is recommended
	EventIDs    []string  // at most 20, the oldest first
}

// Compile loads and checks all rules below fsys. The engine has the rules of the
// scope agent that can work on the tier and have an effect there; the others of
// that scope are returned with the reason.
func Compile(fsys fs.FS, tier synapsev1.CollectorTier) (*Engine, []Inactive, error) {
	rules, mapping, err := load(fsys)
	if err != nil {
		return nil, nil, err
	}
	e, inactive, err := newEngine(rules, mapping, tier, false)
	return e, inactive, err
}

// load reads the rules and the mapping, and checks all but the samples.
func load(fsys fs.FS) ([]Rule, map[string]string, error) {
	mapping, err := LoadMapping(fsys)
	if err != nil {
		return nil, nil, err
	}
	rules, err := LoadDir(fsys)
	if err != nil {
		return nil, nil, err
	}
	return rules, mapping, checkRules(rules, mapping)
}

// newEngine makes an engine of rules that were checked. withCore also loads the
// rules of Core, to test them.
func newEngine(rules []Rule, mapping map[string]string, tier synapsev1.CollectorTier, withCore bool) (*Engine, []Inactive, error) {
	ordered, err := inOrder(rules)
	if err != nil {
		return nil, nil, err
	}
	e := &Engine{
		seeds:     [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()},
		maxGroups: maxGroups,
		maxTimes:  maxTimes,
		groups:    map[groupKey]*group{},
		seen:      map[uint64]int{},
	}
	references := referencesTo(rules)
	reasons := missing(ordered, references, tier, withCore)
	var inactive []Inactive
	index := map[string]int{} // of the active rules, by ID
	slots := map[string]int{}
	for _, r := range ordered {
		if reason := reasons[r.ID]; reason != "" {
			if r.Scope == scopeAgent || withCore {
				inactive = append(inactive, Inactive{Title: r.Title, Reason: reason})
			}
			continue
		}
		a := &activeRule{Rule: r, silent: r.isSilent(references[r.ID])}
		if r.detection != nil {
			e.setSlots(r.detection, mapping, slots)
		} else {
			a.corr = newCorrelator(r.correlation, mapping, index)
			for i := range a.corr.lists {
				e.lists = append(e.lists, &a.corr.lists[i])
			}
		}
		index[r.ID] = len(e.rules)
		e.rules = append(e.rules, a)
	}
	return e, inactive, nil
}

// setSlots tells the matchers of a detection where their values are.
func (e *Engine) setSlots(d *detection, mapping map[string]string, slots map[string]int) {
	for _, f := range d.fields {
		path := mapping[f.field]
		slot, ok := slots[path]
		if !ok {
			slot = len(e.slots)
			slots[path] = slot
			e.slots = append(e.slots, path)
		}
		f.slot = slot
	}
}

// missing returns why rules are not in the engine, by their ID. ordered has what a
// correlation references before it.
func missing(ordered []*Rule, references map[string][]*Rule, tier synapsev1.CollectorTier, withCore bool) map[string]string {
	reasons := map[string]string{}
	for _, r := range ordered {
		if r.Scope == scopeCore && !withCore {
			reasons[r.ID] = "has the scope core"
		} else if reason := r.inactive(tier, reasons); reason != "" {
			reasons[r.ID] = reason
		}
	}
	// A silent rule without a correlation that works would say nothing, and
	// nobody would know.
	for _, r := range slices.Backward(ordered) {
		if reasons[r.ID] != "" || !r.isSilent(references[r.ID]) {
			continue
		}
		var why []string
		for _, c := range references[r.ID] {
			if reasons[c.ID] != "" {
				why = append(why, fmt.Sprintf("%q %s", c.Title, reasons[c.ID]))
			}
		}
		if len(why) == len(references[r.ID]) {
			reasons[r.ID] = "gives no finding of its own, and no correlation that references it works here: " + strings.Join(why, "; ")
		}
	}
	return reasons
}

// isSilent reports whether the rule gives no finding of its own.
func (r *Rule) isSilent(references []*Rule) bool {
	return len(references) > 0 && (r.generate == nil || !*r.generate)
}

// inactive returns why a rule cannot work, or "".
func (r *Rule) inactive(tier synapsev1.CollectorTier, reasons map[string]string) string {
	for _, name := range r.requires {
		if !requirements[name](tier) {
			return fmt.Sprintf("requires %s, which %s does not have", name, tier)
		}
	}
	for _, id := range r.Correlates {
		if reason := reasons[id]; reason != "" {
			return fmt.Sprintf("references the rule %s, which %s", id, reason)
		}
	}
	return ""
}

// Eval evaluates an event. now is its arrival, and must come from time.Now. at is
// the time that the event itself has, which decides what is in a window; if it
// is zero, the arrival is taken. id is the UUID of the event; another one is
// missing in the findings of correlations.
func (e *Engine) Eval(now, at time.Time, id string, f Fields) []Finding {
	findings, _ := e.eval(now, at, id, f)
	return findings
}

// eval also returns which rules the event is an occurrence of.
func (e *Engine) eval(now, at time.Time, id string, f Fields) (findings []Finding, occurs []bool) {
	if at.IsZero() {
		at = now
	}
	occurs = make([]bool, len(e.rules))
	ev := make(event, len(e.slots))
	for i, path := range e.slots {
		ev[i].text = f[path]
	}
	for i, r := range e.rules {
		if r.detection == nil || !r.detection.condition.match(&ev) {
			continue
		}
		occurs[i] = true
		if !r.silent {
			fd := r.finding(f)
			fd.Count, fd.First, fd.Last, fd.EventIDs = 1, at, at, []string{id}
			findings = append(findings, fd)
		}
	}
	return append(findings, e.correlate(now, at, id, f, occurs)...), occurs
}

// finding returns a finding without what depends on the kind of the rule.
func (r *activeRule) finding(f Fields) Finding {
	fd := Finding{RuleID: r.ID, Title: r.Title, Level: levels[r.Level], Trust: f[trustPath]}
	if r.response != nil {
		own := *r.response // whoever changes a finding does not change the rule
		fd.Response = &own
	}
	return fd
}

// Evicted returns how many groups were removed before they were over, because
// there were too many. Each can have hidden an attack.
func (e *Engine) Evicted() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.evicted
}
