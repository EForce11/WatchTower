package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// maxRepeat is far more than any threshold.
const maxRepeat = 10_000

// samples are the events of a samples file.
type samples struct {
	match, noMatch []sample
}

// sample is one entry of a samples file.
type sample struct {
	line  int
	steps []sampleStep
}

// sampleStep is an event that is repeated.
type sampleStep struct {
	after  time.Duration // pause before the first
	every  time.Duration // pause between them
	repeat int
	event  Fields
}

// RunSamples evaluates the samples of a rule file and returns all problems
// joined. Each entry runs on an engine of its own. A rule without a finding of
// its own must match instead. If a file has several rules, each of them needs an
// entry that it matches. Rules of Core run here too, and the tier has all that a
// rule can require, so no rule is left out.
func RunSamples(fsys fs.FS, rulePath string) error {
	rules, mapping, err := load(fsys)
	if err != nil {
		return err
	}
	s, err := loadSamples(fsys, rulePath, mapping)
	if err != nil {
		return err
	}
	var errs []error
	matched := map[string]bool{} // by ID
	for _, section := range []struct {
		samples []sample
		want    bool
	}{{s.match, true}, {s.noMatch, false}} {
		for _, entry := range section.samples {
			e, _, err := newEngine(rules, mapping, synapsev1.CollectorTier_COLLECTOR_TIER_A, true)
			if err != nil {
				return err
			}
			found := e.run(rulePath, entry.steps)
			if section.want && len(found) == 0 {
				errs = append(errs, fmt.Errorf("%s: line %d: no finding", samplesPath(rulePath), entry.line))
			}
			for _, r := range found {
				if section.want {
					matched[r.ID] = true
				} else {
					errs = append(errs, fmt.Errorf("%s: line %d: a finding of %q", samplesPath(rulePath), entry.line, r.Title))
				}
			}
		}
	}
	for i := range rules {
		if r := &rules[i]; r.Path == rulePath && !matched[r.ID] {
			errs = append(errs, fmt.Errorf("%s: %q: no entry of \"match\" gives a finding of this rule", samplesPath(rulePath), r.Title))
		}
	}
	return errors.Join(errs...)
}

// run evaluates the events of a sample. It returns the rules of the file that
// gave a finding, or that matched if they are silent.
func (e *Engine) run(rulePath string, steps []sampleStep) (found []*activeRule) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, s := range steps {
		now = now.Add(s.after)
		for i := range s.repeat {
			if i > 0 {
				now = now.Add(s.every)
			}
			findings, occurs := e.eval(now, now, "", s.event)
			for j, r := range e.rules {
				if r.Path != rulePath || slices.Contains(found, r) {
					continue
				}
				if r.silent && occurs[j] || slices.ContainsFunc(findings, func(f Finding) bool { return f.RuleID == r.ID }) {
					found = append(found, r)
				}
			}
		}
	}
	return found
}

func samplesPath(rulePath string) string {
	return strings.TrimSuffix(rulePath, path.Ext(rulePath)) + samplesSuffix
}

// loadSamples reads the samples file of a rule file.
func loadSamples(fsys fs.FS, rulePath string, mapping map[string]string) (*samples, error) {
	name := samplesPath(rulePath)
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("samples file %s: %w", name, err)
	}
	s, err := parseSamples(b, mapping)
	if err != nil {
		return nil, fmt.Errorf("samples file %s: %w", name, err)
	}
	return s, nil
}

func parseSamples(b []byte, mapping map[string]string) (*samples, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc, more yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is more than one document")
	}
	entries, err := entriesOf(doc.Content[0])
	if err != nil {
		return nil, err
	}
	sections := map[string][]sample{}
	for _, e := range entries {
		if e.key != "match" && e.key != "no_match" {
			return nil, fmt.Errorf("%s: %w", e.key, errUnknownKey)
		}
		// A null section (`match:` with nothing after it) is not a list.
		if e.value.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%q must be a list (use [] for none)", e.key)
		}
		sections[e.key] = []sample{}
		for _, n := range e.value.Content {
			steps, err := parseSample(n, mapping)
			if err != nil {
				return nil, fmt.Errorf("%s: line %d: %w", e.key, n.Line, err)
			}
			sections[e.key] = append(sections[e.key], sample{line: n.Line, steps: steps})
		}
	}
	for _, key := range []string{"match", "no_match"} {
		if sections[key] == nil {
			return nil, fmt.Errorf("missing %q", key)
		}
	}
	return &samples{match: sections["match"], noMatch: sections["no_match"]}, nil
}

// parseSample reads an event, a step, or a list of these.
func parseSample(n *yaml.Node, mapping map[string]string) ([]sampleStep, error) {
	nodes := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		if nodes = n.Content; len(nodes) == 0 {
			return nil, errors.New("the list is empty")
		}
	}
	steps := make([]sampleStep, 0, len(nodes))
	for _, n := range nodes {
		s, err := parseStep(n, mapping)
		if err != nil {
			return nil, err
		}
		steps = append(steps, s)
	}
	return steps, nil
}

// parseStep reads { after: 30s, repeat: 5, every: 2s, event: {…} }, of which
// only the event is needed, or the event alone.
func parseStep(n *yaml.Node, mapping map[string]string) (sampleStep, error) {
	s := sampleStep{repeat: 1}
	entries, err := entriesOf(n)
	if err != nil {
		return s, err
	}
	alone := true
	for _, e := range entries {
		alone = alone && e.key != "event"
	}
	if alone {
		s.event, err = parseEvent(entries, mapping)
		return s, err
	}
	for _, e := range entries {
		switch e.key {
		case "after":
			s.after, err = duration(e.value, maxTimespan)
		case "every":
			s.every, err = duration(e.value, maxTimespan)
		case "repeat":
			s.repeat, err = number(e.value, maxRepeat)
		case "event":
			var fields []entry
			if fields, err = entriesOf(e.value); err == nil {
				s.event, err = parseEvent(fields, mapping)
			}
		default:
			err = errUnknownKey
		}
		if err != nil {
			return s, fmt.Errorf("%s: %w", e.key, err)
		}
	}
	return s, nil
}

// parseEvent reads the fields of an event, by the names that rules use.
func parseEvent(entries []entry, mapping map[string]string) (Fields, error) {
	if len(entries) == 0 {
		return nil, errors.New("the event is empty")
	}
	f := Fields{}
	for _, e := range entries {
		p, ok := mapping[e.key]
		if !ok {
			return nil, fmt.Errorf("field %q is not in %s", e.key, mappingFile)
		}
		v, err := scalar(e.value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.key, err)
		}
		f[p] = v
	}
	return f, nil
}
