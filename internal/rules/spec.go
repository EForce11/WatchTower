// Package rules loads Sigma-compatible detection rules, checks them strictly,
// and evaluates them over events (Compile, Engine).
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Rule is one rule document.
type Rule struct {
	Path       string // relative to the rules root FS
	Title      string
	ID         string
	Level      string
	Scope      string   // custom.scope, default "agent"
	Fields     []string // that the rule uses, by their Sigma names
	Correlates []string // IDs of the rules that a correlation references

	requires []string
	generate *bool // nil: not said
	response *Response
	// One of the two is set.
	detection   *detection
	correlation *correlation
}

const (
	mappingFile   = "wes-mapping.yaml"
	samplesSuffix = ".samples.yml"

	scopeAgent = "agent"
	scopeCore  = "core"
)

var (
	uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	levels = map[string]synapsev1.Severity{
		"informational": synapsev1.Severity_SEVERITY_INFO,
		"low":           synapsev1.Severity_SEVERITY_LOW,
		"medium":        synapsev1.Severity_SEVERITY_MEDIUM,
		"high":          synapsev1.Severity_SEVERITY_HIGH,
		"critical":      synapsev1.Severity_SEVERITY_CRITICAL,
	}
	// metadata are the keys of Sigma that have no effect here.
	metadata = map[string]bool{
		"status": true, "description": true, "references": true, "author": true, "date": true,
		"modified": true, "tags": true, "falsepositives": true, "logsource": true, "related": true, "license": true,
		"fields": true,
	}
)

// LoadMapping reads wes-mapping.yaml (Sigma field name -> WES field path). A
// path that no event can have is an error, as its rules would never match.
func LoadMapping(fsys fs.FS) (map[string]string, error) {
	b, err := fs.ReadFile(fsys, mappingFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", mappingFile, err)
	}
	m := map[string]string{}
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", mappingFile, err)
	}
	for name, path := range m {
		if !knownPath(path) {
			return nil, fmt.Errorf("%s: %s: no event has a field %q", mappingFile, name, path)
		}
	}
	return m, nil
}

// LoadDir parses every *.yml (except *.samples.yml) under fsys. Multi-document
// files yield one Rule per document. Parse problems for all files are joined.
func LoadDir(fsys fs.FS) ([]Rule, error) {
	var out []Rule
	var errs []error
	walkErr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".yaml") && p != mappingFile {
			errs = append(errs, fmt.Errorf("%s: rule files must use .yml", p))
			return nil
		}
		if d.IsDir() || !strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, samplesSuffix) {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			return nil
		}
		rules, perrs := parseRules(p, b)
		out = append(out, rules...)
		errs = append(errs, perrs...)
		return nil
	})
	if walkErr != nil {
		errs = append(errs, walkErr)
	}
	return out, errors.Join(errs...)
}

// parseRules decodes every YAML document in b into a Rule.
func parseRules(p string, b []byte) ([]Rule, []error) {
	var out []Rule
	var errs []error
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for i := 0; ; i++ {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: document %d: %w", p, i, err))
			break
		}
		r, err := parseRule(doc.Content[0])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: document %d (%q): %w", p, i, r.Title, err))
			continue
		}
		r.Path = p
		out = append(out, r)
	}
	if out == nil && errs == nil {
		errs = append(errs, fmt.Errorf("%s: there is no rule in the file", p))
	}
	return out, errs
}

// parseRule reads one document. With an error, the rule has the title if it was
// read before.
func parseRule(doc *yaml.Node) (Rule, error) {
	r := Rule{Scope: scopeAgent}
	entries, err := entriesOf(doc)
	if err != nil {
		return r, err
	}
	for _, e := range entries {
		switch e.key {
		case "title":
			r.Title, err = scalar(e.value)
		case "id":
			r.ID, err = scalar(e.value)
		case "level":
			r.Level, err = scalar(e.value)
		case "detection":
			r.detection, r.Fields, err = parseDetection(e.value)
		case "correlation":
			r.correlation, err = parseCorrelation(e.value)
		case "custom":
			err = r.parseCustom(e.value)
		default:
			if !metadata[e.key] {
				err = errUnknownKey
			}
		}
		if err != nil {
			return r, fmt.Errorf("%s: %w", e.key, err)
		}
	}
	err = r.complete()
	return r, err
}

// complete checks that no part of the document is missing.
func (r *Rule) complete() error {
	switch {
	case r.Title == "":
		return errors.New("no title")
	case r.detection != nil && r.correlation != nil:
		return errors.New("has both detection and correlation")
	case r.correlation != nil:
		r.Correlates, r.Fields = r.correlation.rules, r.correlation.fields()
	case r.detection == nil:
		return errors.New("neither detection nor correlation")
	}
	return nil
}

// ValidateRules checks every rule and the form of its samples, and returns all
// problems joined. fsys is the same rules root passed to LoadDir.
func ValidateRules(rules []Rule, mapping map[string]string, fsys fs.FS) error {
	errs := []error{checkRules(rules, mapping)}
	checked := map[string]bool{}
	for i := range rules {
		if p := rules[i].Path; !checked[p] {
			checked[p] = true
			if _, err := loadSamples(fsys, p, mapping); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// checkRules checks what a rule cannot know alone: the fields, and the other
// rules.
func checkRules(rules []Rule, mapping map[string]string) error {
	var errs []error
	bad := func(r *Rule, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: %q: %s", r.Path, r.Title, fmt.Sprintf(format, a...)))
	}
	references := referencesTo(rules)
	byID := map[string]*Rule{}
	for i := range rules {
		r := &rules[i]
		if err := r.checkGenerate(references[r.ID] != nil); err != nil {
			bad(r, "custom.generate: %v", err)
		}
		if !uuidRE.MatchString(r.ID) {
			bad(r, "id %q is not a uuid in lower case", r.ID)
		} else if prev := byID[r.ID]; prev != nil {
			bad(r, "duplicate id %s (also in %s)", r.ID, prev.Path)
		} else {
			byID[r.ID] = r
		}
	}
	for i := range rules {
		r := &rules[i]
		if _, ok := levels[r.Level]; !ok {
			bad(r, "invalid level %q", r.Level)
		}
		for _, f := range r.Fields {
			if _, ok := mapping[f]; !ok {
				bad(r, "field %q is not in %s", f, mappingFile)
			}
		}
		for _, err := range r.checkPossible(mapping) {
			bad(r, "%v", err)
		}
		for _, id := range r.Correlates {
			switch target := byID[id]; {
			case target == nil:
				bad(r, "correlation references unknown rule id %q", id)
			case r.Scope == scopeAgent && target.Scope == scopeCore:
				bad(r, "a rule of the agent cannot reference %q, which has the scope core", target.Title)
			}
		}
	}
	if len(errs) == 0 {
		_, err := inOrder(rules)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// referencesTo returns the correlations that reference a rule, by its ID.
func referencesTo(rules []Rule) map[string][]*Rule {
	out := map[string][]*Rule{}
	for i := range rules {
		for _, id := range rules[i].Correlates {
			out[id] = append(out[id], &rules[i])
		}
	}
	return out
}

// checkGenerate makes sure that nobody is surprised by a rule that is silent, or
// by one that is not.
func (r *Rule) checkGenerate(referenced bool) error {
	if referenced && r.correlation != nil && r.generate == nil {
		return errors.New("another correlation references this one, so say whether it still gives findings of its own (true or false)")
	}
	if !referenced && r.generate != nil && !*r.generate {
		return errors.New("false silences only a rule that a correlation references")
	}
	return nil
}

// inOrder returns the rules so that what a correlation references comes before
// it. Otherwise it keeps their order.
func inOrder(rules []Rule) ([]*Rule, error) {
	byID := map[string]*Rule{}
	for i := range rules {
		byID[rules[i].ID] = &rules[i]
	}
	out := make([]*Rule, 0, len(rules))
	const open, done = 1, 2
	state := map[*Rule]int{}
	var visit func(r *Rule) error
	visit = func(r *Rule) error {
		switch state[r] {
		case open:
			return fmt.Errorf("%s: %q: correlations reference each other in a cycle", r.Path, r.Title)
		case done:
			return nil
		}
		state[r] = open
		for _, id := range r.Correlates {
			if err := visit(byID[id]); err != nil {
				return err
			}
		}
		state[r] = done
		out = append(out, r)
		return nil
	}
	for i := range rules {
		if err := visit(&rules[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}
