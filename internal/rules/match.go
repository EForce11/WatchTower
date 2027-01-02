package rules

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// detection is the detection part of a rule.
type detection struct {
	condition expr
	// fields are all matchers in the condition. Compile sets their slots.
	fields []*fieldMatcher
}

// expr is a part of a condition.
type expr interface {
	match(ev *event) bool
}

type (
	and []expr
	or  []expr
	not struct{ x expr }
)

func (a and) match(ev *event) bool {
	for _, x := range a {
		if !x.match(ev) {
			return false
		}
	}
	return true
}

func (o or) match(ev *event) bool {
	for _, x := range o {
		if x.match(ev) {
			return true
		}
	}
	return false
}

func (n not) match(ev *event) bool { return !n.x.match(ev) }

// event has the values of an event that detections look at, by slot.
type event []value

type value struct {
	text    string // empty: the field is missing
	lower   string
	lowered bool
}

// lowerCase returns the value in lower case. A value can be 16 KiB long, so this
// is done once for all rules.
func (v *value) lowerCase() string {
	if !v.lowered {
		v.lower, v.lowered = strings.ToLower(v.text), true
	}
	return v.lower
}

// fieldMatcher compares one field. A missing field does not match.
type fieldMatcher struct {
	field     string // Sigma name
	modifiers string
	slot      int
	all       bool // all tests must hold, not one
	values    []string
	tests     []test // one for each value
	slow      bool
}

// test is the comparison with one value of a rule.
type test func(v *value) bool

func (m *fieldMatcher) match(ev *event) bool {
	v := &(*ev)[m.slot]
	return v.text != "" && m.matchValue(v)
}

func (m *fieldMatcher) matchValue(v *value) bool {
	for _, t := range m.tests {
		if t(v) != m.all {
			return !m.all
		}
	}
	return m.all
}

// key returns the field with its modifiers, as the rule has it.
func (m *fieldMatcher) key() string {
	if m.modifiers == "" {
		return m.field
	}
	return m.field + "|" + m.modifiers
}

// parseDetection returns the detection and the names of its fields.
func parseDetection(n *yaml.Node) (*detection, []string, error) {
	entries, err := entriesOf(n)
	if err != nil {
		return nil, nil, err
	}
	d := &detection{}
	var condition *yaml.Node
	selections := make([]selection, 0, len(entries))
	for _, e := range entries {
		if e.key == "condition" {
			condition = e.value
			continue
		}
		if !nameRE.MatchString(e.key) || reserved[e.key] {
			return nil, nil, fmt.Errorf("%q cannot be the name of a selection", e.key)
		}
		x, err := d.parseSelection(e.value)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", e.key, err)
		}
		selections = append(selections, selection{name: e.key, expr: x})
	}
	if condition == nil {
		return nil, nil, errors.New("no condition")
	}
	text, err := scalar(condition)
	if err == nil {
		d.condition, err = parseCondition(text, selections)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("condition: %w", err)
	}
	names := make([]string, 0, len(d.fields))
	for _, f := range d.fields {
		names = append(names, f.field)
	}
	slices.Sort(names)
	return d, slices.Compact(names), nil
}

// parseSelection reads a map of fields (and), or a list of such maps (or).
func (d *detection) parseSelection(n *yaml.Node) (expr, error) {
	switch n.Kind {
	case yaml.MappingNode:
		return d.parseFields(n)
	case yaml.SequenceNode:
		var out or
		for _, c := range n.Content {
			if c.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("line %d: keywords without a field are not supported", c.Line)
			}
			x, err := d.parseFields(c)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		if out == nil {
			return nil, fmt.Errorf("line %d: the selection is empty", n.Line)
		}
		return out, nil
	}
	return nil, fmt.Errorf("line %d: keywords without a field are not supported", n.Line)
}

func (d *detection) parseFields(n *yaml.Node) (expr, error) {
	entries, err := entriesOf(n)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("line %d: the selection is empty", n.Line)
	}
	fields := make([]*fieldMatcher, 0, len(entries))
	for _, e := range entries {
		m, err := parseField(e)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.key, err)
		}
		fields = append(fields, m)
	}
	d.fields = append(d.fields, fields...)
	// Most events fail at a short comparison, before an expression runs over
	// the 16 KiB that a client may have sent.
	slices.SortStableFunc(fields, func(a, b *fieldMatcher) int { return cmp.Compare(btoi(a.slow), btoi(b.slow)) })
	out := make(and, 0, len(fields))
	for _, f := range fields {
		out = append(out, f)
	}
	return out, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// modifiers has every combination that is supported.
var modifiers = map[string]func(value string) (test, error){
	"":           textTest(false, false),
	"contains":   textTest(true, true),
	"startswith": textTest(false, true),
	"endswith":   textTest(true, false),
	"re":         regexpTest,
	"cidr":       cidrTest,
}

func parseField(e entry) (*fieldMatcher, error) {
	name, mods, _ := strings.Cut(e.key, "|")
	if name == "" {
		return nil, errors.New("no field")
	}
	kind, all := strings.CutSuffix(mods, "|all")
	build := modifiers[kind]
	if build == nil || all && (kind == "cidr" || kind == "") || strings.HasSuffix(e.key, "|") {
		return nil, fmt.Errorf("the modifier or the combination %q is not supported", mods)
	}
	var values []string
	var err error
	if e.value.Kind == yaml.SequenceNode || all {
		values, err = scalars(e.value)
	} else {
		values = make([]string, 1)
		values[0], err = scalar(e.value)
	}
	if err != nil {
		return nil, err
	}
	m := &fieldMatcher{field: name, modifiers: mods, values: values, all: all, slow: kind == "re"}
	for _, v := range values {
		t, err := build(v)
		if err != nil {
			return nil, err
		}
		m.tests = append(m.tests, t)
	}
	return m, nil
}

// maxProgram is the largest program of an expression, in instructions. RE2 can
// take time for each instruction at each byte, and a client can send 16 KiB. An
// ordinary expression has 15 to 80, and .{0,100} alone has 200. This only keeps
// out the worst: what is accepted can take 30 ms (see BenchmarkExpression). A
// bound of 1 or 2 ms would refuse ordinary lists of commands too.
const maxProgram = 100

// compileRegexp refuses what would be expensive.
func compileRegexp(s string) (*regexp.Regexp, error) {
	parsed, err := syntax.Parse(s, syntax.Perl)
	if err != nil {
		return nil, err
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, err
	}
	if n := len(prog.Inst); n > maxProgram {
		return nil, fmt.Errorf("the expression is too expensive: it has %d instructions, and %d are allowed", n, maxProgram)
	}
	return regexp.Compile(s)
}

func regexpTest(s string) (test, error) {
	re, err := compileRegexp(s)
	if err != nil {
		return nil, err
	}
	return func(v *value) bool { return re.MatchString(v.text) }, nil
}

func cidrTest(s string) (test, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return nil, err
	}
	if p.Addr().Is4In6() {
		return nil, fmt.Errorf("write %s as a network of IPv4", s)
	}
	if want := p.Masked().String(); s != want {
		return nil, fmt.Errorf("write %s as %s", s, want)
	}
	return func(v *value) bool {
		a, err := netip.ParseAddr(v.text)
		// A prefix contains no address that has a zone.
		return err == nil && p.Contains(a.Unmap().WithZone(""))
	}, nil
}

// textTest compares text without case. before and after say whether other text
// can stand there.
func textTest(before, after bool) func(string) (test, error) {
	return func(s string) (test, error) {
		p, err := parsePattern(s, before, after)
		if err != nil {
			return nil, err
		}
		return func(v *value) bool { return p.match(v.lowerCase()) }, nil
	}
}

// pattern is a text with wildcards, in lower case.
type pattern struct {
	parts []string       // what stands between the stars
	re    *regexp.Regexp // instead, if there is a question mark
}

// parsePattern reads * (any text) and ? (one character). A backslash takes the
// meaning from these and from a backslash. Before others it is itself.
func parsePattern(s string, before, after bool) (*pattern, error) {
	var parts []string
	var part strings.Builder
	re := "^"
	question := false
	star := func() {
		parts = append(parts, part.String())
		part.Reset()
		re += ".*"
	}
	if before {
		star()
	}
	runes := []rune(strings.ToLower(s))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == '*':
			star()
			continue
		case r == '?':
			question = true
			re += "."
			continue
		case r == '\\' && i+1 < len(runes) && strings.ContainsRune(`*?\`, runes[i+1]):
			i++
			r = runes[i]
		}
		part.WriteRune(r)
		re += regexp.QuoteMeta(string(r))
	}
	if after {
		star()
	}
	if !question {
		return &pattern{parts: append(parts, part.String())}, nil
	}
	// Without these, the search is faster.
	re = strings.TrimSuffix(strings.TrimPrefix(re+"$", "^.*"), ".*$")
	compiled, err := compileRegexp("(?s)" + re)
	return &pattern{re: compiled}, err
}

func (p *pattern) match(s string) bool {
	if p.re != nil {
		return p.re.MatchString(s)
	}
	first, last := p.parts[0], p.parts[len(p.parts)-1]
	if len(p.parts) == 1 {
		return s == first
	}
	if len(s) < len(first)+len(last) || !strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
		return false
	}
	s = s[len(first) : len(s)-len(last)]
	for _, part := range p.parts[1 : len(p.parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return true
}
