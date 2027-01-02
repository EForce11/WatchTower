package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// selection is a named part of a detection.
type selection struct {
	name string
	expr expr
	used bool
}

var (
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	tokenRE  = regexp.MustCompile(`[()]|[^\s()]+`)
	reserved = map[string]bool{"and": true, "or": true, "not": true, "of": true, "them": true, "all": true, "1": true}
)

// conditionParser reads a condition. or binds least, then and, then not.
type conditionParser struct {
	tokens     []string
	selections []selection
}

func parseCondition(s string, selections []selection) (expr, error) {
	p := &conditionParser{tokens: tokenRE.FindAllString(s, -1), selections: selections}
	x, err := p.or()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t != "" {
		return nil, fmt.Errorf("unexpected %q", t)
	}
	for i := range selections {
		if !selections[i].used {
			return nil, fmt.Errorf("does not use the selection %q", selections[i].name)
		}
	}
	return x, nil
}

// peek returns the next token, or "" at the end.
func (p *conditionParser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0]
}

// accept takes the next token if it is t.
func (p *conditionParser) accept(t string) bool {
	if p.peek() != t {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *conditionParser) or() (expr, error) {
	var out or
	for {
		x, err := p.and()
		if err != nil {
			return nil, err
		}
		if out = append(out, x); !p.accept("or") {
			return out, nil
		}
	}
}

func (p *conditionParser) and() (expr, error) {
	var out and
	for {
		x, err := p.term()
		if err != nil {
			return nil, err
		}
		if out = append(out, x); !p.accept("and") {
			return out, nil
		}
	}
}

func (p *conditionParser) term() (expr, error) {
	t := p.peek()
	if t == "" {
		return nil, errors.New("ends too early")
	}
	p.tokens = p.tokens[1:]
	switch t {
	case "not":
		x, err := p.term()
		return not{x}, err
	case "(":
		x, err := p.or()
		if err == nil && !p.accept(")") {
			err = errors.New("a bracket is not closed")
		}
		return x, err
	case "1", "all":
		if !p.accept("of") {
			return nil, fmt.Errorf("%q without \"of\"", t)
		}
		found, err := p.group()
		if t == "1" {
			return or(found), err
		}
		return and(found), err
	}
	if !nameRE.MatchString(t) || reserved[t] {
		return nil, fmt.Errorf("unexpected %q", t)
	}
	return p.selection(t)
}

func (p *conditionParser) selection(name string) (expr, error) {
	for i := range p.selections {
		if s := &p.selections[i]; s.name == name {
			s.used = true
			return s.expr, nil
		}
	}
	return nil, fmt.Errorf("there is no selection %q", name)
}

// group reads what stands after "of": them, a name, or the start of names and a
// star. As in Sigma, "them" leaves out names that begin with an underscore.
func (p *conditionParser) group() ([]expr, error) {
	t := p.peek()
	if t == "" {
		return nil, errors.New("ends too early")
	}
	p.tokens = p.tokens[1:]
	start, star := strings.CutSuffix(t, "*")
	if t == "them" {
		start, star = "", true
	}
	if start != "" && !nameRE.MatchString(start) {
		return nil, fmt.Errorf("%q is not a name, or the start of one and a star", t)
	}
	if !star {
		x, err := p.selection(t)
		return []expr{x}, err
	}
	var out []expr
	for i := range p.selections {
		s := &p.selections[i]
		if strings.HasPrefix(s.name, start) && (t != "them" || s.name[0] != '_') {
			s.used = true
			out = append(out, s.expr)
		}
	}
	if out == nil {
		return nil, fmt.Errorf("no selection is meant by %q", t)
	}
	return out, nil
}
