package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// Rules are read from the nodes of the YAML parser, not into structs: only so
// is an unknown key, a second one or a value of another type an error. Anchors
// and merge keys are of another kind than what is expected here, and so are
// errors too.

type entry struct {
	key   string
	value *yaml.Node
}

// entriesOf returns the entries of a map in their order.
func entriesOf(n *yaml.Node) ([]entry, error) {
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: not a map", n.Line)
	}
	seen := map[string]bool{}
	out := make([]entry, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" {
			return nil, fmt.Errorf("line %d: a key must be a string", k.Line)
		}
		if seen[k.Value] {
			return nil, fmt.Errorf("line %d: key %q is there twice", k.Line, k.Value)
		}
		seen[k.Value] = true
		out = append(out, entry{k.Value, n.Content[i+1]})
	}
	return out, nil
}

// scalar returns a string or a number as text.
func scalar(n *yaml.Node) (string, error) {
	if n.Kind == yaml.ScalarNode {
		switch n.ShortTag() {
		case "!!str":
			if n.Value == "" {
				return "", fmt.Errorf("line %d: the value is empty", n.Line)
			}
			return n.Value, nil
		case "!!int", "!!float":
			// YAML reads 0404 as 260, and 1_000 as 1000.
			if f, err := strconv.ParseFloat(n.Value, 64); err != nil || strconv.FormatFloat(f, 'f', -1, 64) != n.Value {
				return "", fmt.Errorf("line %d: put the number %s in quotes", n.Line, n.Value)
			}
			return n.Value, nil
		}
	}
	return "", fmt.Errorf("line %d: the value is not a string or a number", n.Line)
}

// scalars returns the values of a list that is not empty.
func scalars(n *yaml.Node) ([]string, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("line %d: not a list", n.Line)
	}
	if len(n.Content) == 0 {
		return nil, fmt.Errorf("line %d: the list is empty", n.Line)
	}
	out := make([]string, 0, len(n.Content))
	for _, c := range n.Content {
		s, err := scalar(c)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// number reads a whole number from 1 to limit.
func number(n *yaml.Node, limit int) (int, error) {
	s, err := scalar(n)
	if err != nil {
		return 0, err
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > limit {
		return 0, fmt.Errorf("%q is not a number from 1 to %d", s, limit)
	}
	return v, nil
}

const day = 24 * time.Hour

var (
	durationRE = regexp.MustCompile(`^(\d{1,6})([smhd])$`)
	units      = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": day}
)

// duration reads a time such as 60s or 15m, from 1 s to limit.
func duration(n *yaml.Node, limit time.Duration) (time.Duration, error) {
	s, err := scalar(n)
	if err != nil {
		return 0, err
	}
	m := durationRE.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("%q is not a time such as 60s, 5m, 1h or 1d", s)
	}
	v, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, err
	}
	d := time.Duration(v) * units[m[2]]
	if d < time.Second || d > limit {
		return 0, fmt.Errorf("%s is not from 1s to %s", s, limit)
	}
	return d, nil
}

var errUnknownKey = errors.New("unknown key")
