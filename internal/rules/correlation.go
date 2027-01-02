package rules

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	eventCount      = "event_count"
	valueCount      = "value_count"
	temporal        = "temporal"
	temporalOrdered = "temporal_ordered"

	maxTimespan  = day
	maxThreshold = 1000
)

// correlation is the correlation part of a rule.
type correlation struct {
	kind     string
	rules    []string // IDs
	groupBy  []string // Sigma names
	timespan time.Duration
	field    string // of value_count
	// need is the number of events, of different values, or of rules.
	need int
}

// fields returns the names of the fields that the correlation uses.
func (c *correlation) fields() []string {
	if c.field == "" {
		return c.groupBy
	}
	return append(slices.Clone(c.groupBy), c.field)
}

func parseCorrelation(n *yaml.Node) (*correlation, error) {
	entries, err := entriesOf(n)
	if err != nil {
		return nil, err
	}
	c := &correlation{}
	for _, e := range entries {
		switch e.key {
		case "type":
			c.kind, err = scalar(e.value)
		case "rules":
			c.rules, err = distinct(e.value)
		case "group-by":
			c.groupBy, err = distinct(e.value)
		case "timespan":
			c.timespan, err = duration(e.value, maxTimespan)
		case "condition":
			err = c.parseThreshold(e.value)
		default:
			err = errUnknownKey
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.key, err)
		}
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return c, nil
}

// distinct reads a list in which nothing is there twice.
func distinct(n *yaml.Node) ([]string, error) {
	out, err := scalars(n)
	for i, s := range out {
		if slices.Contains(out[:i], s) {
			return nil, fmt.Errorf("%s is there twice", s)
		}
	}
	return out, err
}

func (c *correlation) parseThreshold(n *yaml.Node) error {
	entries, err := entriesOf(n)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if (e.key == "gte" || e.key == "gt") && c.need != 0 {
			return errors.New("gte and gt exclude each other")
		}
		switch e.key {
		case "field":
			c.field, err = scalar(e.value)
		case "gte":
			c.need, err = number(e.value, maxThreshold)
		case "gt":
			// One more must be kept, and that is at most maxThreshold too.
			c.need, err = number(e.value, maxThreshold-1)
			c.need++
		default:
			err = errors.New("unknown key, only gte, gt and field are supported")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", e.key, err)
		}
	}
	return nil
}

func (c *correlation) check() error {
	switch {
	case c.rules == nil:
		return errors.New("no rules")
	case c.groupBy == nil:
		return errors.New("no group-by")
	case c.timespan == 0:
		return errors.New("no timespan")
	}
	switch c.kind {
	case eventCount, valueCount:
		if c.need == 0 {
			return errors.New("the condition has no gte or gt")
		}
		if (c.kind == valueCount) != (c.field != "") {
			return errors.New("value_count needs a field in its condition, and event_count has none")
		}
	case temporal, temporalOrdered:
		if c.need != 0 || c.field != "" {
			return fmt.Errorf("%s has no condition", c.kind)
		}
		if c.need = len(c.rules); c.need < 2 {
			return fmt.Errorf("%s needs at least two rules", c.kind)
		}
	default:
		return fmt.Errorf("unknown type %q", c.kind)
	}
	return nil
}
