package rules

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// A rule that compares a field with what no event can have would be silent for
// ever. Its samples do not show that, as they usually repeat the mistake.

// closedField is a field that has one of a few values.
type closedField struct {
	words []string
	hint  string // for an error
}

// closedFields has these fields by their path.
var closedFields = map[string]closedField{
	"class":        enumField(synapsev1.EventClass(0).Descriptor(), classPrefix),
	"auth.outcome": enumField(synapsev1.AuthOutcome(0).Descriptor(), outcomePrefix),
	"http.status":  statusField(),
	trustPath:      wordField([]string{trustForgeable, trustContainer}),
}

func wordField(words []string) closedField {
	return closedField{words: words, hint: strings.Join(words, ", ")}
}

func enumField(d protoreflect.EnumDescriptor, prefix string) closedField {
	var words []string
	for i := range d.Values().Len() {
		if w := word(string(d.Values().Get(i).Name()), prefix); w != "" {
			words = append(words, w)
		}
	}
	return wordField(words)
}

func statusField() closedField {
	f := closedField{hint: "a number from 100 to 999"}
	for i := 100; i <= 999; i++ {
		f.words = append(f.words, strconv.Itoa(i))
	}
	return f
}

// checkPossible returns what makes it impossible that the rule finds something.
func (r *Rule) checkPossible(mapping map[string]string) []error {
	if r.correlation != nil {
		if err := r.correlation.checkGroup(mapping); err != nil {
			return []error{err}
		}
		return nil
	}
	var errs []error
	for _, m := range r.detection.fields {
		if err := m.checkValues(mapping[m.field]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m.key(), err))
		}
	}
	return errs
}

// checkValues returns an error if a value of the matcher can match no event.
func (m *fieldMatcher) checkValues(path string) error {
	if f, ok := closedFields[path]; ok {
		return m.checkWords(f)
	}
	if path != "src.ip" && path != "via.ip" {
		return nil
	}
	for _, s := range m.values {
		if m.modifiers != "" || strings.ContainsAny(s, "*?") {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("%s is no IP address (a network needs the modifier cidr)", s)
		}
		// So do the parsers write it.
		if want := a.WithZone("").Unmap().String(); s != want {
			return fmt.Errorf("write %s as %s", s, want)
		}
	}
	return nil
}

func (m *fieldMatcher) checkWords(f closedField) error {
	if m.all {
		if !f.has(m.matchValue) {
			return fmt.Errorf("no event has all of %q, but: %s", m.values, f.hint)
		}
		return nil
	}
	for i, t := range m.tests {
		if !f.has(t) {
			return fmt.Errorf("no event has %q, but: %s", m.values[i], f.hint)
		}
	}
	return nil
}

func (f closedField) has(t test) bool {
	for _, w := range f.words {
		if t(&value{text: w}) {
			return true
		}
	}
	return false
}

// checkGroup returns an error if the events of a group cannot have what the
// correlation needs.
func (c *correlation) checkGroup(mapping map[string]string) error {
	counted := mapping[c.field]
	for _, name := range c.groupBy {
		switch path := mapping[name]; {
		case path == queryPath:
			// A finding has the values of its group and leaves the sensor.
			return fmt.Errorf("%s: a query often holds secrets and stays in the sensor, so it cannot be in group-by", name)
		case path == trustPath:
			// Real events have no such field and would not count.
			return fmt.Errorf("%s: is always part of the group, so leave it out of group-by", name)
		case counted != "" && path == counted:
			return fmt.Errorf("%s: is in group-by, so a group has only one value to count", c.field)
		}
	}
	if counted == trustPath {
		return fmt.Errorf("%s: is always part of the group, so a group has only one value to count", c.field)
	}
	if f, ok := closedFields[counted]; ok && c.need > len(f.words) {
		return fmt.Errorf("%s: has only %d different values", c.field, len(f.words))
	}
	return nil
}
