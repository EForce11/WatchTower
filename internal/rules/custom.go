package rules

import (
	"errors"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Response is what a rule recommends. Core decides whether and how to act.
type Response struct {
	Action synapsev1.Action
	TTL    time.Duration
}

// maxTTL has the actions that a rule can recommend, with the longest time that
// Turret accepts for them from Core.
var maxTTL = map[string]time.Duration{"RATE_LIMIT": 15 * time.Minute, "BAN_TEMP": 7 * day}

// requirements are the things that a rule can need, and where they are missing.
var requirements = map[string]func(tier synapsev1.CollectorTier) bool{
	"process_exec": func(tier synapsev1.CollectorTier) bool {
		return tier == synapsev1.CollectorTier_COLLECTOR_TIER_A || tier == synapsev1.CollectorTier_COLLECTOR_TIER_B
	},
}

// parseCustom reads the extensions of WatchTower to Sigma.
func (r *Rule) parseCustom(n *yaml.Node) error {
	entries, err := entriesOf(n)
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch e.key {
		case "scope":
			if r.Scope, err = scalar(e.value); err == nil && r.Scope != scopeAgent && r.Scope != scopeCore {
				err = fmt.Errorf("%q is not agent or core", r.Scope)
			}
		case "requires":
			r.requires, err = scalars(e.value)
			for _, name := range r.requires {
				if requirements[name] == nil {
					err = fmt.Errorf("unknown requirement %q", name)
				}
			}
		case "generate":
			// It can only lift the silence of a referenced rule. false would
			// look as if it could silence another one.
			if r.generate = e.value.ShortTag() == "!!bool" && e.value.Value == "true"; !r.generate {
				err = errors.New("can only be true")
			}
		case "response":
			r.response, err = parseResponse(e.value)
		default:
			err = errUnknownKey
		}
		if err != nil {
			return fmt.Errorf("%s: %w", e.key, err)
		}
	}
	return nil
}

func parseResponse(n *yaml.Node) (*Response, error) {
	entries, err := entriesOf(n)
	if err != nil {
		return nil, err
	}
	var action string
	var r Response
	for _, e := range entries {
		switch e.key {
		case "action":
			action, err = scalar(e.value)
		case "ttl":
			r.TTL, err = duration(e.value, 7*day)
		default:
			err = errUnknownKey
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.key, err)
		}
	}
	limit, ok := maxTTL[action]
	if !ok {
		return nil, fmt.Errorf("action %q is not RATE_LIMIT or BAN_TEMP", action)
	}
	if r.TTL == 0 || r.TTL > limit {
		return nil, fmt.Errorf("%s needs a ttl of at most %s", action, limit)
	}
	r.Action = synapsev1.Action(synapsev1.Action_value["ACTION_"+action])
	return &r, nil
}
