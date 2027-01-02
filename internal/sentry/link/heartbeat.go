package link

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	heartbeatInterval = 30 * time.Second
	// changePoll is how often the sources are looked at, and so the shortest time
	// between two heartbeats.
	changePoll = 5 * time.Second
)

const (
	maxSourceName   = 64  // bytes
	maxSourceReason = 256 // bytes
)

var (
	errRenewal  = errors.New("the certificate of this sensor expires soon; enroll it again (wt-sentry enroll --force)")
	errDisabled = errors.New("Core has disabled this sensor; events stay in the spool")
)

// heartbeats sends one at once, one per interval, and one when a source starts
// or stops working.
func (s *session) heartbeats(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	tick := time.NewTicker(changePoll)
	defer tick.Stop()
	var last time.Time
	var reported string
	for {
		sources := s.sources()
		now, state := time.Now(), stateOf(sources)
		// A tick can be a little early.
		if state != reported || now.Sub(last) >= heartbeatInterval-changePoll/2 {
			if err := s.beat(ctx, sources); err != nil {
				return time.Since(start), err
			}
			s.notes.ok("heartbeat")
			last, reported = now, state
		}
		select {
		case <-ctx.Done():
			return time.Since(start), ctx.Err()
		case <-tick.C:
		}
	}
}

// sources returns the states in a form that can be sent: a reason can hold a
// path, which can have any bytes, and protobuf refuses what is not UTF-8.
func (s *session) sources() []*synapsev1.SourceState {
	if s.Sources == nil {
		return nil
	}
	given := s.Sources()
	states := make([]*synapsev1.SourceState, 0, len(given))
	for _, src := range given {
		states = append(states, &synapsev1.SourceState{
			Name: clean(src.GetName(), maxSourceName), Ok: src.GetOk(), Reason: clean(src.GetReason(), maxSourceReason),
		})
	}
	return states
}

func clean(s string, limit int) string { return cut(strings.ToValidUTF8(s, "\uFFFD"), limit) }

// stateOf says which sources work. A new reason alone waits for the next
// heartbeat.
func stateOf(sources []*synapsev1.SourceState) string {
	var b strings.Builder
	for _, src := range sources {
		fmt.Fprintf(&b, "%q %t\n", src.GetName(), src.GetOk())
	}
	return b.String()
}

func (s *session) beat(ctx context.Context, sources []*synapsev1.SourceState) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	beat := &synapsev1.HeartbeatRequest{
		AgentId: s.agentID, Timestamp: timestamppb.Now(), AgentVersion: s.Version,
		CollectorTier: synapsev1.CollectorTier_COLLECTOR_TIER_C, Sources: sources,
	}
	if s.RuleVersion != nil {
		beat.RuleVersion = s.RuleVersion()
	}
	answer, err := s.client.Heartbeat(ctx, beat)
	if err == nil {
		s.obey(answer.GetStatus())
	}
	// A Core that cannot answer heartbeats does not stop the events.
	s.enabled.openUnlessSet()
	return err
}

// obey does what the status of Core asks for. A status that it does not know
// changes nothing.
func (s *session) obey(status synapsev1.AgentStatus) {
	switch status {
	case synapsev1.AgentStatus_AGENT_STATUS_DISABLED:
		s.enabled.set(false)
		s.notes.fail("sending events", errDisabled)
	case synapsev1.AgentStatus_AGENT_STATUS_OK,
		synapsev1.AgentStatus_AGENT_STATUS_CONFIG_UPDATE_PENDING,
		synapsev1.AgentStatus_AGENT_STATUS_CERT_RENEWAL_REQUIRED:
		s.enabled.set(true)
		s.notes.ok("sending events")
	}
	switch status {
	case synapsev1.AgentStatus_AGENT_STATUS_CERT_RENEWAL_REQUIRED:
		s.notes.fail("the certificate", errRenewal)
	case synapsev1.AgentStatus_AGENT_STATUS_OK:
		s.notes.ok("the certificate")
	}
}
