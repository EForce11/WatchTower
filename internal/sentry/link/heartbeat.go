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

var errRenewal = errors.New("the certificate of this sensor expires soon; enroll it again (wt-sentry enroll --force)")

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

func (s *session) sources() []*synapsev1.SourceState {
	if s.Sources == nil {
		return nil
	}
	return s.Sources()
}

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
	if err != nil {
		return err
	}
	s.obey(answer.GetStatus())
	return nil
}

// obey does what the status of Core asks for. A status that it does not know
// changes nothing.
func (s *session) obey(status synapsev1.AgentStatus) {
	switch status {
	case synapsev1.AgentStatus_AGENT_STATUS_DISABLED:
		if s.enabled.set(false) {
			s.notes.log.Warn("link: Core has disabled this sensor; events stay in the spool")
		}
	case synapsev1.AgentStatus_AGENT_STATUS_OK,
		synapsev1.AgentStatus_AGENT_STATUS_CONFIG_UPDATE_PENDING,
		synapsev1.AgentStatus_AGENT_STATUS_CERT_RENEWAL_REQUIRED:
		if s.enabled.set(true) {
			s.notes.log.Info("link: Core has enabled this sensor again")
		}
	}
	switch status {
	case synapsev1.AgentStatus_AGENT_STATUS_CERT_RENEWAL_REQUIRED:
		s.notes.fail("the certificate", errRenewal)
	case synapsev1.AgentStatus_AGENT_STATUS_OK:
		s.notes.ok("the certificate")
	}
}
