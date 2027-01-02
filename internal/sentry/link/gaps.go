package link

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// gapPoll is how often the spool is asked for gaps.
const gapPoll = 30 * time.Second

// gaps reports what the spool has lost. It does not use the stream of events:
// the spool numbers only its own batches, and a gap must not take space there.
func (s *session) gaps(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	for s.enabled.wait(ctx) {
		err := s.Spool.ReportGaps(func(h *synapsev1.Health) error {
			ctx, cancel := context.WithTimeout(ctx, callTimeout)
			defer cancel()
			_, err := s.client.ReportGaps(ctx, &synapsev1.ReportGapsRequest{
				AgentId: s.agentID, Events: []*synapsev1.Event{gapEvent(s.agentID, h)},
			})
			if final(err) { // it must not hide the other gaps
				s.notes.lose("events, and Core refused the report about them ("+h.GetReason()+")", h.GetLost(), explain(err))
				return nil
			}
			if err == nil {
				s.notes.ok("gaps")
			}
			return err
		})
		if err != nil {
			return time.Since(start), err
		}
		if !pause(ctx, gapPoll) {
			break
		}
	}
	return time.Since(start), ctx.Err()
}

func gapEvent(agentID string, h *synapsev1.Health) *synapsev1.Event {
	return &synapsev1.Event{
		EventId: gapID(agentID, h), Time: h.GetTo(), AgentId: agentID,
		Class: synapsev1.EventClass_EVENT_CLASS_AGENT_HEALTH, Severity: synapsev1.Severity_SEVERITY_MEDIUM,
		Health: h,
	}
}

// gapID makes a UUIDv7 of the gap itself. If the answer of Core was lost, the
// gap comes again with the same ID, and Core does not count it twice.
func gapID(agentID string, h *synapsev1.Health) string {
	data, _ := proto.MarshalOptions{Deterministic: true}.Marshal(h) // it came from the spool
	sum := sha256.Sum256(append([]byte(agentID+"\x00"), data...))
	id := sum[:16]
	ms := h.GetTo().AsTime().UnixMilli()
	for i := range 6 {
		id[i] = byte(ms >> (40 - 8*i)) //nolint:gosec // one byte of it
	}
	id[6] = id[6]&0x0f | 0x70
	id[8] = id[8]&0x3f | 0x80
	x := hex.EncodeToString(id)
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}
