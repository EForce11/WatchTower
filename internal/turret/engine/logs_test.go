package engine

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Whoever may use the socket can send requests without a signature as fast as they
// want. They must neither fill the disk nor hide what happens to real commands.
func TestUnverifiedRequestsDoNotFloodTheLog(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	ban := synapsev1.Action_ACTION_BAN_TEMP
	forged := e.auto("forged", ban, "203.0.113.9", 60)
	forged.GetSigned().Signature[0] ^= 1
	const n = 500
	for i := range n {
		e.expect(&synapsev1.TurretRequest{}, safetyRef)
		e.expect(forged, sigRef)
		e.expect(e.auto(fmt.Sprintf("real-%d", i), ban, "10.8.0.4", 60), safetyRef)
	}
	e.expect(e.auto(strings.Repeat("x", maxField+1), ban, "203.0.113.9", 60), sigRef)
	s := logs.String()
	if got := strings.Count(s, "origin=unverified"); got == 0 || got > 50 {
		t.Errorf("%d entries about %d unverified requests", got, 2*n)
	}
	if got := strings.Count(s, "target=10.8.0.4"); got != n {
		t.Errorf("%d entries about %d signed commands", got, n)
	}
	if !strings.Contains(s, "command_id longer than") {
		t.Error("no entry about a signed command that is malformed")
	}
}

// Who has seen a signed command can send it again as often as they want.
func TestRepeatedCommandsDoNotFloodTheLog(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	ban := synapsev1.Action_ACTION_BAN_TEMP
	expired, other, late := e.auto("expired", ban, "203.0.113.1", 60), e.auto("other", ban, "203.0.113.2", 60), e.auto("late", ban, "203.0.113.3", 60)
	e.clk.Advance(61 * time.Second)
	done, second := e.auto("done", ban, "203.0.113.4", 60), e.auto("second", ban, "203.0.113.5", 60)
	e.expect(done, okRes)
	e.expect(second, okRes)
	const n = 500
	for range n {
		e.expect(&synapsev1.TurretRequest{}, safetyRef)
		e.expect(expired, sigRef)
		e.expect(done, replayRef)
	}
	e.expect(second, replayRef)
	e.expect(other, sigRef)
	e.expect(late, sigRef)
	e.expect(e.auto(strings.Repeat("x", maxField+1), ban, "203.0.113.9", 60), sigRef)
	e.expect(e.auto("new", ban, "203.0.113.6", 60), okRes)
	s := logs.String()
	for what, want := range map[string]int{
		`reason="command expired"`: 3, "command_id longer than": 1,
		"id=done result=TURRET_RESULT_REFUSED_REPLAY": 1, "id=second result=TURRET_RESULT_REFUSED_REPLAY": 1,
		"result=TURRET_RESULT_APPLIED": 3,
	} {
		if got := strings.Count(s, what); got != want {
			t.Errorf("%d entries with %s, want %d", got, what, want)
		}
	}
	if got := strings.Count(s, "origin=unverified"); got != 20 {
		t.Errorf("%d entries about unsigned requests", got)
	}
	if t.Failed() && len(s) < 1<<14 {
		t.Log(s)
	}
}
