package engine

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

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
	if got := strings.Count(s, "origin=automation"); got != n {
		t.Errorf("%d entries about %d signed commands", got, n)
	}
	if !strings.Contains(s, "command_id longer than") {
		t.Error("no entry about a signed command that is malformed")
	}
}
