//go:build netns

package proc_test

import (
	"strings"
	"testing"

	"github.com/EForce11/WatchTower/internal/turret/proc"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const refused = synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY

// killWith sends an admin-signed KILL_PROCESS for p to an engine with the
// default Kill and these allowed_uids.
func killWith(t *testing.T, p proc.Installed, allowed []int) *synapsev1.TurretResponse {
	t.Helper()
	tr := newTurret(t, allowed)
	return tr.eng.Handle(tr.killProcess(t, p.PID, p.Path, p.Start))
}

// Sentry is immune because its user is in allowed_uids.
func TestEngineTellsKillTheServiceUsers(t *testing.T) {
	if !proc.InsideAsUser(t) {
		return
	}
	p := proc.StartInstalled(t, "wt-sentry")
	r := killWith(t, p, []int{proc.Ordinary})
	if r.GetResult() != refused || !strings.Contains(r.GetDetail(), proc.ErrImmune.Error()) {
		t.Fatalf("with the user in allowed_uids: %v", r)
	}
	p.AssertAlive(t)
	if r := killWith(t, p, []int{proc.Ordinary + 1}); r.GetResult() != applied {
		t.Fatalf("with another user in allowed_uids: %v", r)
	}
	p.AssertKilled(t)
}
