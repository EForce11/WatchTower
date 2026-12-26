//go:build netns

// Package proc_test runs the engine with the real Kill.
package proc_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/engine"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// newKey writes a public key to path and returns the private one.
func newKey(t *testing.T, path string) ed25519.PrivateKey {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return key
}

// killWith sends an admin-signed KILL_PROCESS for p to an engine with the
// default Kill and these allowed_uids.
func killWith(t *testing.T, p proc.Installed, allowed []int) *synapsev1.TurretResponse {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	admins := filepath.Join(dir, "admin")
	if err := os.Mkdir(admins, 0o700); err != nil {
		t.Fatal(err)
	}
	key := newKey(t, filepath.Join(admins, "a.pub"))
	newKey(t, filepath.Join(dir, "automation.pub"))
	keys, err := verify.LoadKeyring(filepath.Join(dir, "automation.pub"), admins)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{AgentID: "test", AllowedUIDs: allowed, StateDir: dir, CoreEndpoint: "10.0.0.1:50051", WireGuardCIDR: "10.8.0.0/24"}
	prot, err := safety.Discover(cfg, safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) { return nil, nil },
		RouteFiles:     [2]string{"/nonexistent", "/nonexistent"}, ResolvConf: "/nonexistent", ResolvedConf: "/nonexistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := replay.Open(filepath.Join(dir, "replay.json"), time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	ok := capability.Check{Status: capability.StatusOK}
	none := capability.Check{Status: capability.StatusUnavailable, Reason: "not needed here"}
	eng, err := engine.New(engine.Deps{
		Cfg: cfg, Keys: keys, Replay: rc, Protected: prot, Log: log,
		Caps: capability.Report{NFTables: none, FloodExprs: none, Pidfd: ok},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	payload, err := proto.Marshal(&synapsev1.CommandPayload{
		CommandId: "k", AgentId: cfg.AgentID, IssuedAt: now, ExpiresAt: now + 60,
		Action: synapsev1.Action_ACTION_KILL_PROCESS, Target: "pid:" + strconv.Itoa(p.PID),
		TargetExec: p.Path, TargetStartTime: int64(p.Start),
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng.Handle(&synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{
		Payload: payload, Signature: ed25519.Sign(key, payload), KeyId: verify.KeyID(key.Public().(ed25519.PublicKey)),
		Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519,
	}}})
}

// Sentry is immune because its user is in allowed_uids.
func TestEngineTellsKillTheServiceUsers(t *testing.T) {
	if !proc.InsideAsUser(t) {
		return
	}
	p := proc.StartInstalled(t, "wt-sentry")
	r := killWith(t, p, []int{proc.Ordinary})
	if r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY || !strings.Contains(r.GetDetail(), proc.ErrImmune.Error()) {
		t.Fatalf("with the user in allowed_uids: %v", r)
	}
	p.AssertAlive(t)
	if r := killWith(t, p, []int{proc.Ordinary + 1}); r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("with another user in allowed_uids: %v", r)
	}
	p.AssertKilled(t)
}
