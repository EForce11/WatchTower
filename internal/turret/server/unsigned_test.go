package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/engine"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// realEngine is an engine over a fake firewall, trusting one automation key.
func realEngine(t *testing.T) (*engine.Engine, *nft.Fake, ed25519.PrivateKey) {
	t.Helper()
	dir := testenv.KeyDir(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "automation.pub")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := verify.LoadKeyring(keyPath, filepath.Join(dir, "admin"))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := replay.Open(filepath.Join(dir, "replay.json"), time.Now, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		AgentID: "agent-1", StateDir: filepath.Join(dir, "state"),
		CoreEndpoint: "192.0.2.10:7443", WireGuardCIDR: "10.8.0.0/24",
	}
	for _, name := range []string{"route", "route6", "resolv.conf"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	prot, err := safety.Discover(cfg, safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("192.168.1.23/24")}, nil },
		Gateways:       func() ([]netip.Addr, error) { return nil, nil },
		ResolvConf:     filepath.Join(dir, "resolv.conf"), ResolvedConf: "/nonexistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	fw := nft.NewFake()
	marker, err := panicflag.Open(filepath.Join(dir, "panic-flush"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = marker.Close() })
	ok := capability.Check{Status: capability.StatusOK}
	caps := capability.Report{NFTables: ok, FloodExprs: ok, Pidfd: ok, Isolation: ok, Procfs: ok, KillRights: ok}
	eng, err := engine.New(engine.Deps{Cfg: cfg, Keys: keys, Replay: rc, Protected: prot, FW: fw, Caps: caps, Panic: marker})
	if err != nil {
		t.Fatal(err)
	}
	return eng, fw, priv
}

// An old Sentry's unsigned reflex frame (field 1, now reserved) is refused
// without touching the firewall, and the connection stays usable.
func TestUnsignedFrameRefusedConnectionStaysUsable(t *testing.T) {
	eng, fw, priv := realEngine(t)
	path := filepath.Join(t.TempDir(), "turret.sock")
	s, err := New(path, -1, []int{os.Getuid()}, eng.Handle, quiet)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	c := dial(t, path)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	var reflex []byte
	reflex = protowire.AppendTag(reflex, 1, protowire.BytesType) // request_id
	reflex = protowire.AppendString(reflex, "r1")
	reflex = protowire.AppendTag(reflex, 2, protowire.VarintType) // action
	reflex = protowire.AppendVarint(reflex, uint64(synapsev1.Action_ACTION_BAN_TEMP))
	reflex = protowire.AppendTag(reflex, 3, protowire.BytesType) // target
	reflex = protowire.AppendString(reflex, "203.0.113.9")
	reflex = protowire.AppendTag(reflex, 4, protowire.VarintType) // ttl_seconds
	reflex = protowire.AppendVarint(reflex, 60)
	body := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), reflex)
	before := len(fw.Calls())
	if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil { //nolint:gosec // tiny
		t.Fatal(err)
	}
	var resp synapsev1.TurretResponse
	if err := synapsev1.ReadFrame(c, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY || resp.GetDetail() != "unsigned requests are not accepted" {
		t.Fatalf("resp = %s %q", resp.GetResult(), resp.GetDetail())
	}
	if n := len(fw.Calls()); n != before {
		t.Fatalf("firewall touched: %v", fw.Calls()[before:])
	}

	now := time.Now().Unix()
	payload, err := proto.Marshal(&synapsev1.CommandPayload{
		CommandId: "c1", AgentId: "agent-1", IssuedAt: now, ExpiresAt: now + 60,
		Action: synapsev1.Action_ACTION_BAN_TEMP, Target: "203.0.113.9", TtlSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("not an ed25519 key")
	}
	signed := &synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{
		Payload: payload, Signature: ed25519.Sign(priv, payload), KeyId: verify.KeyID(pub),
		Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519,
	}}}
	if err := synapsev1.WriteFrame(c, signed); err != nil {
		t.Fatal(err)
	}
	resp.Reset()
	if err := synapsev1.ReadFrame(c, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED || resp.GetId() != "c1" {
		t.Fatalf("resp = %s %q id=%q", resp.GetResult(), resp.GetDetail(), resp.GetId())
	}
	if !fw.Has(nft.KindBan, netip.MustParsePrefix("203.0.113.9/32")) {
		t.Fatal("signed ban not applied")
	}
}
