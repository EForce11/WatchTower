//go:build netns

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/engine"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	unbanServer = "198.51.100.1"
	unbanFirst  = "198.51.100.4"
	unbanSecond = "198.51.100.5"
)

// loopbackHosts gives lo the server and client addresses and returns a function
// that connects from one of them to the server.
func loopbackHosts(t *testing.T) (reaches func(from string) bool) {
	t.Helper()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{unbanServer, unbanFirst, unbanSecond} {
		addr, err := netlink.ParseAddr(a + "/32")
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrReplace(lo, addr); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netlink.AddrDel(lo, addr) })
	}
	l, err := net.Listen("tcp", net.JoinHostPort(unbanServer, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return func(from string) bool {
		d := net.Dialer{Timeout: 500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", l.Addr().String())
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
}

// adminEngine starts an engine on the real firewall, without a bans.json, and
// returns a function that sends it an UNBAN signed by an administrator.
func adminEngine(t *testing.T) (unban func(target string) *synapsev1.TurretResponse) {
	t.Helper()
	dir := t.TempDir()
	cfgPath, _, _ := writeServeConfig(t, dir)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.AdminKeysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.AdminKeysDir, "a.pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := verify.LoadKeyring(cfg.AutomationKey, cfg.AdminKeysDir)
	if err != nil {
		t.Fatal(err)
	}
	// Not the real addresses of this host: the test clients are among them.
	prot, err := safety.Discover(cfg, safety.Sources{InterfaceAddrs: func() ([]netip.Prefix, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := replay.Open(filepath.Join(dir, "replay.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := nft.NewNFT(nft.FloodPolicy{Mode: config.FloodOff}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	ok := capability.Check{Status: capability.StatusOK}
	eng, err := engine.New(engine.Deps{
		Cfg: cfg, Keys: keys, Replay: rc, Protected: prot, FW: fw, Log: discardLogger(),
		Caps: capability.Report{NFTables: ok, FloodExprs: ok, Pidfd: ok},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	n := 0
	return func(target string) *synapsev1.TurretResponse {
		t.Helper()
		n++
		now := time.Now().Unix()
		payload, err := proto.Marshal(&synapsev1.CommandPayload{
			CommandId: fmt.Sprintf("unban-%d", n), AgentId: cfg.AgentID, IssuedAt: now, ExpiresAt: now + 60,
			Action: synapsev1.Action_ACTION_UNBAN, Target: target,
		})
		if err != nil {
			t.Fatal(err)
		}
		return eng.Handle(&synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{
			Payload: payload, Signature: ed25519.Sign(key, payload), KeyId: verify.KeyID(pub),
			Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519,
		}}})
	}
}

// Two permanent bans that the kernel merged into one range, and no bans.json.
func TestUnbanAppliedMeansReachable(t *testing.T) {
	reaches := loopbackHosts(t)
	if !reaches(unbanFirst) || !reaches(unbanSecond) {
		t.Fatal("no connection without a ban")
	}
	fw, err := nft.NewNFT(nft.FloodPolicy{Mode: config.FloodOff}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Flush() })
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{unbanFirst, unbanSecond} {
		if err := fw.Add(nft.KindPerm, netip.MustParsePrefix(a+"/32"), 0); err != nil {
			t.Fatal(err)
		}
	}
	_ = fw.Close()

	unban := adminEngine(t)
	r := unban(unbanFirst)
	if r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_FAILED || !strings.Contains(r.GetDetail(), "unban 198.51.100.4/31") {
		t.Fatalf("UNBAN inside the range = %v", r)
	}
	if reaches(unbanFirst) {
		t.Fatal("reachable after a failed UNBAN")
	}
	if r := unban("198.51.100.4/31"); r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("UNBAN of the range = %v", r)
	}
	if !reaches(unbanFirst) || !reaches(unbanSecond) {
		t.Fatal("not reachable after APPLIED")
	}
}
