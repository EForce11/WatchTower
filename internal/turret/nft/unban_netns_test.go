//go:build netns

// Package nft_test runs the engine on the real firewall.
package nft_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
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

// admin is an engine on the real firewall and the key of its administrator.
type admin struct {
	t    *testing.T
	eng  *engine.Engine
	deps engine.Deps
	key  ed25519.PrivateKey
	n    int
}

func writeKey(t *testing.T, path string) ed25519.PrivateKey {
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

// newAdmin prepares an engine without a bans.json; start starts it.
func newAdmin(t *testing.T) *admin {
	t.Helper()
	dir := testenv.KeyDir(t)
	keyDir := filepath.Join(dir, "admin")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	a := &admin{t: t, key: writeKey(t, filepath.Join(keyDir, "a.pub"))}
	automation := filepath.Join(dir, "automation.pub")
	writeKey(t, automation)
	keys, err := verify.LoadKeyring(automation, keyDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{AgentID: "test", StateDir: filepath.Join(dir, "state"), CoreEndpoint: "10.0.0.1:50051", WireGuardCIDR: "10.8.0.0/24"}
	if err := os.Mkdir(cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Not the real addresses of this host: the test clients are among them.
	prot, err := safety.Discover(cfg, safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) { return nil, nil },
		Gateways:       func() ([]netip.Addr, error) { return nil, nil }, ResolvConf: "/nonexistent", ResolvedConf: "/nonexistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := replay.Open(filepath.Join(dir, "replay.json"), time.Now, discard)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := panicflag.Open(filepath.Join(dir, "panic-flush"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = marker.Close() })
	ok := capability.Check{Status: capability.StatusOK}
	a.deps = engine.Deps{
		Cfg: cfg, Keys: keys, Replay: rc, Protected: prot, Log: discard,
		Caps:  capability.Report{NFTables: ok, FloodExprs: ok, Pidfd: ok, Isolation: ok, Procfs: ok, KillRights: ok},
		Panic: marker,
	}
	return a
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func openFirewall(t *testing.T) nft.Firewall {
	t.Helper()
	fw, err := nft.NewNFT(nft.FloodPolicy{Mode: config.FloodOff}, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Close() })
	return fw
}

// tableHolding installs the table with these bans, as an earlier run left it.
func tableHolding(t *testing.T, bans []nft.Entry) {
	t.Helper()
	fw := openFirewall(t)
	t.Cleanup(func() { _ = openFirewall(t).Flush() })
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := fw.Replace(bans); err != nil {
		t.Fatal(err)
	}
	_ = fw.Close()
}

func (a *admin) statePath() string { return filepath.Join(a.deps.Cfg.StateDir, "bans.json") }

func (a *admin) writeState(bans []nft.Entry) {
	a.t.Helper()
	recs := make([]engine.BanRecord, 0, len(bans))
	for _, b := range bans {
		r := engine.BanRecord{Prefix: b.Prefix.String(), Kind: b.Kind.String()}
		if !b.Deadline.IsZero() {
			r.ExpiresAt = b.Deadline.Unix()
		}
		recs = append(recs, r)
	}
	b, err := json.Marshal(recs)
	if err != nil {
		a.t.Fatal(err)
	}
	if err := os.WriteFile(a.statePath(), b, 0o600); err != nil {
		a.t.Fatal(err)
	}
}

func (a *admin) start() { a.t.Helper(); a.startOn(openFirewall(a.t)) }

func (a *admin) startOn(fw nft.Firewall) {
	a.t.Helper()
	a.deps.FW = fw
	eng, err := engine.New(a.deps)
	if err != nil {
		a.t.Fatal(err)
	}
	a.eng = eng
	a.t.Cleanup(func() { _ = eng.Close() })
}

func (a *admin) unban(target string) *synapsev1.TurretResponse {
	a.t.Helper()
	a.n++
	now := time.Now().Unix()
	payload, err := proto.Marshal(&synapsev1.CommandPayload{
		CommandId: fmt.Sprintf("unban-%d", a.n), AgentId: a.deps.Cfg.AgentID, IssuedAt: now, ExpiresAt: now + 60,
		Action: synapsev1.Action_ACTION_UNBAN, Target: target,
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return a.eng.Handle(&synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{
		Payload: payload, Signature: ed25519.Sign(a.key, payload), KeyId: verify.KeyID(a.key.Public().(ed25519.PublicKey)),
		Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519,
	}}})
}

var instruction = regexp.MustCompile(`; unban (\S+) instead$`)

// lift does only what the answers say until target is unbanned.
func (a *admin) lift(target string) {
	a.t.Helper()
	next := target
	for range 10 {
		r := a.unban(next)
		switch m := instruction.FindStringSubmatch(r.GetDetail()); {
		case r.GetResult() == synapsev1.TurretResult_TURRET_RESULT_APPLIED && next == target:
			return
		case r.GetResult() == synapsev1.TurretResult_TURRET_RESULT_APPLIED:
			next = target
		case m != nil:
			next = m[1]
		default:
			a.t.Fatalf("UNBAN %s gives no way out: %v", next, r)
		}
	}
	a.t.Fatalf("%s still not unbanned after 10 commands", target)
}

func ban(p string, d time.Duration) nft.Entry {
	return nft.Entry{Kind: nft.KindBan, Prefix: netip.MustParsePrefix(p), Deadline: time.Now().Add(d)}
}

func separate(first string, n int) []nft.Entry {
	out := make([]nft.Entry, 0, n)
	addr := netip.MustParseAddr(first)
	for range n {
		out = append(out, ban(netip.PrefixFrom(addr, addr.BitLen()).String(), time.Hour))
		addr = addr.Next().Next()
	}
	return out
}

func TestEveryBanCanBeLiftedWithASmallBuffer(t *testing.T) {
	const limit = 64 << 10
	reaches := loopbackHosts(t)
	for name, bans := range map[string][]nft.Entry{
		// Each set fits, all of them do not.
		"all sets together too large": slices.Concat(separate("20.0.0.0", 800), separate("2001:db8::", 600),
			[]nft.Entry{ban("198.51.100.0/24", time.Hour), ban(unbanFirst+"/32", 2*time.Hour)}),
		"too many hidden under a wider ban": slices.Concat(separate("198.51.128.0", 2000),
			[]nft.Entry{ban("198.51.0.0/16", 2*time.Hour), ban(unbanFirst+"/32", time.Hour)}),
		"one set too large": slices.Concat(separate("20.0.0.0", 2000),
			[]nft.Entry{ban("198.51.100.0/24", time.Hour), ban(unbanFirst+"/32", 2*time.Hour)}),
	} {
		t.Run(name, func(t *testing.T) {
			tableHolding(t, bans)
			a := newAdmin(t)
			a.writeState(bans)
			nft.LimitTransactions(t, limit)
			a.start()
			if reaches(unbanFirst) {
				t.Fatal("reachable before the UNBAN")
			}
			a.lift(unbanFirst)
			if !reaches(unbanFirst) {
				t.Fatal("not reachable after APPLIED")
			}
		})
	}
}

// From a random state far over the limit, every ban can be lifted, and in the
// end nothing is left in the kernel or in bans.json.
func TestAllBansCanBeLifted(t *testing.T) {
	const seed = 5
	rnd := mathrand.New(mathrand.NewPCG(seed, seed))
	seen := map[string]bool{}
	var bans []nft.Entry
	for len(bans) < 200 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{20, 0, byte(rnd.IntN(4)), byte(rnd.IntN(256))}), 32-min(rnd.IntN(40), 14)/2*rnd.IntN(2)).Masked()
		e := ban(p.String(), time.Duration(1+rnd.IntN(20))*time.Hour)
		if rnd.IntN(4) == 0 {
			e.Kind, e.Deadline = nft.KindPerm, time.Time{}
		}
		if k := e.Kind.String() + p.String(); !seen[k] {
			seen[k] = true
			bans = append(bans, e)
		}
	}
	tableHolding(t, bans)
	a := newAdmin(t)
	a.writeState(bans)
	nft.LimitTransactions(t, 4800) // about 80 bans
	a.start()
	for _, b := range bans {
		a.lift(b.Prefix.String())
		o, err := a.deps.FW.Overlap(b.Prefix)
		if err != nil || len(o.Covering) != 0 {
			t.Fatalf("seed %d: %s is still covered: %+v, %v", seed, b.Prefix, o, err)
		}
	}
	if b, err := os.ReadFile(a.statePath()); err != nil || string(b) != "[]" {
		t.Fatalf("bans.json = %s, %v", b, err)
	}
	// Read the kernel, not what the firewall remembers.
	_ = a.eng.Close()
	fw := openFirewall(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	if left := fw.Imported(); len(left) != 0 {
		t.Fatalf("still in the kernel: %v", left)
	}
}

// failingAllow makes every SetAllow of the real firewall fail while bad is set.
type failingAllow struct {
	nft.Firewall
	bad bool
}

func (f *failingAllow) SetAllow(p []netip.Prefix) error {
	if f.bad {
		p = []netip.Prefix{{}}
	}
	return f.Firewall.SetAllow(p)
}

// A recorded ban that did not fit covers an address that is protected now, and
// the allow list could not be updated. Making room must not cut it off.
func TestProtectedAddressStaysReachableWithStaleAllowList(t *testing.T) {
	reaches := loopbackHosts(t)
	others := separate("20.0.0.0", 120)
	for i := range others {
		others[i].Deadline = others[i].Deadline.Add(time.Hour)
	}
	bans := slices.Concat(others, []nft.Entry{ban(unbanFirst+"/32", time.Hour)}) // ends first, so it is left out
	tableHolding(t, nil)
	a := newAdmin(t)
	a.writeState(bans)
	nft.LimitTransactions(t, 4800) // about 80 bans
	fw := &failingAllow{Firewall: openFirewall(t)}
	a.startOn(fw)
	if !reaches(unbanFirst) {
		t.Fatal("the ban was enforced: the test needs it left out")
	}
	prot, err := safety.Discover(a.deps.Cfg, safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix(unbanFirst + "/32")}, nil
		},
		Gateways: func() ([]netip.Addr, error) { return nil, nil }, ResolvConf: "/nonexistent", ResolvedConf: "/nonexistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	fw.bad = true
	if err := a.eng.SetProtected(prot); err == nil {
		t.Fatal("SetProtected hid the failure")
	}
	for _, b := range others[:60] {
		a.lift(b.Prefix.String())
	}
	if !reaches(unbanFirst) {
		t.Fatal("a protected address was cut off")
	}
	fw.bad = false
	if err := a.eng.SetProtected(prot); err != nil {
		t.Fatal(err)
	}
	a.lift(others[60].Prefix.String())
	if n, _ := fw.Unenforced(); n != 0 || !reaches(unbanFirst) {
		t.Fatalf("%d bans unenforced with room for all, protected address reachable: %v", n, reaches(unbanFirst))
	}
}

// Two permanent bans that the kernel merged into one range, and no bans.json.
func TestUnbanAppliedMeansReachable(t *testing.T) {
	reaches := loopbackHosts(t)
	if !reaches(unbanFirst) || !reaches(unbanSecond) {
		t.Fatal("no connection without a ban")
	}
	perm := func(a string) nft.Entry {
		return nft.Entry{Kind: nft.KindPerm, Prefix: netip.MustParsePrefix(a + "/32")}
	}
	tableHolding(t, []nft.Entry{perm(unbanFirst), perm(unbanSecond)})
	a := newAdmin(t)
	a.start()
	r := a.unban(unbanFirst)
	if r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_FAILED || !strings.Contains(r.GetDetail(), "unban 198.51.100.4/31") {
		t.Fatalf("UNBAN inside the range = %v", r)
	}
	if reaches(unbanFirst) {
		t.Fatal("reachable after a failed UNBAN")
	}
	if r := a.unban("198.51.100.4/31"); r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("UNBAN of the range = %v", r)
	}
	if !reaches(unbanFirst) || !reaches(unbanSecond) {
		t.Fatal("not reachable after APPLIED")
	}
}
