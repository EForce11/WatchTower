package engine

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	noNFT      = "needs CAP_NET_ADMIN: operation not permitted"
	noNFTReply = "enforcement unavailable: " + noNFT
	noPidfd    = "unsupported on this kernel"
)

// observeOnly restarts e as the daemon does when nf_tables is unavailable.
func (e *env) observeOnly() {
	e.t.Helper()
	e.deps.FW = nil
	e.deps.Caps.NFTables = capability.Check{Status: capability.StatusUnavailable, Reason: noNFT}
	e.start()
}

func (e *env) withoutPidfd() {
	e.t.Helper()
	e.deps.Caps.Pidfd = capability.Check{Status: capability.StatusDegraded, Reason: "pidfd_open: function not implemented"}
	e.start()
}

func (e *env) expectDetail(req *synapsev1.TurretRequest, want synapsev1.TurretResult, detail string) {
	e.t.Helper()
	if r := e.expect(req, want); r.GetDetail() != detail {
		e.t.Fatalf("detail = %q, want %q", r.GetDetail(), detail)
	}
}

func TestObserveOnlyRefusesNetworkActions(t *testing.T) {
	e := newEnv(t)
	e.observeOnly()
	for name, req := range map[string]*synapsev1.TurretRequest{
		"ban temp":   e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 60),
		"ban perm":   e.admin("b", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.9", 0),
		"unban":      e.admin("c", synapsev1.Action_ACTION_UNBAN, "203.0.113.9", 0),
		"rate limit": e.auto("d", synapsev1.Action_ACTION_RATE_LIMIT, "203.0.113.9", 60),
	} {
		t.Run(name, func(t *testing.T) {
			e.expectDetail(req, failedRes, noNFTReply)
		})
	}
	for _, id := range []string{"a", "b", "c", "d"} {
		if e.deps.Replay.Seen(id) {
			t.Errorf("refused command %q burned its id", id)
		}
	}
}

func TestObserveOnlyKeepsVerificationOrder(t *testing.T) {
	e := newEnv(t)
	seen := e.auto("seen", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 60)
	e.expect(seen, okRes)
	e.withoutPidfd()
	e.observeOnly()

	forged := e.sign(e.admKey, e.autoPub, e.payload("f", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 60, 60))
	if r := e.expect(forged, sigRef); r.GetDetail() == noNFTReply {
		t.Fatal("badly signed command learned about capabilities")
	}
	e.expectDetail(&synapsev1.TurretRequest{}, safetyRef, "unsigned requests are not accepted")
	e.expect(seen, replayRef)
	// Policy still decides who may ask at all.
	if r := e.expect(e.auto("p", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.9", 0), safetyRef); r.GetDetail() == noNFTReply {
		t.Fatalf("detail = %q", r.GetDetail())
	}
	if r := e.expect(e.auto("k", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0), safetyRef); r.GetDetail() == noPidfd {
		t.Fatalf("detail = %q", r.GetDetail())
	}
}

func TestObserveOnlyStillKills(t *testing.T) {
	e := newEnv(t)
	e.observeOnly()
	e.expect(e.admin("k", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0), okRes)
	if len(e.kills) != 1 {
		t.Fatalf("kills = %v", e.kills)
	}
}

// bans.json is what a later start on a working kernel restores from, so an
// observe-only run must not rewrite it, not even to prune expired records.
func TestObserveOnlyLeavesBanStateUntouched(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("perm", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.1", 0), okRes)
	e.expect(e.auto("long", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.2", 600), okRes)
	e.expect(e.auto("short", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.3", 10), okRes)
	path := filepath.Join(e.state, stateFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(20 * time.Second) // "short" is expired now

	e.observeOnly()
	e.expect(e.auto("n", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.4", 60), failedRes)
	e.expect(e.admin("u", synapsev1.Action_ACTION_UNBAN, "203.0.113.1", 0), failedRes)
	if err := e.eng.SetProtected(testProtectedWith(t, &e.deps.Cfg, "203.0.113.90")); err != nil {
		t.Fatalf("SetProtected: %v", err)
	}
	if err := e.eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("bans.json changed (err=%v)\nbefore %s\nafter  %s", err, before, after)
	}

	e.fw = nft.NewFakeAt(e.clk.Now)
	e.deps.FW, e.deps.Caps = e.fw, fullCaps()
	e.start()
	if !e.fw.Has(nft.KindPerm, pfx("203.0.113.1/32")) || !e.fw.Has(nft.KindBan, pfx("203.0.113.2/32")) {
		t.Fatal("bans not restored after nf_tables came back")
	}
}

func TestObserveOnlyCreatesNoBanState(t *testing.T) {
	e := newEnv(t)
	e.observeOnly()
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.state, stateFile)); !os.IsNotExist(err) {
		t.Fatalf("bans.json exists: %v; an empty file would override kernel state on the next start", err)
	}
}

// A firewall handed over together with an "unavailable" report, including a
// nil pointer inside the interface, is never called.
func TestObserveOnlyIgnoresTypedNilFirewall(t *testing.T) {
	e := newEnv(t)
	e.deps.Caps.NFTables = capability.Check{Status: capability.StatusUnavailable, Reason: noNFT}
	e.deps.FW = (*nft.Fake)(nil)
	e.start()
	e.expectDetail(e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 60), failedRes, noNFTReply)
	if err := e.eng.SetProtected(e.deps.Protected); err != nil {
		t.Fatal(err)
	}
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
}

const noFlood = "probing dynamic set, limit and ct count rules: no such file"

// setFloodExprs restarts e with a given flood expression check and a firewall
// that starts empty, as after a reboot.
func (e *env) setFloodExprs(c capability.Check) {
	e.t.Helper()
	if err := e.eng.Close(); err != nil {
		e.t.Fatal(err)
	}
	e.fw = nft.NewFakeAt(e.clk.Now)
	e.deps.FW, e.deps.Caps.FloodExprs = e.fw, c
	e.start()
}

func TestRateLimitUnavailable(t *testing.T) {
	const reply = "rate limiting unavailable: " + noFlood
	const limited = "203.0.113.5"
	e := newEnv(t)
	done := e.auto("done", synapsev1.Action_ACTION_RATE_LIMIT, limited, 600)
	e.expect(done, okRes)
	e.setFloodExprs(capability.Check{Status: capability.StatusDegraded, Reason: noFlood})

	req := e.auto("rl", synapsev1.Action_ACTION_RATE_LIMIT, "203.0.113.6", 60)
	e.expectDetail(req, failedRes, reply)
	if e.deps.Replay.Seen("rl") {
		t.Error("refused command burned its id")
	}
	e.expect(done, replayRef)
	forged := e.sign(e.admKey, e.autoPub, e.payload("f", synapsev1.Action_ACTION_RATE_LIMIT, "203.0.113.6", 60, 60))
	if r := e.expect(forged, sigRef); r.GetDetail() == reply {
		t.Error("badly signed command learned about capabilities")
	}
	// Everything else on the network still works and saves the state.
	e.expect(e.auto("ban", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.7", 600), okRes)
	e.expect(e.admin("perm", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.8", 0), okRes)
	e.expect(e.admin("unban", synapsev1.Action_ACTION_UNBAN, "203.0.113.8", 0), okRes)

	e.setFloodExprs(capability.Check{Status: capability.StatusOK})
	if !e.fw.Has(nft.KindRateLimit, pfx(limited+"/32")) || !e.fw.Has(nft.KindBan, pfx("203.0.113.7/32")) {
		t.Fatal("rate limit or ban lost during the run without rate limiting")
	}
	e.expect(req, okRes)
}

// Without nf_tables the more fundamental reason is reported.
func TestRateLimitObserveOnlyReason(t *testing.T) {
	e := newEnv(t)
	e.deps.Caps.FloodExprs = capability.Check{Status: capability.StatusDegraded, Reason: noFlood}
	e.observeOnly()
	e.expectDetail(e.auto("a", synapsev1.Action_ACTION_RATE_LIMIT, "203.0.113.9", 60), failedRes, noNFTReply)
}

func TestLostKernelStateIsLoggedNotFatal(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("ban", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.7", 600), okRes)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.fw = nft.NewFakeAt(e.clk.Now)
	e.deps.FW = e.fw
	e.fw.FailNext(fmt.Errorf("%w: ban4: unexpected set type", nft.ErrStateLost))
	e.start()
	if l := logs.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "ban4") || !strings.Contains(l, "restored_from_bans_json=true") {
		t.Fatalf("log = %s", l)
	}
	if !e.fw.Has(nft.KindBan, pfx("203.0.113.7/32")) || len(e.fw.Allow()) == 0 {
		t.Fatal("bans.json and the allow list must be applied after a lossy rebuild")
	}
	// Any other failure still stops the start.
	d := e.deps
	e.fw.FailNext(errors.New("boom"))
	if _, err := New(d); err == nil {
		t.Fatal("New ignored a failed Ensure")
	}
}

func TestKillRefusedWithoutPidfd(t *testing.T) {
	e := newEnv(t)
	e.withoutPidfd()
	e.expectDetail(e.admin("k", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0), safetyRef, noPidfd)
	e.expectDetail(e.auto("m", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:4242", 0), safetyRef, noPidfd)
	if len(e.kills) != 0 || len(e.temps) != 0 {
		t.Fatalf("kill ran without pidfd: %v %v", e.kills, e.temps)
	}
	if e.deps.Replay.Seen("k") || e.deps.Replay.Seen("m") {
		t.Fatal("refused kill burned its id")
	}
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 60), okRes)
}

func TestNewRejectsMissingCapabilityReport(t *testing.T) {
	e := newEnv(t)
	d := e.deps
	d.Caps = capability.Report{}
	if _, err := New(d); err == nil {
		t.Fatal("New accepted a zero capability report")
	}
	d.Caps = fullCaps()
	d.Caps.Pidfd = capability.Check{}
	if _, err := New(d); err == nil {
		t.Fatal("New accepted an incomplete capability report")
	}
}
