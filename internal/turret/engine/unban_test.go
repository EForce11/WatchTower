package engine

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const unbanAction = synapsev1.Action_ACTION_UNBAN

func (e *env) blocked(addr string) bool {
	a := netip.MustParseAddr(addr)
	return e.fw.Blocked(nft.KindBan, a) || e.fw.Blocked(nft.KindPerm, a)
}

// expectNotLifted sends an UNBAN that must be answered with want, name every
// part of detail, and change neither the firewall nor bans.json.
func (e *env) expectNotLifted(req *synapsev1.TurretRequest, addr string, want synapsev1.TurretResult, detail ...string) {
	e.t.Helper()
	saved := e.stateFile()
	r := e.expect(req, want)
	for _, d := range detail {
		if !strings.Contains(r.GetDetail(), d) {
			e.t.Errorf("detail = %q, want it to name %q", r.GetDetail(), d)
		}
	}
	if !e.blocked(addr) {
		e.t.Errorf("%s is not blocked anymore", addr)
	}
	if now := e.stateFile(); now != saved {
		e.t.Errorf("bans.json changed from %s to %s", saved, now)
	}
}

func TestUnbanInsideMergedPermanentRange(t *testing.T) {
	e := newEnv(t)
	e.restartFresh(e.kernelWith(
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("198.51.100.4/32")},
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("198.51.100.5/32")},
	))
	e.expectNotLifted(e.auto("a", unbanAction, "198.51.100.4", 0), "198.51.100.4", safetyRef, "permanent ban requires admin to lift")
	e.expectNotLifted(e.admin("b", unbanAction, "198.51.100.4", 0), "198.51.100.4", failedRes, "198.51.100.4/31", "perm", "never expires", "unban 198.51.100.4/31")
	e.expect(e.admin("c", unbanAction, "198.51.100.4/31", 0), okRes)
	if e.blocked("198.51.100.4") || e.blocked("198.51.100.5") {
		t.Fatal("still blocked after APPLIED")
	}
}

func TestUnbanInsideMergedTemporaryRange(t *testing.T) {
	e := newEnv(t)
	end := e.clk.Now().Add(time.Hour)
	e.restartFresh(e.kernelWith(
		nft.Entry{Kind: nft.KindBan, Prefix: pfx("198.51.100.4/32"), Deadline: end},
		nft.Entry{Kind: nft.KindBan, Prefix: pfx("198.51.100.5/32"), Deadline: end},
	))
	e.expectNotLifted(e.auto("a", unbanAction, "198.51.100.4", 0), "198.51.100.4", failedRes,
		"198.51.100.4/31", "ban", end.UTC().Format(time.RFC3339), "unban 198.51.100.4/31")
	e.expect(e.auto("b", unbanAction, "198.51.100.4/31", 0), okRes)
	if e.blocked("198.51.100.4") {
		t.Fatal("still blocked after APPLIED")
	}
}

// A record of its own does not help while a wider ban blocks the address.
func TestUnbanUnderWiderBan(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("b1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 600), okRes)
	e.expect(e.auto("b2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.0/28", 60), okRes)
	e.expectNotLifted(e.auto("u1", unbanAction, "203.0.113.5", 0), "203.0.113.5", failedRes, "unban 203.0.113.0/28")
	e.expect(e.admin("p", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.0/24", 0), okRes)
	e.expectNotLifted(e.auto("u2", unbanAction, "203.0.113.5", 0), "203.0.113.5", safetyRef, "permanent ban requires admin to lift")
	e.expectNotLifted(e.admin("u3", unbanAction, "203.0.113.5", 0), "203.0.113.5", failedRes, "unban 203.0.113.0/24")
	e.expect(e.admin("u4", unbanAction, "203.0.113.0/24", 0), okRes)
	// The /28 is over by itself; only the exact record is left.
	e.clk.Advance(61 * time.Second)
	e.expectDetail(e.auto("u5", unbanAction, "203.0.113.5", 0), okRes, "unban 203.0.113.5/32")
	if e.blocked("203.0.113.5") {
		t.Fatal("still blocked after APPLIED")
	}
}

func TestUnbanRangeSaysWhatRemains(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("b1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.0/28", 60), okRes)
	e.expect(e.auto("b2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60), okRes)
	e.expect(e.admin("b3", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.6", 0), okRes)
	e.expect(e.auto("b4", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.77", 60), okRes)
	e.expectDetail(e.auto("u", unbanAction, "203.0.113.0/28", 0), okRes, "unban 203.0.113.0/28; 2 narrower ban(s) inside it stay recorded and enforced, or will be when there is room: unban them too to lift them")
	if e.blocked("203.0.113.1") || !e.blocked("203.0.113.5") || !e.blocked("203.0.113.6") {
		t.Fatal("want only the /28 lifted")
	}
	e.expectDetail(e.auto("none", unbanAction, "203.0.113.200", 0), okRes, "unban 203.0.113.200/32") // never banned
}

// tightFirewall has room for a single ban while full is set.
type tightFirewall struct {
	*nft.Fake
	full     atomic.Bool
	left     atomic.Int32
	replaces atomic.Int32
	onExpiry func(error)
}

func (f *tightFirewall) Replace(es []nft.Entry) error {
	f.replaces.Add(1)
	if !f.full.Load() || len(es) < 2 {
		f.left.Store(0)
		return f.Fake.Replace(es)
	}
	f.left.Store(int32(len(es) - 1))
	if err := f.Fake.Replace(es[:1]); err != nil {
		return err
	}
	f.LeaveOut(es[1:])
	return fmt.Errorf("%w: %d of %d bans are not enforced", nft.ErrTooLarge, len(es)-1, len(es))
}

func (f *tightFirewall) Unenforced() (n int, reason error) {
	return int(f.left.Load()), nft.ErrTooLarge
}
func (f *tightFirewall) OnExpiry(fn func(error)) { f.onExpiry = fn }

// A ban that leaves others without room is known right away, not only when the
// next expiry looks.
func TestBanReportsUnenforcedBans(t *testing.T) {
	e := newEnv(t)
	e.fw.LeaveOut([]nft.Entry{{Kind: nft.KindBan, Prefix: pfx("203.0.113.9/32"), Deadline: e.clk.Now().Add(time.Hour)}})
	res := e.expect(e.auto("b1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60), okRes)
	if !strings.Contains(res.GetDetail(), "1 recorded ban(s) are not enforced now") {
		t.Errorf("detail = %q", res.GetDetail())
	}
	e.eng.mu.Lock()
	defer e.eng.mu.Unlock()
	if e.eng.syncErr == "" || e.eng.retry == nil {
		t.Error("no sync is due")
	}
}

// keptTable restarts on the merged kernel state of two bans, .4 and .5, with
// room for only one of them.
func (e *env) keptTable() *tightFirewall {
	e.t.Helper()
	e.expect(e.auto("k1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.4", 600), okRes)
	e.expect(e.auto("k2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 600), okRes)
	if err := e.eng.Close(); err != nil {
		e.t.Fatal(err)
	}
	fw := &tightFirewall{Fake: nft.NewFakeFrom(e.fw)}
	fw.full.Store(true)
	if logs := e.startOn(fw.Fake, fw); !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "1 of 2 bans are not enforced") {
		e.t.Fatalf("log = %s", logs)
	}
	return fw
}

func TestUnbanWhileBansDoNotFit(t *testing.T) {
	e := newEnv(t)
	e.keptTable()
	r := e.expect(e.auto("u", unbanAction, "203.0.113.4", 0), okRes)
	if !strings.Contains(r.GetDetail(), "1 recorded ban(s) are not enforced now") {
		t.Errorf("detail = %q", r.GetDetail())
	}
	if e.blocked("203.0.113.4") {
		t.Fatal("still blocked after APPLIED")
	}
	if s := e.stateFile(); strings.Contains(s, "203.0.113.4/32") || !strings.Contains(s, "203.0.113.5/32") {
		t.Fatalf("bans.json = %s", s)
	}
}

// A ban can be wider than any command may add: the kernel merged two /16.
func TestUnbanImportedRangeWiderThanBansMayBe(t *testing.T) {
	e := newEnv(t)
	e.restartFresh(e.kernelWith(
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("198.18.0.0/16")},
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("198.19.0.0/16")},
	))
	e.expectNotLifted(e.admin("a", unbanAction, "198.18.0.1", 0), "198.18.0.1", failedRes, "unban 198.18.0.0/15 instead")
	e.expect(e.admin("b", unbanAction, "198.18.0.0/15", 0), okRes)
	if e.blocked("198.18.0.1") {
		t.Fatal("still blocked after APPLIED")
	}
	e.expect(e.admin("c", synapsev1.Action_ACTION_BAN_PERM, "198.18.0.0/15", 0), safetyRef)
}

func TestFirewallTroubleDoesNotPostponeSync(t *testing.T) {
	old := syncRetry
	t.Cleanup(func() { syncRetry = old })
	syncRetry = 300 * time.Millisecond
	e := newEnv(t)
	fw := &tightFirewall{Fake: nft.NewFakeAt(e.clk.Now)}
	e.startOn(fw.Fake, fw)
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.4", 600), okRes)
	n := 0
	waitFor(t, "a sync in spite of new trouble every few milliseconds", func() bool {
		n++
		e.fw.FailNext(nft.ErrOutcomeUnknown)
		e.eng.Handle(e.auto(fmt.Sprintf("t%d", n), synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 600))
		return fw.replaces.Load() > 0
	})
}

func TestExpiryTroubleStartsSync(t *testing.T) {
	retryFast(t)
	e := newEnv(t)
	fw := &tightFirewall{Fake: nft.NewFakeAt(e.clk.Now)}
	e.startOn(fw.Fake, fw)
	fw.onExpiry(nft.ErrTooLarge)
	waitFor(t, "a sync", func() bool { return fw.replaces.Load() > 0 })
}

// A recorded ban that is not in the kernel yet may cover an address that is
// protected since: the allow list must be there first.
func TestSyncInstallsStaleAllowListFirst(t *testing.T) {
	retryFast(t)
	e := newEnv(t)
	fw := e.keptTable()
	var mu sync.Mutex
	refuse := true
	fw.OnCall(func(c nft.Call) {
		mu.Lock()
		defer mu.Unlock()
		if c.Op == "SetAllow" && refuse {
			fw.FailNext(errors.New("no allow list"))
		}
	})
	if err := e.eng.SetProtected(testProtectedWith(t, &e.deps.Cfg, "203.0.113.5")); err == nil {
		t.Fatal("SetProtected hid the failure")
	}
	fw.full.Store(false)
	n := fw.replaces.Load()
	waitFor(t, "a few syncs", func() bool { return fw.replaces.Load() >= n+3 })
	if e.blocked("203.0.113.5") {
		t.Fatal("bans were enforced before the allow list")
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	waitFor(t, "the bans", func() bool { return e.blocked("203.0.113.5") })
	if !slices.Contains(fw.Allow(), pfx("203.0.113.5/32")) {
		t.Fatalf("allow = %v", fw.Allow())
	}
}

// The ban on a protected address was left out, and a wider one covers it. The
// sync must not take it for enforced, or it would outlast the wider one.
func TestSyncKeepsBanUnderWiderOneOut(t *testing.T) {
	retryFast(t)
	e := newEnv(t)
	e.expect(e.auto("w", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.0/28", 1200), okRes)
	e.expect(e.auto("x", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 600), okRes)
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	fw := &tightFirewall{Fake: nft.NewFakeFrom(e.fw)}
	fw.full.Store(true)
	e.startOn(fw.Fake, fw)
	wide, narrow := pfx("203.0.113.0/28"), pfx("203.0.113.5/32")
	if !fw.Has(nft.KindBan, wide) || fw.Has(nft.KindBan, narrow) {
		t.Fatal("the test needs the wide ban enforced and the other one left out")
	}
	var refuse atomic.Bool
	refuse.Store(true)
	fw.OnCall(func(c nft.Call) {
		if c.Op == "SetAllow" && refuse.Load() {
			fw.FailNext(errors.New("no allow list"))
		}
	})
	if err := e.eng.SetProtected(testProtectedWith(t, &e.deps.Cfg, "203.0.113.5")); err == nil {
		t.Fatal("SetProtected hid the failure")
	}
	fw.full.Store(false)
	syncs := func() {
		t.Helper()
		n := fw.replaces.Load()
		waitFor(t, "a few syncs", func() bool { return fw.replaces.Load() >= n+3 })
	}
	syncs()
	e.expect(e.auto("u", unbanAction, "203.0.113.0/28", 0), okRes)
	if e.blocked("203.0.113.5") {
		t.Fatal("the left-out ban came in under the wider one")
	}
	syncs()
	if e.blocked("203.0.113.5") {
		t.Fatal("the left-out ban came in before the allow list")
	}
	refuse.Store(false)
	waitFor(t, "the ban", func() bool { return fw.Has(nft.KindBan, narrow) })
	if !slices.Contains(fw.Allow(), narrow) {
		t.Fatalf("allow = %v", fw.Allow())
	}
}

// retryFast makes engines started after it retry a failed sync often.
func retryFast(t *testing.T) {
	t.Helper()
	old := syncRetry
	t.Cleanup(func() { syncRetry = old })
	syncRetry = 20 * time.Millisecond
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestBansThatDidNotFitAreRetried(t *testing.T) {
	retryFast(t)
	e := newEnv(t)
	started := time.Now()
	fw := e.keptTable()
	waitFor(t, "a few retries", func() bool { return fw.replaces.Load() >= 4 })
	if n, most := fw.replaces.Load(), int32(time.Since(started)/syncRetry)+1; n > most {
		t.Fatalf("%d attempts in %v, want at most %d", n, time.Since(started), most)
	}
	fw.full.Store(false)
	waitFor(t, "the bans to be enforced", func() bool { return fw.Has(nft.KindBan, pfx("203.0.113.5/32")) })
	if err := e.eng.Close(); err != nil { // waits for a running retry
		t.Fatal(err)
	}
	n := fw.replaces.Load()
	time.Sleep(5 * syncRetry)
	if fw.replaces.Load() != n {
		t.Fatal("still retrying after a success and Close")
	}
}

func TestSyncIsLoggedOncePerReason(t *testing.T) {
	retryFast(t)
	e := newEnv(t)
	fw := e.keptTable()
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	fw.replaces.Store(0)
	e.start()
	waitFor(t, "a few retries", func() bool { return fw.replaces.Load() >= 4 })
	fw.full.Store(false)
	waitFor(t, "the bans to be enforced", func() bool { return fw.Has(nft.KindBan, pfx("203.0.113.5/32")) })
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if l := logs.String(); strings.Count(l, "not all bans are enforced") != 1 || strings.Count(l, "all bans are enforced again") != 1 {
		t.Fatalf("log = %s", l)
	}
}

// The firewall may have lifted or added the ban: a sync settles it.
func TestUnknownOutcomeIsRepaired(t *testing.T) {
	retryFast(t)
	e := newEnv(t)
	e.expect(e.auto("b1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 600), okRes)
	saved := e.stateFile()
	replaces := func() (n int) {
		for _, c := range e.fw.Calls() {
			if c.Op == "Replace" {
				n++
			}
		}
		return n
	}
	for i, req := range []*synapsev1.TurretRequest{
		e.auto("u", unbanAction, "203.0.113.5", 0),
		e.auto("b2", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.6", 600),
	} {
		e.fw.FailNext(nft.ErrOutcomeUnknown)
		e.expect(req, failedRes)
		waitFor(t, "a sync", func() bool { return replaces() > i })
		if e.stateFile() != saved || !e.blocked("203.0.113.5") || e.blocked("203.0.113.6") {
			t.Fatalf("request %d: firewall and bans.json do not agree: %s", i, e.stateFile())
		}
	}
}

// Neither the kernel nor bans.json holds the imported bans: the log must say
// so, and the next retry must save them.
func TestImportThatIsNeitherSavedNorEnforced(t *testing.T) {
	retryFast(t)
	e := newEnv(t)
	fake := e.kernelWith(
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("203.0.113.4/32")},
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("203.0.113.9/32")},
	)
	fw := &tightFirewall{Fake: fake}
	fw.full.Store(true)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.fw, e.deps.FW = fake, &stateGone{tightFirewall: fw, dir: e.state}
	e.start()
	waitFor(t, "bans.json", func() bool {
		b, err := os.ReadFile(e.state + "/" + stateFile)
		return err == nil && strings.Contains(string(b), "203.0.113.4/32")
	})
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if l := logs.String(); !strings.Contains(l, "lost if Turret stops before a save succeeds") || !strings.Contains(l, "saved_in_bans_json=false") {
		t.Fatalf("log = %s", l)
	}
}

// stateGone hides the state directory from the import until the first Replace.
type stateGone struct {
	*tightFirewall
	dir string
}

func (f *stateGone) Imported() []nft.Entry {
	if err := os.Rename(f.dir, f.dir+".away"); err != nil {
		panic(err)
	}
	return f.tightFirewall.Imported()
}

func (f *stateGone) Replace(es []nft.Entry) error {
	_ = os.Rename(f.dir+".away", f.dir) // fails after the first call
	return f.tightFirewall.Replace(es)
}

// eagerTrouble reports trouble as soon as it can, as an expiry during the start
// would.
type eagerTrouble struct{ *nft.Fake }

func (f *eagerTrouble) OnExpiry(fn func(error)) { go fn(nft.ErrTooLarge) }

// Meant for the race detector.
func TestExpiryTroubleDuringImport(t *testing.T) {
	for range 20 {
		e := newEnv(t)
		fake := e.kernelWith(nft.Entry{Kind: nft.KindPerm, Prefix: pfx("203.0.113.4/32")})
		e.startOn(fake, &eagerTrouble{fake})
		if err := e.eng.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Without a current allow list the firewall cannot get all recorded bans back,
// but an UNBAN must work even when the firewall's records were lost.
func TestUnbanWithStaleAllowListAndMergedRecords(t *testing.T) {
	e := newEnv(t)
	fw := e.keptTable() // holds .4, not .5
	fw.OnCall(func(c nft.Call) {
		if c.Op == "SetAllow" {
			fw.FailNext(errors.New("no allow list"))
		}
	})
	if err := e.eng.SetProtected(testProtectedWith(t, &e.deps.Cfg, "203.0.113.5")); err == nil {
		t.Fatal("SetProtected hid the failure")
	}
	fw.full.Store(false)
	fw.LoseRecords()
	e.expect(e.auto("u", unbanAction, "203.0.113.4", 0), okRes)
	if e.blocked("203.0.113.4") || e.blocked("203.0.113.5") {
		t.Fatal("want .4 lifted and .5 still left out")
	}
}
