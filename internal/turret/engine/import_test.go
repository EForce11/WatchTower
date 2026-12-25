package engine

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/nft"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// restartOn closes the engine and starts it on another firewall. It returns
// what the start logged.
func (e *env) restartOn(fw *nft.Fake) string {
	e.t.Helper()
	if err := e.eng.Close(); err != nil {
		e.t.Fatal(err)
	}
	return e.startOn(fw, fw)
}

// restartFresh starts the engine on fw without a Close before it, which would
// write bans.json.
func (e *env) restartFresh(fw *nft.Fake) string { e.t.Helper(); return e.startOn(fw, fw) }

func (e *env) startOn(fake *nft.Fake, fw nft.Firewall) string {
	e.t.Helper()
	var logs bytes.Buffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.fw, e.deps.FW = fake, fw
	e.start()
	return logs.String()
}

// kernelWith returns the kernel state a lost bans.json leaves behind.
func (e *env) kernelWith(entries ...nft.Entry) *nft.Fake {
	e.t.Helper()
	fw := nft.NewFakeAt(e.clk.Now)
	if err := fw.Replace(entries); err != nil {
		e.t.Fatal(err)
	}
	return nft.NewFakeFrom(fw)
}

func (e *env) stateFile() string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.state, stateFile))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func TestKernelStateIsImportedWithoutStateFile(t *testing.T) {
	e := newEnv(t)
	end := e.clk.Now().Add(time.Hour + time.Millisecond)
	e.restartFresh(e.kernelWith( // no bans.json
		nft.Entry{Kind: nft.KindBan, Prefix: pfx("203.0.113.0/28"), Deadline: end},
		nft.Entry{Kind: nft.KindBan, Prefix: pfx("2001:db8::1/128"), Deadline: end},
		nft.Entry{Kind: nft.KindRateLimit, Prefix: pfx("203.0.113.50/32"), Deadline: end},
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("198.51.100.1/32")},
		// Two bans, one interval in the kernel.
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("198.51.100.4/32")},
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("198.51.100.5/32")},
	))
	saved := e.stateFile() // right after the start, not only on Close
	for range 2 {
		// The kernel state is gone too: only bans.json can bring the bans back.
		e.restartOn(nft.NewFakeAt(e.clk.Now))
		for _, w := range []struct {
			kind nft.Kind
			addr string
		}{
			{nft.KindBan, "203.0.113.15"}, {nft.KindBan, "2001:db8::1"}, {nft.KindRateLimit, "203.0.113.50"},
			{nft.KindPerm, "198.51.100.1"}, {nft.KindPerm, "198.51.100.4"}, {nft.KindPerm, "198.51.100.5"},
		} {
			got, ok := e.fw.Expiry(w.kind, netip.MustParseAddr(w.addr))
			if !ok || (w.kind != nft.KindPerm && (got.Before(end) || got.After(end.Add(time.Second)))) {
				t.Errorf("%s %s: blocked %v until %v, want until %v", w.kind, w.addr, ok, got, end)
			}
		}
		if now := e.stateFile(); now != saved {
			t.Fatalf("bans.json changed from %s to %s", saved, now)
		}
	}
	for i, addr := range []string{"198.51.100.1", "198.51.100.4"} {
		e.expectDetail(e.auto(fmt.Sprintf("auto%d", i), synapsev1.Action_ACTION_UNBAN, addr, 0), safetyRef, "permanent ban requires admin to lift")
	}
	e.expect(e.admin("admin", synapsev1.Action_ACTION_UNBAN, "198.51.100.1", 0), okRes)
	if e.fw.Blocked(nft.KindPerm, netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("still blocked after an admin UNBAN")
	}
}

// An automation key may still lift its own ban inside a permanent one.
func TestAutomationUnbansInsidePermanentRange(t *testing.T) {
	e := newEnv(t)
	e.expect(e.admin("p", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.0/28", 0), okRes)
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60), okRes)
	e.expect(e.auto("u1", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), okRes)
	e.expect(e.auto("u2", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), safetyRef)
}

func TestImportSkipsProtectedAddresses(t *testing.T) {
	e := newEnv(t)
	logs := e.restartFresh(e.kernelWith(
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("10.8.0.4/32")},     // in the management tunnel
		nft.Entry{Kind: nft.KindPerm, Prefix: pfx("192.168.1.22/31")}, // .23 is this host
		nft.Entry{Kind: nft.KindBan, Prefix: pfx("203.0.113.1/32"), Deadline: e.clk.Now().Add(time.Hour)},
	))
	for _, p := range []string{"10.8.0.4/32", "192.168.1.23/32"} {
		if !strings.Contains(logs, "prefix="+p) {
			t.Errorf("%s is not in the log: %s", p, logs)
		}
	}
	state := e.stateFile()
	for p, want := range map[string]bool{
		"10.8.0.4/32": false, "192.168.1.23/32": false, "192.168.1.22/31": false,
		"192.168.1.22/32": true, "203.0.113.1/32": true, // the neighbor's ban stays
	} {
		if strings.Contains(state, p) != want {
			t.Errorf("%s in bans.json: %v, want %v: %s", p, !want, want, state)
		}
	}
	for a, want := range map[string]bool{"10.8.0.4": false, "192.168.1.23": false, "192.168.1.22": true} {
		if e.fw.Blocked(nft.KindPerm, netip.MustParseAddr(a)) != want {
			t.Errorf("%s blocked: %v, want %v", a, !want, want)
		}
	}
}

func TestFirstRunImportsNothing(t *testing.T) {
	e := newEnv(t)
	if _, err := os.Stat(filepath.Join(e.state, stateFile)); !os.IsNotExist(err) {
		t.Fatalf("bans.json written on an empty first start: %v", err)
	}
}

// fullFirewall has no room for the persisted bans.
type fullFirewall struct{ *nft.Fake }

func (fullFirewall) Replace([]nft.Entry) error {
	return fmt.Errorf("2 of 2 bans are not enforced: %w", nft.ErrTooLarge)
}

func TestStartContinuesWithTooManyBans(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.1", 600), okRes)
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.2", 600), okRes)
	saved := e.stateFile()
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	fake := nft.NewFakeAt(e.clk.Now)
	logs := e.startOn(fake, fullFirewall{fake})
	if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "2 of 2 bans are not enforced") {
		t.Fatalf("log = %s", logs)
	}
	if len(fake.Allow()) == 0 {
		t.Fatal("the allow list was not installed")
	}
	// The records are kept for a start with more room.
	e.restartOn(nft.NewFakeAt(e.clk.Now))
	if e.stateFile() != saved || !e.fw.Has(nft.KindBan, pfx("203.0.113.1/32")) || !e.fw.Has(nft.KindBan, pfx("203.0.113.2/32")) {
		t.Fatalf("bans lost: %s", e.stateFile())
	}
}

func TestBanThatDoesNotFitIsFailed(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("a", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.1", 600), okRes)
	saved := e.stateFile()
	e.fw.FailNext(nft.ErrTooLarge)
	e.expectDetail(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.2", 600), failedRes, "firewall: "+nft.ErrTooLarge.Error())
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if e.stateFile() != saved {
		t.Fatalf("bans.json changed: %s", e.stateFile())
	}
}
