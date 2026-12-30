package engine

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/ioc"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// The server does not wait forever for its handlers, so one can come late.
func TestCommandAfterCloseChangesNothing(t *testing.T) {
	e := newEnv(t)
	e.expect(e.auto("b1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 600), okRes)
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	refuseAll := func() {
		t.Helper()
		before := len(e.fw.Calls())
		for _, req := range []*synapsev1.TurretRequest{
			e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600),
			e.auto("c2", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0),
			e.admin("c3", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0),
			e.auto("c4", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:4242", 0),
		} {
			if r := e.eng.Handle(req); r.GetResult() != failedRes || !strings.Contains(r.GetDetail(), errClosed.Error()) && !e.eng.observeOnly() {
				t.Errorf("%s: %s (%q)", r.GetId(), r.GetResult(), r.GetDetail())
			}
		}
		if n := len(e.fw.Calls()) - before; n != 0 || len(e.kills)+len(e.temps) != 0 {
			t.Errorf("%d firewall calls, kills %v, temp kills %v", n, e.kills, e.temps)
		}
	}
	saved, err := os.ReadFile(e.state + "/" + stateFile)
	if err != nil {
		t.Fatal(err)
	}
	refuseAll()
	if now, err := os.ReadFile(e.state + "/" + stateFile); err != nil || !bytes.Equal(now, saved) {
		t.Errorf("bans.json was %s, is %s (%v)", saved, now, err)
	}

	e.deps.Caps.NFTables = capability.Check{Status: capability.StatusUnavailable, Reason: "x"}
	e.start()
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	refuseAll()
}

// A ban that waits while Close runs comes too late as well.
func TestCloseWhileCommandWaits(t *testing.T) {
	e := newEnv(t)
	e.eng.mu.Lock()
	got := make(chan *synapsev1.TurretResponse, 1)
	req := e.auto("c1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600)
	go func() { got <- e.eng.Handle(req) }()
	time.Sleep(50 * time.Millisecond)
	e.eng.closed.Store(true) // as Close does before it lets go of the lock
	e.eng.mu.Unlock()
	if r := <-got; r.GetResult() != failedRes {
		t.Errorf("%s (%q)", r.GetResult(), r.GetDetail())
	}
	if e.fw.Has(nft.KindBan, pfx("203.0.113.9/32")) {
		t.Error("banned")
	}
}

// A kill that waited while Close ran must neither record its id nor kill.
func TestCloseWhileKillWaits(t *testing.T) {
	t.Run("waiting for IOC bundle", func(t *testing.T) {
		e := newEnv(t)
		waiting, release := make(chan struct{}), make(chan struct{})
		e.deps.IOC = func() (*ioc.Set, error) {
			close(waiting)
			<-release
			return &ioc.Set{}, nil
		}
		e.start()

		got := make(chan *synapsev1.TurretResponse, 1)
		req := e.auto("k-ioc", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:4242", 0)
		go func() { got <- e.eng.Handle(req) }()
		<-waiting
		if err := e.eng.Close(); err != nil {
			t.Fatal(err)
		}
		close(release)

		r := <-got
		if r.GetResult() != failedRes || !strings.Contains(r.GetDetail(), errClosed.Error()) {
			t.Fatalf("resp = %s (%q), want FAILED with %q", r.GetResult(), r.GetDetail(), errClosed)
		}
		if e.deps.Replay.Seen("k-ioc") {
			t.Error("command id was recorded after Close")
		}
		if len(e.temps) != 0 {
			t.Errorf("killed after Close: %v", e.temps)
		}
	})

	t.Run("waiting for place, KILL_PROCESS", func(t *testing.T) {
		e := newEnv(t)
		waiting, release := make(chan struct{}), make(chan struct{})
		orig := e.deps.Kill
		e.deps.Kill = func(pid int, exe string, start uint64, begin func() error) error {
			close(waiting)
			<-release
			return orig(pid, exe, start, begin)
		}
		e.start()

		got := make(chan *synapsev1.TurretResponse, 1)
		req := e.admin("k-proc", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0)
		go func() { got <- e.eng.Handle(req) }()
		<-waiting
		if err := e.eng.Close(); err != nil {
			t.Fatal(err)
		}
		close(release)

		r := <-got
		if r.GetResult() != failedRes || !strings.Contains(r.GetDetail(), errClosed.Error()) {
			t.Fatalf("resp = %s (%q), want FAILED with %q", r.GetResult(), r.GetDetail(), errClosed)
		}
		if e.deps.Replay.Seen("k-proc") {
			t.Error("command id was recorded after Close")
		}
		if len(e.kills) != 0 {
			t.Errorf("killed after Close: %v", e.kills)
		}
	})

	t.Run("waiting for place, KILL_TEMP_MALWARE", func(t *testing.T) {
		e := newEnv(t)
		waiting, release := make(chan struct{}), make(chan struct{})
		orig := e.deps.KillTemp
		e.deps.KillTemp = func(pid int, s *ioc.Set, begin func() error) (string, string, error) {
			close(waiting)
			<-release
			return orig(pid, s, begin)
		}
		e.start()

		got := make(chan *synapsev1.TurretResponse, 1)
		req := e.auto("k-temp", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:4242", 0)
		go func() { got <- e.eng.Handle(req) }()
		<-waiting
		if err := e.eng.Close(); err != nil {
			t.Fatal(err)
		}
		close(release)

		r := <-got
		if r.GetResult() != failedRes || !strings.Contains(r.GetDetail(), errClosed.Error()) {
			t.Fatalf("resp = %s (%q), want FAILED with %q", r.GetResult(), r.GetDetail(), errClosed)
		}
		if e.deps.Replay.Seen("k-temp") {
			t.Error("command id was recorded after Close")
		}
		if len(e.temps) != 0 {
			t.Errorf("killed after Close: %v", e.temps)
		}
	})
}

// Close on a full or broken disk is an error only if something is not saved.
func TestCloseWithNothingUnsaved(t *testing.T) {
	ban := func(e *env, id, ip string) *synapsev1.TurretRequest {
		return e.auto(id, synapsev1.Action_ACTION_BAN_TEMP, ip, 600)
	}
	for name, tc := range map[string]struct {
		before func(e *env)
		lost   bool
	}{
		"saved": {func(*env) {}, false},
		"unban that was not applied": {func(e *env) {
			e.expect(e.auto("u", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), failedRes)
		}, false},
		"ban that was not saved": {func(e *env) {
			e.expect(ban(e, "b2", "203.0.113.6"), okRes)
		}, true},
		"failed unban after it": {func(e *env) {
			e.expect(ban(e, "b2", "203.0.113.6"), okRes)
			e.expect(e.auto("u", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0), failedRes)
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.expect(ban(e, "b1", "203.0.113.5"), okRes)
			if err := os.Rename(e.state, e.state+".away"); err != nil { // nothing can be written now
				t.Fatal(err)
			}
			tc.before(e)
			if err := e.eng.Close(); (err != nil) != tc.lost {
				t.Errorf("err = %v, want one: %v", err, tc.lost)
			}
		})
	}
}
