package engine

import (
	"cmp"
	"context"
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
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// tableEnv is an env with two bans and a log.
func tableEnv(t *testing.T) (*env, *testenv.LogBuffer) {
	t.Helper()
	e := newEnv(t)
	logs := &testenv.LogBuffer{}
	e.deps.Log = slog.New(slog.NewTextHandler(logs, nil))
	e.start()
	e.expect(e.auto("b1", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.4", 600), okRes)
	e.expect(e.admin("b2", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), okRes)
	return e, logs
}

func (e *env) calls(op string) (n int) {
	for _, c := range e.fw.Calls() {
		if c.Op == op {
			n++
		}
	}
	return n
}

func mustLog(t *testing.T, logs *testenv.LogBuffer, n int, level, what string) {
	t.Helper()
	got := 0
	for l := range strings.Lines(logs.String()) {
		if strings.Contains(l, "level="+level) && strings.Contains(l, what) {
			got++
		}
	}
	if got != n {
		t.Fatalf("%d %s lines with %q, want %d:\n%s", got, level, what, n, logs.String())
	}
}

func (e *env) mustBeRestored() {
	e.t.Helper()
	if !e.blocked("203.0.113.4") || !e.blocked("203.0.113.5") {
		e.t.Fatal("the bans are not back")
	}
	if !slices.Contains(e.fw.Allow(), pfx("10.8.0.0/24")) {
		e.t.Fatalf("allow = %v", e.fw.Allow())
	}
	if err := e.fw.Verify(); err != nil {
		e.t.Fatal(err)
	}
}

func TestCheckTableReinstalls(t *testing.T) {
	for name, tc := range map[string]struct {
		err error
		log string
	}{
		"missing": {nft.ErrNoTable, "another program removed the firewall table: nothing was enforced"},
		"changed": {nft.ErrTableChanged, "another program changed the firewall table"},
	} {
		t.Run(name, func(t *testing.T) {
			e, logs := tableEnv(t)
			if err := e.eng.CheckTable(); err != nil || e.calls("Reinstall") != 0 {
				t.Fatalf("intact table: err = %v, %d reinstalls", err, e.calls("Reinstall"))
			}
			saved := e.stateFile()
			e.fw.Break(tc.err)
			if err := e.eng.CheckTable(); err != nil {
				t.Fatal(err)
			}
			e.mustBeRestored()
			mustLog(t, logs, 1, "ERROR", tc.log)
			mustLog(t, logs, 1, "INFO", "firewall table reinstalled")
			if e.stateFile() != saved {
				t.Fatalf("bans.json changed: %s", e.stateFile())
			}
			// The next time is news again.
			e.fw.Break(tc.err)
			if err := e.eng.CheckTable(); err != nil {
				t.Fatal(err)
			}
			mustLog(t, logs, 2, "ERROR", tc.log)
		})
	}
}

// failReinstall makes every reinstall fail while the returned flag is set.
func (e *env) failReinstall() *atomic.Bool {
	var on atomic.Bool
	on.Store(true)
	e.fw.OnCall(func(c nft.Call) {
		if c.Op == "Reinstall" && on.Load() {
			e.fw.FailNext(errors.New("kernel says no"))
		}
	})
	return &on
}

func TestFailedReinstallIsLoggedOncePerInterval(t *testing.T) {
	old := syncRetry
	t.Cleanup(func() { syncRetry = old })
	syncRetry = time.Hour
	e, logs := tableEnv(t)
	fail := e.failReinstall()
	e.fw.Break(nft.ErrNoTable)
	for i := range 3 {
		if err := e.eng.CheckTable(); err == nil {
			t.Fatal("a failed reinstall was reported as success")
		}
		e.expect(e.auto(fmt.Sprintf("n%d", i), synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600), failedRes)
	}
	mustLog(t, logs, 1, "ERROR", "another program removed the firewall table")
	mustLog(t, logs, 1, "ERROR", "kernel says no")
	e.eng.mu.Lock()
	e.eng.tableFailedLog = e.eng.tableFailedLog.Add(-time.Hour) // an interval later
	e.eng.mu.Unlock()
	_ = e.eng.CheckTable()
	mustLog(t, logs, 2, "ERROR", "kernel says no")

	fail.Store(false)
	if err := e.eng.CheckTable(); err != nil {
		t.Fatal(err)
	}
	e.mustBeRestored()
	if e.blocked("203.0.113.9") {
		t.Fatal("a ban that was answered with FAILED is enforced")
	}
}

func TestCommandsWithMissingTable(t *testing.T) {
	t.Run("ban", func(t *testing.T) {
		e, _ := tableEnv(t)
		e.fw.Break(nft.ErrNoTable)
		e.expect(e.auto("n", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600), okRes)
		e.mustBeRestored()
		if !e.blocked("203.0.113.9") {
			t.Fatal("APPLIED, but not blocked")
		}
	})
	for name, broken := range map[string]error{"missing": nft.ErrNoTable, "changed": nft.ErrTableChanged} {
		t.Run("unban, "+name, func(t *testing.T) {
			e, _ := tableEnv(t)
			e.fw.Break(broken)
			e.expectDetail(e.auto("u", unbanAction, "203.0.113.4", 0), okRes, "unban 203.0.113.4/32")
			if e.blocked("203.0.113.4") || !e.blocked("203.0.113.5") {
				t.Fatal("want exactly the other ban restored")
			}
		})
	}
	// Following the answers must lead somewhere without a table too.
	t.Run("unban, no reinstall", func(t *testing.T) {
		e, _ := tableEnv(t)
		e.expect(e.auto("w", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.0/28", 600), okRes)
		fail := e.failReinstall()
		e.fw.Break(nft.ErrNoTable)
		if r := e.expect(e.auto("u1", unbanAction, "203.0.113.4", 0), failedRes); !strings.Contains(r.GetDetail(), "unban 203.0.113.0/28 instead") {
			t.Fatalf("detail = %q", r.GetDetail())
		}
		for i, p := range []string{"203.0.113.0/28", "203.0.113.4"} {
			r := e.expect(e.auto(fmt.Sprintf("u2%d", i), unbanAction, p, 0), okRes)
			if !strings.Contains(r.GetDetail(), "nothing is enforced now") {
				t.Fatalf("detail = %q", r.GetDetail())
			}
		}
		if s := e.stateFile(); strings.Contains(s, "203.0.113.4/32") || strings.Contains(s, "/28") {
			t.Fatalf("bans.json = %s", s)
		}
		fail.Store(false)
		if err := e.eng.CheckTable(); err != nil {
			t.Fatal(err)
		}
		if e.blocked("203.0.113.4") || !e.blocked("203.0.113.5") {
			t.Fatal("want exactly the other ban restored")
		}
	})
	// The kernel may still enforce the ban then.
	t.Run("unban, changed, no reinstall", func(t *testing.T) {
		e, _ := tableEnv(t)
		e.failReinstall()
		e.fw.Break(nft.ErrTableChanged)
		e.expectNotLifted(e.auto("u", unbanAction, "203.0.113.4", 0), "203.0.113.4", failedRes)
	})
}

// Another program can put a saved table with the ban in it back between the
// Remove and a reinstall that fails. Then the ban is not lifted.
func TestUnbanWhileOldTableComesBack(t *testing.T) {
	e, _ := tableEnv(t)
	e.fw.Break(nft.ErrNoTable)
	e.fw.OnCall(func(c nft.Call) {
		switch c.Op {
		case "Verify":
			e.fw.Break(nft.ErrTableChanged)
		case "Reinstall":
			e.fw.FailNext(errors.New("kernel says no"))
		}
	})
	e.expect(e.auto("u", unbanAction, "203.0.113.4", 0), failedRes)
	if s := e.stateFile(); !strings.Contains(s, "203.0.113.4/32") {
		t.Fatalf("bans.json lost a ban that is still enforced: %s", s)
	}
}

func TestSetProtectedWithMissingTable(t *testing.T) {
	e, _ := tableEnv(t)
	e.fw.Break(nft.ErrNoTable)
	if err := e.eng.SetProtected(testProtectedWith(t, &e.deps.Cfg, "203.0.113.200")); err != nil {
		t.Fatal(err)
	}
	e.mustBeRestored()
	if !slices.Contains(e.fw.Allow(), pfx("203.0.113.200/32")) {
		t.Fatalf("allow = %v, want the new list", e.fw.Allow())
	}
}

func TestSyncWithMissingTable(t *testing.T) {
	retryFast(t)
	e, _ := tableEnv(t)
	fail := e.failReinstall()
	e.fw.Break(nft.ErrNoTable)
	e.eng.expiryTrouble(nft.ErrTooLarge) // starts the sync
	waitFor(t, "a few attempts", func() bool { return e.calls("Reinstall") >= 3 })
	fail.Store(false)
	waitFor(t, "the table", func() bool { return e.fw.Verify() == nil })
	e.mustBeRestored()
}

func TestExpiryWithMissingTable(t *testing.T) {
	e, _ := tableEnv(t)
	e.fw.Break(nft.ErrNoTable)
	e.eng.expiryTrouble(fmt.Errorf("expiry: %w", nft.ErrNoTable))
	e.mustBeRestored()
}

func TestOffendersWithMissingTable(t *testing.T) {
	e, _ := tableEnv(t)
	fail := e.failReinstall()
	e.fw.Break(nft.ErrNoTable)
	for range 5 { // the poll runs every second; a failed attempt is not repeated that often
		if _, err := e.eng.Offenders(context.Background()); !errors.Is(err, nft.ErrNoTable) {
			t.Fatalf("err = %v", err)
		}
	}
	if n := e.calls("Reinstall"); n != 1 {
		t.Fatalf("%d attempts, want 1", n)
	}
	fail.Store(false)
	if err := e.eng.CheckTable(); err != nil {
		t.Fatal(err)
	}
	e.fw.Break(nft.ErrNoTable)
	if _, err := e.eng.Offenders(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.mustBeRestored()
}

func (e *env) panicFlush() {
	e.t.Helper()
	if err := panicflag.Set(e.marker); err != nil {
		e.t.Fatal(err)
	}
	e.fw.Break(nft.ErrNoTable)
}

func TestPanicFlushStaysEffective(t *testing.T) {
	retryFast(t)
	e, logs := tableEnv(t)
	e.panicFlush()
	for range 3 {
		if err := e.eng.CheckTable(); err == nil {
			t.Fatal("no error although nothing is enforced")
		}
	}
	e.eng.expiryTrouble(nft.ErrTooLarge) // a sync, then whatever it starts
	time.Sleep(5 * syncRetry)
	e.eng.expiryTrouble(nft.ErrNoTable)
	if err := e.eng.SetProtected(testProtectedWith(t, &e.deps.Cfg, "203.0.113.200")); err != nil {
		t.Fatalf("SetProtected would be retried forever: %v", err)
	}
	if _, err := e.eng.Offenders(context.Background()); err == nil {
		t.Fatal("listing without a table must fail")
	}
	r := e.expect(e.auto("n", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600), failedRes)
	if !strings.Contains(r.GetDetail(), "panic-flush") {
		t.Fatalf("detail = %q", r.GetDetail())
	}
	e.expect(e.auto("p", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.200", 600), safetyRef) // the new set counts
	e.expect(e.auto("u", unbanAction, "203.0.113.4", 0), okRes)
	if n := e.calls("Reinstall"); n != 0 {
		t.Fatalf("%d reinstalls after panic-flush", n)
	}
	mustLog(t, logs, 1, "WARN", `msg="enforcement is off because of panic-flush until wt-turret is restarted"`)
	mustLog(t, logs, 0, "ERROR", "another program")

	// A restart, which removes the marker, enforces what is recorded.
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.deps.Panic.Clear(panicflag.Now()); err != nil {
		t.Fatal(err)
	}
	e.start()
	if e.blocked("203.0.113.4") || !e.blocked("203.0.113.5") {
		t.Fatal("want what bans.json holds")
	}
}

// Nobody can tell then whether panic-flush was used. It must not be undone, and
// what is enforced must not end.
func TestMarkerFileRemoved(t *testing.T) {
	e, logs := tableEnv(t)
	if err := os.Remove(e.marker); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.eng.CheckTable(); !errors.Is(err, panicflag.ErrGone) {
			t.Fatalf("err = %v", err)
		}
	}
	e.mustBeRestored() // it never went away
	e.expect(e.auto("n", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600), okRes)
	e.panicFlush()
	_ = e.eng.CheckTable()
	r := e.expect(e.auto("o", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.10", 600), failedRes)
	if n := e.calls("Reinstall"); n != 0 || !strings.Contains(r.GetDetail(), "restart wt-turret") {
		t.Fatalf("%d reinstalls, %q", n, r.GetDetail())
	}
	mustLog(t, logs, 1, "ERROR", "panic-flush cannot be noticed")
}

// panic-flush can run between the daemon's look at the marker and its reinstall.
func TestPanicFlushDuringReinstall(t *testing.T) {
	for name, answer := range map[string]error{"answered": nil, "lost answer": nft.ErrOutcomeUnknown, "too large": nft.ErrTooLarge} {
		t.Run(name, func(t *testing.T) {
			e, _ := tableEnv(t)
			e.deps.FW = &lateAnswer{Fake: e.fw, err: answer}
			e.start()
			e.fw.Break(nft.ErrNoTable)
			e.fw.OnCall(func(c nft.Call) {
				if c.Op == "Reinstall" {
					e.panicFlush()
				}
			})
			if err := e.eng.CheckTable(); err == nil {
				t.Fatal("no error although nothing is enforced")
			}
			if err := e.fw.Verify(); !errors.Is(err, nft.ErrNoTable) {
				t.Fatalf("the table came back after panic-flush: %v", err)
			}
		})
	}
}

// lateAnswer reinstalls, but returns err.
type lateAnswer struct {
	*nft.Fake
	err error
}

func (f *lateAnswer) Reinstall(allow []netip.Prefix, entries []nft.Entry) error {
	return errors.Join(f.Fake.Reinstall(allow, entries), f.err)
}

// If that removal fails it must be tried again.
func TestPanicFlushDuringReinstallIsRepeated(t *testing.T) {
	e, _ := tableEnv(t)
	flushes := 0
	e.deps.FW = &stubbornFlush{Fake: e.fw, flushes: &flushes}
	e.start()
	e.fw.Break(nft.ErrNoTable)
	e.fw.OnCall(func(c nft.Call) {
		if c.Op == "Reinstall" {
			e.panicFlush()
		}
	})
	_ = e.eng.CheckTable()
	if e.fw.Verify() != nil {
		t.Fatal("the test needs a flush that fails")
	}
	_ = e.eng.CheckTable()
	if err := e.fw.Verify(); !errors.Is(err, nft.ErrNoTable) {
		t.Fatalf("after %d flushes: %v", flushes, err)
	}
	_ = e.eng.CheckTable()
	if flushes != 2 {
		t.Fatalf("%d flushes, want 2", flushes)
	}
}

type stubbornFlush struct {
	*nft.Fake
	flushes *int
}

func (f *stubbornFlush) Flush() error {
	*f.flushes++
	if *f.flushes == 1 {
		return errors.New("busy")
	}
	return f.Fake.Flush()
}

func TestNoReinstallAfterClose(t *testing.T) {
	e, _ := tableEnv(t)
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	e.fw.Break(nft.ErrNoTable)
	_ = e.eng.CheckTable()
	_, _ = e.eng.Offenders(context.Background())
	e.eng.expiryTrouble(nft.ErrNoTable)
	if n := e.calls("Reinstall"); n != 0 {
		t.Fatalf("%d reinstalls after Close", n)
	}
}

func TestReinstallThatDoesNotFitIsContinued(t *testing.T) {
	retryFast(t)
	e, logs := tableEnv(t)
	fw := &tightReinstall{Fake: e.fw}
	e.deps.FW = fw
	e.start()
	fw.tight.Store(true)
	e.fw.Break(nft.ErrNoTable)
	if err := e.eng.CheckTable(); err != nil {
		t.Fatalf("the table is back: %v", err)
	}
	mustLog(t, logs, 1, "ERROR", "not all bans are enforced")
	waitFor(t, "the rest", func() bool { return e.blocked("203.0.113.4") && e.blocked("203.0.113.5") })
}

// If the bans could not be added for another reason, the table is not restored
// yet, and the sync goes on with them.
func TestReinstallWithoutItsBans(t *testing.T) {
	retryFast(t)
	e, logs := tableEnv(t)
	fw := &tightReinstall{Fake: e.fw, err: nft.ErrNotFilled}
	e.deps.FW = fw
	e.start()
	fw.tight.Store(true)
	e.fw.Break(nft.ErrNoTable)
	if err := e.eng.CheckTable(); !errors.Is(err, nft.ErrNotFilled) {
		t.Fatalf("err = %v: the bans are not enforced", err)
	}
	mustLog(t, logs, 0, "INFO", "firewall table reinstalled")
	waitFor(t, "the rest", func() bool { return e.blocked("203.0.113.4") && e.blocked("203.0.113.5") })
}

// The same during a start, which goes on: not starting would protect even less.
func TestStartWithReinstallWithoutItsBans(t *testing.T) {
	retryFast(t)
	e, _ := tableEnv(t)
	fw := &tightReinstall{Fake: e.fw, err: nft.ErrNotFilled}
	fw.tight.Store(true)
	e.deps.FW = &tableLostOnce{tightReinstall: fw}
	e.start()
	waitFor(t, "the bans", func() bool { return e.blocked("203.0.113.4") && e.blocked("203.0.113.5") })
}

// tableLostOnce loses its table just before the first Replace.
type tableLostOnce struct {
	*tightReinstall
	once sync.Once
}

func (f *tableLostOnce) Replace(entries []nft.Entry) error {
	f.once.Do(func() { f.Break(nft.ErrNoTable) })
	return f.tightReinstall.Replace(entries)
}

// tightReinstall leaves the bans out of its reinstalls and returns err, or that
// there is no room for them.
type tightReinstall struct {
	*nft.Fake
	tight atomic.Bool
	err   error
}

func (f *tightReinstall) Reinstall(allow []netip.Prefix, entries []nft.Entry) error {
	if !f.tight.Load() {
		return f.Fake.Reinstall(allow, entries)
	}
	if err := f.Fake.Reinstall(allow, nil); err != nil {
		return err
	}
	return cmp.Or(f.err, nft.ErrTooLarge)
}

// A reinstall whose answer got lost may or may not have happened.
func TestReinstallWithLostAnswer(t *testing.T) {
	retryFast(t)
	e, _ := tableEnv(t)
	var once sync.Once
	e.fw.OnCall(func(c nft.Call) {
		if c.Op == "Reinstall" {
			once.Do(func() { e.fw.FailNext(nft.ErrOutcomeUnknown) })
		}
	})
	e.fw.Break(nft.ErrNoTable)
	if err := e.eng.CheckTable(); err == nil {
		t.Fatal("reported as success")
	}
	waitFor(t, "the table", func() bool { return e.fw.Verify() == nil })
	e.mustBeRestored()
}

func TestObserveOnlyHasNoTableToCheck(t *testing.T) {
	e := newEnv(t)
	e.observeOnly()
	if err := e.eng.CheckTable(); err != nil {
		t.Fatal(err)
	}
}

// Meant for the race detector: everything that can reinstall, at the same time.
func TestConcurrentReinstall(t *testing.T) {
	retryFast(t)
	e, _ := tableEnv(t)
	reqs := make([]*synapsev1.TurretRequest, 0, 60)
	for i := range 60 {
		a := synapsev1.Action_ACTION_BAN_TEMP
		if i%2 == 1 {
			a = unbanAction
		}
		reqs = append(reqs, e.auto(fmt.Sprintf("r%d", i), a, fmt.Sprintf("198.51.100.%d", i/2), 600))
	}
	prot := testProtectedWith(t, &e.deps.Cfg, "203.0.113.200")
	var wg sync.WaitGroup
	for _, job := range []func(int){
		func(i int) { e.fw.Break([]error{nft.ErrNoTable, nft.ErrTableChanged}[i%2]) },
		func(i int) { e.eng.Handle(reqs[i]) },
		func(int) { _ = e.eng.CheckTable() },
		func(int) { _ = e.eng.SetProtected(prot) },
		func(int) { e.eng.expiryTrouble(nft.ErrNoTable) },
		func(int) { _, _ = e.eng.Offenders(context.Background()) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 60 {
				job(i)
			}
		}()
	}
	wg.Wait()
	if err := e.eng.CheckTable(); err != nil {
		t.Fatal(err)
	}
	e.mustBeRestored()
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
}

// flushedStart runs f before or after one firewall call of the engine's start.
type flushedStart struct {
	*nft.Fake
	at string
	f  func()
}

func (s *flushedStart) step(name string, call func() error) error {
	if s.at == "before "+name {
		s.f()
	}
	err := call()
	if s.at == "after "+name {
		s.f()
	}
	return err
}

func (s *flushedStart) Ensure() error { return s.step("Ensure", s.Fake.Ensure) }
func (s *flushedStart) SetAllow(p []netip.Prefix) error {
	return s.step("SetAllow", func() error { return s.Fake.SetAllow(p) })
}
func (s *flushedStart) Replace(es []nft.Entry) error {
	return s.step("Replace", func() error { return s.Fake.Replace(es) })
}

// panic-flush wins over a daemon that is just starting, whenever it comes, and
// the daemon goes on: a supervisor would start it again, and enforce again.
func TestPanicFlushDuringStart(t *testing.T) {
	for _, at := range []string{
		"before start", "before Ensure", "after Ensure", "before SetAllow", "after SetAllow", "before Replace", "after Replace",
	} {
		t.Run(at, func(t *testing.T) {
			e, logs := tableEnv(t)
			if err := e.eng.Close(); err != nil {
				t.Fatal(err)
			}
			saved := e.stateFile()
			e.deps.FW = &flushedStart{e.fw, at, e.panicFlush}
			if at == "before start" { // but after main has removed old markers
				e.panicFlush()
			}
			e.start()
			if err := e.fw.Verify(); !errors.Is(err, nft.ErrNoTable) {
				t.Fatalf("there is a table after panic-flush: %v", err)
			}
			mustLog(t, logs, 1, "WARN", errPanicFlushed.Error())
			if err := e.eng.CheckTable(); !errors.Is(err, errPanicFlushed) {
				t.Fatalf("err = %v", err)
			}
			r := e.expect(e.auto("n", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 600), failedRes)
			if !strings.Contains(r.GetDetail(), "panic-flush") {
				t.Fatalf("detail = %q", r.GetDetail())
			}
			if e.stateFile() != saved {
				t.Fatalf("bans.json changed from %s to %s", saved, e.stateFile())
			}
			if err := e.deps.Panic.Clear(panicflag.Now()); err != nil {
				t.Fatal(err)
			}
			e.deps.FW = e.fw
			e.start()
			e.mustBeRestored()
		})
	}
}

// Then the table must go later.
func TestPanicFlushDuringStartIsRepeated(t *testing.T) {
	e, _ := tableEnv(t)
	flushes := 0
	fw := &stubbornFlush{Fake: e.fw, flushes: &flushes}
	e.deps.FW = fw
	e.fw.OnCall(func(c nft.Call) {
		if c.Op == "SetAllow" {
			if err := panicflag.Set(e.marker); err != nil {
				t.Error(err)
			}
		}
	})
	e.start()
	if e.fw.Verify() != nil {
		t.Fatal("the test needs a flush that fails")
	}
	_ = e.eng.CheckTable()
	if err := e.fw.Verify(); !errors.Is(err, nft.ErrNoTable) {
		t.Fatalf("after %d flushes: %v", flushes, err)
	}
}

// Without the marker a table that disappears during the start is an error, or is
// put back; the daemon never runs without one and without saying so.
func TestTableLostDuringStart(t *testing.T) {
	e, _ := tableEnv(t)
	e.deps.FW = &flushedStart{e.fw, "before SetAllow", func() { e.fw.Break(nft.ErrNoTable) }}
	if _, err := New(e.deps); !errors.Is(err, nft.ErrNoTable) {
		t.Fatalf("err = %v, want ErrNoTable", err)
	}
}

// After a lost answer the firewall's records are what it read from the kernel,
// and UNBAN waits for a sync. Without a table that would never come.
func TestUnbanAfterLostAnswerWithoutTable(t *testing.T) {
	for name, tc := range map[string]struct {
		gone func(e *env)
		want synapsev1.TurretResult
	}{
		"missing, no reinstall": {func(e *env) { e.fw.Break(nft.ErrNoTable) }, okRes},
		"panic-flush":           {(*env).panicFlush, okRes},
		// The kernel may still block the address then.
		"changed, no reinstall": {func(e *env) { e.fw.Break(nft.ErrTableChanged) }, failedRes},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := tableEnv(t)
			e.failReinstall()
			e.fw.LoseRecords()
			tc.gone(e)
			r := e.expect(e.auto("u", unbanAction, "203.0.113.4", 0), tc.want)
			gone := !strings.Contains(e.stateFile(), "203.0.113.4/32")
			if gone != (tc.want == okRes) || !strings.Contains(e.stateFile(), "203.0.113.5/32") {
				t.Fatalf("%q, bans.json = %s", r.GetDetail(), e.stateFile())
			}
		})
	}
}

// panic-flush has written its marker, but not deleted the table yet.
func TestUnbanAfterLostAnswerDuringPanicFlush(t *testing.T) {
	e, _ := tableEnv(t)
	e.failReinstall()
	e.fw.LoseRecords()
	if err := panicflag.Set(e.marker); err != nil {
		t.Fatal(err)
	}
	e.fw.Break(nft.ErrTableChanged)
	e.expectNotLifted(e.auto("u", unbanAction, "203.0.113.4", 0), "203.0.113.4", failedRes)
}

// The reinstall may not have happened, so the allow list goes in before any ban.
func TestLostReinstallRepeatsAllowList(t *testing.T) {
	e, _ := tableEnv(t)
	e.fw.Break(nft.ErrNoTable)
	e.fw.OnCall(func(c nft.Call) {
		if c.Op == "Reinstall" {
			e.fw.Break(nil) // it did happen
			e.fw.FailNext(nft.ErrOutcomeUnknown)
		}
	})
	if err := e.eng.CheckTable(); !errors.Is(err, nft.ErrOutcomeUnknown) {
		t.Fatalf("err = %v", err)
	}
	n := len(e.fw.Calls())
	e.eng.syncAgain()
	after := make([]string, 0, 2)
	for _, c := range e.fw.Calls()[n:] {
		after = append(after, c.Op)
	}
	if !slices.Equal(after, []string{"SetAllow", "Replace"}) {
		t.Fatalf("calls of the sync = %v", after)
	}
}

// The allow list wins over a ban, so protecting a banned address lets it in. If
// that came from the network (DHCP, router advertisements), somebody must see it.
func TestProtectedAddressWithBanIsLogged(t *testing.T) {
	const msg = "a ban has no effect on an address that is protected now"
	e, logs := tableEnv(t)
	e.expect(e.auto("b3", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.0/28", 60), okRes)
	e.expect(e.auto("b4", synapsev1.Action_ACTION_BAN_TEMP, "198.51.100.7", 60), okRes)
	p := testProtectedWith(t, &e.deps.Cfg, "203.0.113.5")
	fail := true
	e.fw.OnCall(func(c nft.Call) {
		if c.Op == "SetAllow" && fail {
			fail = false
			e.fw.FailNext(errors.New("busy"))
		}
	})
	if err := e.eng.SetProtected(p); err == nil {
		t.Fatal("SetProtected hid the failure")
	}
	for range 2 { // the repetition, and a set without news
		if err := e.eng.SetProtected(p); err != nil {
			t.Fatal(err)
		}
	}
	mustLog(t, logs, 1, "WARN", msg)
	mustLog(t, logs, 1, "WARN", "protected=203.0.113.5/32 ban=203.0.113.0/28 kind=ban more=1")

	// Bans that are over do not count.
	e.clk.Advance(2 * time.Minute)
	if err := e.eng.SetProtected(testProtectedWith(t, &e.deps.Cfg, "198.51.100.7")); err != nil {
		t.Fatal(err)
	}
	mustLog(t, logs, 1, "WARN", msg)

	// A start has no earlier set to compare with.
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	e.deps.Protected = p
	e.start()
	mustLog(t, logs, 2, "WARN", msg)
	mustLog(t, logs, 1, "WARN", "protected=203.0.113.5/32 ban=203.0.113.5/32 kind=perm more=0")
}
