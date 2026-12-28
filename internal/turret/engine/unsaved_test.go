package engine

import (
	"bytes"
	"errors"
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

// breakState makes the writing of bans.json fail until repair. The replay record
// is somewhere else.
func (e *env) breakState() (repair func()) {
	e.t.Helper()
	move := func(from, to string) {
		if err := os.Rename(from, to); err != nil {
			e.t.Fatal(err)
		}
	}
	away := e.state + ".away"
	move(e.state, away)
	return func() { move(away, e.state) }
}

func (e *env) logTo() *bytes.Buffer {
	var logs bytes.Buffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	return &logs
}

// savedByCheck lets the check of the table find a broken and then a working disk,
// and expects bans.json to be saved without anything else that happens.
func (e *env) savedByCheck(logs *bytes.Buffer, repair func()) {
	e.t.Helper()
	const failed, again = "persist ban state", "the ban state is saved again"
	for range 3 {
		if err := e.eng.CheckTable(); err != nil {
			e.t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), failed); n != 1 || strings.Contains(logs.String(), again) {
		e.t.Fatalf("logged %d times that the state is not saved:\n%s", n, logs)
	}
	repair()
	for range 3 {
		if err := e.eng.CheckTable(); err != nil {
			e.t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), again); n != 1 || strings.Count(logs.String(), failed) != 1 {
		e.t.Fatalf("logged %d times that the state is saved again:\n%s", n, logs)
	}
}

// killed starts again as after a SIGKILL, with an empty firewall.
func (e *env) killed() {
	e.t.Helper()
	e.eng.closed.Store(true)
	e.fw = nft.NewFakeAt(e.clk.Now)
	e.deps.FW = e.fw
	e.start()
}

func TestUnsavedBanIsSavedLater(t *testing.T) {
	e := newEnv(t)
	logs := e.logTo()
	e.start()
	repair := e.breakState()
	if r := e.expect(e.admin("b", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.9", 0), okRes); !strings.Contains(r.GetDetail(), "not persisted") {
		t.Fatalf("detail = %q", r.GetDetail())
	}
	e.savedByCheck(logs, repair)
	e.killed()
	if !e.fw.Blocked(nft.KindPerm, netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("the ban is lost")
	}
}

func TestUnsavedImportIsSavedLater(t *testing.T) {
	e := newEnv(t)
	logs := e.logTo()
	fw := e.kernelWith(nft.Entry{Kind: nft.KindBan, Prefix: pfx("203.0.113.9/32"), Deadline: e.clk.Now().Add(time.Hour)})
	if err := os.Remove(filepath.Join(e.state, stateFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var repair func()
	fw.OnCall(func(c nft.Call) { // after the look for the file
		if c.Op == "SetAllow" && repair == nil {
			repair = e.breakState()
		}
	})
	e.fw, e.deps.FW = fw, fw
	e.start()
	if repair == nil {
		t.Fatal("nothing was imported")
	}
	e.savedByCheck(logs, repair)
	e.killed()
	if !e.blocked("203.0.113.9") {
		t.Fatal("the ban is lost")
	}
}

// An UNBAN that the firewall did not carry out leaves the ban recorded, but
// perhaps not in the file.
func TestUnsavedAfterFailedUnbanIsSavedLater(t *testing.T) {
	e := newEnv(t)
	logs := e.logTo()
	var repair func()
	e.deps.FW = &failingRemove{e.fw, func() { repair = e.breakState() }}
	e.start()
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 3600), okRes)
	e.expect(e.auto("u", synapsev1.Action_ACTION_UNBAN, "203.0.113.9", 0), failedRes)
	const failed, other = "persist ban state", "restore ban state after failed unban"
	if n := strings.Count(logs.String(), other); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs)
	}
	s := strings.ReplaceAll(logs.String(), other, failed)
	logs.Reset()
	logs.WriteString(s)
	e.savedByCheck(logs, repair)
	e.killed()
	if !e.blocked("203.0.113.9") {
		t.Fatal("the ban is lost")
	}
}

type failingRemove struct {
	*nft.Fake
	before func()
}

func (f *failingRemove) Remove(netip.Prefix) error { f.before(); return errors.New("boom") }

// After Close the state may belong to the next daemon.
func TestCheckAfterCloseSavesNothing(t *testing.T) {
	e := newEnv(t)
	repair := e.breakState()
	e.expect(e.auto("b", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.9", 3600), okRes)
	if err := e.eng.Close(); err == nil {
		t.Fatal("Close saved")
	}
	repair()
	_ = e.eng.CheckTable()
	if b, err := os.ReadFile(filepath.Join(e.state, stateFile)); err == nil && strings.Contains(string(b), "203.0.113.9") {
		t.Fatal("saved after Close")
	}
}
