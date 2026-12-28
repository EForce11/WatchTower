package engine

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/fewlogs"
	"github.com/EForce11/WatchTower/internal/turret/ioc"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Whoever may use the socket can send requests without a signature as fast as they
// want. They must neither fill the disk nor hide what happens to real commands.
func TestUnverifiedRequestsDoNotFloodTheLog(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	ban := synapsev1.Action_ACTION_BAN_TEMP
	forged := e.auto("forged", ban, "203.0.113.9", 60)
	forged.GetSigned().Signature[0] ^= 1
	const n = 500
	for i := range n {
		e.expect(&synapsev1.TurretRequest{}, safetyRef)
		e.expect(forged, sigRef)
		e.expect(e.auto(fmt.Sprintf("real-%d", i), ban, "10.8.0.4", 60), safetyRef)
	}
	e.expect(e.auto(strings.Repeat("x", maxField+1), ban, "203.0.113.9", 60), sigRef)
	s := logs.String()
	if got := strings.Count(s, "origin=unverified"); got == 0 || got > 50 {
		t.Errorf("%d entries about %d unverified requests", got, 2*n)
	}
	if got := strings.Count(s, "target=10.8.0.4"); got != maxRefusalLogs {
		t.Errorf("%d entries about %d refused commands", got, n)
	}
	if !strings.Contains(s, "command_id longer than") {
		t.Error("no entry about a signed command that is malformed")
	}
}

// Who has seen a signed command can send it again as often as they want.
func TestRepeatedCommandsDoNotFloodTheLog(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	ban := synapsev1.Action_ACTION_BAN_TEMP
	expired, other, late := e.auto("expired", ban, "203.0.113.1", 60), e.auto("other", ban, "203.0.113.2", 60), e.auto("late", ban, "203.0.113.3", 60)
	e.clk.Advance(61 * time.Second)
	done, second := e.auto("done", ban, "203.0.113.4", 60), e.auto("second", ban, "203.0.113.5", 60)
	e.expect(done, okRes)
	e.expect(second, okRes)
	const n = 500
	for range n {
		e.expect(&synapsev1.TurretRequest{}, safetyRef)
		e.expect(expired, sigRef)
		e.expect(done, replayRef)
	}
	e.expect(second, replayRef)
	e.expect(other, sigRef)
	e.expect(late, sigRef)
	e.expect(e.auto(strings.Repeat("x", maxField+1), ban, "203.0.113.9", 60), sigRef)
	e.expect(e.auto("new", ban, "203.0.113.6", 60), okRes)
	s := logs.String()
	for what, want := range map[string]int{
		`reason="command expired"`: 3, "command_id longer than": 1,
		"id=done result=TURRET_RESULT_REFUSED_REPLAY": 1, "id=second result=TURRET_RESULT_REFUSED_REPLAY": 1,
		"result=TURRET_RESULT_APPLIED": 3,
	} {
		if got := strings.Count(s, what); got != want {
			t.Errorf("%d entries with %s, want %d", got, what, want)
		}
	}
	if got := strings.Count(s, "origin=unverified"); got != 20 {
		t.Errorf("%d entries about unsigned requests", got)
	}
	if t.Failed() && len(s) < 1<<14 {
		t.Log(s)
	}
}

// Who has one signed command that is refused can send it again as often as they
// want, and journald then drops the entries of what was carried out.
func TestRefusedCommandsDoNotHideAppliedOnes(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	ban := synapsev1.Action_ACTION_BAN_TEMP
	again := e.auto("again", ban, "10.8.0.4", 60) // protected
	const n = 500
	for range n {
		e.expect(again, safetyRef)
	}
	for i := range n {
		e.expect(e.auto(fmt.Sprintf("refused-%d", i), ban, "10.8.0.4", 60), safetyRef)
		e.expect(e.admin(fmt.Sprintf("failed-%d", i), synapsev1.Action_ACTION_ISOLATE_HOST, "", 0), failedRes)
	}
	e.expect(e.auto("done", ban, "203.0.113.4", 60), okRes)
	s := logs.String()
	for what, want := range map[string]int{
		"id=again": 1, "result=TURRET_RESULT_REFUSED_SAFETY": maxRefusalLogs,
		"result=TURRET_RESULT_FAILED": maxRefusalLogs, "id=done result=TURRET_RESULT_APPLIED": 1,
	} {
		if got := strings.Count(s, what); got != want {
			t.Errorf("%d entries with %s, want %d", got, what, want)
		}
	}
}

// What comes after the command_id was recorded is about one command each, so
// nothing is left out.
func TestResultsAfterTheRecordAreAllLogged(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	const n = maxRefusalLogs + 50
	e.killErr = proc.ErrImmune
	for i := range n {
		e.expect(e.admin(fmt.Sprintf("immune-%d", i), synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0), safetyRef)
		e.fw.FailNext(errors.New("no"))
		e.expect(e.auto(fmt.Sprintf("failed-%d", i), synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.4", 60), failedRes)
	}
	s := logs.String()
	for _, want := range []string{"result=TURRET_RESULT_REFUSED_SAFETY", "result=TURRET_RESULT_FAILED"} {
		if got := strings.Count(s, want); got != n {
			t.Errorf("%d entries with %s, want %d", got, want, n)
		}
	}
}

// Expired commands, which have no use any more, must not take the place of the
// entries about commands that were already processed.
func TestExpiredCommandsDoNotHideReplays(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.start()
	ban := synapsev1.Action_ACTION_BAN_TEMP
	expired := make([]*synapsev1.TurretRequest, 0, 3*fewlogs.Burst)
	for i := range 3 * fewlogs.Burst {
		expired = append(expired, e.auto(fmt.Sprintf("expired-%d", i), ban, "203.0.113.1", 60))
	}
	e.clk.Advance(61 * time.Second)
	done := e.auto("done", ban, "203.0.113.4", 60)
	e.expect(done, okRes)
	for _, r := range expired {
		e.expect(r, sigRef)
	}
	e.expect(done, replayRef)
	if s := logs.String(); !strings.Contains(s, "id=done result=TURRET_RESULT_REFUSED_REPLAY") {
		t.Errorf("the replay is not logged:\n%s", s)
	}
}

// While the file system hangs, a KILL_TEMP_MALWARE that nothing records can come
// again and again.
func TestHangingIOCBundleDoesNotFloodTheLog(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	bundle := filepath.Join(t.TempDir(), "iocs")
	if err := os.WriteFile(bundle, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.deps.Cfg.IOCBundlePath = bundle
	hang := make(chan struct{})
	defer close(hang)
	var hangs atomic.Bool
	e.deps.IOC = func() (*ioc.Set, error) {
		if hangs.Load() {
			<-hang
		}
		return &ioc.Set{}, nil
	}
	temp := e.deps.KillTemp
	e.deps.KillTemp = func(pid int, s *ioc.Set, begin func() error) (string, string, error) {
		if hangs.Load() {
			return "", "", proc.ErrBusy // so that the command can be sent again
		}
		return temp(pid, s, begin)
	}
	e.start()
	e.expect(e.auto("first", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:4242", 0), okRes)
	cmd := e.auto("temp", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:4242", 0)
	hangs.Store(true)
	if err := os.WriteFile(bundle, []byte("22"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		e.expect(cmd, failedRes)
	}
	if got := strings.Count(logs.String(), "using the IOC bundle as it was last read"); got != 1 {
		t.Errorf("%d entries about the IOC bundle", got)
	}
}

// What makes the handler panic can be sent as often as anything else.
func TestPanicsDoNotFloodTheLog(t *testing.T) {
	e := newEnv(t)
	var logs testenv.LogBuffer
	e.deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.deps.Kill = func(int, string, uint64, func() error) error { panic("boom") }
	e.start()
	cmd := e.admin("k1", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0)
	for range 200 {
		e.expect(cmd, failedRes)
	}
	s := logs.String()
	if got := strings.Count(s, "turret handler panic"); got == 0 || got > fewlogs.Burst {
		t.Errorf("%d entries about panics", got)
	}
}

// What was carried out stays a replay, also when the same command would be
// refused by what has happened since.
func TestReplayIsNotRefusedForWhatChangedSince(t *testing.T) {
	e := newEnv(t)
	e.start()
	ban := e.auto("ban", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.4", 60)
	e.expect(ban, okRes)
	e.expect(e.auto("other", synapsev1.Action_ACTION_BAN_TEMP, "203.0.113.5", 60), okRes)
	unban := e.auto("unban", synapsev1.Action_ACTION_UNBAN, "203.0.113.5", 0)
	e.expect(unban, okRes)
	e.expect(e.admin("perm", synapsev1.Action_ACTION_BAN_PERM, "203.0.113.5", 0), okRes)
	e.expect(unban, replayRef)

	if err := e.eng.SetProtected(safety.Incomplete(e.deps.Protected, "whitelist")); err != nil {
		t.Fatal(err)
	}
	e.expect(ban, replayRef)
}

// A replay costs neither a look at the IOC bundle nor a place for a kill.
func TestReplayedKillIsAnsweredFirst(t *testing.T) {
	e := newEnv(t)
	bundles, places := 0, 0
	kill, temp := e.deps.Kill, e.deps.KillTemp
	e.deps.IOC = func() (*ioc.Set, error) { bundles++; return &ioc.Set{}, nil }
	e.deps.Kill = func(pid int, exe string, start uint64, begin func() error) error {
		places++
		return kill(pid, exe, start, begin)
	}
	e.deps.KillTemp = func(pid int, s *ioc.Set, begin func() error) (string, string, error) {
		places++
		return temp(pid, s, begin)
	}
	e.start()
	for _, req := range []*synapsev1.TurretRequest{
		e.auto("t", synapsev1.Action_ACTION_KILL_TEMP_MALWARE, "pid:888", 0),
		e.admin("p", synapsev1.Action_ACTION_KILL_PROCESS, "pid:4242", 0),
	} {
		bundles, places = 0, 0
		e.expect(req, okRes)
		before := bundles
		if r := e.expect(req, replayRef); r.GetDetail() != "command already processed" {
			t.Errorf("detail = %q", r.GetDetail())
		}
		if bundles != before || places != 1 {
			t.Errorf("%s: %d looks at the bundle and %d places for a replay", req.GetSigned().GetKeyId(), bundles-before, places-1)
		}
	}
}
