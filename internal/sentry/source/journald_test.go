package source

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// The test binary stands in for journalctl: "fake <dir> <options> <arguments
// of journalctl>". It ends with syscall.Exit, because os.Exit takes a second
// under the race detector. An environment variable cannot select this, because the
// child must not get one.
func TestMain(m *testing.M) {
	if len(os.Args) > 3 && os.Args[1] == "fake" {
		syscall.Exit(fakeJournalctl(os.Args[2], os.Args[3], os.Args[4:]))
	}
	if len(os.Args) > 2 && os.Args[1] == "parent" {
		j := Journald{Command: fakeCommand(os.Args[2], "first=1,last=1"), Positions: &Positions{}}
		_ = j.Run(context.Background(), &sink{})
	}
	os.Exit(m.Run())
}

const fakeBoot = "00000000000000000000000000000002"

const t0 = 1_700_000_000 // time of entry 0 in seconds; entry n is n seconds later

func fakeCursor(n int) string {
	return fmt.Sprintf("s=%032x;i=%x;b=%032x;m=%x;t=%x;x=%x", 1, n, 2, n, (t0+int64(n))*1e6, n)
}

func fakeEntry(n int, more string) string {
	return fmt.Sprintf("__CURSOR=%s\n__REALTIME_TIMESTAMP=%d\n_UID=0\n_COMM=sshd\n_PID=7\n%sMESSAGE=line %d\n\n", fakeCursor(n), (t0+int64(n))*1e6, more, n)
}

// fakeJournalctl has the entries first to last and behaves like journalctl of
// systemd 249, as far as Sentry depends on it. Options: limit=n ends after n
// entries; reject fails for every cursor; missing=n has no entry n; broken=n ends
// in the middle of entry n; nolines fails for --lines=1; die ends before the first entry;
// escape leaves a process behind that holds the output open.
func fakeJournalctl(dir, options string, args []string) int {
	opt := map[string]int{}
	for _, o := range strings.Split(options, ",") {
		k, v, _ := strings.Cut(o, "=")
		opt[k], _ = strconv.Atoi(v)
	}
	has := func(k string) bool { _, ok := opt[k]; return ok }
	appendFile(dir, "calls", strings.Join(args, " ")+"\n")
	appendFile(dir, "env", environment()+"\n")
	appendFile(dir, "pids", strconv.Itoa(os.Getpid())+"\n")
	from, ok := fakeStart(args, opt)
	if !ok {
		return 1
	}
	if has("die") {
		fmt.Fprint(os.Stderr, strings.Repeat("no journal\n", 10000))
		return 1
	}
	if has("escape") {
		c := exec.Command("/bin/sleep", "60")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if c.Start() == nil {
			appendFile(dir, "escaped", strconv.Itoa(c.Process.Pid))
		}
	}
	more := ""
	if has("large") {
		more = "X=" + strings.Repeat("x", 10000) + "\n"
	}
	for n := max(from, opt["first"]); n <= opt["last"]; n++ {
		if n == opt["missing"] {
			continue
		}
		if n == opt["broken"] {
			fmt.Printf("__CURSOR=%s\n__REALTIME_TIMESTAMP=%d\n", fakeCursor(n), (t0+int64(n))*1e6)
			return 1
		}
		fmt.Print(fakeEntry(n, more))
		opt["limit"]--
		if opt["limit"] == 0 {
			return 0
		}
	}
	appendFile(dir, "written", "all")
	if slices.Contains(args, "--follow") {
		time.Sleep(time.Minute)
	}
	return 0
}

// fakeStart returns the first entry to print.
func fakeStart(args []string, opt map[string]int) (from int, ok bool) {
	from = math.MaxInt
	if slices.Contains(args, "--no-tail") {
		from = 0
	}
	for _, a := range args {
		if c, ok := strings.CutPrefix(a, "--cursor="); ok {
			if _, reject := opt["reject"]; reject {
				fmt.Fprintln(os.Stderr, "Failed to seek to cursor: Invalid argument")
				return 0, false
			}
			cur, _ := parseCursor(c)
			from = int(cur.usec/1e6 - t0) // the nearest entry, without a word if it is another one
		}
		if s, ok := strings.CutPrefix(a, "--since=@"); ok {
			n, _ := strconv.Atoi(s)
			from = n - t0
		}
		if a == "--lines=1" {
			if _, fail := opt["nolines"]; fail {
				return 0, false
			}
			from = opt["last"]
		}
	}
	return from, true
}

// environment does not return what else is there: it may hold secrets, and a
// failing test prints this.
func environment() string {
	env := strings.Join(os.Environ(), " ")
	if env != "" && env != "LC_ALL=C" {
		return "more than LC_ALL=C"
	}
	return env
}

func appendFile(dir, name, text string) {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	_, _ = f.WriteString(text)
	_ = f.Close()
}

func readLines(t *testing.T, dir, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func fakeCommand(dir, options string) []string { return []string{os.Args[0], "fake", dir, options} }

// sink keeps what it gets. onRecord may block or fail.
type sink struct {
	mu       sync.Mutex
	records  []Record
	gaps     []Gap
	onRecord func(context.Context, Record) error
}

func (s *sink) Record(ctx context.Context, r Record) error { //nolint:gocritic // the interface wants a value
	if s.onRecord != nil {
		if err := s.onRecord(ctx, r); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, r)
	return nil
}

func (s *sink) Gap(g Gap) { //nolint:gocritic // the interface wants a value
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gaps = append(s.gaps, g)
}

func (s *sink) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, strings.TrimPrefix(r.Text, "line "))
	}
	return out
}

func (s *sink) allGaps() []Gap {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.gaps)
}

func numbers(from, to int) []string {
	var out []string
	for n := from; n <= to; n++ {
		out = append(out, strconv.Itoa(n))
	}
	return out
}

// start runs j until stop is called, which checks that Run returns in time.
func start(t *testing.T, j *Journald, s Sink) (stop func()) {
	t.Helper()
	if j.Positions == nil {
		j.Positions = openPositions(t, filepath.Join(t.TempDir(), "positions.json"))
	}
	if j.sleep == nil {
		j.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	}
	if j.boot == nil {
		j.boot = func() string { return fakeBoot }
	}
	j.Log = slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- j.Run(ctx, s) }()
	stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Run returned %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("Run did not return")
		}
	})
	t.Cleanup(stop)
	return stop
}

func savedAt(t *testing.T, cursor string) *Positions {
	t.Helper()
	p := openPositions(t, filepath.Join(t.TempDir(), "positions.json"))
	p.Set(journaldSource, cursor)
	return p
}

func fields(kv ...string) map[string][]byte {
	f := map[string][]byte{}
	for i := 0; i < len(kv); i += 2 {
		f[kv[i]] = []byte(kv[i+1])
	}
	return f
}

func TestTrustOfEntry(t *testing.T) {
	id, other := strings.Repeat("0123456789abcdef", 4), strings.Repeat("b", 64)
	const ssh = "/system.slice/ssh.service"
	docker := []string{"_UID", "0", "_COMM", "dockerd", "_EXE", "/usr/bin/dockerd", "_SYSTEMD_UNIT", "docker.service", "_SYSTEMD_CGROUP", "/system.slice/docker.service"}
	container := []string{"CONTAINER_NAME", "web", "CONTAINER_ID_FULL", id, "IMAGE_NAME", "nginx"}
	with := func(a []string, b ...string) []string { return append(slices.Clone(a), b...) }
	for _, tc := range []struct {
		name      string
		f         []string
		trust     Trust
		program   string
		container bool
	}{
		{"sshd", []string{"_UID", "0", "_COMM", "sshd-session", "_EXE", "/usr/lib/openssh/sshd-session", "_SYSTEMD_CGROUP", ssh}, TrustSystem, "sshd-session", false},
		{"sshd in a session", []string{"_UID", "0", "_COMM", "sshd", "_SYSTEMD_CGROUP", "/user.slice/user-1000.slice/session-3.scope"}, TrustSystem, "sshd", false},
		{"forged by logger", []string{"_UID", "999", "_COMM", "logger", "SYSLOG_IDENTIFIER", "sshd", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"no UID", []string{"_COMM", "sshd", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"odd UID", []string{"_UID", "00", "_COMM", "sshd", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"no program", []string{"_UID", "0", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"no cgroup", []string{"_UID", "0", "_COMM", "sshd"}, TrustForgeable, "", false},
		{"program file with another name", []string{"_UID", "0", "_COMM", "sshd", "_EXE", "/usr/bin/evil", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"program file replaced by an upgrade", []string{"_UID", "0", "_COMM", "sshd", "_EXE", "/usr/sbin/sshd (deleted)", "_SYSTEMD_CGROUP", ssh}, TrustSystem, "sshd", false},
		{"long name", []string{"_UID", "0", "_COMM", "systemd-journal", "_EXE", "/usr/lib/systemd/systemd-journald", "_SYSTEMD_CGROUP", "/system.slice/systemd-journald.service"}, TrustSystem, "systemd-journal", false},
		{"sudo", []string{"_UID", "1000", "_COMM", "sudo", "_EXE", "/usr/bin/sudo"}, TrustForgeable, "sudo", false},
		{"su", []string{"_UID", "1000", "_COMM", "su", "_EXE", "/bin/su"}, TrustForgeable, "su", false},
		{"sudo by root", []string{"_UID", "0", "_COMM", "sudo", "_EXE", "/usr/bin/sudo", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "sudo", false},
		{"sudo is not su", []string{"_UID", "1000", "_COMM", "sudo", "_EXE", "/usr/bin/su"}, TrustForgeable, "", false},
		{"sudo elsewhere", []string{"_UID", "1000", "_COMM", "sudo", "_EXE", "/home/a/sudo"}, TrustForgeable, "", false},
		{"sudo without path", []string{"_UID", "1000", "_COMM", "sudo"}, TrustForgeable, "sudo", false},
		{"su without path", []string{"_UID", "1000", "_COMM", "su"}, TrustForgeable, "su", false},
		{"sudo-rs", []string{"_UID", "1000", "_COMM", "sudo", "_EXE", "/usr/lib/cargo/bin/sudo"}, TrustForgeable, "sudo", false},
		{"classic sudo on Ubuntu", []string{"_UID", "1000", "_COMM", "sudo", "_EXE", "/usr/bin/sudo.ws"}, TrustForgeable, "sudo", false},
		{"su of sudo-rs", []string{"_UID", "1000", "_COMM", "su", "_EXE", "/usr/lib/cargo/bin/su"}, TrustForgeable, "su", false},
		{"sudo with container fields", with([]string{"_UID", "1000", "_COMM", "sudo", "_EXE", "/usr/bin/sudo"}, container...), TrustForgeable, "", false},
		// Only what the writer chose is left.
		{"only identifier sudo", []string{"_UID", "1000", "SYSLOG_IDENTIFIER", "sudo"}, TrustForgeable, "sudo", false},
		{"only identifier su", []string{"_UID", "1000", "SYSLOG_IDENTIFIER", "su"}, TrustForgeable, "su", false},
		{"only identifier sshd", []string{"_UID", "0", "SYSLOG_IDENTIFIER", "sshd"}, TrustForgeable, "sshd", false},
		{"only identifier sshd of a user", []string{"_UID", "1000", "SYSLOG_IDENTIFIER", "sshd"}, TrustForgeable, "", false},
		{"only identifier sshd, no UID", []string{"SYSLOG_IDENTIFIER", "sshd"}, TrustForgeable, "", false},
		{"only identifier sshd, container fields", with([]string{"_UID", "0", "SYSLOG_IDENTIFIER", "sshd"}, container...), TrustForgeable, "", false},
		{"only another identifier", []string{"_UID", "0", "SYSLOG_IDENTIFIER", "cron"}, TrustForgeable, "", false},
		{"two identifiers", []string{"_UID", "0", "SYSLOG_IDENTIFIER", "sshd\nsshd"}, TrustForgeable, "", false},
		{"identifier with cgroup", []string{"_UID", "0", "SYSLOG_IDENTIFIER", "sshd", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"identifier with path", []string{"_UID", "1000", "SYSLOG_IDENTIFIER", "sudo", "_EXE", "/home/a/x"}, TrustForgeable, "", false},
		{"ordinary program", []string{"_UID", "1000", "_COMM", "logger", "SYSLOG_IDENTIFIER", "x"}, TrustForgeable, "logger", false},
		{"identifier sudo of another program", []string{"_UID", "1000", "_COMM", "logger", "SYSLOG_IDENTIFIER", "sudo"}, TrustForgeable, "logger", false},
		{"docker", with(docker, container...), TrustContainer, "dockerd", true},
		{"docker itself", docker, TrustSystem, "dockerd", false},
		{"docker in another unit", with([]string{"_UID", "0", "_COMM", "dockerd", "_SYSTEMD_UNIT", "x.service", "_SYSTEMD_CGROUP", "/system.slice/x.service"}, container...), TrustForgeable, "dockerd", false},
		{"docker without cgroup", with([]string{"_UID", "0", "_COMM", "dockerd", "_SYSTEMD_UNIT", "docker.service"}, container...), TrustForgeable, "dockerd", false},
		{"docker of a user", with([]string{"_UID", "1000", "_COMM", "dockerd", "_SYSTEMD_UNIT", "docker.service", "_SYSTEMD_CGROUP", "/system.slice/docker.service"}, container...), TrustForgeable, "dockerd", false},
		{"container fields of root", with([]string{"_UID", "0", "_COMM", "sshd", "_SYSTEMD_CGROUP", ssh}, container...), TrustForgeable, "", false},
		{"short ID alone", []string{"_UID", "0", "_COMM", "sshd", "CONTAINER_ID", "0123", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"conmon", with([]string{"_UID", "0", "_COMM", "conmon", "_SYSTEMD_CGROUP", "/machine.slice/libpod-conmon-" + id + ".scope"}, container...), TrustContainer, "conmon", true},
		{"conmon in a service", with([]string{"_UID", "0", "_COMM", "conmon", "_SYSTEMD_CGROUP", "/system.slice/web.service"}, container...), TrustContainer, "conmon", true},
		{"conmon of another container", with([]string{"_UID", "0", "_COMM", "conmon", "_SYSTEMD_CGROUP", "/machine.slice/libpod-conmon-" + other + ".scope"}, container...), TrustForgeable, "conmon", false},
		{"conmon elsewhere", with([]string{"_UID", "0", "_COMM", "conmon"}, container...), TrustForgeable, "conmon", false},
		{"rootless conmon", with([]string{"_UID", "1000", "_COMM", "conmon", "_SYSTEMD_CGROUP", "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-conmon-" + id + ".scope"}, container...), TrustForgeable, "conmon", true},
		{"conmon without UID", with([]string{"_COMM", "conmon"}, container...), TrustForgeable, "conmon", false},
		{"two UIDs", []string{"_UID", "0\n0", "_COMM", "sshd", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"two programs", []string{"_UID", "0", "_COMM", "sshd\nx", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"two paths", []string{"_UID", "0", "_COMM", "sshd", "_EXE", "/a\n/b", "_SYSTEMD_CGROUP", ssh}, TrustForgeable, "", false},
		{"two units", with(with(docker, "_SYSTEMD_UNIT", "docker.service\ndocker.service"), container...), TrustForgeable, "", false},
		{"two cgroups", []string{"_UID", "0", "_COMM", "sshd", "_SYSTEMD_CGROUP", ssh + "\n" + ssh}, TrustForgeable, "", false},
	} {
		trust, program, c := trustOf(fields(tc.f...))
		if trust != tc.trust || program != tc.program || (c != nil) != tc.container {
			t.Errorf("%s: got %d, %q, %v", tc.name, trust, program, c)
		}
		if c != nil && (c.GetName() != "web" || c.GetId() != id || c.GetImage() != "nginx") {
			t.Errorf("%s: got container %v", tc.name, c)
		}
	}
}

func TestContainerFields(t *testing.T) {
	for _, id := range []string{"0123456789ab", strings.Repeat("A", 64), strings.Repeat("g", 64), strings.Repeat("a", 65)} {
		_, _, c := trustOf(fields("_UID", "0", "_COMM", "conmon", "_SYSTEMD_CGROUP", "/system.slice/web.service", "CONTAINER_ID_FULL", id, "CONTAINER_NAME", strings.Repeat("n", 300)+"\x1b", "IMAGE_NAME", "a\nb"))
		if c == nil || c.GetId() != "" || len(c.GetName()) != 256 || c.GetImage() != "a\uFFFDb" {
			t.Errorf("ID %q: got %v", id, c)
		}
	}
}

func TestRecordOfEntry(t *testing.T) {
	const now = 1_700_000_000_000_000
	hour := time.Hour.Microseconds()
	us := func(n int64) string { return strconv.FormatInt(n, 10) }
	for _, tc := range []struct {
		name, source string
		want         int64
	}{
		{"none", "", now}, {"close", us(now - 5), now - 5}, {"an hour", us(now - hour), now - hour},
		{"old", us(now - hour - 1), now}, {"future", us(now + hour + 1), now}, {"garbage", "-1", now}, {"huge", strings.Repeat("9", 30), now},
	} {
		f := fields("__REALTIME_TIMESTAMP", us(now), "MESSAGE", "x", "_PID", "42", "_UID", "0", "_COMM", "cron")
		if tc.source != "" {
			f["_SOURCE_REALTIME_TIMESTAMP"] = []byte(tc.source)
		}
		r, ok := recordOf(f)
		if !ok || r.Time.UnixMicro() != tc.want || r.PID != 42 || r.Source != "journald" || r.Program != "cron" {
			t.Errorf("%s: got %+v", tc.name, r)
		}
	}
	for _, msg := range []string{"", "\xff\xfe\x00", "\n\n"} {
		if _, ok := recordOf(fields("MESSAGE", msg)); ok {
			t.Errorf("message %q has no text", msg)
		}
	}
	if _, ok := recordOf(fields("_UID", "0")); ok {
		t.Error("an entry without a message must be skipped")
	}
	// One bad byte must not hide a line.
	if r, ok := recordOf(fields("MESSAGE", "GET /\xff\x00 x", "_PID", "-3")); !ok || r.Text != "GET /\uFFFD\uFFFD x" || r.PID != 0 {
		t.Errorf("got %+v", r)
	}
}

func TestSuppressedMessages(t *testing.T) {
	const msg = "Suppressed 4711 messages from docker.service"
	for _, tc := range []struct {
		uid, comm, transport, msg string
		lost                      uint64
		want                      bool
	}{
		{"0", "systemd-journal", "driver", msg, 4711, true},
		{"0", "systemd-journald", "driver", msg, 4711, true},
		{"1000", "systemd-journal", "driver", msg, 0, false},
		{"0", "logger", "driver", msg, 0, false},
		{"0", "systemd-journal", "driver", "Suppressed 5 messages from wt-sentry.service", 0, false},
		{"0", "systemd-journal", "driver", "Missed 5 kernel messages", 0, false},
		{"0", "systemd-journal", "driver", "Forwarding to syslog missed 5 messages.", 0, false},
		{"0", "systemd-journal", "syslog", msg, 0, false}, // a container can choose its name
	} {
		s := &sink{}
		f := fields("__REALTIME_TIMESTAMP", "1700000000000000", "_UID", tc.uid, "_COMM", tc.comm, "MESSAGE", tc.msg, "_TRANSPORT", tc.transport)
		j := Journald{Positions: &Positions{}}
		if _, err := j.deliver(context.Background(), f, "", s); err != nil {
			t.Fatal(err)
		}
		if (len(s.gaps) == 1) != tc.want || (tc.want && (s.gaps[0].Lost != tc.lost || s.gaps[0].Source != "journald" || s.gaps[0].To.Unix() != 1_700_000_000)) {
			t.Errorf("%+v: got %+v", tc, s.gaps)
		}
	}
}

func TestOwnEntriesAreIgnored(t *testing.T) {
	s := &sink{}
	j := Journald{Positions: &Positions{}}
	if _, err := j.deliver(context.Background(), fields("_SYSTEMD_UNIT", "wt-sentry.service", "MESSAGE", "x"), "", s); err != nil || len(s.records) != 0 {
		t.Errorf("got %v, %v", s.records, err)
	}
}

func TestCursorPattern(t *testing.T) {
	for _, bad := range []string{
		"--file=/etc/shadow", "s=1;t=1 --file=x", "t=1;x=a --file=x", "t=1;x=a\n", "t=1;x=../a", "t=1\n", "t=1;x=\x00", "abc", "s=1;i=2", "t=", "t=0", "t=zz",
		"t=ffffffffffffffff", "t=1;t=2", "t=1;x=" + strings.Repeat("a", 512),
	} {
		dir := t.TempDir()
		s := &sink{}
		stop := start(t, &Journald{Command: fakeCommand(dir, "first=1,last=3"), Positions: savedAt(t, bad)}, s)
		waitFor(t, func() bool { return readLines(t, dir, "calls")[0] != "" })
		stop()
		want := []string{"--output=export --follow --no-pager --quiet --lines=0 _BOOT_ID=" + fakeBoot}
		if got := readLines(t, dir, "calls"); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: started with %q", bad, got)
		}
		if g := s.allGaps(); len(g) != 1 || g[0].Source != "journald" || g[0].To.IsZero() {
			t.Errorf("%q: gaps %+v, want one", bad, g)
		}
	}
}

func TestFirstStart(t *testing.T) {
	dir := t.TempDir()
	s := &sink{}
	stop := start(t, &Journald{Command: fakeCommand(dir, "first=1,last=3")}, s)
	waitFor(t, func() bool { return readLines(t, dir, "env")[0] != "" })
	stop()
	if got := readLines(t, dir, "calls"); !reflect.DeepEqual(got, []string{"--output=export --follow --no-pager --quiet --lines=0 _BOOT_ID=" + fakeBoot}) {
		t.Errorf("started with %q", got)
	}
	if got := readLines(t, dir, "env"); !reflect.DeepEqual(got, []string{"LC_ALL=C"}) {
		t.Errorf("environment %q", got)
	}
	if len(s.allGaps()) != 0 {
		t.Errorf("gaps at the first start: %v", s.gaps)
	}
}

// What is logged between the first start and the second must not be lost,
// although no entry, and so no cursor, has been seen yet.
func TestEndBeforeFirstEntry(t *testing.T) {
	dir := t.TempDir()
	s := &sink{}
	j := &Journald{Command: fakeCommand(dir, "first=1,last=9"), now: func() time.Time { return time.Unix(t0+5, 500_000_000) }}
	j.Command = fakeCommand(dir, "die")
	j.sleep = func(ctx context.Context, _ time.Duration) error {
		j.Command = fakeCommand(dir, "first=1,last=9")
		return ctx.Err()
	}
	stop := start(t, j, s)
	waitFor(t, func() bool { return len(s.lines()) == 4 })
	stop()
	if got := readLines(t, dir, "calls"); len(got) != 2 || !strings.HasSuffix(got[1], " --no-tail --since=@1700000005 _BOOT_ID="+fakeBoot) {
		t.Errorf("started with %q", got)
	}
	if got := s.lines(); !reflect.DeepEqual(got, numbers(6, 9)) || len(s.allGaps()) != 0 {
		t.Errorf("got %v, gaps %v; entry 5 is older than the start", got, s.gaps)
	}
}

func TestDamagedPositionsGiveGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "positions.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := OpenPositions(path)
	t.Cleanup(func() { _ = p.Close() })
	dir := t.TempDir()
	s := &sink{}
	stop := start(t, &Journald{Command: fakeCommand(dir, "last=1"), Positions: p}, s)
	waitFor(t, func() bool { return len(s.allGaps()) == 1 && readLines(t, dir, "calls")[0] != "" })
	stop()
	if got := readLines(t, dir, "calls"); !strings.Contains(got[0], " --lines=0 ") {
		t.Errorf("started with %q", got)
	}
}

func TestJournaldRestart(t *testing.T) {
	dir := t.TempDir()
	s := &sink{}
	var delays []time.Duration
	clock := time.Unix(t0+1000, 0)
	j := &Journald{Command: fakeCommand(dir, "first=1,last=1000,limit=4"), Positions: savedAt(t, fakeCursor(1))}
	j.now = func() time.Time { return clock }
	finished := make(chan struct{})
	j.sleep = func(ctx context.Context, d time.Duration) error {
		if delays = append(delays, d); len(delays) == 9 {
			close(finished)
			<-ctx.Done()
		}
		return ctx.Err()
	}
	stop := start(t, j, s)
	<-finished
	stop()
	want := []time.Duration{
		time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second,
		time.Minute, time.Minute, time.Minute,
	}
	if !reflect.DeepEqual(delays, want) {
		t.Errorf("delays %v, want %v", delays, want)
	}
	if got := s.lines(); !reflect.DeepEqual(got, numbers(2, 28)) {
		t.Errorf("got %v, want 2 to 28 once each", got)
	}
	if got := readLines(t, dir, "calls"); !strings.HasSuffix(got[1], " --no-tail --cursor="+fakeCursor(4)+" _BOOT_ID="+fakeBoot) {
		t.Errorf("second start with %q", got[1])
	}
	if len(s.allGaps()) != 0 {
		t.Errorf("false gaps: %v", s.gaps)
	}
	if got := j.Positions.Get(journaldSource); got != fakeCursor(28) {
		t.Errorf("saved %q", got)
	}
}

func TestDelayStartsAgainAfterLongRun(t *testing.T) {
	var delays []time.Duration
	clock := time.Unix(t0, 0)
	j := &Journald{Command: fakeCommand(t.TempDir(), "first=1,last=1000,limit=2"), Positions: savedAt(t, fakeCursor(1))}
	j.now = func() time.Time { return clock }
	finished := make(chan struct{})
	j.sleep = func(ctx context.Context, d time.Duration) error {
		if delays = append(delays, d); len(delays) == 4 {
			close(finished)
			<-ctx.Done()
		}
		return ctx.Err()
	}
	n := 0
	s := &sink{onRecord: func(context.Context, Record) error {
		n++
		if n == 3 {
			clock = clock.Add(maxDelay)
		}
		return nil
	}}
	stop := start(t, j, s)
	<-finished
	stop()
	if want := []time.Duration{time.Second, 2 * time.Second, time.Second, 2 * time.Second}; !reflect.DeepEqual(delays, want) {
		t.Errorf("delays %v, want %v", delays, want)
	}
}

func TestCursorGone(t *testing.T) {
	gap := Gap{Source: "journald", From: time.Unix(t0+2, 0), To: time.Unix(t0+5, 0), Lost: 2}
	future := strings.Replace(fakeCursor(2), fmt.Sprintf("t=%x", (t0+2)*int64(1e6)), fmt.Sprintf("t=%x", (t0+5000)*int64(1e6)), 1)
	otherFile := "s=9;" + strings.SplitN(fakeCursor(2), ";", 2)[1] // of a user, same counter
	otherBoot := strings.Replace(otherFile, "b="+fakeBoot, "b=00000000000000000000000000000003", 1)
	unknown := gap
	unknown.Lost = 0
	ahead := Gap{Source: "journald", Lost: 2} // the clock went back: no time
	flushed := "s=9;i=1;" + strings.SplitN(fakeCursor(5), ";", 3)[2]
	for _, tc := range []struct {
		name, options, cursor string
		starts                []string // the last argument of each start
		first                 int
		gap                   *Gap
	}{
		{"rejected", "first=5,last=9,reject", fakeCursor(2), []string{"cursor", "since"}, 5, &gap},
		{"silently the nearest", "first=5,last=9", fakeCursor(2), []string{"cursor"}, 5, &gap},
		{"file of a user", "first=5,last=9", otherFile, []string{"cursor"}, 5, &gap},
		{"another journal", "first=5,last=9", otherBoot, []string{"cursor", ""}, 5, &unknown},
		{"nothing between", "first=5,last=9", fakeCursor(4), []string{"cursor"}, 5, nil},
		{"rejected but there", "first=1,last=9,reject", fakeCursor(4), []string{"cursor", "since"}, 5, nil},
		{"moved to /var", "first=1,last=9", flushed, []string{"cursor"}, 6, nil},
		{"from the future", "first=5,last=9", future, []string{"cursor", "since"}, 5, &ahead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := &sink{}
			j := &Journald{Command: fakeCommand(dir, tc.options), Positions: savedAt(t, tc.cursor)}
			j.now = func() time.Time { return time.Unix(t0+5, 0) }
			if tc.name == "from the future" {
				j.quiet = time.Second // it says nothing, for ever
			}
			stop := start(t, j, s)
			want := numbers(tc.first, 9)
			waitFor(t, func() bool { return len(s.lines()) >= len(want) })
			stop()
			if got := s.lines(); !reflect.DeepEqual(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
			checkStarts(t, readLines(t, dir, "calls"), tc.starts)
			checkGap(t, s.allGaps(), tc.gap)
		})
	}
}

// checkStarts checks with which position each start was made. The last kind may
// repeat: on a slow machine the fake can take longer than the quiet limit.
func checkStarts(t *testing.T, calls, kinds []string) {
	t.Helper()
	if len(calls) < len(kinds) {
		t.Fatalf("started %q, want %q", calls, kinds)
	}
	for i, call := range calls {
		if kind := kinds[min(i, len(kinds)-1)]; kind != "" && !strings.Contains(call, " --no-tail --"+kind+"=") {
			t.Errorf("start %d was %q, want --%s", i, call, kind)
		}
	}
}

// checkGap compares the gaps with the one that is wanted, or none.
func checkGap(t *testing.T, gaps []Gap, want *Gap) {
	t.Helper()
	if want == nil {
		if len(gaps) != 0 {
			t.Errorf("false gap: %+v", gaps)
		}
		return
	}
	if len(gaps) != 1 || gaps[0].Reason == "" {
		t.Fatalf("gaps %+v, want one", gaps)
	}
	if g := gaps[0]; !g.From.Equal(want.From) || !g.To.Equal(want.To) || g.Lost != want.Lost || g.Source != want.Source {
		t.Errorf("got %+v, want %+v", g, *want)
	}
}

func TestSinkErrorEndsRun(t *testing.T) {
	broken := errors.New("broken")
	s := &sink{onRecord: func(_ context.Context, r Record) error {
		if r.Text == "line 4" {
			return broken
		}
		return nil
	}}
	j := &Journald{Command: fakeCommand(t.TempDir(), "first=1,last=9"), Positions: savedAt(t, fakeCursor(1)), boot: func() string { return fakeBoot }}
	if err := j.Run(context.Background(), s); !errors.Is(err, broken) {
		t.Errorf("got %v", err)
	}
	if got := j.Positions.Get(journaldSource); got != fakeCursor(3) {
		t.Errorf("saved %q, want the last record that was accepted", got)
	}
}

func gone(t *testing.T, pid string) bool {
	t.Helper()
	n, err := strconv.Atoi(pid)
	if err != nil {
		t.Fatal(err)
	}
	return errors.Is(syscall.Kill(n, 0), syscall.ESRCH)
}

// stopsWithinASecond runs the test function, which returns how long a stop took,
// again if it was slower. A busy machine can delay one run; a stop that waits
// for something is slow each time.
func stopsWithinASecond(t *testing.T, once func(t *testing.T) time.Duration) {
	t.Helper()
	var d time.Duration
	for range 3 {
		if d = once(t); d <= time.Second {
			return
		}
	}
	t.Errorf("Run returned after %s, three times over a second", d)
}

// While Record blocks, nothing is read ahead, and the end of the context ends
// Run and the child.
func TestBlockedSink(t *testing.T) { stopsWithinASecond(t, blockedSink) }

func blockedSink(t *testing.T) time.Duration {
	dir := t.TempDir()
	blocked := make(chan struct{})
	s := &sink{onRecord: func(ctx context.Context, _ Record) error {
		close(blocked)
		<-ctx.Done()
		return ctx.Err()
	}}
	// 20 MB, far more than the pipe and the buffer hold.
	j := &Journald{Command: fakeCommand(dir, "first=1,last=2000,large"), Positions: savedAt(t, fakeCursor(1))}
	stop := start(t, j, s)
	<-blocked
	time.Sleep(300 * time.Millisecond) // a reader without back-pressure is done by then
	if _, err := os.Stat(filepath.Join(dir, "written")); err == nil {
		t.Error("everything was read although Record blocks")
	}
	began := time.Now()
	stop()
	took := time.Since(began)
	if pid := readLines(t, dir, "pids")[0]; !gone(t, pid) {
		t.Errorf("process %s is still there, or was not reaped", pid)
	}
	if got := j.Positions.Get(journaldSource); got != fakeCursor(1) {
		t.Errorf("saved %q, although nothing was accepted", got)
	}
	return took
}

// A process that left the group and keeps the output open must not hold Run.
func TestStopWithOpenOutput(t *testing.T) { stopsWithinASecond(t, stopWithOpenOutput) }

func stopWithOpenOutput(t *testing.T) time.Duration {
	dir := t.TempDir()
	s := &sink{}
	stop := start(t, &Journald{Command: fakeCommand(dir, "first=1,last=3,escape"), Positions: savedAt(t, fakeCursor(1))}, s)
	waitFor(t, func() bool { return len(s.lines()) == 2 })
	if pid, err := strconv.Atoi(readLines(t, dir, "escaped")[0]); err == nil {
		defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	}
	began := time.Now()
	stop()
	return time.Since(began)
}

// If Sentry is killed, journalctl must not stay behind.
func TestChildDiesWithParent(t *testing.T) {
	dir := t.TempDir()
	parent := exec.Command(os.Args[0], "parent", dir)
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return readLines(t, dir, "pids")[0] != "" })
	_ = parent.Process.Kill()
	_ = parent.Wait()
	pid := readLines(t, dir, "pids")[0]
	waitFor(t, func() bool {
		stat, err := os.ReadFile("/proc/" + pid + "/stat")
		return err != nil || strings.Contains(string(stat), ") Z ") // reaping it is up to init
	})
}

func TestStderrIsLimited(t *testing.T) {
	j := &Journald{Command: fakeCommand(t.TempDir(), "die")}
	e, err := j.runJournalctl(context.Background(), []string{"--follow"}, 0, nil)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || len(e.stderr) != maxStderr || !strings.HasPrefix(e.stderr, "no journal\n") {
		t.Errorf("got %d bytes and %v", len(e.stderr), err)
	}
}

func TestAvailable(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := (&Journald{Command: fakeCommand(dir, "first=1,last=3")}).Available(ctx); err != nil {
		t.Error(err)
	}
	if got := readLines(t, dir, "calls")[0]; got != "--output=export --no-pager --quiet --system --lines=1" {
		t.Errorf("started with %q", got)
	}
	for _, options := range []string{"die", "first=2,last=1"} {
		if err := (&Journald{Command: fakeCommand(t.TempDir(), options)}).Available(ctx); err == nil {
			t.Errorf("%s: want an error", options)
		}
	}
	if err := (&Journald{Command: []string{"/nonexistent/journalctl"}}).Available(ctx); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got %v", err)
	}
}

// journal unpacks invented journal files: old.journal has the entries 1 to 30
// and new.journal, after a rotation, 31 to 60, each after one message of
// journald. They were written by journald of systemd 249 in a namespace of its
// own. Files instead of the journal of the host, so that the test needs no
// permission and no particular content.
func journal(t *testing.T, names ...string) (args []string) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		packed, err := os.ReadFile(filepath.Join("testdata", "journal", name+".journal.gz"))
		if err != nil {
			t.Fatal(err)
		}
		r, err := gzip.NewReader(bytes.NewReader(packed))
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".journal")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--file="+path)
	}
	return args
}

func needJournalctl(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(journalctl); err != nil {
		testenv.Skip(t, "no journalctl: "+err.Error())
	}
}

// content returns the cursors and messages that journalctl prints.
func content(t *testing.T, command []string) (cursors, texts []string) {
	t.Helper()
	// An error is expected for a damaged file.
	out, _ := exec.Command(command[0], append(slices.Clone(command[1:]), "--output=export", "--no-pager", "--quiet")...).Output()
	_ = ReadExport(bytes.NewReader(out), func(f map[string][]byte) error {
		cursors = append(cursors, string(f["__CURSOR"]))
		texts = append(texts, string(f["MESSAGE"]))
		return nil
	})
	if len(cursors) == 0 {
		t.Fatal("no entries")
	}
	return cursors, texts
}

func bootOf(t *testing.T, raw string) string {
	t.Helper()
	c, ok := parseCursor(raw)
	if !ok || c.boot == "" {
		t.Fatalf("cursor %q", raw)
	}
	return c.boot
}

// follow runs Journald from a saved position until n records came.
func follow(t *testing.T, command []string, saved, boot string, n int) *sink {
	t.Helper()
	s := &sink{}
	stop := start(t, &Journald{Command: command, Positions: savedAt(t, saved), boot: func() string { return boot }}, s)
	waitFor(t, func() bool { return len(s.lines()) >= n })
	stop()
	return s
}

func checkPositions(t *testing.T, s *sink, want []string) {
	t.Helper()
	got := make([]string, 0, len(s.records))
	for _, r := range s.records {
		got = append(got, r.Pos)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %d entries, want these %d in order", len(got), len(want))
	}
}

func checkLost(t *testing.T, s *sink, lost int) {
	t.Helper()
	gaps := s.allGaps()
	if (lost == 0 && len(gaps) != 0) || (lost != 0 && (len(gaps) != 1 || gaps[0].Lost != uint64(lost))) {
		t.Errorf("gaps %+v, want %d lost", gaps, lost)
	}
}

// After a boot with the clock behind, journalctl alone would print none of the
// new entries.
func TestRealClockSetBack(t *testing.T) {
	needJournalctl(t)
	// In systemd 255 and 257, --follow reads one boot only: that of the host, or for
	// files the one with the latest time, here the old one. --merge turns that off.
	// On a host the current boot is the right one, so Sentry does not need it.
	both := append([]string{journalctl, "--merge"}, journal(t, "clockback1", "clockback2")...)
	first, _ := content(t, []string{journalctl, both[2]})
	second, _ := content(t, []string{journalctl, both[3]})
	oldBoot, newBoot := bootOf(t, first[0]), bootOf(t, second[0])

	t.Run("new boot", func(t *testing.T) {
		want := append(slices.Clone(first[5:]), second...)
		s := follow(t, both, first[4], newBoot, len(want))
		checkPositions(t, s, want)
		checkLost(t, s, 0)
	})
	t.Run("old boot read to its end", func(t *testing.T) {
		s := follow(t, both, first[len(first)-1], newBoot, len(second))
		checkPositions(t, s, second)
		checkLost(t, s, 0)
	})
	t.Run("old boot is gone", func(t *testing.T) {
		s := follow(t, []string{journalctl, both[3]}, first[4], newBoot, len(second))
		checkPositions(t, s, second)
		if g := s.allGaps(); len(g) != 1 || g[0].Lost != 0 || !g[0].From.IsZero() || !g[0].To.IsZero() {
			t.Errorf("gaps %+v, want one of unknown size", g)
		}
	})
	// Sentry was stopped in the old boot before its first record.
	t.Run("only a start time was saved", func(t *testing.T) {
		c, _ := parseCursor(first[4])
		n, _ := parseCursor(second[len(second)-1])
		want := append(slices.Clone(first[4:]), second...)
		s := &sink{}
		stop := start(t, &Journald{
			Command: both, Positions: savedAt(t, mark(oldBoot, c.usec).raw),
			boot: func() string { return newBoot }, now: func() time.Time { return time.UnixMicro(n.usec) },
		}, s)
		waitFor(t, func() bool { return len(s.lines()) >= len(want) })
		stop()
		checkPositions(t, s, want)
		checkLost(t, s, 0)
	})
	// The entries of the other boot have a later time, but are not new.
	t.Run("same boot", func(t *testing.T) {
		s := follow(t, both, second[4], newBoot, len(second)-5)
		checkPositions(t, s, second[5:])
		checkLost(t, s, 0)
	})
	if oldBoot == newBoot {
		t.Error("the files must have two boots")
	}
}

func TestRealHole(t *testing.T) {
	needJournalctl(t)
	command := append([]string{journalctl}, journal(t, "hole1", "hole2")...)
	cursors, _ := content(t, command)
	a, _ := parseCursor(cursors[4])
	b, _ := parseCursor(cursors[5])
	lost := int(b.seq - a.seq - 1)
	if lost < 5 {
		t.Fatalf("no hole in the files: %d", lost)
	}
	s := follow(t, command, cursors[0], a.boot, len(cursors)-1)
	checkPositions(t, s, cursors[1:])
	checkLost(t, s, lost)
	if g := s.allGaps(); len(g) == 1 && (g[0].From.UnixMicro() != a.usec || g[0].To.UnixMicro() != b.usec) {
		t.Errorf("gap from %s to %s", g[0].From, g[0].To)
	}
}

func TestRealDamagedEntry(t *testing.T) {
	needJournalctl(t)
	command := append([]string{journalctl}, journal(t, "damaged")...)
	cursors, _ := content(t, command)
	s := &sink{}
	stop := start(t, &Journald{Command: command, Positions: savedAt(t, cursors[0]), boot: func() string { return bootOf(t, cursors[0]) }}, s)
	got := func() []string {
		s.mu.Lock()
		defer s.mu.Unlock()
		var out []string
		for _, r := range s.records {
			out = append(out, r.Text)
		}
		return out
	}
	waitFor(t, func() bool { return slices.Contains(got(), "entry 12") })
	stop()
	for _, want := range []string{"entry 1", "entry 5", "entry 8", "entry 11"} {
		if !slices.Contains(got(), want) {
			t.Errorf("%q is missing in %q", want, got())
		}
	}
	// Another version of journalctl may skip the entry by itself, or need a
	// second step because it does not print the time of the damaged entry.
	if g := s.allGaps(); len(g) == 0 || g[len(g)-1].Lost == 0 || len(g) > 3 {
		t.Errorf("gaps %+v, want the damage and the number of lost entries", g)
	}
}

// TestRealJournalctl checks what Sentry assumes about journalctl.
func TestRealJournalctl(t *testing.T) {
	needJournalctl(t)
	both := append([]string{journalctl}, journal(t, "old", "new")...)
	rotated := append([]string{journalctl}, journal(t, "new")...)

	cursors, texts := content(t, both)
	fifth, last := slices.Index(texts, "invented entry 5"), slices.Index(texts, "invented entry 30")
	if fifth < 0 || last < 0 || len(cursors) < last+30 {
		t.Fatalf("unexpected content: %d entries", len(cursors))
	}
	oldest := last + 1 // in new.journal: the message of journald after the rotation

	for _, tc := range []struct {
		name    string
		command []string
		from    int // saved position
		want    int // first record
		lost    int
	}{
		{"resume", both, fifth, fifth + 1, 0},
		{"resume at a rotation", both, last, last + 1, 0},
		{"gone", rotated, fifth, oldest, oldest - fifth - 1},
		{"gone, but nothing after it", rotated, last, oldest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := follow(t, tc.command, cursors[tc.from], bootOf(t, cursors[0]), len(cursors)-tc.want)
			checkPositions(t, s, cursors[tc.want:])
			checkLost(t, s, tc.lost)
		})
	}
	t.Run("available", func(t *testing.T) {
		if err := (&Journald{Command: both}).Available(context.Background()); err != nil {
			t.Error(err)
		}
	})
}
