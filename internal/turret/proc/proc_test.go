package proc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/ioc"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// start launches cmd and guarantees it is killed and reaped on cleanup.
func start(t *testing.T, path string) (*exec.Cmd, chan error) { //nolint:gocritic // two obvious results
	t.Helper()
	cmd, done, err := startE(t, path)
	if err != nil {
		t.Fatal(err)
	}
	return cmd, done
}

// helperEnv makes the test binary act as a long-sleeping child (see
// TestMain). Re-executing the test binary instead of a system tool such as
// sleep(1) keeps the tests independent of how the host's coreutils are built:
// a multicall binary dispatching on argv[0] or its location would exit at
// once when copied to a temp dir under another name.
const helperEnv = "WT_PROC_HELPER"

// What a helper does, see also helperRoles.
const (
	roleSleep      = "sleep"
	roleLeaderless = "leaderless" // its first thread ends, the others go on
)

// helperRoles has more roles by the part before ":"; they get the rest.
var helperRoles = map[string]func(arg string) error{}

func init() {
	if os.Getenv(helperEnv) == roleLeaderless {
		runtime.LockOSThread() // main then runs on the first thread
	}
}

func TestMain(m *testing.M) {
	role, arg, _ := strings.Cut(os.Getenv(helperEnv), ":")
	switch {
	case role == "":
		os.Exit(m.Run())
	case role == roleLeaderless:
		go sleepAndExit()
		_, _, _ = unix.Syscall(unix.SYS_EXIT, 0, 0, 0)
	case role == roleSleep:
		sleepAndExit()
	case helperRoles[role] != nil:
		if err := helperRoles[role](arg); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
	}
	os.Exit(0)
}

func sleepAndExit() {
	time.Sleep(2 * time.Minute)
	os.Exit(0)
}

func startE(t *testing.T, path string) (cmd *exec.Cmd, done chan error, err error) {
	t.Helper()
	cmd, done, err = startRole(t, path, roleSleep, nil)
	if err == nil {
		waitExe(t, cmd.Process.Pid, path)
	}
	return cmd, done, err
}

// waitExe waits until a process that was started with path runs it: Start can
// return while the child still has the executable of the test.
func waitExe(t *testing.T, pid int, path string) {
	t.Helper()
	want, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		exe, err := os.Stat(procDir(pid) + "/exe")
		if err == nil && os.SameFile(exe, want) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("pid %d does not run %s: %v", pid, path, err)
		}
	}
}

func startRole(t *testing.T, path, role string, attr *syscall.SysProcAttr) (cmd *exec.Cmd, done chan error, err error) {
	t.Helper()
	cmd = exec.Command(path)
	cmd.SysProcAttr = attr
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), helperEnv+"="+role)
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	done = make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
	return cmd, done, nil
}

// helperPath is the resolved path of the test binary, which sleeps when
// started with helperEnv set.
func helperPath(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func assertKilled(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("wait err = %v", err)
		}
		ws, ok := ee.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("not killed by SIGKILL: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("process not killed")
	}
}

func assertAlive(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("process died: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

func atOnce() error { return nil }

func killProcess(pid int, exe string, start uint64, serviceUIDs []int) error {
	return Kill(pid, exe, start, serviceUIDs, atOnce)
}

func killTempMalware(pid int, iocs *ioc.Set, tempDirs []string) (exe, note string, err error) {
	return KillTempMalware(pid, iocs, tempDirs, atOnce)
}

func TestInspect(t *testing.T) {
	sp := helperPath(t)
	cmd, _ := start(t, sp)
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if i.Exe != sp || i.StartTime == 0 || i.PID != cmd.Process.Pid || i.PPID != os.Getpid() {
		t.Fatalf("info = %+v (want exe %s)", i, sp)
	}
	if i.Deleted || i.Memfd || i.Kernel || i.UID != os.Getuid() {
		t.Fatalf("unexpected flags: %+v", i)
	}
}

func TestParseStat(t *testing.T) {
	st, err := parseStat("123 (a) b (c d) S 77 1 1 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 987654 1 2")
	if err != nil || st != (stat{ppid: 77, flags: 4194560, start: 987654}) {
		t.Fatalf("%+v err=%v", st, err)
	}
	if _, err := parseStat("garbage"); err == nil {
		t.Fatal("expected error")
	}
}

// A user who starts a setuid program is still its real user.
func TestRealUID(t *testing.T) {
	for status, want := range map[string]int{
		"Name:\tsu\nUid:\t1000\t0\t0\t0\nGid:\t7\t7\t7\t7\n":      1000,
		"Name:\tUid:\\n\nUid:\t1001\t1002\t1003\t1004\nGid:\t7\n": 1001,
		"Name:\tx\nUid:\t1000\n":                                  -1,
		"Name:\tx\n":                                              -1,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := realUID(dir)
		if want < 0 && err == nil || want >= 0 && (err != nil || got != want) {
			t.Errorf("%q: uid = %d, err = %v, want %d", status, got, err, want)
		}
	}
}

func TestProtectedName(t *testing.T) {
	const service = 990
	cases := []struct {
		name string
		i    Info
		want bool
	}{
		{"turret", Info{PPID: 5, Exe: "/usr/sbin/wt-turret"}, true},
		{"turret deleted suffix", Info{PPID: 5, Exe: "/usr/sbin/wt-turret (deleted)"}, true},
		{"turret of a user", Info{PPID: 5, UID: 1000, Exe: "/usr/sbin/wt-turret"}, false},
		{"turret of the service", Info{PPID: 5, UID: service, Exe: "/usr/sbin/wt-turret"}, false},
		{"sentry", Info{PPID: 1, UID: service, Exe: "/usr/bin/wt-sentry"}, true},
		{"sentry deleted suffix", Info{PPID: 1, UID: service, Exe: "/usr/bin/wt-sentry (deleted)"}, true},
		{"sentry of root", Info{PPID: 1, Exe: "/usr/bin/wt-sentry"}, true},
		{"sentry of a user", Info{PPID: 1, UID: 1000, Exe: "/usr/bin/wt-sentry"}, false},
		{"core", Info{PPID: 1, UID: service, Exe: "/opt/watchtower/bin/wt-core"}, true},
		{"wg", Info{PPID: 5, Exe: "/usr/bin/wg"}, true},
		{"wg of a user", Info{PPID: 5, UID: 1000, Exe: "/usr/bin/wg"}, false},
		{"tmp wg", Info{PPID: 5, Exe: "/tmp/x/wg"}, false},
		{"tmp sentry", Info{PPID: 5, UID: service, Exe: "/tmp/x/wt-sentry"}, false},
		{"sshd ppid1", Info{PPID: 1, Exe: "/usr/sbin/sshd"}, true},
		{"sshd ppid1 deleted suffix", Info{PPID: 1, Exe: "/usr/sbin/sshd (deleted)"}, true},
		{"sshd ppid1 deleted suffix of a user", Info{PPID: 1, UID: 1000, Exe: "/usr/sbin/sshd (deleted)"}, false},
		{"sshd ppid1 double suffix", Info{PPID: 1, Exe: "/usr/sbin/sshd (deleted) (deleted)"}, false},
		{"sshd ppid1 of a user", Info{PPID: 1, UID: 1000, Exe: "/usr/sbin/sshd"}, false},
		{"tmp sshd ppid1", Info{PPID: 1, Exe: "/tmp/x/sshd"}, false},
		{"tmp sshd ppid1 deleted suffix", Info{PPID: 1, Exe: "/tmp/x/sshd (deleted)"}, false},
		{"sshd ppid500", Info{PPID: 500, Exe: "/usr/sbin/sshd"}, false},
		{"sshd ppid500 deleted suffix", Info{PPID: 500, Exe: "/usr/sbin/sshd (deleted)"}, false},
		{"usrfoo prefix", Info{PPID: 5, Exe: "/usr/binx/wg"}, false},
		{"child of an ordinary PID 2", Info{PPID: 2, Exe: "/usr/bin/x"}, false},
		{"other", Info{PPID: 5, Exe: "/usr/bin/x"}, false},
		{"other deleted suffix", Info{PPID: 5, Exe: "/usr/bin/x (deleted)"}, false},
	}
	for _, c := range cases {
		c.i.PID = 99
		if got := protectedName(c.i, []int{service}); got != c.want {
			t.Errorf("%s: protectedName = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestKillImmuneByIdentity(t *testing.T) {
	for _, pid := range []int{1, os.Getpid()} {
		if err := killProcess(pid, "/x", 1, nil); !errors.Is(err, ErrImmune) {
			t.Errorf("Kill(%d) = %v", pid, err)
		}
		if _, _, err := killTempMalware(pid, nil, DefaultTempDirs); !errors.Is(err, ErrImmune) {
			t.Errorf("KillTempMalware(%d) = %v", pid, err)
		}
	}
}

func TestKill(t *testing.T) {
	sp := helperPath(t)
	cmd, done := start(t, sp)
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := killProcess(cmd.Process.Pid, i.Exe, i.StartTime, nil); err != nil {
		t.Fatal(err)
	}
	assertKilled(t, done)
}

// A process whose first thread has ended has no /proc/<pid>/exe, like a kernel
// thread. Any user can make one.
func TestKillWithoutFirstThread(t *testing.T) {
	bin := copyBin(t, t.TempDir())
	cmd, done, err := startRole(t, bin, roleLeaderless, nil)
	if err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); errors.Is(err, os.ErrNotExist) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the first thread did not end")
		}
	}
	i, err := Inspect(pid)
	if err != nil {
		t.Fatal(err)
	}
	if i.Kernel || i.Exe != bin {
		t.Errorf("info = %+v, want exe %s", i, bin)
	}
	if err := killProcess(pid, bin, i.StartTime, nil); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	assertKilled(t, done)
}

func TestInspectKernelThread(t *testing.T) {
	if b, err := os.ReadFile("/proc/2/comm"); err != nil || string(b) != "kthreadd\n" {
		testenv.Skip(t, "no kernel threads in this PID namespace")
	}
	i, err := Inspect(2)
	if err != nil {
		t.Fatal(err)
	}
	if !i.Kernel {
		t.Fatalf("info = %+v", i)
	}
	if err := killProcess(2, "", i.StartTime, nil); !errors.Is(err, ErrImmune) {
		t.Fatalf("err = %v", err)
	}
}

func TestKillMismatch(t *testing.T) {
	sp := helperPath(t)
	cmd, done := start(t, sp)
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := killProcess(cmd.Process.Pid, i.Exe, i.StartTime+1, nil); !errors.Is(err, ErrMismatch) {
		t.Fatalf("wrong start: err = %v", err)
	}
	assertAlive(t, done)
	if err := killProcess(cmd.Process.Pid, "/nope/sleep", i.StartTime, nil); !errors.Is(err, ErrMismatch) {
		t.Fatalf("wrong exe: err = %v", err)
	}
	assertAlive(t, done)
}

func TestKillImmuneSelf(t *testing.T) {
	i, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := killProcess(os.Getpid(), i.Exe, i.StartTime, nil); !errors.Is(err, ErrImmune) {
		t.Fatalf("err = %v", err)
	}
}

func copyBin(t *testing.T, dir string) string {
	t.Helper()
	dst := filepath.Join(dir, "evil")
	if err := copyFile(helperPath(t), dst); err != nil {
		t.Fatal(err)
	}
	return dst
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	return dst.Close()
}

func hashOf(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// iocSet builds a verified ioc.Set containing hashes.
func iocSet(t *testing.T, hashes ...[32]byte) *ioc.Set {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := testenv.KeyDir(t)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	autoPath := filepath.Join(dir, "auto.pub")
	if err := os.WriteFile(autoPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	adminDir := filepath.Join(dir, "admin")
	if err := os.Mkdir(adminDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ring, err := verify.LoadKeyring(autoPath, adminDir)
	if err != nil {
		t.Fatal(err)
	}
	hs := make([][]byte, 0, len(hashes))
	for _, h := range hashes {
		hs = append(hs, append([]byte(nil), h[:]...))
	}
	payload, _ := proto.Marshal(&synapsev1.IocBundle{Version: 1, Sha256: hs})
	raw, _ := proto.Marshal(&synapsev1.SignedIocBundle{Payload: payload, Signature: ed25519.Sign(priv, payload), KeyId: verify.KeyID(pub)})
	p := filepath.Join(dir, "ioc.bin")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ioc.Load(p, ring)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKillTempMalware(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	cmd, done := start(t, bin)
	got, note, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir + "/"})
	if err != nil {
		t.Fatal(err)
	}
	assertKilled(t, done)
	if got != bin || note != "" {
		t.Fatalf("exe = %q, note = %q, want %q", got, note, bin)
	}
	st, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode().Perm())
	}
}

func TestKillTempMalwareNotInIOC(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	cmd, done := start(t, bin)
	_, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, sha256.Sum256([]byte("other"))), []string{dir + "/"})
	if !errors.Is(err, ErrNotInIOC) {
		t.Fatalf("err = %v", err)
	}
	assertAlive(t, done)
}

func TestKillTempMalwareNotTempPath(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	cmd, done := start(t, bin)
	other := t.TempDir()
	_, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{other + "/"})
	if !errors.Is(err, ErrNotTempPath) {
		t.Fatalf("err = %v", err)
	}
	assertAlive(t, done)
}

func TestUnderAnyBoundary(t *testing.T) {
	if !underAny("/tmp/x", []string{"/tmp/"}) || underAny("/tmpfoo/x", []string{"/tmp/"}) || underAny("/tmp", []string{"/tmp/"}) {
		t.Fatal("component-boundary check wrong")
	}
}

func TestKillTempMalwareDeleted(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	cmd, done := start(t, bin)
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	_, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, copyBin(t, t.TempDir()))), []string{dir + "/"})
	if !errors.Is(err, ErrMemfdOrDeleted) {
		t.Fatalf("err = %v", err)
	}
	assertAlive(t, done)
}

func TestKillTempMalwareRejectsBadTempDirs(t *testing.T) {
	for _, d := range []string{"/", "tmp/", ""} {
		if _, _, err := killTempMalware(os.Getpid(), iocSet(t), []string{d}); err == nil {
			t.Errorf("dir %q accepted", d)
		}
	}
}

func TestKillTempMalwareMemfd(t *testing.T) {
	fd, err := unix.MemfdCreate("evil", 0)
	if err != nil {
		testenv.Skip(t, fmt.Sprintf("memfd_create: %v", err))
	}
	mf := os.NewFile(uintptr(fd), "memfd")
	t.Cleanup(func() { _ = mf.Close() })
	src, err := os.Open(helperPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := io.Copy(mf, src); err != nil {
		t.Fatal(err)
	}
	cmd, done, err := startE(t, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd))
	if err != nil {
		testenv.Skip(t, fmt.Sprintf("exec from memfd not permitted: %v", err))
	}
	if i, err := Inspect(cmd.Process.Pid); err != nil || !i.Memfd {
		testenv.Skip(t, fmt.Sprintf("exe not memfd-backed: %+v %v", i, err))
	}
	if _, _, err := killTempMalware(cmd.Process.Pid, iocSet(t), DefaultTempDirs); !errors.Is(err, ErrMemfdOrDeleted) {
		t.Fatalf("err = %v", err)
	}
	assertAlive(t, done)
}

func TestInspectLiveFileNamedDeleted(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	named := bin + " (deleted)"
	if err := os.Rename(bin, named); err != nil {
		t.Fatal(err)
	}
	cmd, _ := start(t, named)
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if i.Deleted || i.Exe != named {
		t.Fatalf("misflagged: %+v", i)
	}
}

// A replaced protected program whose inode still has another hard link shows
// " (deleted)" in /proc/<pid>/exe with st_nlink > 0; it must remain immune,
// while real files named "x (deleted)" keep exact path and temp-dir checks.
func TestImmunityAndDeletedSuffix(t *testing.T) {
	dir := t.TempDir()
	oldPrefixes, oldTemp := systemPrefixes, DefaultTempDirs
	systemPrefixes = []string{dir + "/"}
	DefaultTempDirs = []string{filepath.Join(t.TempDir(), "tmp") + "/"}
	t.Cleanup(func() { systemPrefixes, DefaultTempDirs = oldPrefixes, oldTemp })
	uid := os.Getuid()
	service := []int{uid}

	t.Run("replaced protected program nlink 1", func(t *testing.T) {
		testReplacedProtectedNlink1(t, dir, uid, service)
	})
	t.Run("replaced protected program nlink 0", func(t *testing.T) {
		testReplacedProtectedNlink0(t, dir, service)
	})
	t.Run("real file named wt-sentry (deleted)", func(t *testing.T) {
		testRealFileNamedProtectedDeleted(t, dir, service)
	})
	t.Run("real file named evil (deleted) stays killable and exact", func(t *testing.T) {
		testRealFileNamedEvilDeleted(t, service)
	})
}

func spawnNamed(t *testing.T, dir, name string) (path string, pid int, done chan error) {
	t.Helper()
	path = filepath.Join(dir, name)
	_ = os.Remove(path)
	if err := copyFile(helperPath(t), path); err != nil {
		t.Fatal(err)
	}
	cmd, done := start(t, path)
	return path, cmd.Process.Pid, done
}

func testReplacedProtectedNlink1(t *testing.T, dir string, uid int, service []int) {
	t.Helper()
	path, pid, done := spawnNamed(t, dir, "wt-sentry")
	keep := filepath.Join(dir, "wt-sentry.keep")
	if err := os.Link(path, keep); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(keep)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	i, err := Inspect(pid)
	if err != nil {
		t.Fatal(err)
	}
	if i.Deleted || i.Exe != path+deletedSuffix {
		t.Fatalf("info = %+v, want non-deleted %q", i, path+deletedSuffix)
	}
	if err := killProcess(pid, i.Exe, i.StartTime, service); !errors.Is(err, ErrImmune) {
		t.Fatalf("Kill replaced nlink=1: %v, want %v", err, ErrImmune)
	}
	assertAlive(t, done)
	// Also after an upgrade puts a new binary at the old path.
	if err := copyFile(helperPath(t), path); err != nil {
		t.Fatal(err)
	}
	if err := killProcess(pid, i.Exe, i.StartTime, service); !errors.Is(err, ErrImmune) {
		t.Fatalf("Kill after replacement nlink=1: %v, want %v", err, ErrImmune)
	}
	assertAlive(t, done)
	// Without the service uid (non-root), it is not immune.
	if uid != 0 {
		if err := killProcess(pid, i.Exe, i.StartTime, nil); err != nil {
			t.Fatalf("Kill without service uid: %v", err)
		}
		assertKilled(t, done)
	}
}

func testReplacedProtectedNlink0(t *testing.T, dir string, service []int) {
	t.Helper()
	path, pid, done := spawnNamed(t, dir, "wt-sentry")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	i, err := Inspect(pid)
	if err != nil {
		t.Fatal(err)
	}
	if !i.Deleted || i.Exe != path {
		t.Fatalf("info = %+v, want deleted %q", i, path)
	}
	if err := killProcess(pid, i.Exe, i.StartTime, service); !errors.Is(err, ErrImmune) {
		t.Fatalf("Kill replaced nlink=0: %v, want %v", err, ErrImmune)
	}
	assertAlive(t, done)
}

func testRealFileNamedProtectedDeleted(t *testing.T, dir string, service []int) {
	t.Helper()
	path, pid, done := spawnNamed(t, dir, "wt-sentry"+deletedSuffix)
	i, err := Inspect(pid)
	if err != nil {
		t.Fatal(err)
	}
	if i.Deleted || i.Exe != path {
		t.Fatalf("live info = %+v", i)
	}
	if err := killProcess(pid, i.Exe, i.StartTime, service); !errors.Is(err, ErrImmune) {
		t.Fatalf("Kill live: %v, want %v", err, ErrImmune)
	}
	assertAlive(t, done)

	// Unlinked with nlink 0: readExe strips one suffix, leaving one.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	i, err = Inspect(pid)
	if err != nil {
		t.Fatal(err)
	}
	if !i.Deleted || i.Exe != path {
		t.Fatalf("deleted nlink=0 info = %+v", i)
	}
	if err := killProcess(pid, i.Exe, i.StartTime, service); !errors.Is(err, ErrImmune) {
		t.Fatalf("Kill deleted nlink=0: %v, want %v", err, ErrImmune)
	}
	assertAlive(t, done)
}

func testRealFileNamedEvilDeleted(t *testing.T, service []int) {
	t.Helper()
	tmp := t.TempDir()
	path := filepath.Join(tmp, "evil"+deletedSuffix)
	if err := copyFile(helperPath(t), path); err != nil {
		t.Fatal(err)
	}
	// KILL_PROCESS: path comparison keeps the suffix intact.
	cmd, done := start(t, path)
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if i.Deleted || i.Exe != path {
		t.Fatalf("info = %+v", i)
	}
	if err := killProcess(cmd.Process.Pid, filepath.Join(tmp, "evil"), i.StartTime, service); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Kill without suffix: %v, want %v", err, ErrMismatch)
	}
	assertAlive(t, done)
	if err := killProcess(cmd.Process.Pid, path, i.StartTime, service); err != nil {
		t.Fatalf("Kill with exact path: %v", err)
	}
	assertKilled(t, done)

	// KILL_TEMP_MALWARE: live file named "evil (deleted)" is not treated as deleted.
	cmd, done = start(t, path)
	got, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, path)), []string{tmp + "/"})
	if err != nil || got != path {
		t.Fatalf("KillTempMalware live: exe=%q err=%v", got, err)
	}
	assertKilled(t, done)

	testDeletedTempEvil(t, tmp, path, service)
}

func testDeletedTempEvil(t *testing.T, tmp, path string, service []int) {
	t.Helper()
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd, done := start(t, path)
	sum := hashOf(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, sum), []string{tmp + "/"}); !errors.Is(err, ErrMemfdOrDeleted) {
		t.Fatalf("KillTempMalware deleted nlink=0: %v, want %v", err, ErrMemfdOrDeleted)
	}
	assertAlive(t, done)

	// Unlinked with a second hard link (nlink 1) -> ErrNotTempPath, not killed.
	plain := filepath.Join(tmp, "evil")
	keep := filepath.Join(tmp, "evil.keep")
	if err := copyFile(helperPath(t), plain); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(plain, keep); err != nil {
		t.Fatal(err)
	}
	cmd, done = start(t, plain)
	if err := os.Remove(plain); err != nil {
		t.Fatal(err)
	}
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if i.Deleted || i.Exe != plain+deletedSuffix {
		t.Fatalf("nlink=1 info = %+v", i)
	}
	if _, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, keep)), []string{tmp + "/"}); !errors.Is(err, ErrNotTempPath) {
		t.Fatalf("KillTempMalware deleted nlink=1: %v, want %v", err, ErrNotTempPath)
	}
	assertAlive(t, done)
	if err := killProcess(cmd.Process.Pid, plain, i.StartTime, service); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Kill nlink=1 without suffix: %v, want %v", err, ErrMismatch)
	}
	if err := killProcess(cmd.Process.Pid, i.Exe, i.StartTime, service); err != nil {
		t.Fatalf("Kill nlink=1 with suffix: %v", err)
	}
	assertKilled(t, done)
}

func procDir(pid int) string { return fmt.Sprintf("/proc/%d", pid) }

func fdPath(f *os.File) string { return "/proc/" + fdLink(f) }

func openPath(path string) (*os.File, error) { return os.OpenFile(path, unix.O_PATH, 0) }
