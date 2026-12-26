//go:build netns

package bounded

import (
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv/heldlock"
)

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestOpenCachedDoesNotHang(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "known"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	release := heldlock.Dir(t, dir)
	defer release()
	c := New("test", 10*time.Second)
	for name, want := range map[string]error{"known": nil, "unknown": unix.EAGAIN} {
		_, err := Do(c, func() (int, error) {
			fd, err := OpenCached(unix.AT_FDCWD, filepath.Join(dir, name), unix.O_PATH, 0)
			if err == nil {
				_ = unix.Close(fd)
			}
			return 0, err
		})
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", name, err, want)
		}
	}
	if AbsentFromTmpfs(filepath.Join(dir, "known")) {
		t.Error("a file that is there counts as absent")
	}
}

const tmpfsEnv = "WT_BOUNDED_TMPFS"

// onTmpfs runs the calling test again in a mount namespace of its own, where it
// returns a tmpfs with the file "there" in it. Outside it returns "".
func onTmpfs(t *testing.T) (dir string) {
	t.Helper()
	if os.Getenv(tmpfsEnv) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), tmpfsEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return ""
	}
	dir = t.TempDir()
	if err := errors.Join(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""),
		unix.Mount("tmpfs", dir, "tmpfs", 0, "size=64k"), os.WriteFile(filepath.Join(dir, "there"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	return dir
}

// Without systemd-resolved /run/systemd/resolve is missing. Who keeps /run/systemd
// locked must not make it look as if nobody knew.
func TestAbsentFromTmpfs(t *testing.T) {
	dir := onTmpfs(t)
	if dir == "" {
		return
	}
	disk := t.TempDir()
	if err := unix.Mount("ramfs", disk, "ramfs", 0, ""); err != nil { // /tmp can be a tmpfs
		t.Fatal(err)
	}
	defer func() { _ = unix.Unmount(disk, unix.MNT_DETACH) }()
	heldlock.Dir(t, dir)
	heldlock.Dir(t, disk)
	for path, want := range map[string]bool{
		filepath.Join(dir, "resolve", "resolv.conf"): true,
		filepath.Join(dir, "none"):                   true,
		filepath.Join(dir, "there"):                  false,
		filepath.Join(disk, "none"):                  false, // elsewhere the cache may not know everything
	} {
		if got := AbsentFromTmpfs(path); got != want {
			t.Errorf("%s: absent = %v, want %v", path, got, want)
		}
	}
}

// Every user can make looks into the cache fail by chance, most of them even. That
// proves nothing about a file that is there.
func TestChanceIsNoEvidence(t *testing.T) {
	dir := onTmpfs(t)
	if dir == "" {
		return
	}
	there, none := filepath.Join(dir, "there"), filepath.Join(dir, "none")
	defer func() { Openat2 = unix.Openat2 }()
	for _, percent := range []int{50, 90, 97, 100} {
		Openat2 = func(dir int, path string, how *unix.OpenHow) (int, error) {
			if rand.IntN(100) < percent {
				return -1, unix.EAGAIN
			}
			return unix.Openat2(dir, path, how)
		}
		absent := 0
		for range 100 {
			if AbsentFromTmpfs(there) {
				t.Fatalf("%d%% fail: a file that is there counts as absent", percent)
			}
			fd, err := Find(there, 0)
			if err == nil {
				_ = unix.Close(fd)
			} else if percent < 100 || !errors.Is(err, unix.EAGAIN) {
				t.Fatalf("%d%% fail: Find = %v", percent, err)
			}
			if AbsentFromTmpfs(none) {
				absent++
			}
		}
		if want := percent <= 90; (absent == 100) != want && percent != 97 {
			t.Errorf("%d%% fail: a missing file was absent in %d of 100 looks", percent, absent)
		}
	}
}

// Where a symbolic link leads is not in the proof, so a target that the cache does
// not have is no answer.
func TestFindFollowsLinks(t *testing.T) {
	dir := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(dir, "real"), 0o700), os.Symlink("real", filepath.Join(dir, "link")),
		os.Symlink("unknown", filepath.Join(dir, "dangling")), os.WriteFile(filepath.Join(dir, "real", "file"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // or each look would have to renew the access time
	defer heldlock.Dir(t, dir)()
	for name, want := range map[string]error{"link/file": nil, "link": nil, "dangling": unix.EAGAIN, "unknown/file": ErrNotCached} {
		fd, err := Find(filepath.Join(dir, name), 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", name, err, want)
		}
	}
	fd, err := Find(filepath.Join(dir, "dangling"), unix.O_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
}

const daemonEnv = "WT_BOUNDED_DAEMON"

// TestKilledWhileCallHangs kills a process like the daemon while a real look into
// a locked directory hangs. No kernel that we know ends that at SIGKILL. The lock
// and the socket of the process must be free for the next start nevertheless.
func TestKilledWhileCallHangs(t *testing.T) {
	if dir := os.Getenv(daemonEnv); dir != "" {
		likeDaemon(t, dir)
		return
	}
	dir := t.TempDir()
	held := filepath.Join(dir, "held")
	if err := os.Mkdir(held, 0o700); err != nil {
		t.Fatal(err)
	}
	release := heldlock.Dir(t, held)
	defer release()
	daemon := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$")
	daemon.Env = append(os.Environ(), daemonEnv+"="+dir, "TMPDIR="+dir)
	daemon.Stdout, daemon.Stderr = os.Stdout, os.Stderr
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- daemon.Wait(); close(ended) }()
	defer func() { _ = daemon.Process.Kill(); release(); <-ended }()
	exists := func(name string) bool { _, err := os.Lstat(filepath.Join(dir, name)); return err == nil }
	waitUntil(t, "the call to hang", func() bool { return exists("hangs") })
	if err := daemon.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	lock, err := os.Open(filepath.Join(dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	waitUntil(t, "the lock", func() bool { return unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil })
	if _, err := net.Dial("unix", filepath.Join(dir, "sock")); !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("connecting to the socket of the dead process: %v", err)
	}
	select {
	case <-ended:
		t.Log("this kernel ends the hanging call at SIGKILL, so there was nothing left to keep the lock")
	case <-time.After(200 * time.Millisecond):
	}
}

func likeDaemon(t *testing.T, dir string) {
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Do(New("test", 200*time.Millisecond), func() (int, error) {
		_, err := os.Open(filepath.Join(dir, "held", "unknown"))
		return 0, err
	})
	if !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("err = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hangs"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute)
	t.Error("not killed", lock.Close(), ln.Close())
}
