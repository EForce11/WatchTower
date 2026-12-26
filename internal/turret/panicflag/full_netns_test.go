//go:build netns

package panicflag

import (
	"errors"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
)

const tmpfsEnv = "WT_PANICFLAG_TMPFS"

// onTmpfs runs the calling test again in a mount namespace of its own, where it
// returns a small tmpfs. Outside it returns "".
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
		unix.Mount("tmpfs", dir, "tmpfs", 0, "size=64k")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	return dir
}

// Every user can make looks into the kernel's cache of names fail by chance. The
// file must not count as removed for that: enforcement would be off until the next
// start.
func TestFlagIsNotGoneByChance(t *testing.T) {
	dir := onTmpfs(t)
	if dir == "" {
		return
	}
	path := filepath.Join(dir, "panic-flush")
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	defer func() { bounded.Openat2 = unix.Openat2 }()
	for _, percent := range []int{90, 97, 100} {
		bounded.Openat2 = func(dir int, path string, how *unix.OpenHow) (int, error) {
			if rand.IntN(100) < percent {
				return -1, unix.EAGAIN
			}
			return unix.Openat2(dir, path, how)
		}
		for i := range 100 {
			marked := i%2 == 1
			if marked {
				err = Set(path)
			} else {
				err = f.Clear(Now())
			}
			if err != nil {
				t.Fatalf("%d%% fail: %v", percent, err)
			}
			if got, err := f.Raised(); got != marked || err != nil {
				t.Fatalf("%d%% fail: Raised = %v, %v, want %v", percent, got, err, marked)
			}
		}
	}
}

// An ordinary user can fill /run on some systems. That must not keep an
// administrator from ending enforcement.
func TestSetOnFullDisk(t *testing.T) {
	dir := onTmpfs(t)
	if dir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "full"), make([]byte, 1<<20), 0o600); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("err = %v", err)
	}
	path := filepath.Join(dir, "panic-flush")
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	started := Now()
	time.Sleep(20 * time.Millisecond) // the time of a file has the precision of a tick
	if err := Set(path); err != nil {
		t.Fatal(err)
	}
	remove := func(started time.Duration, want bool) {
		t.Helper()
		if err := f.Clear(started); err != nil {
			t.Fatal(err)
		}
		if got, err := f.Raised(); got != want || err != nil {
			t.Errorf("Raised = %v, %v, want %v", got, err, want)
		}
	}
	remove(started, true)
	remove(Now()+time.Second, false)

	// It is gone from its path, but has another name.
	if err := errors.Join(os.Link(path, filepath.Join(dir, "other")), os.Remove(path)); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Raised(); got || !errors.Is(err, ErrGone) {
		t.Errorf("Raised = %v, %v", got, err)
	}
}
