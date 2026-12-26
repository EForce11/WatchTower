//go:build netns

package panicflag

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const fullEnv = "WT_PANICFLAG_FULL"

// An ordinary user can fill /run on some systems. That must not keep an
// administrator from ending enforcement.
func TestSetOnFullDisk(t *testing.T) {
	if os.Getenv(fullEnv) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), fullEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	dir := t.TempDir()
	if err := errors.Join(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""),
		unix.Mount("tmpfs", dir, "tmpfs", 0, "size=64k")); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Unmount(dir, unix.MNT_DETACH) }()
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
