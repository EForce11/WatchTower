//go:build netns

package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const churnEnv = "WT_PROC_CHURN"

// churnMounts starts processes that do what any user can: change mounts all the
// time, each in a mount namespace of its own.
func churnMounts(t *testing.T, n int) {
	t.Helper()
	dir := t.TempDir()
	for range n {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestMountChurner$")
		cmd.Env = append(os.Environ(), churnEnv+"="+dir)
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS, Pdeathsig: unix.SIGKILL}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	time.Sleep(200 * time.Millisecond)
}

func TestMountChurner(t *testing.T) {
	dir := os.Getenv(churnEnv)
	if dir == "" {
		return
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=4k"); err != nil {
		t.Fatal(err)
	}
	// Changing the flags of a mount waits for nothing, so this is as often as
	// mounts can change.
	for flags := uintptr(0); ; flags ^= unix.MS_NOSUID {
		if err := unix.Mount("", dir, "", unix.MS_REMOUNT|unix.MS_BIND|flags, ""); err != nil {
			t.Fatal(err)
		}
	}
}

// deepFile makes a file below depth directories and keeps it open, as the kernel
// does with the file of a process that runs, so that its path stays in the cache.
func deepFile(t *testing.T, dir string, depth int) (rest string) {
	t.Helper()
	rest = strings.Repeat("d/", depth) + "evil"
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rest)), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, rest))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return rest
}

// A file deep below a temp directory must be found also while mounts change.
func TestDeepPathWhileMountsChange(t *testing.T) {
	churnMounts(t, 2)
	for _, depth := range []int{1, 100, 500, 1500} {
		dir := t.TempDir()
		rest := deepFile(t, dir, depth)
		d, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		const tries = 20
		failed, start := 0, time.Now()
		var last error
		for range tries {
			f, err := openBeneath(d, rest)
			if err != nil {
				failed, last = failed+1, err
				continue
			}
			_ = f.Close()
		}
		_ = d.Close()
		t.Logf("depth %d: %d of %d failed, %s each", depth, failed, tries, time.Since(start)/tries)
		if failed > 0 {
			t.Errorf("depth %d: %d of %d looks failed: %v", depth, failed, tries, last)
		}
	}
}
