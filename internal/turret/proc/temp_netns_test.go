//go:build netns

package proc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const roleBind = "bind" // bind:<file>:<path>: run the file as <path>, where only this process sees it

func init() {
	helperRoles[roleBind] = func(arg string) error {
		file, path, _ := strings.Cut(arg, ":")
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			return err
		}
		if err := unix.Mount(file, path, "", unix.MS_BIND, ""); err != nil {
			return err
		}
		return unix.Exec(path, []string{path}, append(os.Environ(), helperEnv+"="+roleSleep))
	}
}

// ownMounts is what any user can do.
func ownMounts() *syscall.SysProcAttr { return ownMountsOf(asUser) }

func ownMountsOf(uid int) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}},
	}
}

// mustRefuseTemp checks that the process lives on and system keeps its mode.
func (p target) mustRefuseTemp(t *testing.T, system, tempDir string) {
	t.Helper()
	_, _, err := killTempMalware(p.pid, iocSet(t, hashOf(t, system)), []string{tempDir})
	if !errors.Is(err, ErrNotTempPath) {
		t.Errorf("err = %v, want %v", err, ErrNotTempPath)
	}
	if m := modeOf(t, system); m != 0o755 {
		t.Errorf("mode of the system program = %v", m)
	}
	assertAlive(t, p.done)
}

// A user runs a system program under a path in a temp directory, with the help
// of a mount that only this process sees.
func TestKillTempMalwareRefusesBindMountedProgram(t *testing.T) {
	if !inside(t, asUser) {
		return
	}
	system := binDir + "sshd"
	if err := copyFile("/proc/self/exe", system); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "x")
	run := func(t *testing.T) target {
		t.Helper()
		if err := os.Chmod(system, 0o755); err != nil {
			t.Fatal(err)
		}
		return run(t, "/proc/self/exe", roleBind+":"+system+":"+path, path, ownMounts())
	}
	put := func(t *testing.T, f func() error) {
		t.Helper()
		if err := f(); err != nil {
			t.Fatal(err)
		}
	}
	put(t, func() error { return os.WriteFile(path, nil, 0o644) })
	t.Run("over a file", func(t *testing.T) { run(t).mustRefuseTemp(t, system, dir) })
	t.Run("over a copy", func(t *testing.T) {
		put(t, func() error { return errors.Join(os.Remove(path), copyFile(system, path)) })
		run(t).mustRefuseTemp(t, system, dir)
		if m := modeOf(t, path); m != 0o755 {
			t.Errorf("mode of the copy = %v", m)
		}
	})
	// The path then leads to the program for everybody.
	t.Run("link put there afterwards", func(t *testing.T) {
		p := run(t)
		put(t, func() error { return errors.Join(os.Rename(path, path+"2"), os.Symlink(system, path)) })
		p.mustRefuseTemp(t, system, dir)
	})
}

// Root may have mounted system directories below a temp directory, for example
// for a chroot. A program there is the system's, not a temporary file.
func TestKillTempMalwareRefusesMountInTempDir(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	system := binDir + "sshd"
	if err := copyFile("/proc/self/exe", system); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := errors.Join(os.Mkdir(root, 0o755), unix.Mount(binDir, root, "", unix.MS_BIND, "")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(root, unix.MNT_DETACH) })
	file := filepath.Join(dir, "file")
	if err := errors.Join(os.WriteFile(file, nil, 0o644), unix.Mount(system, file, "", unix.MS_BIND, "")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(file, unix.MNT_DETACH) })
	eachOpen(t, func(t *testing.T) {
		checkOpenBeneath(t, dir, "root/sshd", unix.EXDEV)
		checkOpenBeneath(t, dir, "root", unix.EXDEV)
		checkOpenBeneath(t, dir, "file", unix.EXDEV)
	})
	path := filepath.Join(root, "sshd")
	run(t, path, roleSleep, path, nil).mustRefuseTemp(t, system, dir)
}

// A process with a /tmp of its own, as with PrivateTmp= of systemd: its files
// are not in the temp directory that Turret sees.
func TestKillTempMalwareRefusesPrivateTmp(t *testing.T) {
	if !inside(t, asUser) {
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "evil")
	p := run(t, "/proc/self/exe", roleHide+":"+path, path, ownMounts())
	p.mustRefuseTemp(t, copyBin(t, t.TempDir()), dir)
	p.mustDie(t) // KILL_PROCESS works
}
