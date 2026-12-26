package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/bounded"
)

const roleExec = "exec" // exec:<flag>:<program>: run the program once the file <flag> exists

func init() {
	helperRoles[roleExec] = func(arg string) error {
		flag, program, _ := strings.Cut(arg, ":")
		for {
			if _, err := os.Stat(flag); err == nil {
				return unix.Exec(program, []string{program}, append(os.Environ(), helperEnv+"="+roleSleep))
			}
			time.Sleep(time.Millisecond)
		}
	}
}

type panicked struct{ value any }

func (panicked) Error() string { return "panic" }

// atStep runs f when KillTempMalware gets to the step. The thread of the kill does
// not have the files of the test, so f runs on another one.
func atStep(t *testing.T, name string, f func() error) {
	t.Helper()
	var reached atomic.Bool
	step = func(s string) {
		if s != name {
			return
		}
		reached.Store(true)
		done := make(chan error)
		go func() {
			defer func() {
				if p := recover(); p != nil {
					done <- panicked{p}
				}
			}()
			done <- f()
		}()
		switch err := (<-done).(type) {
		case nil:
		case panicked:
			panic(err.value)
		default:
			t.Error(err)
		}
	}
	t.Cleanup(func() {
		step = func(string) {}
		if !reached.Load() {
			t.Errorf("KillTempMalware did not get to the step %q", name)
		}
	})
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode()
}

// An attacker cannot make the chmod hit another file than the one that ran.
func TestKillTempMalwareChmodFollowsInodeNotPath(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	sum := hashOf(t, bin)
	decoy := copyBin(t, t.TempDir())
	cmd, done := start(t, bin)
	atStep(t, "chmod", func() error {
		return errors.Join(os.Rename(bin, bin+"2"), os.Symlink(decoy, bin))
	})
	if _, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, sum), []string{dir}); err != nil {
		t.Fatal(err)
	}
	assertKilled(t, done)
	if m := modeOf(t, decoy); m != 0o755 {
		t.Errorf("mode of the other file = %v", m)
	}
	if m := modeOf(t, bin+"2"); m != 0o600 {
		t.Errorf("mode of the malware = %v", m)
	}
}

// Where fs.protected_hardlinks is off, a user can link a system program into a
// temp directory.
func TestKillTempMalwareLeavesHardLinkedFile(t *testing.T) {
	dir := t.TempDir()
	system := copyBin(t, t.TempDir())
	bin := filepath.Join(dir, "link")
	link := func(t *testing.T) {
		t.Helper()
		if err := os.Link(system, bin); err != nil {
			t.Fatal(err)
		}
	}
	kill := func(t *testing.T, want string) {
		t.Helper()
		cmd, done := start(t, bin)
		_, note, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, system)), []string{dir})
		if err != nil {
			t.Fatal(err)
		}
		assertKilled(t, done)
		if m := modeOf(t, system); m != 0o755 {
			t.Errorf("mode of the system program = %v", m)
		}
		if !strings.Contains(note, want) {
			t.Errorf("note = %q, want %q in it", note, want)
		}
	}
	t.Run("both names", func(t *testing.T) {
		link(t)
		kill(t, "2 hard links")
	})
	// The number of links alone does not tell: only one is left here.
	t.Run("name in the temp directory removed", func(t *testing.T) {
		atStep(t, "verified", func() error { return os.Remove(bin) })
		kill(t, "moved or deleted")
	})
	// A new name at the same path does not count as the old one.
	t.Run("name replaced", func(t *testing.T) {
		link(t)
		atStep(t, "verified", func() error {
			return errors.Join(os.Remove(bin), os.Rename(system, bin), os.Symlink(bin, system))
		})
		cmd, done := start(t, bin)
		_, note, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, system)), []string{dir})
		if err != nil || !strings.Contains(note, "moved or deleted") {
			t.Errorf("note = %q, err = %v", note, err)
		}
		assertKilled(t, done)
		if m := modeOf(t, bin); m != 0o755 {
			t.Errorf("mode = %v", m)
		}
	})
}

// Malware can have a helper that reacts to its end, and gives the file another
// name so that it stays executable. What counts is how it was before the signal.
func TestNamesAreCheckedBeforeTheSignal(t *testing.T) {
	for name, react := range map[string]func(bin string) error{
		"hard link": func(bin string) error { return os.Link(bin, bin+"2") },
		"renamed":   func(bin string) error { return os.Rename(bin, bin+"2") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := copyBin(t, dir)
			cmd, done := start(t, bin)
			atStep(t, "signaled", func() error { return react(bin) })
			_, note, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir})
			if err != nil || note != "" {
				t.Errorf("note = %q, err = %v", note, err)
			}
			assertKilled(t, done)
			if m := modeOf(t, bin+"2"); m != 0o600 {
				t.Errorf("mode = %v", m)
			}
		})
	}
}

// Between reading the path of the executable and opening it, the attacker puts
// a link to a directory outside in the place of its parent directory.
func TestKillTempMalwareRefusesSwappedParent(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	parent := filepath.Join(dir, "a")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := copyBin(t, parent)
	cmd, done := start(t, bin)
	moved := filepath.Join(outside, "a")
	atStep(t, "inspected", func() error {
		return errors.Join(os.Rename(parent, moved), os.Symlink(moved, parent))
	})
	_, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir})
	if !errors.Is(err, ErrNotTempPath) {
		t.Errorf("err = %v, want %v", err, ErrNotTempPath)
	}
	assertAlive(t, done)
	if m := modeOf(t, filepath.Join(moved, "evil")); m != 0o755 {
		t.Errorf("mode of the file outside = %v", m)
	}
}

// Malware must not get away by renaming itself all the time.
func TestKillTempMalwareRenamedMeanwhile(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	sum := hashOf(t, bin)
	cmd, done := start(t, bin)
	atStep(t, "verified", func() error { return os.Rename(bin, bin+"2") })
	if _, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, sum), []string{dir}); err != nil {
		t.Fatal(err)
	}
	assertKilled(t, done)
}

// The process no longer runs what was hashed.
func TestKillTempMalwareRefusesAfterExec(t *testing.T) {
	dir := t.TempDir()
	bin, other := copyBin(t, dir), copyBin(t, t.TempDir())
	flag := filepath.Join(dir, "flag")
	cmd, done, err := startRole(t, bin, roleExec+":"+flag+":"+other, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitExe(t, cmd.Process.Pid, bin)
	atStep(t, "verified", func() error {
		if err := os.WriteFile(flag, nil, 0o600); err != nil {
			return err
		}
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if exe, _ := os.Readlink(procDir(cmd.Process.Pid) + "/exe"); exe == other {
				return nil
			}
		}
		return errors.New("the process did not run the other program")
	})
	_, _, err = killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir})
	if !errors.Is(err, ErrMismatch) {
		t.Errorf("err = %v, want %v", err, ErrMismatch)
	}
	assertAlive(t, done)
	if m := modeOf(t, bin); m != 0o755 {
		t.Errorf("mode = %v", m)
	}
}

// The path must lead to the file that runs, and opening what is there instead
// must not block: a FIFO without a writer would.
func TestKillTempMalwareRefusesOtherFileAtPath(t *testing.T) {
	twin := copyBin(t, t.TempDir())
	for name, put := range map[string]func(path string) error{
		"nothing":   func(string) error { return nil },
		"fifo":      func(path string) error { return unix.Mkfifo(path, 0o644) },
		"same hash": func(path string) error { return copyFile(twin, path) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := copyBin(t, dir)
			cmd, done := start(t, bin)
			atStep(t, "inspected", func() error { return errors.Join(os.Rename(bin, bin+"2"), put(bin)) })
			_, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir})
			if !errors.Is(err, ErrNotTempPath) {
				t.Errorf("err = %v, want %v", err, ErrNotTempPath)
			}
			assertAlive(t, done)
			for _, path := range []string{bin + "2", bin} {
				if st, err := os.Lstat(path); err == nil && st.Mode().Perm() == 0o600 {
					t.Errorf("mode of %s changed", path)
				}
			}
		})
	}
}

// Some hosts have a link at /var/tmp or /dev/shm; the kernel then names the
// directory behind it.
func TestKillTempMalwareInLinkedTempDir(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	link := filepath.Join(t.TempDir(), "tmp")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	cmd, done := start(t, bin)
	if _, _, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{link + "/", "/nonexistent/"}); err != nil {
		t.Fatal(err)
	}
	assertKilled(t, done)
	if m := modeOf(t, bin); m != 0o600 {
		t.Errorf("mode = %v", m)
	}
}

func withOpenat2(t *testing.T, f func(int, string, *unix.OpenHow) (int, error)) {
	t.Helper()
	bounded.Openat2 = f
	t.Cleanup(func() { bounded.Openat2 = unix.Openat2 })
}

// eachOpen runs f with openat2 and with what replaces it on older kernels.
func eachOpen(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	t.Run("openat2", func(t *testing.T) {
		withOpenat2(t, func(dirfd int, path string, how *unix.OpenHow) (int, error) {
			fd, err := unix.Openat2(dirfd, path, how)
			if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EINVAL) {
				testenv.Skip(t, "no openat2 with RESOLVE_CACHED")
			}
			return fd, err
		})
		f(t)
	})
	t.Run("openat2 before Linux 5.12", func(t *testing.T) {
		withOpenat2(t, func(dirfd int, path string, how *unix.OpenHow) (int, error) {
			if how.Resolve&^0x1f != 0 { // more than the flags of Linux 5.6
				return -1, unix.EINVAL
			}
			return unix.Openat2(dirfd, path, how)
		})
		f(t)
	})
	for name, no := range map[string]error{"walk": unix.ENOSYS, "walk, seccomp": unix.EPERM} {
		t.Run(name, func(t *testing.T) {
			withOpenat2(t, func(int, string, *unix.OpenHow) (int, error) { return -1, no })
			f(t)
		})
	}
}

func TestOpenBeneath(t *testing.T) {
	dir := t.TempDir()
	if err := errors.Join(
		os.MkdirAll(dir+"/a/b", 0o755),
		os.WriteFile(dir+"/a/b/file", nil, 0o644),
		os.WriteFile(dir+"/top", nil, 0o644),
		unix.Mkfifo(dir+"/a/fifo", 0o644),
		os.Symlink("a", dir+"/dirlink"),
		os.Symlink("b/file", dir+"/a/filelink"),
	); err != nil {
		t.Fatal(err)
	}
	eachOpen(t, func(t *testing.T) {
		for rest, want := range map[string]error{
			"top":                               nil,
			"a/b/file":                          nil,
			"a/fifo":                            nil, // without waiting for a writer
			"a/none":                            unix.ENOENT,
			"none/file":                         unix.ENOENT,
			"top/file":                          unix.ENOTDIR,
			"dirlink/b/file":                    errAny,
			"a/filelink":                        errAny,
			"../" + filepath.Base(dir) + "/top": errAny,
			"":                                  errAny,
		} {
			checkOpenBeneath(t, dir, rest, want)
		}
	})
}

var errAny = errors.New("any error")

// checkOpenBeneath expects the very file at rest, or an error. Instead of saying
// that there is no file, or a mount, openat2 can say that the cache of the kernel
// is not enough to open it.
func checkOpenBeneath(t *testing.T, dir, rest string, want error) {
	t.Helper()
	d, err := openPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := openBeneath(d, rest)
	if err == nil {
		defer f.Close()
	}
	if want != nil {
		if errors.Is(err, unix.EAGAIN) && (want == unix.ENOENT || want == unix.ENOTDIR || want == unix.EXDEV) {
			return
		}
		if err == nil || want != errAny && !errors.Is(err, want) {
			t.Errorf("%q: err = %v, want %v", rest, err, want)
		}
		return
	}
	if err != nil {
		t.Errorf("%q: %v", rest, err)
		return
	}
	if got, err := os.Readlink(fdPath(f)); err != nil || got != filepath.Join(dir, rest) {
		t.Errorf("%q: opened %q (%v)", rest, got, err)
	}
}

// On ext4 and others the kernel knows the ACL of a directory only after it was
// asked for it without the restriction to its cache.
func TestOpenBeneathLoadsPermissions(t *testing.T) {
	dir := t.TempDir()
	if err := errors.Join(os.MkdirAll(dir+"/a/b", 0o755), os.WriteFile(dir+"/a/b/file", nil, 0o644)); err != nil {
		t.Fatal(err)
	}
	loaded := map[string]bool{}
	name := func(dirfd int) string {
		path, err := os.Readlink(fmt.Sprintf("/proc/thread-self/fd/%d", dirfd))
		if err != nil {
			t.Error(err)
		}
		return strings.TrimPrefix(path, dir+"/")
	}
	faccessat = func(dirfd int, path string, mode uint32, flags int) error {
		loaded[name(dirfd)] = true
		return unix.Faccessat(dirfd, path, mode, flags)
	}
	t.Cleanup(func() { faccessat = unix.Faccessat })
	withOpenat2(t, func(dirfd int, path string, how *unix.OpenHow) (int, error) {
		for i, c := range path {
			if c == '/' && !loaded[path[:i]] {
				return -1, unix.EAGAIN
			}
		}
		return unix.Openat2(dirfd, path, how)
	})
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	checkOpenBeneath(t, dir, "a/b/file", nil)
	d, err := openPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := unix.Faccessat(int(d.Fd()), "", unix.X_OK, unix.AT_EMPTY_PATH); err != nil && !errors.Is(err, unix.ENOSYS) {
		t.Errorf("the real call: %v", err)
	}
}
