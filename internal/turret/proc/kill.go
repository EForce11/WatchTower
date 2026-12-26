package proc

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/ioc"
)

// DefaultTempDirs are the directories treated as temporary.
var DefaultTempDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

// Kill sends SIGKILL to pid if it still matches expectExe and expectStart.
// The pidfd is opened before inspecting, so a recycled PID cannot be hit.
// serviceUIDs are the users that WatchTower's unprivileged services run as.
func Kill(pid int, expectExe string, expectStart uint64, serviceUIDs []int) error {
	fd, err := openTarget(pid)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	i, exe, err := inspect(pid)
	if err != nil {
		return err
	}
	if exe != nil {
		defer exe.Close()
	}
	if err := checkImmune(i, exe, serviceUIDs); err != nil {
		return err
	}
	if i.Exe != expectExe || i.StartTime != expectStart {
		return ErrMismatch
	}
	return unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
}

// openTarget returns a pidfd for pid, unless it is one of the two processes that
// are immune whatever they run.
func openTarget(pid int) (int, error) {
	if pid == 1 || pid == os.Getpid() {
		return -1, ErrImmune
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return -1, fmt.Errorf("proc: pidfd_open %d: %w", pid, err)
	}
	return fd, nil
}

// ErrTooLarge means the executable is not a regular file or is too big to hash.
var ErrTooLarge = errors.New("proc: executable not a regular file or too large")

const maxExeSize = 512 << 20

// step is a test seam called with the name of each step of KillTempMalware that
// another process could race with.
var step = func(name string) {}

// KillTempMalware kills pid when it runs from a temp directory and its binary
// hash is in iocs, then chmods the executable to 0600. It returns the exe path
// and, if the mode was left alone, a note that says why, both for reporting only.
//
// Everything after the path was checked happens on open files: the pidfd, and
// the file that was found in the temp directory and is the one that runs.
func KillTempMalware(pid int, iocs *ioc.Set, tempDirs []string) (exe, note string, err error) {
	if err := validateDirs(tempDirs); err != nil {
		return "", "", err
	}
	fd, err := openTarget(pid)
	if err != nil {
		return "", "", err
	}
	defer unix.Close(fd)
	i, f, err := inspectTemp(pid, tempDirs)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	sum, err := hashRegular(f)
	if err != nil {
		return "", "", err
	}
	if !iocs.HasSHA256(sum) {
		return "", "", ErrNotInIOC
	}
	step("verified")
	if err := stillRuns(i, f); err != nil {
		return "", "", err
	}
	// Before the signal, because the malware may have helpers that react to it. A
	// file that has only this name now does not turn into a system file later.
	if note, err = otherNames(f, i.Exe); err != nil {
		return "", "", err
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		return "", "", fmt.Errorf("proc: signal %d: %w", pid, err)
	}
	step("signaled")
	if note == "" {
		if err := f.Chmod(0o600); err != nil {
			return "", "", fmt.Errorf("proc: pid %d was killed, but not chmod %s: %w", pid, i.Exe, err)
		}
	}
	return i.Exe, note, nil
}

// inspectTemp inspects pid and opens its executable, which must lie in a temp
// directory. No protected program does.
func inspectTemp(pid int, tempDirs []string) (Info, *os.File, error) {
	i, exe, err := inspect(pid)
	if err != nil {
		return Info{}, nil, err
	}
	if exe == nil { // a kernel thread
		return Info{}, nil, ErrImmune
	}
	defer exe.Close()
	if i.Memfd || i.Deleted {
		return Info{}, nil, ErrMemfdOrDeleted
	}
	step("inspected")
	f, err := openTemp(i.Exe, exe, tempDirs)
	return i, f, err
}

// stillRuns returns an error unless the process that was inspected still runs f.
func stillRuns(i Info, f *os.File) error {
	again, exe, err := inspect(i.PID)
	if err != nil {
		return err
	}
	if exe == nil {
		return ErrMismatch
	}
	defer exe.Close()
	same, err := sameFile(exe, f)
	if err != nil {
		return err
	}
	if !same || again.StartTime != i.StartTime {
		return ErrMismatch
	}
	return nil
}

// checkRegular refuses anything but a regular file of bounded size.
func checkRegular(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("proc: stat exe: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() > maxExeSize {
		return ErrTooLarge
	}
	return nil
}

// hashRegular hashes a file that passed checkRegular.
func hashRegular(f *os.File) ([32]byte, error) {
	var sum [32]byte
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, fmt.Errorf("proc: hash exe: %w", err)
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// validateDirs rejects empty, relative or root entries.
func validateDirs(dirs []string) error {
	for _, d := range dirs {
		if !filepath.IsAbs(d) || filepath.Clean(d) == "/" {
			return fmt.Errorf("proc: invalid temp dir %q", d)
		}
	}
	return nil
}

// underAny reports whether p lies strictly beneath one of dirs, matching on
// path-component boundaries ("/tmpfoo/x" is not under "/tmp/").
func underAny(p string, dirs []string) bool {
	for _, d := range dirs {
		d = filepath.Clean(d)
		if d != "/" {
			d += "/"
		}
		if strings.HasPrefix(p, d) && len(p) > len(d) {
			return true
		}
	}
	return false
}
