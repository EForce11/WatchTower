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
//
// begin is called once there is a place for this kill and before anything else;
// if it fails, Kill returns its error. Without a place Kill returns ErrBusy.
// After maxKillTime it gives up with ErrTimeout.
func Kill(pid int, expectExe string, expectStart uint64, serviceUIDs []int, begin func() error) error {
	return limited(processKills, begin, func(a *attempt) outcome {
		return outcome{err: kill(a, pid, expectExe, expectStart, serviceUIDs)}
	}).err
}

func kill(a *attempt, pid int, expectExe string, expectStart uint64, serviceUIDs []int) error {
	fd, err := openTarget(pid)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	i, exe, err := inspect(a, pid)
	if err != nil {
		return err
	}
	if exe != nil {
		defer exe.Close()
	}
	if err := checkImmune(i, exe, serviceUIDs); err != nil {
		return err
	}
	// Whether a file is deleted or only named so can be hidden from Turret (see
	// identify). The sender saw what /proc shows, so that counts as well.
	named := i.Exe == expectExe || (i.Deleted && i.Exe+deletedSuffix == expectExe)
	if !named || i.StartTime != expectStart {
		return ErrMismatch
	}
	step("verified")
	return a.kill(fd, i.Exe)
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

// ErrTooLarge means the executable is too big to hash.
var ErrTooLarge = errors.New("proc: executable larger than 512 MiB")

const maxExeSize = 512 << 20

var exeLimit int64 = maxExeSize // lower in tests

// step is a test seam called with the name of each step of a kill that another
// process could race with or delay.
var step = func(name string) {}

// KillTempMalware kills pid when it runs from a temp directory and its binary
// hash is in iocs, then chmods the executable to 0600. It returns the exe path
// and, unless the mode was changed, a note that says so and why, both for
// reporting only. Once the process is killed there is no error: a chmod that
// fails or hangs is in the note.
//
// Everything after the path was checked happens on open files: the pidfd, and
// the file that was found in the temp directory and is the one that runs.
//
// begin, ErrBusy and ErrTimeout are as for Kill.
func KillTempMalware(pid int, iocs *ioc.Set, tempDirs []string, begin func() error) (exe, note string, err error) {
	o := limited(malwareKills, begin, func(a *attempt) (o outcome) {
		o.exe, o.note, o.err = killTemp(a, pid, iocs, tempDirs)
		return o
	})
	return o.exe, o.note, o.err
}

func killTemp(a *attempt, pid int, iocs *ioc.Set, tempDirs []string) (exe, note string, err error) {
	if err := validateDirs(tempDirs); err != nil {
		return "", "", err
	}
	fd, err := openTarget(pid)
	if err != nil {
		return "", "", err
	}
	defer unix.Close(fd)
	i, f, err := inspectTemp(a, pid, tempDirs)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	sum, err := hashRegular(a, f)
	if err != nil {
		return "", "", err
	}
	if !iocs.HasSHA256(sum) {
		return "", "", ErrNotInIOC
	}
	step("verified")
	if err := stillRuns(a, i, f); err != nil {
		return "", "", err
	}
	// Before the signal, because the malware may have helpers that react to it. A
	// file that has only this name now does not turn into a system file later.
	names, err := otherNames(f, i.Exe)
	if err != nil {
		return "", "", err
	}
	if err := a.kill(fd, i.Exe); err != nil {
		return "", "", fmt.Errorf("proc: signal %d: %w", pid, err)
	}
	step("signaled")
	if names != "" {
		return i.Exe, "the mode of the file was not changed: " + names, nil
	}
	return i.Exe, disarm(f), nil
}

// disarm takes the right to execute f from everybody. If that fails it returns a
// note. An attacker can make it hang for good by keeping the inode locked, so it
// is not tried while too many others hang.
func disarm(f *os.File) (note string) {
	select {
	case chmods <- struct{}{}:
		defer func() { <-chmods }()
	default:
		return "the mode of the file was not changed: too many earlier chmods still hang"
	}
	step("chmod")
	if err := f.Chmod(0o600); err != nil {
		return fmt.Sprintf("the mode of the file was not changed: %v", err)
	}
	return ""
}

// inspectTemp inspects pid and opens its executable, which must lie in a temp
// directory. No protected program does.
func inspectTemp(a *attempt, pid int, tempDirs []string) (Info, *os.File, error) {
	i, exe, err := inspect(a, pid)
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
func stillRuns(a *attempt, i Info, f *os.File) error {
	again, exe, err := inspect(a, i.PID)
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
	if !st.Mode().IsRegular() {
		return errors.New("proc: executable not a regular file")
	}
	if st.Size() > exeLimit {
		return ErrTooLarge
	}
	return nil
}

// hashRegular hashes a file that passed checkRegular. It may have grown since:
// once its process has ended or runs something else, anybody who may write to it
// can do that. So reading ends just beyond the limit.
func hashRegular(a *attempt, f *os.File) ([32]byte, error) {
	var sum [32]byte
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(attemptReader{a, f}, exeLimit+1))
	if err != nil {
		return sum, fmt.Errorf("proc: hash exe: %w", err)
	}
	if n > exeLimit {
		return sum, ErrTooLarge
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// attemptReader returns an error once the attempt was given up.
type attemptReader struct {
	a *attempt
	r io.Reader
}

func (r attemptReader) Read(p []byte) (int, error) {
	step("hashing")
	if err := r.a.err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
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
