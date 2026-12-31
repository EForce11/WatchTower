package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/procfs"
)

// runBy says which users a protected program must belong to.
type runBy int

const (
	byRoot    runBy = iota
	byService       // or one of the service uids
	byInit          // root, as a child of PID 1
)

var immuneExes = map[string]runBy{
	"wt-turret": byRoot, "wt-sentry": byService, "wt-core": byService,
	"wg": byRoot, "wg-quick": byRoot, "wireguard-go": byRoot,
	"sshd": byInit, // the listener, not the sessions
}

// systemPrefixes are the only locations where name-based immunity applies.
var systemPrefixes = []string{
	"/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/bin/", "/sbin/", "/opt/watchtower/",
}

// checkImmune returns ErrImmune for a process that must never be killed, except
// for the ones openTarget refuses: a kernel thread, or a protected program (see protectedName and installed).
// Another error means that this cannot be told, so it must not be killed
// either. exe is the one from inspect.
func checkImmune(i Info, exe *os.File, serviceUIDs []int) error {
	if i.Kernel {
		return ErrImmune
	}
	if !protectedName(i, serviceUIDs) {
		return nil
	}
	ok, err := installed(i, exe)
	if err != nil {
		return fmt.Errorf("proc: is pid %d the installed %s? %w", i.PID, i.Exe, err)
	}
	if ok {
		return ErrImmune
	}
	return nil
}

// protectedName reports whether path and user are those of a protected program.
//
// The user matters because everybody can start these programs and make them run
// other code: with LD_PRELOAD if they are linked dynamically, with ptrace in any
// case. In a user namespace of their own, users may even let /proc/<pid>/exe name
// a program that never ran (PR_SET_MM_MAP).
func protectedName(i Info, serviceUIDs []int) bool {
	if !underAny(i.Exe, systemPrefixes) || underAny(i.Exe, DefaultTempDirs) {
		return false
	}
	// The kernel appends deletedSuffix when a running file's path is removed,
	// even if another hard link keeps st_nlink > 0 and readExe keeps the suffix.
	name := strings.TrimSuffix(filepath.Base(i.Exe), deletedSuffix)
	by, ok := immuneExes[name]
	switch {
	case !ok:
		return false
	case by == byService && slices.Contains(serviceUIDs, i.UID):
		return true
	case by == byInit && i.PPID != 1:
		return false
	}
	return i.UID == 0
}

// installed reports whether the program is the one that the host has at i.Exe.
// That path is from the mount namespace of the process, where anything can be
// at it. So either the file must be the same as here, or the process must be in
// the mount namespace of Turret or PID 1. The latter is for a program that an
// upgrade has replaced: its file is no longer at the path.
//
// A path that was removed keeps deletedSuffix for good, also when the same file
// got it back by another hard link. So both names count.
func installed(i Info, exe *os.File) (bool, error) {
	same, err := isAt(i.Exe, exe, true)
	if err != nil || same {
		return same, err
	}
	if path, removed := strings.CutSuffix(i.Exe, deletedSuffix); removed {
		if same, err = isAt(path, exe, false); err != nil || same {
			return same, err
		}
	}
	mounts, err := procfs.Readlink(i.dir + "/ns/mnt")
	if err != nil {
		return false, err
	}
	for _, dir := range []string{"self", "1"} {
		host, err := procfs.Readlink(dir + "/ns/mnt")
		if err != nil {
			return false, err
		}
		if host == mounts {
			return true, nil
		}
	}
	return false, nil
}

// isAt reports whether exe is the file that the host has at path.
//
// The path can be one that a process made up to make Turret hang while it looks
// for it. So the first look is only into the kernel's cache of names. held says
// that the process runs exe by this very name: the kernel then keeps it in the
// cache, so if it surely is not there, exe is not here either. It does not keep a
// name that the file got later. For such a name, and if the cache gives no clear
// answer or cannot be asked, lookUp decides, and its error keeps the process alive.
func isAt(path string, exe *os.File, held bool) (bool, error) {
	fd, err := bounded.Find(path, 0)
	switch {
	case errors.Is(err, bounded.ErrNotCached) && !held, errors.Is(err, unix.EAGAIN),
		// The kernel cannot look only into its cache, see openBeneath.
		errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EPERM):
		return lookUp(path, exe)
	case errors.Is(err, bounded.ErrNotCached), leadsNowhere(err):
		return false, nil
	}
	if err != nil {
		return false, err
	}
	here := os.NewFile(uintptr(fd), path) //nolint:gosec // a valid descriptor
	defer func() { _ = here.Close() }()
	return sameFile(exe, here)
}

// lookUpTime is how long a kill waits for a look that can hang.
const lookUpTime = 2 * time.Second

// lookUps is for all kills together, so a look that hangs takes the place of
// only one of them.
var lookUps = bounded.New("look for the installed program", lookUpTime)

// lookUp is isAt by a look that can ask the file system, and so hang while others
// keep a directory locked.
func lookUp(path string, exe *os.File) (bool, error) {
	id, err := identify(int(exe.Fd())) //nolint:gosec // fd fits int
	if err != nil {
		return false, err
	}
	if id.unknown == nil && id.links == 0 { // it has no name anywhere
		return false, nil
	}
	return bounded.Do(lookUps, func() (bool, error) {
		fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if leadsNowhere(err) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("proc: look for %s: %w", path, err)
		}
		defer func() { _ = unix.Close(fd) }()
		here, err := identify(fd)
		if err != nil {
			return false, err
		}
		return here.same(id)
	})
}

// leadsNowhere reports whether err means that there is no file at a path.
func leadsNowhere(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP)
}
