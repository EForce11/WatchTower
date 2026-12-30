package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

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
// The path can also be one that a process made up to make Turret hang while it
// looks for it. The kernel has the path of a running file in its cache, so if it
// surely has not, the file is not here either. If that cannot be told, the error
// keeps the process alive. It cannot be told on a file system that is asked about
// its names again, like NFS or overlayfs (see bounded.Find). The process chooses
// its path, but not the file systems that are here below systemPrefixes.
//
// A path that was removed keeps deletedSuffix for good, also when the same file
// got it back by another hard link. So both names count.
func installed(i Info, exe *os.File) (bool, error) {
	for _, path := range slices.Compact([]string{i.Exe, strings.TrimSuffix(i.Exe, deletedSuffix)}) {
		if same, err := isAt(path, exe); err != nil || same {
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
func isAt(path string, exe *os.File) (bool, error) {
	fd, err := bounded.Find(path, 0)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) { // see openBeneath
		fd, err = unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	}
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, bounded.ErrNotCached) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	here := os.NewFile(uintptr(fd), path) //nolint:gosec // a valid descriptor
	defer func() { _ = here.Close() }()
	return sameFile(exe, here)
}
