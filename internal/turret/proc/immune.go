package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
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
	by, ok := immuneExes[filepath.Base(i.Exe)]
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
func installed(i Info, exe *os.File) (bool, error) {
	var runs, here unix.Stat_t
	if err := unix.Fstat(int(exe.Fd()), &runs); err != nil { //nolint:gosec // fd fits int
		return false, fmt.Errorf("stat the executable: %w", err)
	}
	switch err := unix.Stat(i.Exe, &here); {
	case err == nil:
		if runs.Dev == here.Dev && runs.Ino == here.Ino {
			return true, nil
		}
	case !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR):
		return false, fmt.Errorf("stat %s: %w", i.Exe, err)
	}
	mounts, err := os.Readlink(i.dir + "/ns/mnt")
	if err != nil {
		return false, err
	}
	for _, dir := range []string{"/proc/self", procDir(1)} {
		host, err := os.Readlink(dir + "/ns/mnt")
		if err != nil {
			return false, err
		}
		if host == mounts {
			return true, nil
		}
	}
	return false, nil
}
