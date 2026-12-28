package bounded

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/procfs"
)

// resolveCached is RESOLVE_CACHED (Linux 5.12): look only for names that the
// kernel has in its cache. That takes no lock of a directory, so it cannot hang.
//
// The kernel answers EAGAIN if it does not have the name, and also by chance, if
// somebody changes mounts at that moment. Any user can do that all the time, in a
// mount namespace of their own. So EAGAIN alone never means that a name is missing.
const resolveCached = 0x20

// Openat2 is replaced in tests.
var Openat2 = unix.Openat2

// ErrNotCached means that the cache surely does not have a path. Only file
// systems that the kernel does not ask again about a name it has can say that,
// see keepsNames.
var ErrNotCached = errors.New("not in the kernel's cache of names")

// errRevalidates is an EAGAIN: see keepsNames.
var errRevalidates = fmt.Errorf("whether the kernel's cache has this name cannot be told on this file system: %w", unix.EAGAIN)

// errUnclear is an EAGAIN.
var errUnclear = fmt.Errorf("the kernel's cache of names gives no clear answer, mounts may be changing all the time: %w", unix.EAGAIN)

func look(dir int, path string, flags, resolve uint64) (int, error) {
	return Openat2(dir, path, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: resolve | resolveCached})
}

// LookCached is OpenCached, but looks only once.
func LookCached(dir int, path string, flags, resolve uint64) (int, error) {
	return look(dir, path, flags, resolve)
}

// OpenCached is openat2 for a file whose path the kernel has in its cache, as it
// has the path of every file that is open or executed. Otherwise it returns
// EAGAIN. That can also happen by chance, though it tries for a while: use Find if
// the difference matters. Kernels that do not know RESOLVE_CACHED return EINVAL.
func OpenCached(dir int, path string, flags, resolve uint64) (int, error) {
	for try := 0; ; try++ {
		fd, err := look(dir, path, flags, resolve)
		if !errors.Is(err, unix.EAGAIN) || try == 20 {
			return fd, err
		}
		time.Sleep(time.Millisecond)
	}
}

// Find opens the absolute path with O_PATH if the cache has it, and cannot hang.
// flags can be O_NOFOLLOW. If the cache surely does not have it the error is
// ErrNotCached, and if that cannot be told it is EAGAIN. Other errors, like
// ENOENT, are certain. Kernels that do not know RESOLVE_CACHED return EINVAL.
func Find(path string, flags uint64) (int, error) { return find(path, flags, func(int) {}) }

// find is Find, and calls missing with the directory in which the cache does not
// have the next name.
func find(path string, flags uint64, missing func(dir int)) (int, error) {
	dir, err := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for rest := strings.Trim(path, "/"); ; {
		name, after, more := strings.Cut(rest, "/")
		last := flags
		if more {
			last = 0
		}
		fd, err := findIn(dir, name, last)
		if errors.Is(err, ErrNotCached) {
			missing(dir)
		}
		_ = unix.Close(dir)
		if err != nil || !more {
			return fd, err
		}
		dir, rest = fd, after
	}
}

const (
	// itself is a path from a directory to itself. In the kernel a look for it
	// takes longer than one for a name in the directory, and needs the same rights.
	// So whatever makes looks fail by chance hits it at least as often.
	itself = "./././././././."
	// A name counts as missing after so many looks for itself have succeeded.
	enough = 64
	// maxLooks take about 20 ms.
	maxLooks = 5000
)

// findIn is Find for one name in dir.
//
// A coin decides before each look whether it is for the name or for the directory
// itself. If the cache had the name, each look that succeeds would be one for the
// name with a chance of at least 1/2, however many fail and whenever they do. So
// the chance that the first 64 are all for the directory is at most 2^-64.
func findIn(dir int, name string, flags uint64) (int, error) {
	fd, err := look(dir, name, unix.O_PATH|flags, 0)
	if !errors.Is(err, unix.EAGAIN) {
		return fd, err
	}
	found := 0
	for range maxLooks {
		if rand.IntN(2) == 0 { //nolint:gosec // nobody can predict it
			fd, err := look(dir, name, unix.O_PATH|unix.O_NOFOLLOW, 0)
			if errors.Is(err, unix.EAGAIN) {
				continue
			}
			if err == nil && flags&unix.O_NOFOLLOW == 0 {
				return follow(dir, name, fd)
			}
			return fd, err
		}
		fd, err := look(dir, itself, unix.O_PATH, 0)
		if errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return -1, err
		}
		_ = unix.Close(fd)
		found++
		if found == enough {
			if !keepsNames(dir) {
				return -1, errRevalidates
			}
			return -1, ErrNotCached
		}
	}
	return -1, errUnclear
}

// follow returns fd, which is what name in dir is, or where it leads if it is a
// symbolic link. What the cache does not have there is unclear, because a look for
// the directory itself says nothing about it.
func follow(dir int, name string, fd int) (int, error) {
	mode, err := fileType(fd)
	if err == nil && mode != unix.S_IFLNK {
		return fd, nil
	}
	if err == nil {
		// Loads the link and renews its access time, which the cache alone cannot do.
		_, _ = unix.Readlinkat(fd, "", make([]byte, 1))
	}
	_ = unix.Close(fd)
	if err != nil {
		return -1, err
	}
	for range maxLooks {
		fd, err := look(dir, name, unix.O_PATH, 0)
		if !errors.Is(err, unix.EAGAIN) {
			return fd, err
		}
	}
	return -1, errUnclear
}

// AbsentFromTmpfs reports whether path is on a tmpfs, like all of /run, and
// surely missing there: a tmpfs keeps every name in the cache of the kernel. It
// does not hang. If it cannot tell, it says no.
func AbsentFromTmpfs(path string) bool {
	tmpfs := false
	fd, err := find(path, unix.O_NOFOLLOW, func(dir int) {
		var st unix.Statfs_t
		tmpfs = unix.Fstatfs(dir, &st) == nil && st.Type == unix.TMPFS_MAGIC
	})
	if err == nil {
		_ = unix.Close(fd)
	}
	return errors.Is(err, ErrNotCached) && tmpfs
}

// keepingNames are the file systems on which a look into the cache answers
// EAGAIN for a name that it has only by chance. Others, like NFS and FUSE, ask
// the server again before they use a name, which such a look cannot do: it
// answers EAGAIN, while one for the directory itself succeeds. overlayfs does so
// if a file system below it does, which its name does not tell.
var keepingNames = []string{"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "tmpfs", "ramfs", "squashfs"}

// keepsNames reports whether dir is on one of keepingNames. It asks only the
// kernel: statfs would wait for the server of the file system. If it cannot
// tell, it says no.
func keepsNames(dir int) bool {
	var st unix.Statx_t
	err := unix.Statx(dir, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &st)
	if err != nil || st.Mask&unix.STATX_MNT_ID == 0 { // before Linux 5.8
		return false
	}
	mounts, err := procfs.ReadFile("thread-self/mountinfo")
	if err != nil {
		return false
	}
	id := strconv.FormatUint(st.Mnt_id, 10) + " "
	for line := range strings.Lines(string(mounts)) {
		if !strings.HasPrefix(line, id) {
			continue
		}
		// The type is the first field after " - ". Paths have no spaces here.
		_, after, _ := strings.Cut(line, " - ")
		kind, _, _ := strings.Cut(after, " ")
		return slices.Contains(keepingNames, kind)
	}
	return false
}
