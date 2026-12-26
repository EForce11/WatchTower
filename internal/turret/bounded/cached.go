package bounded

import (
	"errors"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// resolveCached is RESOLVE_CACHED (Linux 5.12): look only for names that the
// kernel has in its cache. That takes no lock of a directory, so it cannot hang.
const resolveCached = 0x20

// Openat2 is replaced in tests.
var Openat2 = unix.Openat2

// OpenCached is openat2 for a file whose path the kernel has in its cache, as it
// has the path of every file that is open or executed. Otherwise it returns
// EAGAIN. That can also happen by chance, when something is renamed or mounted
// at that moment, so it tries for a while. Kernels that do not know
// RESOLVE_CACHED return EINVAL.
func OpenCached(dir int, path string, flags, resolve uint64) (int, error) {
	for try := 0; ; try++ {
		fd, err := Openat2(dir, path, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: resolve | resolveCached})
		if !errors.Is(err, unix.EAGAIN) || try == 20 {
			return fd, err
		}
		time.Sleep(time.Millisecond)
	}
}

// AbsentFromTmpfs reports whether path is on a tmpfs, like all of /run, and
// surely missing there: a tmpfs keeps every name in the cache of the kernel. It
// does not hang. If it cannot tell, it says no.
func AbsentFromTmpfs(path string) bool {
	fd, err := OpenCached(unix.AT_FDCWD, path, unix.O_PATH|unix.O_NOFOLLOW, unix.RESOLVE_NO_SYMLINKS)
	if err == nil {
		_ = unix.Close(fd)
		return false
	}
	for errors.Is(err, unix.EAGAIN) && path != "/" {
		path = filepath.Dir(path)
		fd, err = OpenCached(unix.AT_FDCWD, path, unix.O_PATH, unix.RESOLVE_NO_SYMLINKS)
	}
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var st unix.Statfs_t
	return unix.Fstatfs(fd, &st) == nil && st.Type == unix.TMPFS_MAGIC
}
