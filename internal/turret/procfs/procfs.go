// Package procfs reads /proc in a way that other processes cannot make hang.
//
// Every user can open the directories of /proc for reading, and whoever can do
// that can keep the lock of a directory (docs/architecture.md §3.4). A look at
// /proc/<pid> by its name then hangs. An instance of procfs that is mounted
// nowhere has directories of its own, which nobody else can open.
package procfs

import (
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type instance struct {
	fd      int
	private bool
	err     error
}

var root = sync.OnceValue(func() instance {
	if fd, err := mount(); err == nil {
		return instance{fd: fd, private: true}
	}
	fd, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	return instance{fd: fd, err: err}
})

// mount makes an instance of procfs without a place in any mount namespace. It
// needs CAP_SYS_ADMIN. Before Linux 5.8 it would share its directories with /proc.
func mount() (int, error) {
	fs, err := unix.Fsopen("proc", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return -1, err
	}
	defer unix.Close(fs)
	if err := unix.FsconfigCreate(fs); err != nil {
		return -1, err
	}
	return unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV|unix.MOUNT_ATTR_NOEXEC)
}

// Root returns the descriptor that all functions here use. It stays open.
func Root() int { return root().fd }

// Private reports whether Root is an instance of its own, and not /proc.
func Private() bool { return root().private }

// Open opens name, a path relative to /proc.
func Open(name string, flags int) (*os.File, error) {
	r := root()
	if r.err != nil {
		return nil, &os.PathError{Op: "open", Path: "/proc", Err: r.err}
	}
	for {
		fd, err := unix.Openat(r.fd, name, flags|unix.O_CLOEXEC, 0)
		if err == unix.EINTR { //nolint:errorlint // straight from the system call
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: "/proc/" + name, Err: err}
		}
		return os.NewFile(uintptr(fd), "/proc/"+name), nil //nolint:gosec // a valid descriptor
	}
}

// ReadFile returns the content of name.
func ReadFile(name string) ([]byte, error) {
	f, err := Open(name, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// Names returns the names in the directory name.
func Names(name string) ([]string, error) {
	f, err := Open(name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return f.Readdirnames(-1)
}

// Readlink returns the target of the symbolic link name.
func Readlink(name string) (string, error) {
	r := root()
	if r.err != nil {
		return "", &os.PathError{Op: "readlink", Path: "/proc", Err: r.err}
	}
	buf := make([]byte, unix.PathMax+1)
	n, err := unix.Readlinkat(r.fd, name, buf)
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: "/proc/" + name, Err: err}
	}
	return string(buf[:n]), nil
}
