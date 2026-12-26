// Package procfs reads /proc in a way that other processes cannot make hang.
//
// Every user can open the directories of /proc for reading, and whoever can do
// that can keep the lock of a directory (docs/architecture.md §3.4). A look at
// /proc/<pid> by its name then hangs. An instance of procfs that is mounted
// nowhere has directories of its own, which nobody else can open.
package procfs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type instance struct {
	fd     int
	err    error
	shared error // why it is /proc
}

var root = sync.OnceValue(func() instance {
	private, err := mount()
	if err == nil {
		if err = notShared(private); err == nil {
			return instance{fd: private}
		}
		_ = unix.Close(private)
	}
	shared := err
	fd, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	return instance{fd: fd, err: err, shared: shared}
})

// notShared returns an error if fd has the directories of /proc, as every
// instance has before Linux 5.8.
func notShared(fd int) error {
	var mine, all unix.Stat_t
	if err := unix.Fstat(fd, &mine); err != nil {
		return err
	}
	if err := unix.Stat("/proc", &all); err == nil && mine.Dev == all.Dev {
		return errors.New("a new instance of procfs shares its directories with /proc before Linux 5.8")
	}
	return nil
}

// mount makes an instance of procfs without a place in any mount namespace. It
// needs CAP_SYS_ADMIN.
func mount() (int, error) {
	fs, err := unix.Fsopen("proc", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("fsopen: %w", err)
	}
	defer unix.Close(fs)
	if err := unix.FsconfigCreate(fs); err != nil {
		return -1, fmt.Errorf("create an instance of procfs: %w", err)
	}
	fd, err := unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV|unix.MOUNT_ATTR_NOEXEC)
	if err != nil {
		return -1, fmt.Errorf("fsmount: %w", err)
	}
	return fd, nil
}

// Root returns the descriptor that all functions here use. It stays open.
func Root() int { return root().fd }

// Private returns why Root is /proc, or nil if it is an instance of its own.
func Private() error { return root().shared }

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
