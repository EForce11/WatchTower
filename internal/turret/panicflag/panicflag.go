// Package panicflag is how `wt-turret panic-flush` tells a running daemon that
// the firewall table was removed on purpose: the daemon restores a table that
// another program removed (docs/architecture.md §3.4.2), but not this one.
//
// The marker is a file that the daemon creates at its start and keeps open. It is
// empty until panic-flush writes to it. So the daemon needs only the open file to
// see the marker at any time, and no look into a directory, which another process
// could make hang.
package panicflag

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
)

// DefaultPath is where panic-flush and the daemon look. It is not configurable,
// because panic-flush reads no configuration.
const DefaultPath = "/run/watchtower/panic-flush"

const (
	text = "wt-turret panic-flush removed the firewall table. A running wt-turret does not restore it; the next start does.\n"
	// writtenAt comes before the time of Now at which the marker was written, in
	// a fixed width.
	writtenAt = "written at uptime (ns): "
)

// ErrGone means that the file which the daemon keeps open is no longer at its
// path, so that it does not see what panic-flush writes.
var ErrGone = errors.New("the file for the panic-flush marker was removed or replaced; restart wt-turret")

// Now is the time since the machine started, including suspend. Unlike the time
// of day it is never set, so it tells what was first.
func Now() time.Duration {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) // cannot fail with these arguments
	return time.Duration(ts.Nano())
}

// Set leaves the marker, or renews the one that is there: a daemon that starts
// right now removes only markers from before its start. It creates the directory
// if there is none, follows no symbolic link in the last two elements of path, and
// replaces anything there that is not a file for the marker. It can hang if
// another process keeps a directory on the way locked.
func Set(path string) error {
	f, err := open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	unlock, err := lock(f)
	if err != nil {
		return err
	}
	defer unlock()
	body := fmt.Sprintf(text+writtenAt+"%020d\n", Now())
	// The size counts, not the content: a full disk is no reason to fail.
	if _, err := f.WriteAt([]byte(body), 0); err != nil {
		if err := f.Truncate(int64(len(body))); err != nil {
			return fmt.Errorf("panic-flush marker: %w", err)
		}
	}
	return nil
}

// Flag is the file for the marker, kept open by the daemon.
type Flag struct {
	f    *os.File
	path string
}

// Open returns the file at path, which it creates if needed like Set, with the
// marker that is in it. It can hang as well.
func Open(path string) (*Flag, error) {
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	return &Flag{f, path}, nil
}

// Raised reports whether there is a marker. It looks only at the open file, into
// the kernel's cache of names and at the file system of a directory on the way,
// see bounded.FindOnTmpfs, so it cannot hang: the engine calls it locked.
func (f *Flag) Raised() (bool, error) {
	fi, err := f.f.Stat()
	if err != nil {
		return false, fmt.Errorf("panic-flush marker: %w", err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink == 0 || f.moved(st) {
		return false, ErrGone
	}
	return fi.Size() > 0, nil
}

// moved reports whether the path surely does not lead to the open file st any
// more, which can still have another name. If the cache does not tell, on Linux
// before 5.12 or if the path is not on a tmpfs for example, it says no: a wrong yes
// would end enforcement until the next start.
func (f *Flag) moved(st *syscall.Stat_t) bool {
	fd, err := bounded.FindOnTmpfs(f.path, unix.O_NOFOLLOW)
	if err != nil {
		return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, bounded.ErrNotCached)
	}
	defer unix.Close(fd)
	var now unix.Stat_t
	return unix.Fstat(fd, &now) == nil && (now.Dev != st.Dev || now.Ino != st.Ino)
}

// Clear removes a marker unless it was written between started, a time of Now,
// and now: that one was meant for the caller. A time that is still to come is from
// an earlier boot, after which the file was not removed.
func (f *Flag) Clear(started time.Duration) error {
	unlock, err := lock(f.f) // so that what is removed is what was read
	if err != nil {
		return err
	}
	defer unlock()
	if raised, err := f.Raised(); err != nil || !raised {
		return err
	}
	if at := written(f.f); at > started && at <= Now() {
		return nil
	}
	if err := f.f.Truncate(0); err != nil {
		return fmt.Errorf("panic-flush marker: remove: %w", err)
	}
	return nil
}

// Close closes the file.
func (f *Flag) Close() error { return f.f.Close() }

// Present reports whether there is a marker at path. Anything there that is not a
// file for the marker is an error.
func Present(path string) (bool, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("panic-flush marker: %w", err)
	}
	defer unix.Close(fd)
	st, err := check(fd)
	if err != nil {
		return false, fmt.Errorf("panic-flush marker: %s: %w", path, err)
	}
	return st.Size > 0, nil
}

var errNotOurs = errors.New("not a file that panic-flush or wt-turret created")

// check returns errNotOurs unless fd is a regular file that belongs to root or to
// this process's user and that nobody else can write to. It can have other names:
// without fs.protected_hardlinks everybody can give it one.
func check(fd int) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o022 != 0 ||
		(st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
		return st, errNotOurs
	}
	return st, nil
}

// usable returns errNotOurs if f must be replaced. One with another name can be
// the file that a daemon has open, which must get the marker, or a link to a file
// that has nothing to do with it, which must stay as it is.
func usable(f *os.File) error {
	st, err := check(int(f.Fd())) //nolint:gosec // fd fits int
	if err != nil || st.Nlink == 1 || st.Size == 0 {
		return err
	}
	b := make([]byte, len(text))
	if _, err := f.ReadAt(b, 0); err != nil || string(b) != text {
		return errNotOurs
	}
	return nil
}

// open returns the file at path and puts one there if needed.
func open(path string) (*os.File, error) {
	dir, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("panic-flush marker: open %s: %w", filepath.Dir(path), err)
	}
	defer unix.Close(dir)
	name := filepath.Base(path)
	const flags = unix.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	for range 10 { // panic-flush and the daemon can do this at the same time
		fd, err := unix.Openat(dir, name, flags, 0)
		if err == nil {
			f := os.NewFile(uintptr(fd), path) //nolint:gosec // a valid descriptor
			if err = usable(f); err == nil {
				return f, nil
			}
			_ = f.Close()
		}
		if !errors.Is(err, unix.ENOENT) {
			if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return nil, fmt.Errorf("panic-flush marker: replace what is at %s: %w", path, err)
			}
		}
		fd, err = unix.Openat(dir, name, flags|unix.O_CREAT|unix.O_EXCL, 0o600)
		if err == nil {
			return os.NewFile(uintptr(fd), path), nil //nolint:gosec // a valid descriptor
		}
		if !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("panic-flush marker: create %s: %w", path, err)
		}
	}
	return nil, fmt.Errorf("panic-flush marker: something keeps replacing %s", path)
}

// openDir opens a directory without reading it, and creates it only if there is
// none: creating it needs the lock of the directory above it.
func openDir(path string) (int, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open(path, flags, 0)
	if !errors.Is(err, unix.ENOENT) {
		return fd, err
	}
	if err := unix.Mkdir(path, 0o710); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	return unix.Open(path, flags, 0)
}

// lock keeps others who change the marker out. They hold it only for a moment.
func lock(f *os.File) (unlock func(), err error) {
	fd := int(f.Fd()) //nolint:gosec // fd fits int
	for range 100 {
		if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		return nil, fmt.Errorf("panic-flush marker: lock: %w", err)
	}
	return func() { _ = unix.Flock(fd, unix.LOCK_UN) }, nil
}

// written returns when the marker was written, see Now. If it does not say so, on
// a full disk for example, the time is the one of the file.
func written(f *os.File) time.Duration {
	b, _ := io.ReadAll(io.NewSectionReader(f, 0, 1024))
	if rest, ok := strings.CutPrefix(string(b), text+writtenAt); ok {
		if ns, err := strconv.ParseInt(strings.TrimSuffix(rest, "\n"), 10, 64); err == nil {
			return time.Duration(ns)
		}
	}
	if fi, err := f.Stat(); err == nil {
		return Now() - time.Since(fi.ModTime())
	}
	return Now()
}
