// Package panicflag is how `wt-turret panic-flush` tells a running daemon that
// the firewall table was removed on purpose: the daemon restores a table that
// another program removed (docs/architecture.md §3.4.2), but not this one.
package panicflag

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultPath is where panic-flush and the daemon look. It is not configurable,
// because panic-flush reads no configuration.
const DefaultPath = "/run/watchtower/panic-flush"

const (
	text = "wt-turret panic-flush removed the firewall table. A running wt-turret does not restore it; the next start does.\n"
	// madeDir is added if Set created the directory, so that Clear removes it.
	madeDir = "directory created\n"
	// writtenAt comes before the time of Now at which the marker was written.
	writtenAt = "written at uptime (ns): "
)

// Now is the time since the machine started, including suspend. Unlike the time
// of day it is never set, so it tells what was first.
func Now() time.Duration {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) // cannot fail with these arguments
	return time.Duration(ts.Nano())
}

// Set creates the marker, or renews the one that is there: a daemon that starts
// right now removes only markers from before its start. It follows no symbolic
// link in the last two elements of path, and replaces anything there that is not
// a marker. At no time is an existing marker missing.
func Set(path string) error {
	var err error
	for range 3 {
		// A daemon that starts can remove the directory in between.
		if err = set(path); !errors.Is(err, unix.ENOENT) {
			break
		}
	}
	if err != nil {
		if ok, _ := Present(path); ok {
			return nil // it could not be renewed, but a running daemon heeds it
		}
	}
	return err
}

func set(path string) error {
	made := false
	switch err := os.Mkdir(filepath.Dir(path), 0o750); {
	case err == nil:
		made = true
	case !errors.Is(err, fs.ErrExist):
		return fmt.Errorf("panic-flush marker: %w", err)
	}
	dir, err := openDir(path)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	name := filepath.Base(path)
	if ok, _ := Present(path); ok {
		made = made || read(dir, name).madeDir
	}
	body := text
	if made {
		body += madeDir
	}
	body += fmt.Sprintf(writtenAt+"%d\n", Now())
	tmp := fmt.Sprintf("%s.%d", name, os.Getpid())
	if err := unix.Unlinkat(dir, tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("panic-flush marker: remove %s: %w", tmp, err)
	}
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("panic-flush marker: create %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path) //nolint:gosec // a valid descriptor
	// The file counts, not its content: a full disk is no reason to fail.
	_, _ = f.WriteString(body)
	_ = f.Close()
	if err := unix.Renameat(dir, tmp, dir, name); err != nil {
		_ = unix.Unlinkat(dir, tmp, 0)
		return fmt.Errorf("panic-flush marker: replace what is at %s: %w", path, err)
	}
	return nil
}

// content is what a marker says.
type content struct {
	madeDir bool          // Set created the directory
	written time.Duration // see Now
}

// read returns the content of the marker name in dir. If it says nothing, on a
// full disk for example, the time is the one of the file.
func read(dir int, name string) (c content) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return content{}
	}
	f := os.NewFile(uintptr(fd), name) //nolint:gosec // a valid descriptor
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil {
		c.written = Now() - time.Since(fi.ModTime())
	}
	b, _ := io.ReadAll(io.LimitReader(f, 1024))
	rest, ok := strings.CutPrefix(string(b), text)
	if !ok {
		return c
	}
	rest, c.madeDir = strings.CutPrefix(rest, madeDir)
	if ns, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(rest, writtenAt), "\n"), 10, 64); err == nil {
		c.written = time.Duration(ns)
	}
	return c
}

// Present reports whether there is a marker: a regular file that belongs to root
// or to this process's user. Anything else at path is an error.
func Present(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("panic-flush marker: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
		return false, fmt.Errorf("panic-flush marker: %s was not created by panic-flush: %s", path, fi.Mode())
	}
	return true, nil
}

// Clear removes the marker if it is from before started, a time of Now, and the
// directory if Set created it and nothing else is in it. A newer marker stays:
// it was meant for the caller.
func Clear(path string, started time.Duration) error {
	dir, err := openDir(path)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	name := filepath.Base(path)
	valid, err := Present(path)
	if err == nil && !valid {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return fmt.Errorf("panic-flush marker: %s is a directory", path)
	}
	// Moved away before it is read, so that what is removed is what was read:
	// panic-flush can put a new one there at any time.
	old := name + ".old"
	if err := unix.Renameat(dir, name, dir, old); err != nil {
		return fmt.Errorf("panic-flush marker: remove %s: %w", path, err)
	}
	var c content
	if valid {
		c = read(dir, old)
	}
	if c.written > started {
		if err := unix.Renameat(dir, old, dir, name); err != nil {
			return fmt.Errorf("panic-flush marker: keep %s: %w", path, err)
		}
		return nil
	}
	if err := unix.Unlinkat(dir, old, 0); err != nil {
		return fmt.Errorf("panic-flush marker: remove %s: %w", path, err)
	}
	if c.madeDir {
		_ = os.Remove(filepath.Dir(path)) // fails if it is in use
	}
	return nil
}

func openDir(path string) (int, error) {
	fd, err := unix.Open(filepath.Dir(path), unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return -1, fmt.Errorf("panic-flush marker: open %s: %w", filepath.Dir(path), err)
	}
	return fd, nil
}
