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
	"syscall"

	"golang.org/x/sys/unix"
)

// DefaultPath is where panic-flush and the daemon look. It is not configurable,
// because panic-flush reads no configuration.
const DefaultPath = "/run/watchtower/panic-flush"

const (
	text = "wt-turret panic-flush removed the firewall table. A running wt-turret does not restore it; the next start does.\n"
	// madeDir is added if Set created the directory, so that Clear removes it.
	madeDir = "directory created\n"
)

// Set creates the marker. It follows no symbolic link in the last two elements
// of path, and replaces anything there that is not a marker.
func Set(path string) error {
	if ok, _ := Present(path); ok {
		return nil
	}
	body := text
	switch err := os.Mkdir(filepath.Dir(path), 0o750); {
	case err == nil:
		body += madeDir
	case !errors.Is(err, fs.ErrExist):
		return fmt.Errorf("panic-flush marker: %w", err)
	}
	dir, err := openDir(path)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	name := filepath.Base(path)
	if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("panic-flush marker: remove what is at %s: %w", path, err)
	}
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("panic-flush marker: create %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path) //nolint:gosec // a valid descriptor
	// The file counts, not its content: a full disk is no reason to fail.
	_, _ = f.WriteString(body)
	_ = f.Close()
	return nil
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

// Clear removes the marker, if there is one, and the directory if Set created it
// and nothing else is in it.
func Clear(path string) error {
	dir, err := openDir(path)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	name := filepath.Base(path)
	made := false
	if ok, _ := Present(path); ok {
		if fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
			f := os.NewFile(uintptr(fd), path) //nolint:gosec // a valid descriptor
			b, _ := io.ReadAll(io.LimitReader(f, 1024))
			_ = f.Close()
			made = string(b) == text+madeDir
		}
	}
	if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("panic-flush marker: remove %s: %w", path, err)
	}
	if made {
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
