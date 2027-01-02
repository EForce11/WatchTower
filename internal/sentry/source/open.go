package source

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxDirEntries = 1000 // searched for rotated files

// linkError says that a directory of a path is a symbolic link.
type linkError string

func (e linkError) Error() string {
	return fmt.Sprintf("the path goes through the symbolic link %q; write the real path in the configuration", string(e))
}

// dir is an open directory of a log. Everything is looked at and opened
// through it, so that the directory cannot be exchanged in between.
type dir struct {
	fd   int
	path string
}

// openDir opens the directory at path. With noLinks, no part of the path may
// be a symbolic link. openat2 would do that in one call, but needs Linux 5.6.
func openDir(path string, noLinks bool) (*dir, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	path = filepath.Clean(path)
	if !noLinks {
		fd, err := unix.Open(path, flags, 0)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		return &dir{fd, path}, nil
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("the path of the log of a container must be absolute")
	}
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	walked := "/"
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		if part == "" {
			continue
		}
		walked = filepath.Join(walked, part)
		next, err := unix.Openat(fd, part, flags|unix.O_NOFOLLOW, 0)
		if err != nil {
			var st unix.Stat_t
			if unix.Fstatat(fd, part, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				err = linkError(walked)
			} else {
				err = &os.PathError{Op: "open", Path: walked, Err: err}
			}
			_ = unix.Close(fd)
			return nil, err
		}
		_ = unix.Close(fd)
		fd = next
	}
	return &dir{fd, path}, nil
}

func (d *dir) close() { _ = unix.Close(d.fd) }

// stat looks at a name in the directory without following a link.
func (d *dir) stat(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, &os.PathError{Op: "stat", Path: filepath.Join(d.path, name), Err: err}
	}
	return st, nil
}

// open opens a regular file of the directory. It follows no link and does not
// wait for the writer of a pipe.
func (d *dir) open(name string) (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	path := filepath.Join(d.path, name)
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path) //nolint:gosec // a descriptor is not negative
	err = unix.Fstat(fd, &st)
	if err == nil && st.Mode&unix.S_IFMT != unix.S_IFREG {
		err = notRegular(st.Mode)
	}
	if err != nil {
		_ = f.Close()
		return nil, st, err
	}
	return f, st, nil
}

// names returns the names in the directory. cut: there are more than are
// looked at.
func (d *dir) names() (names []string, cut bool, err error) {
	fd, err := unix.Openat(d.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, err
	}
	f := os.NewFile(uintptr(fd), d.path) //nolint:gosec // a descriptor is not negative
	defer func() { _ = f.Close() }()
	names, err = f.Readdirnames(maxDirEntries + 1)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if len(names) > maxDirEntries {
		return names[:maxDirEntries], true, nil
	}
	return names, false, err
}

func notRegular(mode uint32) error {
	kind := "special file"
	switch mode & syscall.S_IFMT {
	case syscall.S_IFLNK:
		kind = "symbolic link"
	case syscall.S_IFIFO:
		kind = "named pipe"
	case syscall.S_IFCHR, syscall.S_IFBLK:
		kind = "device"
	case syscall.S_IFSOCK:
		kind = "socket"
	case syscall.S_IFDIR:
		kind = "directory"
	}
	return fmt.Errorf("the path is a %s, not a regular file", kind)
}

// fileID tells files apart.
type fileID struct{ dev, ino uint64 }

func idOf(st *unix.Stat_t) fileID { return fileID{uint64(st.Dev), st.Ino} } //nolint:unconvert // 32 bits elsewhere

// refusal is what a file that could not be opened looked like. Any change of
// its permissions changes it.
type refusal struct {
	id             fileID
	mode, uid, gid uint32
	ctime          unix.Timespec
}

func refusalOf(st *unix.Stat_t) refusal {
	return refusal{idOf(st), st.Mode, st.Uid, st.Gid, st.Ctim}
}
