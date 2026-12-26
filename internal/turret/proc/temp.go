package proc

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// openTemp opens the executable of a process for reading if it lies in one of
// tempDirs. path is the one from inspect and exe the file.
//
// The path is from the mount namespace of the process, where any user can put
// any file at it, for example a system program with a bind mount. So the path
// must lead to the same file here, without a symbolic link, and without a mount
// below the temp directory: that could be a system directory, or a file system
// that never answers. Anything else is ErrNotTempPath with the reason.
func openTemp(path string, exe *os.File, tempDirs []string) (*os.File, error) {
	here, err := findTemp(path, tempDirs)
	if err != nil {
		return nil, err
	}
	defer here.Close()
	same, err := sameFile(here, exe)
	if err != nil {
		return nil, err
	}
	if !same {
		return nil, fmt.Errorf("%w: this host has another file at %q", ErrNotTempPath, path)
	}
	if err := checkRegular(here); err != nil {
		return nil, err
	}
	return openRead(here)
}

// openRead opens f, which is from openPath or the like, for reading. It does not
// wait for a process that has a write lease on the file (F_SETLEASE). Nobody can
// get one while the file is executed, so the target has ended or runs something
// else, and trying again would not help.
func openRead(f *os.File) (*os.File, error) {
	fd, err := unix.Open(fdPath(f), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return nil, fmt.Errorf("proc: open exe: another process has a lease on the file: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("proc: open exe: %w", err)
	}
	return os.NewFile(uintptr(fd), f.Name()), nil //nolint:gosec // a valid descriptor
}

// findTemp opens what is at path on this host with O_PATH, see openTemp.
func findTemp(path string, tempDirs []string) (*os.File, error) {
	refusal := ErrNotTempPath
	for _, d := range tempDirs {
		f, err := openIn(d, path)
		if err == nil {
			return f, nil
		}
		reason := ""
		switch {
		case errors.Is(err, errOutside):
			continue
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
			reason = "this host has no file at %q"
		case errors.Is(err, unix.ELOOP):
			reason = "there is a symbolic link in %q"
		case errors.Is(err, unix.EXDEV):
			reason = "there is a mount below the temp directory in %q"
		default:
			return nil, fmt.Errorf("proc: open %q: %w", path, err)
		}
		refusal = fmt.Errorf("%w: "+reason, ErrNotTempPath, path)
	}
	return nil, refusal
}

var errOutside = errors.New("not in this directory")

// openIn opens path with O_PATH if it is in dir, else it returns errOutside. dir
// comes from the program and may be a symbolic link on this host.
func openIn(dir, path string) (*os.File, error) {
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, errOutside
	}
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), dir) //nolint:gosec // a valid descriptor
	defer d.Close()
	target, err := os.Readlink(fdPath(d))
	if err != nil {
		return nil, err
	}
	if target == "/" {
		return nil, fmt.Errorf("temp dir %s is the root directory", dir)
	}
	rest, ok := strings.CutPrefix(path, target+"/")
	if !ok {
		return nil, errOutside
	}
	return openBeneath(d, rest)
}

var openat2 = unix.Openat2 // replaced in tests

// openBeneath opens rest, a path relative to dir, with O_PATH and follows
// neither symbolic links nor mounts.
func openBeneath(dir *os.File, rest string) (*os.File, error) {
	fd, err := openat2(int(dir.Fd()), rest, &unix.OpenHow{ //nolint:gosec // fd fits int
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	// It needs Linux 5.6, and seccomp filters that do not know it answer EPERM.
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		return walkBeneath(dir, rest)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), rest), nil //nolint:gosec // a valid descriptor
}

// walkBeneath is openBeneath without openat2.
func walkBeneath(dir *os.File, rest string) (*os.File, error) {
	mount, err := mountID(dir)
	if err != nil {
		return nil, err
	}
	at := dir
	for name := range strings.SplitSeq(rest, "/") {
		next, err := openChild(at, name, mount)
		if at != dir {
			_ = at.Close()
		}
		if err != nil {
			return nil, err
		}
		at = next
	}
	return at, nil
}

// openChild opens a name in dir unless it is a symbolic link or on another mount.
func openChild(dir *os.File, name, mount string) (*os.File, error) {
	if name == "" || name == "." || name == ".." { // never in a path from the kernel
		return nil, unix.ENOENT
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0) //nolint:gosec // fd fits int
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name) //nolint:gosec // a valid descriptor
	id, err := mountID(f)
	if err == nil && id != mount {
		err = unix.EXDEV
	}
	var st unix.Stat_t
	if err == nil {
		err = unix.Fstat(fd, &st)
	}
	if err == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK { // O_PATH opens the link itself
		err = unix.ELOOP
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// mountID returns the number of the mount that f was opened on. A bind mount has
// one of its own, but the device of what it shows.
func mountID(f *os.File) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/thread-self/fdinfo/%d", f.Fd()))
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(b)) {
		if id, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			return strings.TrimSpace(id), nil
		}
	}
	return "", errors.New("proc: no mount id in fdinfo")
}

// sameFile compares the inodes. It does not wait for a file system that never
// answers: one of the files can be on one that belongs to a process.
func sameFile(a, b *os.File) (bool, error) {
	var st [2]unix.Statx_t
	for i, f := range []*os.File{a, b} {
		if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_INO, &st[i]); err != nil { //nolint:gosec // fd fits int
			return false, fmt.Errorf("proc: stat the executable: %w", err)
		}
		if st[i].Mask&unix.STATX_INO == 0 {
			return false, errors.New("proc: the file system does not tell the inode of the executable")
		}
	}
	return st[0].Dev_major == st[1].Dev_major && st[0].Dev_minor == st[1].Dev_minor && st[0].Ino == st[1].Ino, nil
}

// otherNames returns why f, which openTemp opened at path, may also have a name
// outside the temp directories, or "" if it has not. Then it is no system file:
// a user can give one a second name in a temp directory where
// fs.protected_hardlinks is off.
//
// The number of links is not enough, because the name in the temp directory may
// be gone by now. The kernel shows a removed name as deleted for good, even if
// a new one like it is made. So if path is still there after counting, it was
// there all the time.
func otherNames(f *os.File, path string) (string, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil { //nolint:gosec // fd fits int
		return "", fmt.Errorf("proc: stat exe: %w", err)
	}
	if st.Nlink != 1 {
		return fmt.Sprintf("it has %d hard links, so it may be a system file as well", st.Nlink), nil
	}
	now, err := os.Readlink(fdPath(f))
	if err != nil {
		return "", fmt.Errorf("proc: read exe: %w", err)
	}
	if now != path {
		return "it was moved or deleted meanwhile", nil
	}
	return "", nil
}
