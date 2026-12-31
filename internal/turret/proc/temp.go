package proc

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/procfs"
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
	r, err := procfs.Open(fdLink(f), unix.O_RDONLY|unix.O_NONBLOCK)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return nil, fmt.Errorf("proc: open exe: another process has a lease on the file: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("proc: open exe: %w", err)
	}
	return r, nil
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
		case errors.Is(err, unix.EAGAIN):
			reason = "no file that runs is at %q on this host, or there is a mount below the temp directory, or mounts are changing all the time"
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
	target, err := procfs.Readlink(fdLink(d))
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

// openBeneath opens rest, a path relative to dir, with O_PATH and follows
// neither symbolic links nor mounts.
//
// A path that exists only where the process runs may lead into a directory here
// that another process keeps locked, and looking there would hang. But the kernel
// has the path of a running file in its cache, however little memory there is: the process holds on to the file and to all
// directories above it. So looking there is enough. EAGAIN means that the file
// which runs is not at this path, or behind a mount, or that others changed mounts
// at each look, or that the file system must be asked about its names again, like
// NFS and FUSE. Nothing is killed then.
//
// It looks for one name at a time. A look fails if a mount changes while it
// goes on, anywhere and in any namespace, so that one look for a path of many
// names fails every time while somebody changes mounts in a loop.
func openBeneath(dir *os.File, rest string) (*os.File, error) {
	const resolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV
	at := int(dir.Fd()) //nolint:gosec // fd fits int
	fd, err := lookBeneath(at, rest, resolve)
	if errors.Is(err, unix.EINVAL) { // before Linux 5.12
		fd, err = bounded.Openat2(at, rest, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: resolve})
	}
	// It needs Linux 5.6, and seccomp filters that do not know it answer EPERM.
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		return walkBeneath(dir, rest)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), rest), nil //nolint:gosec // a valid descriptor
}

var faccessat = unix.Faccessat // replaced in tests

// How long lookBeneath tries: each name so many times, which takes about 20 ms if
// the cache does not have it, and all of them together for so long.
const (
	looksPerName = 5000
	lookTime     = 5 * time.Second
)

// lookBeneath is openBeneath with only what the kernel has in its cache of names.
func lookBeneath(dir int, rest string, resolve uint64) (int, error) {
	end := time.Now().Add(lookTime)
	at := dir
	for {
		name, after, more := strings.Cut(rest, "/")
		fd, err := bounded.LookCached(at, name, unix.O_PATH, resolve)
		for i := 1; errors.Is(err, unix.EAGAIN) && i < looksPerName && time.Now().Before(end); i++ {
			// Some file systems, like ext4, do not say that a directory has no ACL
			// until they are asked, and until then the cache alone does not answer.
			// Asking takes no lock that a reader of the directory can hold.
			if i == 1 {
				_ = faccessat(at, "", unix.X_OK, unix.AT_EMPTY_PATH)
			}
			fd, err = bounded.LookCached(at, name, unix.O_PATH, resolve)
		}
		if at != dir {
			_ = unix.Close(at)
		}
		if err != nil || !more {
			return fd, err
		}
		at, rest = fd, after
	}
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
	b, err := procfs.ReadFile(fmt.Sprintf("thread-self/fdinfo/%d", f.Fd()))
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
	x, err := identify(int(a.Fd())) //nolint:gosec // fd fits int
	if err != nil {
		return false, err
	}
	y, err := identify(int(b.Fd())) //nolint:gosec // fd fits int
	if err != nil {
		return false, err
	}
	return x.same(y)
}

// identity is what tells a file from others, and its number of hard links.
type identity struct {
	major, minor uint32
	ino          uint64
	links        uint32
	unknown      error // why there is only the device
}

// same is an error if that cannot be told. Files on different devices differ,
// whatever else is known.
func (a identity) same(b identity) (bool, error) {
	if a.major != b.major || a.minor != b.minor {
		return false, nil
	}
	if err := errors.Join(a.unknown, b.unknown); err != nil {
		return false, err
	}
	return a.ino == b.ino, nil
}

var statx = unix.Statx // replaced in tests

// identify asks for the device alone if the file system does not tell more. A FUSE
// file system in a user namespace of its own refuses the rest to root outside, and
// the process that is to be killed can run from one.
func identify(fd int) (identity, error) {
	const want = unix.STATX_INO | unix.STATX_NLINK
	const flags = unix.AT_EMPTY_PATH | unix.AT_STATX_DONT_SYNC
	var st unix.Statx_t
	err := statx(fd, "", flags, want, &st)
	if err == nil && st.Mask&want == want {
		return identity{major: st.Dev_major, minor: st.Dev_minor, ino: st.Ino, links: st.Nlink}, nil
	}
	if err == nil {
		err = errors.New("the file system does not tell the inode")
	}
	err = fmt.Errorf("proc: stat the executable: %w", err)
	if statx(fd, "", flags, 0, &st) != nil {
		return identity{}, err
	}
	return identity{major: st.Dev_major, minor: st.Dev_minor, unknown: err}, nil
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
	now, err := procfs.Readlink(fdLink(f))
	if err != nil {
		return "", fmt.Errorf("proc: read exe: %w", err)
	}
	if now != path {
		return "it was moved or deleted meanwhile", nil
	}
	return "", nil
}
