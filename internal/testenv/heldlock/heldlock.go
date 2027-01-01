//go:build netns

// Package heldlock lets a test do what an attacker can: keep the lock of an
// inode for as long as the test wants. A process passes memory to a system call
// that takes the lock and then uses the memory. That memory is a file on a FUSE
// file system which never answers.
package heldlock

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// holderEnv makes a test binary the attacker: <kind>:<directory for the files
// below>:<target>. Descriptor 3 is /dev/fuse.
const holderEnv = "WT_HELDLOCK"

const (
	kindFile = "file"
	kindDir  = "dir"
)

// Files between the test and the attacker.
const (
	mountPoint = "mnt"
	locked     = "locked" // the lock is held
	writer     = "writer" // the thread that waits to change the directory
)

func init() {
	arg := os.Getenv(holderEnv)
	if arg == "" {
		return
	}
	f := strings.SplitN(arg, ":", 3)
	if err := hold(f[0], f[1], f[2]); err != nil {
		fmt.Fprintln(os.Stderr, "heldlock:", err)
		os.Exit(3)
	}
	os.Exit(0)
}

func hold(kind, ctl, target string) error {
	mnt := filepath.Join(ctl, mountPoint)
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if err := unix.Mount("test", mnt, "fuse", 0, "fd=3,rootmode=100644,user_id=0,group_id=0"); err != nil {
		return fmt.Errorf("mount fuse: %w", err)
	}
	_ = unix.Close(3)
	f, err := os.Open(mnt)
	if err != nil {
		return err
	}
	if _, err := f.Stat(); err != nil {
		return err
	}
	mem, err := unix.Mmap(int(f.Fd()), 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	if err != nil {
		return err
	}
	if kind == kindFile {
		fd, err := unix.Open(target, unix.O_WRONLY, 0)
		for errors.Is(err, unix.ETXTBSY) { // as long as it is executed
			time.Sleep(time.Millisecond)
			fd, err = unix.Open(target, unix.O_WRONLY, 0)
		}
		if err != nil {
			return err
		}
		_, _ = unix.Write(fd, mem)
		return nil
	}
	fd, err := unix.Open(target, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	go func() {
		runtime.LockOSThread()
		for !exists(filepath.Join(ctl, locked)) {
			time.Sleep(time.Millisecond)
		}
		_ = os.WriteFile(filepath.Join(ctl, writer), []byte(strconv.Itoa(unix.Gettid())), 0o600)
		// Waits for the lock alone, so that from now on nobody gets it shared. An
		// attacker uses open(O_CREAT), which needs no right to write.
		_ = unix.Unlink(filepath.Join(target, "heldlock-none"))
	}()
	_, _ = unix.Getdents(fd, mem)
	return nil
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

// File keeps the inode of a file locked, once it is not executed any more: until
// then nobody can write to it. locked reports whether the lock is held. release
// ends the attack.
func File(t *testing.T, path string) (locked func() bool, release func()) {
	t.Helper()
	return start(t, kindFile, path)
}

// Dir keeps the inode of a directory locked. When it returns, everybody who
// changes the directory, or looks for a name that the kernel does not have in its
// cache, hangs until release.
func Dir(t *testing.T, path string) (release func()) {
	t.Helper()
	isLocked, release := start(t, kindDir, path)
	for end := time.Now().Add(20 * time.Second); !isLocked(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("heldlock: the directory was not locked")
		}
	}
	return release
}

// mayHold returns target without symbolic links, which is what may be held then.
// It refuses everything that the machine shares, because a held lock there would
// stop other programs too. What is left is what is below a t.TempDir() of the
// calling test itself, not of a test above it, and a /proc that belongs to a PID
// namespace of its own.
func mayHold(t *testing.T, target string) (string, error) {
	t.Helper()
	path, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	// The directory that t.TempDir creates its directories in.
	own, err := filepath.EvalSymlinks(filepath.Dir(t.TempDir()))
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(path, own+"/") {
		return path, nil
	}
	if (path == "/proc" || strings.HasPrefix(path, "/proc/")) && OwnProc() {
		return path, nil
	}
	return "", fmt.Errorf("%s does not belong to this test", path)
}

// holderProgram is the test binary again; replaced in tests.
var holderProgram = "/proc/self/exe"

// OwnProc reports whether /proc shows another PID namespace than the initial one,
// whose number is fixed (PROC_PID_INIT_INO in the kernel). If it cannot tell, it
// says no.
func OwnProc() bool {
	ns, err := os.Readlink("/proc/1/ns/pid")
	return err == nil && ns != "pid:[4026531836]"
}

func start(t *testing.T, kind, target string) (isLocked func() bool, release func()) {
	t.Helper()
	isLocked, release, err := tryStart(t, kind, target)
	switch {
	case errors.Is(err, errNoFUSE):
		testenv.Skip(t, err.Error())
	case err != nil:
		t.Fatal("heldlock: ", err)
	}
	t.Cleanup(release)
	return isLocked, release
}

var errNoFUSE = errors.New("no FUSE")

func tryStart(t *testing.T, kind, target string) (isLocked func() bool, release func(), err error) {
	t.Helper()
	target, err = mayHold(t, target)
	if err != nil {
		return nil, nil, err
	}
	ctl := t.TempDir()
	dev, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errNoFUSE, err)
	}
	forHolder := -1
	err = os.WriteFile(filepath.Join(ctl, mountPoint), nil, 0o600)
	if err == nil {
		forHolder, err = unix.FcntlInt(uintptr(dev), unix.F_DUPFD_CLOEXEC, 3)
	}
	if err != nil {
		_ = unix.Close(dev)
		return nil, nil, err
	}
	end, served := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(served)
		serve(dev, end, func() { _ = os.WriteFile(filepath.Join(ctl, locked), nil, 0o600) })
	}()
	shared := os.NewFile(uintptr(forHolder), "fuse")
	holder := exec.Command(holderProgram)
	holder.Env = append(os.Environ(), holderEnv+"="+kind+":"+ctl+":"+target)
	holder.ExtraFiles = []*os.File{shared}
	holder.Stderr = os.Stderr
	holder.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	err = errors.Join(holder.Start(), shared.Close())
	release = sync.OnceFunc(func() {
		close(end)
		if holder.Process != nil {
			_ = holder.Process.Kill() // it may not have got to the lock
			_ = holder.Wait()
		}
		<-served // dev is closed
	})
	if err != nil {
		release()
		return nil, nil, err
	}
	return func() bool {
		if kind == kindFile {
			return exists(filepath.Join(ctl, locked))
		}
		tid, err := os.ReadFile(filepath.Join(ctl, writer))
		return err == nil && waits(holder.Process.Pid, string(tid))
	}, release, nil
}

// waits reports whether a thread is in state D.
func waits(pid int, tid string) bool {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/stat", pid, tid))
	return strings.HasPrefix(string(b[bytes.LastIndexByte(b, ')')+1:]), " D")
}

// serve answers what is needed to map the only file of the file system, but
// no read, for which it calls stuck. It closes dev at the end, which ends the
// file system and with it everything that waits for an answer.
func serve(dev int, end <-chan struct{}, stuck func()) {
	defer unix.Close(dev)
	const (
		getattr, open, read, initialize, interrupt = 3, 14, 15, 26, 36
		noSuchCall                                 = 38
	)
	buf := make([]byte, 1<<18)
	for {
		select {
		case <-end:
			return
		default:
		}
		if _, err := unix.Read(dev, buf); err != nil { // not mounted yet, or no request
			time.Sleep(time.Millisecond)
			continue
		}
		op, unique := binary.NativeEndian.Uint32(buf[4:]), binary.NativeEndian.Uint64(buf[8:])
		var body any
		var code int32
		switch op {
		case initialize:
			// major, minor, max_readahead, flags, max_background, max_write, the rest
			body = [16]uint32{7, 31, 0, 0, 0, 4096}
		case getattr:
			body = struct {
				Valid                     uint64
				Nsec, Pad                 uint32
				Ino, Size, Blocks         uint64
				Times                     [3]uint64
				Nsecs                     [3]uint32
				Mode, Nlink               uint32
				UID, GID, Rdev, Blk, Pad2 uint32
			}{Valid: 3600, Ino: 1, Size: 4096, Mode: unix.S_IFREG | 0o644, Nlink: 1, Blk: 4096}
		case open:
			body = [2]uint64{}
		case read:
			stuck()
			continue
		case interrupt:
			continue
		default:
			code = -noSuchCall
		}
		var out bytes.Buffer
		if body != nil {
			_ = binary.Write(&out, binary.NativeEndian, body)
		}
		head := make([]byte, 16, 16+out.Len())
		binary.NativeEndian.PutUint32(head, uint32(16+out.Len())) //nolint:gosec // small
		binary.NativeEndian.PutUint32(head[4:], uint32(code))     //nolint:gosec // the kernel reads it as signed
		binary.NativeEndian.PutUint64(head[8:], unique)
		_, _ = unix.Write(dev, append(head, out.Bytes()...))
	}
}
