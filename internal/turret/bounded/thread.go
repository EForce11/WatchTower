package bounded

import (
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/procfs"
)

var warns sync.Once

// OnThread runs f, which must not panic, in the background on a new thread that
// has a descriptor table of its own without the files and sockets of the process.
// The thread ends with f.
//
// A thread that hangs in the kernel can stay there when the process is killed,
// and so does its table. With the common one it would keep the lock on the state
// directory and the listening socket, and no new daemon could start.
//
// If the system does not allow such a table, f runs without it: that is logged
// once, and Probe tells.
func OnThread(f func()) { onThreadWith(-1, f, func() {}) }

// onThreadWith runs f like OnThread, but with fd unless that is -1. It calls
// finish when the thread does not have fd any more.
func onThreadWith(fd int, f, finish func()) {
	keep := procfs.Root()
	ownThread(func() {
		err := leaveFiles(keep, fd)
		if err != nil {
			warnShared(err)
		}
		f()
		if err == nil && fd >= 0 { // else it is the one of the process
			_ = unix.Close(fd)
		}
		finish()
	})
}

func warnShared(err error) {
	warns.Do(func() {
		slog.Warn("system calls that hang will keep the files of a dead wt-turret open, so that no new one can start", "err", err)
	})
}

const probeTimeout = 5 * time.Second

// Probe reports whether threads can have a descriptor table of their own.
func Probe() error {
	err := make(chan error, 1)
	keep := procfs.Root()
	ownThread(func() { err <- leaveFiles(keep) })
	select {
	case err := <-err:
		return err
	case <-time.After(probeTimeout):
		return ErrNoAnswer
	}
}

// ownThread runs f in the background on a thread that nothing else uses, before
// or after. It is never the first thread of the process, whose descriptors are
// the ones in /proc/<pid>/fd.
func ownThread(f func()) {
	// The runtime makes its descriptors for network and timers when it first needs
	// them, and ends the process if they do not work on any thread. So they must be
	// there before a table is copied; a timer makes them.
	time.Sleep(time.Nanosecond)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if !firstThread() {
			f()
			return
		}
		started := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			close(started)
			f()
		}()
		<-started // on another thread, because this one is locked until now
		runtime.UnlockOSThread()
	}()
}

// openNull opens /dev/null for all threads. It stays open. It happens before a
// thread has copies of the files of the process, because it could not get rid of
// them without it. It also tries what leaveFiles needs.
var openNull = sync.OnceValues(func() (int, error) { // replaced in tests
	fd, err := unix.Open(os.DevNull, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	if _, err := fileType(fd); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("statx: %w", err)
	}
	return fd, nil
})

var firstThread = func() bool { return unix.Gettid() == unix.Getpid() } // replaced in tests

var unshare = unix.Unshare // replaced in tests

// maxFiles is how many files the process may have open, see LimitFiles. A daemon
// with all its connections needs less than a tenth.
const maxFiles = 1024

// LimitFiles makes sure that the descriptors of the files that this process opens
// from now on are below maxFiles, so that a thread finds them all.
func LimitFiles() error {
	var l unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &l); err != nil {
		return fmt.Errorf("read the limit of open files: %w", err)
	}
	if l.Cur <= maxFiles {
		return nil
	}
	l.Cur = maxFiles
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &l); err != nil {
		return fmt.Errorf("limit the open files: %w", err)
	}
	return nil
}

// leaveFiles gives the calling thread, which must be from ownThread, a descriptor
// table of its own, and takes from it what belongs to the process, except for
// keep. If there is no table of its own, nothing changes.
//
// The runtime of Go may use its epoll and event descriptors on any thread, so
// anonymous inodes like these stay open, and so do the standard streams. The
// others lead to /dev/null now. If they were closed, the numbers could be used
// again, and what the process does with one of its files on this thread would go
// to another one.
//
// Nothing here may hang, because the thread still has the files. So it does not
// list them in /proc, which others can keep locked.
func leaveFiles(keep ...int) error {
	null, err := openNull()
	if err != nil {
		return err
	}
	if err := unshare(unix.CLONE_FILES); err != nil {
		return fmt.Errorf("unshare(CLONE_FILES): %w", err)
	}
	for fd := 3; fd < maxFiles; fd++ {
		if fd == null || slices.Contains(keep, fd) {
			continue
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil { //nolint:gosec // not negative
			continue // not open
		}
		mode, err := fileType(fd)
		if err != nil {
			return fmt.Errorf("look at descriptor %d: %w", fd, err)
		}
		if mode == 0 {
			continue
		}
		if err := unix.Dup3(null, fd, unix.O_CLOEXEC); err != nil {
			return fmt.Errorf("replace descriptor %d: %w", fd, err)
		}
	}
	return nil
}

// fileType returns the S_IFMT bits of the mode of fd. Anonymous inodes of the
// kernel, and only these, have none.
func fileType(fd int) (uint16, error) {
	var st unix.Statx_t
	// Not Fstat, which can wait for the server of a remote file system.
	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_TYPE, &st)
	return st.Mode & unix.S_IFMT, err
}
