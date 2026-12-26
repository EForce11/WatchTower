package bounded

import (
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/procfs"
)

// maxIdle is how many threads wait for the next function. More than that are
// used only while more functions run or hang at the same time.
const maxIdle = 8

var (
	next  = make(chan func()) // to an idle thread
	idle  atomic.Int32
	warns sync.Once
)

// OnThread runs f, which must not panic, in the background on a thread that has a
// descriptor table of its own without the files and sockets of the process.
//
// A thread that hangs in the kernel can stay there when the process is killed,
// and so does its table. With the common one it would keep the lock on the state
// directory and the listening socket, and no new daemon could start.
//
// If the system does not allow such a table, f runs without it: that is logged
// once, and Probe tells.
func OnThread(f func()) {
	select {
	case next <- f:
	default:
		onNewThread(f)
	}
}

func onNewThread(f func()) {
	keep := procfs.Root()
	ownThread(func() {
		if err := leaveFiles(keep); err != nil {
			warnShared(err)
			f()
			return
		}
		for {
			f()
			if idle.Add(1) > maxIdle {
				idle.Add(-1)
				return
			}
			f = <-next
			idle.Add(-1)
		}
	})
}

// onThreadWith runs f like OnThread, but with fd, on a thread that nothing else
// uses. It calls finish when the thread does not have fd any more.
func onThreadWith(fd int, f, finish func()) {
	keep := procfs.Root()
	ownThread(func() {
		err := leaveFiles(keep, fd)
		if err != nil {
			warnShared(err)
		}
		f()
		if err == nil { // else it is the one of the process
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
	case <-time.After(probeTimeout): // it uses /proc if that is not private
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

var firstThread = func() bool { return unix.Gettid() == unix.Getpid() } // replaced in tests

var unshare = unix.Unshare // replaced in tests

// leaveFiles gives the calling thread, which must be from ownThread, a descriptor
// table of its own, and takes from it what belongs to the process, except for
// keep. If there is no table of its own, nothing changes.
//
// The runtime of Go may use its epoll and event descriptors on any thread, so
// anonymous inodes like these stay open, and so do the standard streams. The
// others lead to /dev/null now. If they were closed, the numbers could be used
// again, and what the process does with one of its files on this thread would go
// to another one.
func leaveFiles(keep ...int) error {
	if err := unshare(unix.CLONE_FILES); err != nil {
		return fmt.Errorf("unshare(CLONE_FILES): %w", err)
	}
	null, err := unix.Open(os.DevNull, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer unix.Close(null)
	const dir = "thread-self/fd"
	fds, err := procfs.Names(dir)
	if err != nil {
		return fmt.Errorf("list the descriptors: %w", err)
	}
	for _, name := range fds {
		fd, err := strconv.Atoi(name)
		if err != nil {
			return fmt.Errorf("descriptor %q: %w", name, err)
		}
		if fd <= 2 || fd == null || slices.Contains(keep, fd) {
			continue
		}
		target, err := procfs.Readlink(dir + "/" + name)
		if os.IsNotExist(err) { // the one that listed them
			continue
		}
		if err != nil {
			return fmt.Errorf("look at descriptor %d: %w", fd, err)
		}
		if !strings.HasPrefix(target, "anon_inode:") {
			if err := unix.Dup3(null, fd, unix.O_CLOEXEC); err != nil {
				return fmt.Errorf("replace descriptor %d: %w", fd, err)
			}
		}
	}
	return nil
}
