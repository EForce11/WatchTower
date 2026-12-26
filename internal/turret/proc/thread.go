package proc

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// onOwnThread runs f in a goroutine whose thread nothing else uses, before or
// after. It is never the first thread of the process, whose descriptors are the
// ones in /proc/<pid>/fd.
func onOwnThread(f func()) {
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if unix.Gettid() != unix.Getpid() {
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

// leaveFiles gives the calling thread, which must be from onOwnThread, a
// descriptor table of its own without the files and sockets of the process.
//
// A thread that hangs in the kernel stays there when the process is killed, and
// so does its table. With the common one it would keep the lock on the state
// directory and the listening socket, and no new daemon could start.
//
// The runtime of Go may use its epoll and event descriptors on any thread, so
// anonymous inodes like these stay open, and so do the standard streams. The
// others lead to /dev/null now. If they were closed, the numbers could be used
// again, and what the process does with one of its files on this thread would go
// to another one.
func leaveFiles() error {
	if err := unix.Unshare(unix.CLONE_FILES); err != nil {
		return fmt.Errorf("proc: unshare the descriptors: %w", err)
	}
	null, err := unix.Open(os.DevNull, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("proc: open %s: %w", os.DevNull, err)
	}
	defer unix.Close(null)
	const dir = "/proc/thread-self/fd"
	fds, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("proc: list the descriptors: %w", err)
	}
	for _, e := range fds {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			return fmt.Errorf("proc: descriptor %q: %w", e.Name(), err)
		}
		if fd <= 2 || fd == null {
			continue
		}
		target, err := os.Readlink(dir + "/" + e.Name())
		if os.IsNotExist(err) { // the one that listed them
			continue
		}
		if err != nil {
			return fmt.Errorf("proc: look at descriptor %d: %w", fd, err)
		}
		if !strings.HasPrefix(target, "anon_inode:") {
			if err := unix.Dup3(null, fd, unix.O_CLOEXEC); err != nil {
				return fmt.Errorf("proc: replace descriptor %d: %w", fd, err)
			}
		}
	}
	return nil
}
