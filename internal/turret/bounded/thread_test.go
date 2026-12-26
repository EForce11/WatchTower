package bounded

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/procfs"
)

func link(f *os.File) string {
	name, err := procfs.Readlink(fmt.Sprintf("thread-self/fd/%d", f.Fd()))
	if err != nil {
		return err.Error()
	}
	return name
}

type files struct {
	kept, file, pipe *os.File
	end              *os.File // the other one of pipe
}

func openFiles(t *testing.T) files {
	t.Helper()
	var f files
	var err [3]error
	f.kept, err[0] = os.Create(filepath.Join(t.TempDir(), "kept"))
	f.file, err[1] = os.Create(filepath.Join(t.TempDir(), "file"))
	f.end, f.pipe, err[2] = os.Pipe()
	if err := errors.Join(err[:]...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.kept.Close(); _ = f.file.Close(); _ = f.end.Close(); _ = f.pipe.Close() })
	return f
}

type seen struct {
	first, reused    bool
	kept, file, pipe string
}

func (f files) look() seen {
	s := seen{first: unix.Gettid() == unix.Getpid(), kept: link(f.kept), file: link(f.file), pipe: link(f.pipe)}
	if null, err := os.Open(os.DevNull); err == nil {
		// Not a number that means a file of the process elsewhere.
		s.reused = null.Fd() == f.kept.Fd() || null.Fd() == f.file.Fd() || null.Fd() == f.pipe.Fd()
		_ = null.Close()
	}
	return s
}

// A call that hangs must not keep anything of the process, but nothing of the
// process may change either.
func TestThreadHasNoFiles(t *testing.T) {
	f := openFiles(t)
	got, end := make(chan seen), make(chan struct{})
	defer close(end)
	onThreadWith(int(f.kept.Fd()), func() {
		got <- f.look()
		<-end // as a call that hangs
	}, func() {})
	if s := <-got; s != (seen{kept: f.kept.Name(), file: os.DevNull, pipe: os.DevNull}) {
		t.Errorf("on the thread: %+v", s)
	}
	if name := link(f.file); name != f.file.Name() {
		t.Errorf("the file of the process is %q", name)
	}
	if err := f.pipe.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(f.end); err != nil || len(b) != 0 { // hangs if a copy is open
		t.Errorf("read %q, %v", b, err)
	}
}

// A copy that lives on would keep a socket listening after it was closed. If the
// thread has no table of its own, its descriptor is the one of the process.
func TestDoWithKeepsNoCopy(t *testing.T) {
	defer func() { unshare = unix.Unshare }()
	for _, own := range []bool{true, false} {
		if !own {
			unshare = func(int) error { return unix.EPERM }
		}
		f := openFiles(t)
		during, after := make(chan string, 1), make(chan string, 1)
		onThreadWith(int(f.kept.Fd()), func() { during <- link(f.kept) }, func() { after <- link(f.kept) })
		if name := <-during; name != f.kept.Name() {
			t.Errorf("own = %v: the function saw %q", own, name)
		}
		if name := <-after; (name == f.kept.Name()) == own {
			t.Errorf("own = %v: the thread has %q at the end", own, name)
		}
		if name := link(f.kept); name != f.kept.Name() {
			t.Errorf("own = %v: the process has %q", own, name)
		}
	}
}

// Every function that needs a thread would use one up otherwise, and the runtime
// ends the process when it gets no more.
func TestThreadsAreReused(t *testing.T) {
	tids := map[int]bool{}
	for range 200 {
		tid := make(chan int)
		OnThread(func() { tid <- unix.Gettid() })
		tids[<-tid] = true
	}
	// A new one starts if the last one is not back yet.
	if len(tids) > 2*maxIdle {
		t.Errorf("200 functions used %d threads", len(tids))
	}
}

// The descriptors of the first thread are the ones that /proc/<pid>/fd shows.
func TestFirstThreadIsNotUsed(t *testing.T) {
	old := firstThread
	defer func() { firstThread = old }()
	refused, got := make(chan int, 1), make(chan int)
	firstThread = func() bool { // the thread that asks first is the one
		select {
		case refused <- unix.Gettid():
			return true
		default:
			return false
		}
	}
	ownThread(func() { got <- unix.Gettid() })
	if tid := <-got; tid == <-refused {
		t.Error("the function ran on the first thread")
	}
}

// Without a table of its own the function still runs, and with all files of the
// process: replacing one would replace it for everybody.
func TestUnshareNotPermitted(t *testing.T) {
	unshare = func(int) error { return unix.EPERM }
	defer func() { unshare = unix.Unshare }()
	f := openFiles(t)
	got := make(chan seen)
	onNewThread(func() { got <- f.look() })
	s := <-got
	if s.file != f.file.Name() || s.kept != f.kept.Name() || s.pipe == os.DevNull {
		t.Errorf("on the thread: %+v", s)
	}
	if err := Probe(); !errors.Is(err, unix.EPERM) {
		t.Errorf("Probe = %v", err)
	}
	if name := link(f.file); name != f.file.Name() {
		t.Errorf("the file of the process is %q", name)
	}
}

func TestProbe(t *testing.T) {
	f := openFiles(t)
	if err := Probe(); err != nil {
		t.Fatal(err)
	}
	if name := link(f.file); name != f.file.Name() {
		t.Errorf("the file of the process is %q", name)
	}
}
