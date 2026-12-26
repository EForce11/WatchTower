package proc

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A kill that hangs must not keep anything of the process, but nothing of the
// process may change either.
func TestLeaveFiles(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	type seen struct {
		first             bool
		file, pipe, other string
		err               error
	}
	got, end := make(chan seen), make(chan struct{})
	defer close(end)
	onOwnThread(func() {
		s := seen{first: unix.Gettid() == unix.Getpid(), err: leaveFiles()}
		s.file, _ = os.Readlink(fdPath(f))
		s.pipe, _ = os.Readlink(fdPath(w))
		if null, err := os.Open(os.DevNull); err == nil {
			// Not a number that means a file of the process elsewhere.
			if null.Fd() == f.Fd() || null.Fd() == r.Fd() || null.Fd() == w.Fd() {
				s.other = null.Name()
			}
			_ = null.Close()
		}
		got <- s
		<-end // as a kill that hangs
	})
	if s := <-got; s != (seen{file: os.DevNull, pipe: os.DevNull}) {
		t.Errorf("on the thread of the kill: %+v", s)
	}
	if name, err := os.Readlink(fdPath(f)); err != nil || name != f.Name() {
		t.Errorf("the file of the process is %q, %v", name, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(r); err != nil || len(b) != 0 { // hangs if a copy is open
		t.Errorf("read %q, %v", b, err)
	}
}
