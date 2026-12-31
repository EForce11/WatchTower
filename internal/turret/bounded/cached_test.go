package bounded

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// Without the list of mounts nobody knows what file system a directory is on.
func TestKeepsNamesWithoutTheMounts(t *testing.T) {
	dir, err := unix.Open(t.TempDir(), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dir)
	if !keepsNames(dir) {
		testenv.Skip(t, "the temporary directory is on a file system that does not keep names")
	}
	read := readProc
	t.Cleanup(func() { readProc = read })
	readProc = func(string) ([]byte, error) { return nil, errors.New("unreadable") }
	if keepsNames(dir) {
		t.Error("a directory keeps names although the mounts cannot be read")
	}
}

// If the kernel says that there is no such file, that is certain.
func TestMissingFileIsAbsent(t *testing.T) {
	defer func() { Openat2 = unix.Openat2 }()
	for answer, want := range map[error]bool{unix.ENOENT: true, unix.ENOTDIR: false, unix.EACCES: false, unix.EINVAL: false, unix.EAGAIN: false, unix.EMFILE: false} {
		Openat2 = func(int, string, *unix.OpenHow) (int, error) { return -1, answer }
		if got := AbsentFromTmpfs("/run/none"); got != want {
			t.Errorf("%v: absent = %v, want %v", answer, got, want)
		}
	}
}
