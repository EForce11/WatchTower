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
