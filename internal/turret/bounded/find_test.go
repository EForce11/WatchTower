package bounded

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// On ext4 and others the cache does not answer before the kernel was asked for the
// permissions of the directory. That could wait for the server of a file system,
// so only Find, which runs on a thread that may hang, does it.
func TestFindLoadsPermissions(t *testing.T) {
	defer func() { Openat2, faccessat = unix.Openat2, unix.Faccessat }()
	loaded := map[uint64]bool{}
	inode := func(dir int) uint64 {
		var st unix.Stat_t
		if err := unix.Fstat(dir, &st); err != nil {
			t.Error(err)
		}
		return st.Ino
	}
	asked := 0
	faccessat = func(dir int, path string, mode uint32, flags int) error {
		asked++
		loaded[inode(dir)] = true
		return unix.Faccessat(dir, path, mode, flags)
	}
	Openat2 = func(dir int, path string, how *unix.OpenHow) (int, error) {
		if !loaded[inode(dir)] {
			return -1, unix.EAGAIN
		}
		h := *how
		h.Resolve &^= resolveCached // the real cache is not the point
		return unix.Openat2(dir, path, &h)
	}
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FindOnTmpfs(path, 0); !errors.Is(err, unix.EAGAIN) || asked != 0 {
		t.Errorf("FindOnTmpfs = %v, and asked %d times for permissions", err, asked)
	}
	fd, err := Find(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
}
