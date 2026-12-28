//go:build netns

package bounded

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// revalidating mounts at mnt a file system with one file, "there", whose name
// the kernel asks about again before each use, as NFS and others do. The file
// system ends with the mount namespace of the test.
func revalidating(t *testing.T, mnt string) {
	t.Helper()
	dev, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		testenv.Skip(t, "no FUSE: "+err.Error())
	}
	if err := errors.Join(os.Mkdir(mnt, 0o700),
		unix.Mount("test", mnt, "fuse", 0, fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0", dev))); err != nil {
		t.Fatal(err)
	}
	go serveFUSE(dev)
}

// fuseAttr is struct fuse_attr.
type fuseAttr struct {
	Ino, Size, Blocks                       uint64
	Times                                   [3]uint64
	Nsecs                                   [3]uint32
	Mode, Nlink, UID, GID, Rdev, Blk, Flags uint32
}

func serveFUSE(dev int) {
	const (
		lookup, forget, getattr, initialize, batchForget = 1, 2, 3, 26, 42
		noSuchCall                                       = 38
	)
	root := fuseAttr{Ino: 1, Mode: unix.S_IFDIR | 0o755, Nlink: 2, Blk: 4096}
	file := fuseAttr{Ino: 2, Mode: unix.S_IFREG | 0o644, Nlink: 1, Blk: 4096}
	buf := make([]byte, 1<<18)
	for {
		n, err := unix.Read(dev, buf)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return // unmounted
		}
		op, unique := binary.NativeEndian.Uint32(buf[4:]), binary.NativeEndian.Uint64(buf[8:])
		var body any
		var code int32
		switch op {
		case forget, batchForget:
			continue
		case initialize:
			// major, minor, max_readahead, flags, max_background, max_write, the rest
			body = [16]uint32{7, 31, 0, 0, 0, 4096}
		case getattr:
			body = struct {
				Valid     uint64
				Nsec, Pad uint32
				Attr      fuseAttr
			}{Attr: root}
			if binary.NativeEndian.Uint64(buf[16:]) != 1 { // the node
				body = struct {
					Valid     uint64
					Nsec, Pad uint32
					Attr      fuseAttr
				}{Attr: file}
			}
		case lookup:
			if string(buf[40:n-1]) != "there" {
				code = -int32(unix.ENOENT)
				break
			}
			body = struct {
				Node, Generation, EntryValid, AttrValid uint64
				Nsecs                                   [2]uint32
				Attr                                    fuseAttr
			}{Node: 2, Attr: file} // valid for no time
		default:
			code = -noSuchCall
		}
		var b []byte
		if code == 0 {
			b, _ = binary.Append(nil, binary.NativeEndian, body)
		}
		head, _ := binary.Append(nil, binary.NativeEndian, struct {
			Len    uint32
			Error  int32
			Unique uint64
		}{uint32(16 + len(b)), code, unique}) //nolint:gosec // short
		_, _ = unix.Write(dev, append(head, b...))
	}
}

// Where the kernel asks the file system about a name before each use, it cannot
// say whether it has the name, so no look into its cache proves anything.
func TestFindOnRevalidatingFileSystem(t *testing.T) {
	dir := onTmpfs(t)
	if dir == "" {
		return
	}
	mnt := filepath.Join(dir, "fuse")
	revalidating(t, mnt)
	if _, err := os.Stat(filepath.Join(mnt, "there")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	for _, name := range []string{"there", "none"} {
		fd, err := Find(filepath.Join(mnt, name), 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		if errors.Is(err, ErrNotCached) || !errors.Is(err, unix.EAGAIN) {
			t.Errorf("%s: err = %v, want one that cannot tell", name, err)
		}
	}
	// The name of the mount point is on the tmpfs.
	if fd, err := Find(mnt, 0); err != nil {
		t.Errorf("mount point: %v", err)
	} else {
		_ = unix.Close(fd)
	}
	if _, err := Find(filepath.Join(dir, "none"), 0); !errors.Is(err, ErrNotCached) && !errors.Is(err, unix.ENOENT) {
		t.Errorf("on the tmpfs: %v", err)
	}
}
