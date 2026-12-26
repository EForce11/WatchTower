//go:build netns

package proc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// roleLocker is locker:<dir>. As an attacker does, it keeps the inode of
// <dir>/evil locked once <dir>/dead exists, by writing to it from memory that is
// a file on a FUSE file system which never answers. Descriptor 3 is /dev/fuse.
const roleLocker = "locker"

func init() {
	helperRoles[roleLocker] = func(dir string) error {
		mnt := filepath.Join(dir, "mnt")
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
		mem, err := unix.Mmap(int(f.Fd()), 0, 4096, unix.PROT_READ, unix.MAP_PRIVATE)
		if err != nil {
			return err
		}
		for !exists(filepath.Join(dir, "dead")) { // until then the file cannot be written
			time.Sleep(time.Millisecond)
		}
		evil, err := unix.Open(filepath.Join(dir, "evil"), unix.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, _ = unix.Write(evil, mem)
		return nil
	}
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

// serveFuse answers what is needed to map the only file of the file system, but
// no read, for which it calls stuck. It closes dev at the end, which ends the
// file system and with it everything that waits for an answer.
func serveFuse(dev int, end <-chan struct{}, stuck func()) {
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
		binary.NativeEndian.PutUint32(head, uint32(16+out.Len()))
		binary.NativeEndian.PutUint32(head[4:], uint32(code))
		binary.NativeEndian.PutUint64(head[8:], unique)
		_, _ = unix.Write(dev, append(head, out.Bytes()...))
	}
}

// startLocker starts the locker for dir. release ends the file system, and with
// it the locker and everything that waits for it.
func startLocker(t *testing.T, dir string) (release func()) {
	t.Helper()
	dev, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		testenv.Skip(t, "no FUSE: "+err.Error())
	}
	end := make(chan struct{})
	if err := os.WriteFile(filepath.Join(dir, "mnt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	go serveFuse(dev, end, func() { _ = os.WriteFile(filepath.Join(dir, "locked"), nil, 0o600) })
	forLocker, err := unix.FcntlInt(uintptr(dev), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		t.Fatal(err)
	}
	shared := os.NewFile(uintptr(forLocker), "fuse")
	locker := exec.Command(helperPath(t))
	locker.Env = append(os.Environ(), helperEnv+"="+roleLocker+":"+dir)
	locker.ExtraFiles = []*os.File{shared}
	locker.Stderr = os.Stderr
	locker.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	if err := errors.Join(locker.Start(), shared.Close()); err != nil {
		t.Fatal(err)
	}
	return sync.OnceFunc(func() {
		close(end)
		_ = locker.Process.Kill() // it may not have got to the lock
		_ = locker.Wait()
	})
}

const stuckEnv = "WT_PROC_STUCK_DIR"

// TestKilledWithStuckChmod kills a process like the daemon while a real chmod of
// it hangs. Its lock and its socket must be free for the next start then, although
// the thread is still there.
func TestKilledWithStuckChmod(t *testing.T) {
	if dir := os.Getenv(stuckEnv); dir != "" {
		likeDaemon(t, dir)
		return
	}
	dir := t.TempDir()
	release := startLocker(t, dir)
	defer release()
	daemon := exec.Command(helperPath(t), "-test.run=^"+t.Name()+"$")
	daemon.Env = append(os.Environ(), stuckEnv+"="+dir)
	daemon.Stdout, daemon.Stderr = os.Stdout, os.Stderr
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemon.Process.Kill() }()
	ended := make(chan error, 1)
	go func() { ended <- daemon.Wait(); close(ended) }()

	waitUntil(t, "the answer to the kill", func() bool { return exists(filepath.Join(dir, "answer")) })
	if b, err := os.ReadFile(filepath.Join(dir, "answer")); err != nil || !strings.Contains(string(b), "may still change") {
		t.Errorf("answer = %q, %v", b, err)
	}
	if err := daemon.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	lock, err := os.Open(filepath.Join(dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	waitUntil(t, "the lock", func() bool { return unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil })
	if _, err := net.Dial("unix", filepath.Join(dir, "sock")); !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("connecting to the socket of the dead process: %v", err)
	}
	select {
	case err := <-ended:
		t.Errorf("the process has ended, so nothing hung: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if m := modeOf(t, filepath.Join(dir, "evil")); m != 0o755 {
		t.Errorf("mode = %v before the file was released", m)
	}
	release()
	<-ended
	if m := modeOf(t, filepath.Join(dir, "evil")); m != 0o600 {
		t.Errorf("mode = %v", m)
	}
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// likeDaemon holds a lock and a socket like wt-turret and kills malware. Then it
// waits for its end.
func likeDaemon(t *testing.T, dir string) {
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	bin := copyBin(t, dir)
	cmd, done := start(t, bin)
	atStep(t, "chmod", func() error {
		assertKilled(t, done)
		if err := os.WriteFile(filepath.Join(dir, "dead"), nil, 0o600); err != nil {
			return err
		}
		waitUntil(t, "the lock of the file", func() bool { return exists(filepath.Join(dir, "locked")) })
		return nil
	})
	LimitChmodTime(t, 5*time.Second)
	_, note, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir})
	tmp := filepath.Join(dir, "answer.tmp")
	if err := errors.Join(os.WriteFile(tmp, fmt.Append(nil, note, err), 0o600), os.Rename(tmp, filepath.Join(dir, "answer"))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute)
	t.Error("not killed", lock.Close(), ln.Close())
}
