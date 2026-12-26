//go:build netns

package proc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv/heldlock"
)

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

const stuckEnv = "WT_PROC_STUCK_DIR"

// TestKilledWithStuckChmod kills a process like the daemon while a real chmod of
// it hangs. Its lock and its socket must be free for the next start then. Since
// Linux 6.16 SIGKILL ends such a chmod, and with it the process. Before, the
// thread stays there, and only a descriptor table of its own frees them.
// TestKilledWhileCallHangs in package bounded has a call that no kernel ends.
func TestKilledWithStuckChmod(t *testing.T) {
	if dir := os.Getenv(stuckEnv); dir != "" {
		likeDaemon(t, dir)
		return
	}
	dir := t.TempDir()
	daemon := exec.Command(helperPath(t), "-test.run=^"+t.Name()+"$")
	daemon.Env = append(os.Environ(), stuckEnv+"="+dir, "TMPDIR="+dir)
	daemon.Stdout, daemon.Stderr = os.Stdout, os.Stderr
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemon.Process.Kill() }()
	ended := make(chan error, 1)
	go func() { ended <- daemon.Wait(); close(ended) }()

	// The daemon starts the malware, whose file can be written once it is dead.
	evil := filepath.Join(dir, "evil")
	waitUntil(t, "the malware", func() bool { return exists(filepath.Join(dir, "runs")) })
	locked, release := heldlock.File(t, evil)
	defer release()
	waitUntil(t, "the lock of the file", func() bool {
		if !locked() {
			return false
		}
		return os.WriteFile(filepath.Join(dir, "locked"), nil, 0o600) == nil
	})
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
	var survives bool
	select {
	case <-ended:
		t.Log("this kernel ends the hanging chmod at SIGKILL")
	case <-time.After(time.Second):
		survives = true
	}
	if m := modeOf(t, evil); m != 0o755 {
		t.Errorf("mode = %v before the file was released", m)
	}
	release()
	<-ended
	want := os.FileMode(0o755) // the chmod was ended
	if survives {
		want = 0o600
	}
	if m := modeOf(t, evil); m != want {
		t.Errorf("mode = %v, want %v", m, want)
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
	if err := os.WriteFile(filepath.Join(dir, "runs"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	atStep(t, "chmod", func() error {
		assertKilled(t, done)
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
