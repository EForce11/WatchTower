package proc

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/capability"
)

const filteredEnv = "WT_PROC_FILTERED"

// noUnshare lets unshare fail for the whole process, as the default seccomp
// profile of Docker does for a container without CAP_SYS_ADMIN.
func noUnshare() error {
	const ret, equal, load = unix.BPF_RET | unix.BPF_K, unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	filter := []unix.SockFilter{
		{Code: load, K: 0}, // the number of the system call
		{Code: equal, K: unix.SYS_UNSHARE, Jf: 1},
		{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		{Code: ret, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// Without these privileges a filter may only be set by who cannot get more. The
	// flag of one thread goes to the others with the filter.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog))) //nolint:gosec // the call needs the address
	if errno != 0 {
		return errno
	}
	return nil
}

// In a container kills must work, although a hanging one cannot be kept apart
// from the files of the process there. These files must stay what they are.
func TestKillWithoutUnshare(t *testing.T) {
	if os.Getenv(filteredEnv) == "" {
		cmd := exec.Command(helperPath(t), "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), filteredEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("with the filter: %v\n%s", err, out)
		}
		if n := strings.Count(string(out), "no new one can start"); n != 1 {
			t.Errorf("%d warnings, want 1:\n%s", n, out)
		}
		return
	}
	if err := noUnshare(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Unshare(unix.CLONE_FILES); err != unix.EPERM { //nolint:errorlint // straight from the system call
		t.Fatalf("the filter does not work: %v", err)
	}
	r := capability.Prober{NFT: func() error { return nil }, Flood: func() error { return nil }, Pidfd: capability.DefaultProber().Pidfd, Isolation: capability.DefaultProber().Isolation, Procfs: func() error { return nil }, KillRights: func() error { return nil }}.Run()
	if r.Level() != capability.StatusDegraded || !strings.Contains(r.Isolation.Reason, "no new Turret can start") {
		t.Errorf("capabilities = %+v", r)
	}
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for range 2 {
		dir := t.TempDir()
		bin := copyBin(t, dir)
		cmd, done := start(t, bin)
		if _, note, err := killTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir}); err != nil || note != "" {
			t.Fatalf("note = %q, err = %v", note, err)
		}
		assertKilled(t, done)
	}
	if name, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd())); err != nil || name != f.Name() {
		t.Errorf("a file of the process is %q now, %v", name, err)
	}
}
