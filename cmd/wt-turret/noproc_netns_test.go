//go:build netns

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv/heldlock"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// runtimeTmpfs puts a tmpfs of its own on /run, as on a host, with the directory
// of systemd but without systemd-resolved. It returns the path of /run that
// heldlock takes. The caller is in a mount namespace of its own.
func runtimeTmpfs(t *testing.T) (run string) {
	t.Helper()
	run = filepath.Join(t.TempDir(), "run")
	// /etc/resolv.conf can be a link into /run/systemd, which would be another
	// file that does not answer.
	etc := map[string][]byte{"resolv.conf": []byte("nameserver 192.0.2.53\n")}
	for _, name := range []string{"passwd", "group"} {
		b, err := os.ReadFile("/etc/" + name)
		if err != nil {
			t.Fatal(err)
		}
		etc[name] = b
	}
	if err := errors.Join(os.Mkdir(run, 0o755), unix.Mount("tmpfs", run, "tmpfs", 0, "mode=755,size=1m"),
		unix.Mount(run, "/run", "", unix.MS_BIND, ""), os.Mkdir("/run/systemd", 0o755),
		unix.Mount("tmpfs", "/etc", "tmpfs", 0, "mode=755,size=1m")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // before the temporary directory is removed
		_ = unix.Unmount("/run", unix.MNT_DETACH)
		_ = unix.Unmount(run, unix.MNT_DETACH)
		_ = unix.Unmount("/etc", unix.MNT_DETACH)
	})
	for name, b := range etc {
		if err := os.WriteFile("/etc/"+name, b, 0o644); err != nil { //nolint:gosec // as on a host
			t.Fatal(err)
		}
	}
	return run
}

// startStopped is startDaemon for a test that locks directories of the daemon's
// own /proc before it runs: the daemon starts when begin is called.
func startStopped(t *testing.T, bin, cfgPath string) (pid int, begin func(), ended chan error) {
	t.Helper()
	gate := filepath.Join(t.TempDir(), "gate")
	cmd := exec.Command("/bin/sh", "-c", `while [ ! -e "$1" ]; do sleep 0.02; done; exec "$2" serve --config "$3"`,
		"sh", gate, bin, cfgPath)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended = make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd.Process.Pid, func() {
		if err := os.WriteFile(gate, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}, ended
}

// ban sends a ban of target and requires an answer soon.
func ban(t *testing.T, sock string, req *synapsev1.TurretRequest) (r *synapsev1.TurretResponse) {
	t.Helper()
	mustEnd(t, 10*time.Second, "a ban", func() { r = send(t, sock, req) })
	return r
}

// endsAndSaves sends SIGTERM and requires that the daemon gives up its lock soon,
// with the ban saved, and ends without an error. A thread that hangs keeps the
// process in the process table until the directories are released.
func endsAndSaves(t *testing.T, pid int, ended chan error, state, banned string, release ...func()) {
	t.Helper()
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "the lock of the daemon", func() bool {
		lock, err := acquireLock(state)
		if err == nil {
			_ = lock.Close()
		}
		return err == nil
	})
	b, err := os.ReadFile(filepath.Join(state, "bans.json"))
	if err != nil || !strings.Contains(string(b), banned) {
		t.Fatalf("bans.json without %s: %v %s", banned, err, b)
	}
	for _, r := range release {
		r()
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("serve exit: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not end on SIGTERM")
	}
}

// Without an instance of procfs of its own, every user can lock the directories
// of /proc that Turret reads. Without systemd-resolved, one who locks
// /run/systemd as well makes Turret prove that resolv.conf is not there. Neither
// that nor the look for the marker may need /proc.
func TestAbsentFilesWithoutPrivateProcfs(t *testing.T) {
	if !withOwnProc(t) {
		return
	}
	old := panicMarker
	panicMarker = panicflag.DefaultPath
	t.Cleanup(func() { panicMarker = old })
	removeTableAfter(t)
	bin := without(t, "sys_admin", buildDaemon(t))
	const applied = synapsev1.TurretResult_TURRET_RESULT_APPLIED
	// lostMarker renames the marker and deletes the table: the daemon then looks
	// whether the marker is still at its path, with the engine locked.
	lostMarker := func(t *testing.T) {
		t.Helper()
		if err := os.Rename(panicMarker, panicMarker+"-gone"); err != nil {
			t.Fatal(err)
		}
		c, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nft.TableName})
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("locked before the start", func(t *testing.T) {
		run := runtimeTmpfs(t) // heldlock holds only directories of this subtest
		dir := t.TempDir()
		cfgPath, sock, key := writeServeConfig(t, dir)
		// A whitelist that does not answer makes the daemon refresh again soon.
		held := filepath.Join(dir, "held")
		if err := os.Mkdir(held, 0o755); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(string(body), filepath.Join(dir, "none"), filepath.Join(held, "whitelist.txt"), 1)
		if err := os.WriteFile(cfgPath, []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
		whitelist := heldlock.Dir(t, held)
		pid, begin, ended := startStopped(t, bin, cfgPath)
		systemd := heldlock.Dir(t, filepath.Join(run, "systemd"))
		tasks := heldlock.Dir(t, fmt.Sprintf("/proc/%d/task", pid))
		begin()
		waitFor(t, startTimeout+10*time.Second, "the socket", func() bool { _, err := os.Lstat(sock); return err == nil })
		_ = dialRetry(t, sock).Close()
		if !hasTable(t) {
			t.Fatal("table inet watchtower missing while serving")
		}
		req := signedBanWithID(t, key, "refreshed", "203.0.113.9")
		if r := ban(t, sock, req); r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY {
			t.Fatalf("a ban without the whitelist: %v", r)
		}
		whitelist()
		waitFor(t, 30*time.Second, "a refresh", func() bool {
			time.Sleep(200 * time.Millisecond)
			return ban(t, sock, req).GetResult() == applied
		})
		lostMarker(t)
		if r := ban(t, sock, signedBanWithID(t, key, "gone", "203.0.113.10")); r.GetResult() == applied {
			t.Errorf("a ban without the marker and the table: %v", r)
		}
		endsAndSaves(t, pid, ended, filepath.Join(dir, "state"), "203.0.113.9", systemd, tasks)
		if err := os.Remove(panicMarker + "-gone"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("locked while it runs", func(t *testing.T) {
		run := runtimeTmpfs(t)
		dir := t.TempDir()
		cfgPath, sock, key := writeServeConfig(t, dir)
		pid, begin, ended := startStopped(t, bin, cfgPath)
		begin()
		_ = dialRetry(t, sock).Close()
		if r := ban(t, sock, signedBanWithID(t, key, "first", "203.0.113.9")); r.GetResult() != applied {
			t.Fatalf("a ban: %v", r)
		}
		systemd := heldlock.Dir(t, filepath.Join(run, "systemd"))
		tasks := heldlock.Dir(t, fmt.Sprintf("/proc/%d/task", pid))
		lostMarker(t)
		// The table stays away, because nobody knows whether panic-flush was used,
		// so the ban is answered and fails.
		if r := ban(t, sock, signedBanWithID(t, key, "gone", "203.0.113.10")); r.GetResult() == applied {
			t.Errorf("a ban without the marker and the table: %v", r)
		}
		endsAndSaves(t, pid, ended, filepath.Join(dir, "state"), "203.0.113.9", systemd, tasks)
	})
}
