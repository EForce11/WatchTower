//go:build netns

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv/heldlock"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const ownProcEnv = "WT_TURRET_OWN_PROC"

// withOwnProc runs the calling test again as PID 1 of a new PID namespace that has
// a /proc of its own. It returns true there; outside it returns false when that
// run has passed.
func withOwnProc(t *testing.T) bool {
	t.Helper()
	if os.Getenv(ownProcEnv) != "" {
		if err := errors.Join(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""), unix.Mount("proc", "/proc", "proc", 0, "")); err != nil {
			t.Fatal(err)
		}
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), ownProcEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS | unix.CLONE_NEWPID}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("in the namespaces: %v\n%s", err, out)
	}
	return false
}

// without returns a program that runs bin without a capability.
func without(t *testing.T, capability, bin string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wt-turret")
	script := "#!/bin/sh\nexec setpriv --bounding-set=-" + capability + " " + bin + " \"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// newAdminKey adds an administrator to the configuration in dir.
func newAdminKey(t *testing.T, dir string) ed25519.PrivateKey {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Mkdir(filepath.Join(dir, "admin"), 0o700), os.WriteFile(filepath.Join(dir, "admin", "a.pub"),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)); err != nil {
		t.Fatal(err)
	}
	return key
}

// killOf starts a program and returns the command that kills it.
func killOf(t *testing.T, key ed25519.PrivateKey) (req *synapsev1.TurretRequest, ended chan error) {
	t.Helper()
	cmd := exec.Command("sleep", "300")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended = make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	exe, err := filepath.EvalSymlinks(cmd.Path)
	if err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	waitFor(t, 10*time.Second, "the program", func() bool { // Start can return before
		now, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		return now == exe
	})
	start, err := proc.StartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	return signed(t, key, &synapsev1.CommandPayload{
		CommandId: fmt.Sprintf("kill-%d", pid), AgentId: "smoke", IssuedAt: now, ExpiresAt: now + 60,
		Action: synapsev1.Action_ACTION_KILL_PROCESS, Target: fmt.Sprintf("pid:%d", pid),
		TargetExec: exe, TargetStartTime: int64(start), //nolint:gosec // ticks since boot
	}), ended
}

// daemonPID returns the process that listens on sock.
func daemonPID(t *testing.T, sock string) (pid int) {
	t.Helper()
	c := dialRetry(t, sock)
	defer c.Close()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		t.Fatalf("%T", c)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cred *unix.Ucred
	var cerr error
	if err := errors.Join(rc.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) //nolint:gosec // fd fits int
	}), cerr); err != nil {
		t.Fatal(err)
	}
	return int(cred.Pid)
}

// Without an instance of procfs of its own, Turret reads /proc, whose directories
// every user can lock. A kill can hang then, but nothing else, and not even that
// after the next start.
func TestDaemonWithoutPrivateProcfs(t *testing.T) {
	if !withOwnProc(t) {
		return
	}
	stubMarker(t)
	removeTableAfter(t)
	// doctor checks the default state directory. In a user namespace the real
	// /var/lib does not seem to belong to root.
	if err := unix.Mount("tmpfs", "/var/lib", "tmpfs", 0, "mode=755,size=1m"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount("/var/lib", unix.MNT_DETACH) })
	full := buildDaemon(t)
	bin := without(t, "sys_admin", full)
	for b, want := range map[string]string{
		full: "✔ private_procfs\n✔ kill_rights\n", bin: "✖ private_procfs: ",
		without(t, "kill", full): "✖ kill_rights: without CAP_KILL",
	} {
		if out, err := exec.Command(b, "doctor").CombinedOutput(); !strings.Contains(string(out), want) || (err == nil) != (b == full) {
			t.Errorf("doctor without %q: %v\n%s", want, err, out)
		}
	}
	dir := t.TempDir()
	cfgPath, sock, key := writeServeConfig(t, dir)
	admin := newAdminKey(t, dir)
	const applied = synapsev1.TurretResult_TURRET_RESULT_APPLIED

	startDaemon(t, bin, cfgPath, sock)
	pid := daemonPID(t, sock)
	kill, ended := killOf(t, admin)
	if r := send(t, sock, kill); r.GetResult() != applied {
		t.Fatalf("a kill: %v", r)
	}
	<-ended

	release := heldlock.Dir(t, fmt.Sprintf("/proc/%d/task", pid))
	defer release()
	hangs := dialRetry(t, sock)
	defer hangs.Close()
	kill, ended = killOf(t, admin)
	if err := synapsev1.WriteFrame(hangs, kill); err != nil {
		t.Fatal(err)
	}
	_ = hangs.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := hangs.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the kill does not hang: %d, %v", n, err)
	}
	if r := send(t, sock, signedBanWithID(t, key, "beside", "203.0.113.9")); r.GetResult() != applied {
		t.Fatalf("a ban beside it: %v", r)
	}

	// The process may stay, but neither its lock nor its socket.
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "the lock of the daemon", func() bool {
		lock, err := acquireLock(filepath.Join(dir, "state"))
		if err == nil {
			_ = lock.Close()
		}
		return err == nil
	})
	select {
	case <-ended:
		t.Fatal("the program was killed")
	default:
	}
	stop := startDaemon(t, bin, cfgPath, sock)
	kill, ended = killOf(t, admin)
	if r := send(t, sock, kill); r.GetResult() != applied {
		t.Fatalf("a kill after the next start: %v", r)
	}
	<-ended
	if r := send(t, sock, signedBanWithID(t, key, "after", "203.0.113.10")); r.GetResult() != applied {
		t.Fatalf("a ban after the next start: %v", r)
	}
	stop()
}
