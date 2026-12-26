//go:build netns

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/testenv/heldlock"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// These tests keep real directories locked, as every user can who may read them.

// mustEnd fails the test if f takes longer than d.
func mustEnd(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not end within %v", what, d)
	}
}

// mustGiveUp runs a start of the daemon that cannot work and returns its log. The
// process can stay in the process table until the lock is released.
func mustGiveUp(t *testing.T, bin, cfgPath, why string) {
	t.Helper()
	cmd := exec.Command(bin, "serve", "--config", cfgPath)
	var logs testenv.LogBuffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		if err := <-ended; err == nil || err.Error() == "signal: killed" {
			t.Errorf("the start ended with %v", err)
		}
	})
	waitFor(t, startTimeout+10*time.Second, "the start to give up", func() bool { return strings.Contains(logs.String(), "no answer") })
	if !strings.Contains(logs.String(), why) {
		t.Errorf("log without %q:\n%s", why, logs.String())
	}
}

// panic-flush is the way back in for an administrator who is locked out.
func TestPanicFlushWithHeldDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		run, file bool // these exist
		hold      func(run string) string
		marked    bool
	}{
		"no runtime directory":   {hold: filepath.Dir},
		"no file for the marker": {run: true, hold: func(run string) string { return run }},
		"beside a daemon":        {run: true, file: true, hold: func(run string) string { return run }, marked: true},
	} {
		t.Run(name, func(t *testing.T) {
			flushed := false
			stubFlush(t, func() error { flushed = true; return nil })
			panicMarker = filepath.Join(t.TempDir(), "run", "panic-flush")
			run := filepath.Dir(panicMarker)
			if tc.run {
				if err := os.Mkdir(run, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.file {
				f, err := panicflag.Open(panicMarker)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
			}
			heldlock.Dir(t, tc.hold(run))
			mustEnd(t, 10*time.Second, "panic-flush", func() {
				code, _, stderr := runCmd(t, "panic-flush")
				if code != 0 || !flushed || (stderr == "") != tc.marked {
					t.Errorf("code=%d flushed=%v stderr=%q", code, flushed, stderr)
				}
				if !tc.marked && (!strings.Contains(stderr, "no answer") || !strings.Contains(stderr, "stop it")) {
					t.Errorf("stderr=%q", stderr)
				}
			})
		})
	}
}

// The runtime directory can be held by a process that opened it before Turret
// closed it for others. Nothing that a running daemon does needs it.
func TestDaemonWithHeldRuntimeDirectory(t *testing.T) {
	stubMarker(t)
	removeTableAfter(t)
	dir := t.TempDir()
	panicMarker = filepath.Join(dir, "run", "panic-flush") // beside the socket, like the real one
	bin := buildDaemon(t)
	cfgPath, sock, key := writeServeConfig(t, dir)
	ban := func(target string) (r *synapsev1.TurretResponse) {
		mustEnd(t, 5*time.Second, "a ban", func() { r = send(t, sock, signedBanWithID(t, key, "id-"+target, target)) })
		return r
	}
	const applied = synapsev1.TurretResult_TURRET_RESULT_APPLIED

	stop := startDaemon(t, bin, cfgPath, sock)
	release := heldlock.Dir(t, filepath.Dir(sock))
	if r := ban("203.0.113.9"); r.GetResult() != applied {
		t.Fatalf("a ban: %v", r)
	}
	deleteTableAndWait(t)
	if r := ban("203.0.113.10"); r.GetResult() != applied {
		t.Fatalf("a ban after the table was restored: %v", r)
	}
	mustEnd(t, 5*time.Second, "the daemon", stop)

	// A start cannot replace the socket. It must say so, and leave the firewall and
	// nothing else behind.
	mustGiveUp(t, bin, cfgPath, "create the socket")
	if !hasTable(t) {
		t.Fatal("the failed start removed the table")
	}
	lock, err := acquireLock(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatalf("what is left of the failed start keeps the lock: %v", err)
	}
	_ = lock.Close()
	release()
	stop = startDaemon(t, bin, cfgPath, sock)
	if r := ban("203.0.113.11"); r.GetResult() != applied {
		t.Fatalf("a ban after the next start: %v", r)
	}

	// panic-flush beside the daemon stays effective.
	heldlock.Dir(t, filepath.Dir(sock))
	mustEnd(t, 5*time.Second, "panic-flush", func() {
		if out, err := exec.Command(bin, "panic-flush").CombinedOutput(); err != nil || !strings.Contains(string(out), "enforces nothing until") {
			t.Errorf("%v\n%s", err, out)
		}
	})
	time.Sleep(3 * time.Second) // the poll of the Flood Guard would restore it
	if hasTable(t) {
		t.Error("the daemon restored the table")
	}
	mustEnd(t, 5*time.Second, "the daemon", stop)
}

// A held directory with the configuration ends the start, and one with a file of
// protected addresses does not.
func TestStartWithHeldDirectories(t *testing.T) {
	stubMarker(t)
	removeTableAfter(t)
	bin := buildDaemon(t)
	dir := t.TempDir()
	cfgPath, sock, key := writeServeConfig(t, dir)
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
	release := heldlock.Dir(t, held)
	mustGiveUp(t, bin, filepath.Join(held, "turret.yaml"), "config")

	stop := startDaemon(t, bin, cfgPath, sock)
	r := send(t, sock, signedBanWithID(t, key, "early", "203.0.113.9"))
	if r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY || !strings.Contains(r.GetDetail(), "whitelist.txt") {
		t.Fatalf("a ban without the whitelist: %v", r)
	}
	deleteTableAndWait(t)
	release()
	waitFor(t, 20*time.Second, "the whitelist", func() bool { // the same command: it was not used up
		time.Sleep(200 * time.Millisecond)
		return send(t, sock, signedBanWithID(t, key, "early", "203.0.113.9")).GetResult() == synapsev1.TurretResult_TURRET_RESULT_APPLIED
	})
	stop()
}
