package main

import (
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/procfs"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Any user can hold the lock of the network configuration, for the whole machine.
// So these tests must not: functions that hang stand in for the kernel.

// The daemon starts, refreshes and ends while the kernel tells neither addresses
// nor routes, and saves its state.
func TestServeWhileRtnetlinkHangs(t *testing.T) {
	stubMarker(t)
	stubStart(t, panicflag.Now())
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	fw := nft.NewFake()
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return fw, nil })
	hang := make(chan struct{})
	defer close(hang)
	old := protectedSources
	t.Cleanup(func() { protectedSources = old })
	dir := t.TempDir()
	resolv := filepath.Join(dir, "resolv.conf")
	protectedSources = func() safety.Sources {
		return safety.Sources{
			InterfaceAddrs: func() ([]netip.Prefix, error) { <-hang; return nil, errors.New("too late") },
			Gateways:       func() ([]netip.Addr, error) { <-hang; return nil, errors.New("too late") },
			ResolvConf:     resolv, ResolvedConf: "/nonexistent",
		}
	}
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)

	cfgPath, sock, key := writeServeConfig(t, dir)
	var stderr testenv.LogBuffer
	exited := make(chan int, 1)
	go func() { exited <- run([]string{"serve", "--config", cfgPath}, &stderr, &stderr) }()
	waitFor(t, 15*time.Second, "the start", func() bool { return strings.Contains(stderr.String(), "wt-turret serving") })

	resp := send(t, sock, signedBanWithID(t, key, "during", "203.0.113.9"))
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY || !strings.Contains(resp.GetDetail(), "the routes of the kernel") {
		t.Fatalf("a ban without knowing the gateways: %v\n%s", resp, stderr.String())
	}
	// A changed file still counts, and soon.
	if err := os.WriteFile(resolv, []byte("nameserver 203.0.113.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "the new resolver", func() bool {
		for _, p := range fw.Allow() {
			if p == netip.MustParsePrefix("203.0.113.53/32") {
				return true
			}
		}
		return false
	})
	unban := signed(t, key, &synapsev1.CommandPayload{
		CommandId: "unban", AgentId: "smoke", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 60,
		Action: synapsev1.Action_ACTION_UNBAN, Target: "203.0.113.9",
	})
	if resp := send(t, sock, unban); resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("unban: %v", resp)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exited:
		if code != 0 {
			t.Fatalf("exit code %d\n%s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("no end on SIGTERM\n%s", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "bans.json")); err != nil {
		t.Errorf("the state was not saved: %v", err)
	}
	if n := strings.Count(stderr.String(), "reading protected addresses failed"); n != 2 {
		t.Errorf("logged %d times, want once for each:\n%s", n, stderr.String())
	}
}

// The first look at nf_tables after a boot can load kernel modules, which waits
// for the same lock.
func TestCapabilityChecksHang(t *testing.T) {
	stubTimeout(t, &startTimeout, 200*time.Millisecond)
	stubTimeout(t, &clearTimeout, 200*time.Millisecond)
	hang := make(chan struct{})
	defer close(hang)
	stubProber(t, capability.Prober{NFT: func() error { <-hang; return nil }, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) {
		t.Error("went on without an answer")
		return nft.NewFake(), nil
	})

	t.Run("serve", func(t *testing.T) {
		stubMarker(t)
		stubStart(t, panicflag.Now())
		cfgPath, _, _ := writeServeConfig(t, t.TempDir())
		within(t, 10*time.Second, func() {
			// Not observe-only: nobody knows whether the kernel can do it.
			if code, _, stderr := runCmd(t, "serve", "--config", cfgPath); code != 1 || !strings.Contains(stderr, "no answer from the kernel") {
				t.Errorf("code=%d stderr=%q", code, stderr)
			}
		})
	})
	t.Run("doctor", func(t *testing.T) {
		isolateDoctor(t)
		within(t, 10*time.Second, func() {
			if code, stdout, _ := runCmd(t, "doctor"); code != 2 || !strings.Contains(stdout, "no answer from the kernel") {
				t.Errorf("code=%d stdout=%q", code, stdout)
			}
		})
	})
}

// Looking for a running daemon in doctor must give up after clearTimeout.
func TestDoctorDaemonCheckHangs(t *testing.T) {
	stubTimeout(t, &clearTimeout, 200*time.Millisecond)
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	isolateDoctor(t)
	isolateDoctor(t)
	isolateDoctor(t)
	hang, done := make(chan struct{}), make(chan struct{})
	oldProc := readProc
	t.Cleanup(func() {
		close(hang)
		<-done
		readProc = oldProc
	})
	readProc = func(string) ([]byte, error) {
		defer close(done)
		<-hang
		return nil, errors.New("too late")
	}
	var code int
	var stdout, stderr string
	within(t, 2*time.Second, func() {
		code, stdout, stderr = runCmd(t, "doctor")
	})
	if code != 0 || stderr != "" || !strings.Contains(stdout, "! whether a running wt-turret enforces is unknown:") || !strings.Contains(stdout, "no answer from the kernel") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// The capability checks of runDaemon run after turret.lock is held, so they
// must run in bounded.New (isolated descriptor table), not bounded.NewShared.
func TestServeCapabilitiesHaveNoLock(t *testing.T) {
	if err := bounded.Probe(); err != nil {
		testenv.Skip(t, "no thread isolation: "+err.Error())
	}
	stubMarker(t)
	stubStart(t, panicflag.Now())
	dir := t.TempDir()
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(realDir, "state", "turret.lock")

	var ran, hasLock bool
	var checkErr error
	stubProber(t, capability.Prober{
		NFT: func() error {
			ran = true
			hasLock, checkErr = threadHasFile(lockPath)
			return nil
		},
		Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass,
	})
	cfgPath, _, _ := writeServeConfig(t, dir)
	// Stop serve right after checkCapabilities.
	if err := os.Remove(filepath.Join(dir, "automation.pub")); err != nil {
		t.Fatal(err)
	}
	runCmd(t, "serve", "--config", cfgPath)
	if !ran {
		t.Fatal("capability probe did not run")
	}
	if checkErr != nil {
		t.Fatal(checkErr)
	}
	if hasLock {
		t.Fatalf("capability probe thread still holds %s", lockPath)
	}
}

// threadHasFile reports whether the calling thread has an open descriptor for path.
func threadHasFile(path string) (bool, error) {
	fds, err := procfs.Names("thread-self/fd")
	if err != nil {
		return false, err
	}
	for _, fd := range fds {
		target, err := procfs.Readlink("thread-self/fd/" + fd)
		if err == nil && target == path {
			return true, nil
		}
	}
	return false, nil
}

// Deleting a table does not wait for that lock, but loading nf_tables does. Then
// there is no table, and the administrator must be told something.
func TestPanicFlushHangs(t *testing.T) {
	stubMarker(t)
	stubTimeout(t, &flushTimeout, 200*time.Millisecond)
	hang := make(chan struct{})
	defer close(hang)
	stubFlush(t, func() error { <-hang; return nil })
	within(t, 10*time.Second, func() {
		code, stdout, stderr := runCmd(t, "panic-flush")
		if code != 1 || strings.Contains(stdout, "removed") || !strings.Contains(stderr, "no answer from the kernel") {
			t.Errorf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	if !markerPresent(t) {
		t.Error("no marker: a running daemon would restore the table")
	}
}

func stubTimeout(t *testing.T, v *time.Duration, d time.Duration) {
	t.Helper()
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}

func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("still running after %v", d)
	}
}
