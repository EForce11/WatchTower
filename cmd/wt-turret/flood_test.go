package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// stop must not return while a job is in the middle of a call: the engine and
// the firewall are closed right after it.
func TestBackgroundStopWaitsForInFlightCall(t *testing.T) {
	inCall, release := make(chan struct{}), make(chan struct{})
	idle := make(chan struct{})
	stop := runInBackground(context.Background(),
		func(context.Context) { close(inCall); <-release },
		func(ctx context.Context) { <-ctx.Done(); close(idle) },
	)
	<-inCall
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	<-idle // stop has canceled the jobs
	select {
	case <-stopped:
		t.Fatal("stop returned during a call")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return after the call finished")
	}
}

func TestBackgroundStopsWithParent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	stop := runInBackground(ctx, func(ctx context.Context) { <-ctx.Done(); close(ended) })
	cancel()
	<-ended
	stop()
}

func floodingFake(t *testing.T) {
	t.Helper()
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	fw := nft.NewFake()
	fw.SetOffenders([]nft.Offender{{Meter: nft.MeterSYN, Addr: netip.MustParseAddr("198.51.100.7"), Expires: time.Now().Add(time.Hour)}})
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return fw, nil })
}

func TestServeReportsOffenders(t *testing.T) {
	floodingFake(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "flood-events.jsonl")
	_, logs := serveUntil(t, dir, func(string) bool {
		b, _ := os.ReadFile(path)
		return strings.Contains(string(b), `"kind":"offender_started","meter":"syn","source":"198.51.100.7","mode":"audit"`)
	})
	if !strings.Contains(logs, "flood_mode=audit") {
		t.Fatalf("the default mode is not logged:\n%s", logs)
	}
	assertWarns(t, logs, "offender_started", "198.51.100.7")
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("event file: %v %v", fi, err)
	}
}

func TestServeWithoutEventFile(t *testing.T) {
	floodingFake(t)
	dir := t.TempDir()
	// A directory in its place makes opening the file fail, even for root.
	if err := os.MkdirAll(filepath.Join(dir, "state", "flood-events.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	resp, logs := serveUntil(t, dir, func(logs string) bool { return strings.Contains(logs, "offender_started") })
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("resp = %v\n%s", resp, logs)
	}
	if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "flood-events.jsonl") {
		t.Fatalf("the failure is not logged:\n%s", logs)
	}
}

// unwatchedFirewall fails the test if anything lists offenders.
type unwatchedFirewall struct {
	*nft.Fake
	t *testing.T
}

func (f unwatchedFirewall) Offenders(context.Context) ([]nft.Offender, error) {
	f.t.Error("offenders listed although the Flood Guard is off")
	return nil, nil
}

func TestServeDoesNotWatchWhenOff(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: func() error { return errors.New("no connlimit") }, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) {
		return unwatchedFirewall{nft.NewFake(), t}, nil
	})
	dir := t.TempDir()
	served := time.Now()
	_, logs := serveUntil(t, dir, func(string) bool { return time.Since(served) > 200*time.Millisecond })
	if !strings.Contains(logs, "flood_mode=off") {
		t.Fatalf("the effective mode is not logged:\n%s", logs)
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "flood-events.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("event file created: %v", err)
	}
}

// slowFirewall keeps its first poll in flight until some time after the
// shutdown signal. Nothing may close or change the firewall until it is over.
type slowFirewall struct {
	*nft.Fake
	t       *testing.T
	polling atomic.Bool
	closed  atomic.Bool
}

func (f *slowFirewall) Offenders(ctx context.Context) ([]nft.Offender, error) {
	f.polling.Store(true)
	<-ctx.Done() // SIGTERM; the only command was answered before it
	before := len(f.Calls())
	time.Sleep(200 * time.Millisecond)
	if calls := f.Calls()[before:]; len(calls) != 0 {
		f.t.Errorf("firewall used during the poll: %v", calls)
	}
	f.polling.Store(false)
	return nil, ctx.Err()
}

func (f *slowFirewall) Close() error {
	if f.polling.Load() {
		f.t.Error("firewall closed during a poll")
	}
	f.closed.Store(true)
	return f.Fake.Close()
}

func TestServeWaitsForPollBeforeClosing(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	fw := &slowFirewall{Fake: nft.NewFake(), t: t}
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return fw, nil })
	serveUntil(t, t.TempDir(), func(string) bool { return fw.polling.Load() })
	if fw.polling.Load() || !fw.closed.Load() {
		t.Fatalf("polling=%v closed=%v after serve returned", fw.polling.Load(), fw.closed.Load())
	}
}

// closeSignal says when the engine has closed the firewall, which is the last
// thing that it does.
type closeSignal struct {
	*nft.Fake
	closed chan struct{}
}

func (f closeSignal) Close() error {
	defer close(f.closed)
	return f.Fake.Close()
}

// A command that hangs in the firewall also holds the lock that saving the state
// needs. The daemon must end nevertheless.
func TestServeEndsWhenFirewallHangs(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	stubMarker(t)
	old := closeTimeout
	closeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { closeTimeout = old })
	fw := nft.NewFake()
	hangs, release := make(chan struct{}), make(chan struct{})
	fw.OnCall(func(c nft.Call) {
		if c.Op == "Add" {
			close(hangs)
			<-release
		}
	})
	closed := make(chan struct{})
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return closeSignal{fw, closed}, nil })
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)
	stubStart(t, panicflag.Now())
	cfgPath, sock, key := writeServeConfig(t, t.TempDir())
	var stderr testenv.LogBuffer
	exited := make(chan int, 1)
	go func() { exited <- run([]string{"serve", "--config", cfgPath}, &stderr, &stderr) }()
	c := dialRetry(t, sock)
	defer c.Close()
	// The handler and the end of the daemon go on after release, and write into the
	// directory of the test.
	defer func() {
		close(release)
		select {
		case <-closed:
		case <-time.After(20 * time.Second):
			t.Error("the engine was not closed")
		}
	}()
	if err := synapsev1.WriteFrame(c, signedBan(t, key, "203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	<-hangs
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exited:
		if code != 1 {
			t.Errorf("exit code %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the daemon does not end")
	}
	for _, want := range []string{"cut off", "smoke-1", errNotClosed.Error()} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("no %q in the log:\n%s", want, stderr.String())
		}
	}
}
