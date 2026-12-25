package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/nft"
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
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass})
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

func (f unwatchedFirewall) Offenders() ([]nft.Offender, error) {
	f.t.Error("offenders listed although the Flood Guard is off")
	return nil, nil
}

func TestServeDoesNotWatchWhenOff(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: func() error { return errors.New("no connlimit") }, Pidfd: pass})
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
