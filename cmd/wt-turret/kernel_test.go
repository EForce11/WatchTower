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
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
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
