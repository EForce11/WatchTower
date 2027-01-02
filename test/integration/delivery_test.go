// Package integration tests the parts of Sentry together, over real sockets.
package integration

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/EForce11/WatchTower/internal/sentry/enroll"
	"github.com/EForce11/WatchTower/internal/sentry/link"
	"github.com/EForce11/WatchTower/internal/sentry/spool"
	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/testenv/fakecore"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func private(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // whatever the umask is
		t.Fatal(err)
	}
	return dir
}

func until(t *testing.T, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not within 30 s", what)
		}
	}
}

// turret answers every command with APPLIED, like the real one on its socket.
func turret(t *testing.T, path string) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req synapsev1.TurretRequest
			if synapsev1.ReadFrame(c, &req) == nil {
				_ = synapsev1.WriteFrame(c, &synapsev1.TurretResponse{Result: synapsev1.TurretResult_TURRET_RESULT_APPLIED})
			}
			_ = c.Close()
		}
	}()
}

// TestDelivery enrolls a sensor at a fake Core and delivers events, heartbeats
// and a command while the connection breaks and the sensor restarts. wt-core
// takes the place of the fake one in v0.7, when it learns mTLS.
func TestDelivery(t *testing.T) {
	log := &testenv.LogBuffer{}
	logger := slog.New(slog.NewTextHandler(log, nil))
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(log.String())
		}
	})
	core := fakecore.Start(t, fakecore.Options{})
	stateDir, spoolDir := private(t), private(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	id, err := enroll.Enroll(ctx, enroll.Options{
		Address: core.Address(), Token: core.Token(), CAFingerprint: core.Fingerprint(), StateDir: stateDir, Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(private(t), "turret.sock")
	turret(t, socket)

	// start runs a sensor and returns what ends it.
	start := func() (*spool.Spool, func()) {
		s, err := spool.Open(spoolDir, 16<<20, logger)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		l := &link.Link{Address: core.Address(), StateDir: stateDir, Version: "test", Spool: s, Turret: socket, Log: logger}
		go func() { done <- l.Run(ctx) }()
		return s, func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if err := s.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	total := 0
	add := func(s *spool.Spool, n int) {
		t.Helper()
		for range n {
			total++
			if err := s.Append(&synapsev1.Event{EventId: fmt.Sprint(total), Time: timestamppb.Now(), Severity: synapsev1.Severity_SEVERITY_LOW}); err != nil {
				t.Fatal(err)
			}
		}
	}
	all := func() bool {
		seen := map[string]bool{}
		for _, ev := range core.Events() {
			seen[ev.GetEventId()] = true
		}
		return len(seen) == total
	}

	s, stop := start()
	until(t, "a heartbeat", func() bool { return len(core.Heartbeats()) > 0 })
	if h := core.Heartbeats()[0]; h.GetAgentId() != id.AgentID || h.GetAgentVersion() != "test" {
		t.Fatalf("heartbeat %v", h)
	}
	add(s, 3000)
	until(t, "the first events", all)
	core.CloseConnections()
	add(s, 3000)
	until(t, "the events after a break", all)
	core.Acknowledge(false)
	n := len(core.Batches())
	add(s, 100)
	until(t, "batches without an acknowledgement", func() bool { return len(core.Batches()) > n })
	stop()
	core.Acknowledge(true)
	s, stop = start()
	defer stop()
	add(s, 3000)
	until(t, "the events after a restart", all)

	deliverCommand(t, core)
}

func deliverCommand(t *testing.T, core *fakecore.Core) {
	t.Helper()
	payload, err := proto.Marshal(&synapsev1.CommandPayload{CommandId: "command-1"})
	if err != nil {
		t.Fatal(err)
	}
	core.SendCommand(&synapsev1.SignedCommand{Payload: payload})
	until(t, "the result", func() bool { return len(core.Results()) > 0 })
	r := core.Results()[0]
	if r.GetCommandId() != "command-1" {
		t.Fatalf("result %v", r)
	}
	// Only root may be Turret, and a test normally is not root.
	if os.Geteuid() == 0 {
		if r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
			t.Fatalf("result %v", r)
		}
	} else if r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_FAILED || !strings.Contains(r.GetDetail(), "was not sent") {
		t.Fatalf("result %v", r)
	}
}
