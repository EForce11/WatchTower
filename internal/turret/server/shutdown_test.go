package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/testenv"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// serveStuck returns once a handler hangs for a kill command. serve ends with
// what Serve returns.
func serveStuck(t *testing.T, drain time.Duration, logs *testenv.LogBuffer) (cancel context.CancelFunc, serve chan error, release func(), path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "turret.sock")
	entered, released := make(chan struct{}), make(chan struct{})
	s, err := New(path, -1, []int{os.Getuid()}, func(*synapsev1.TurretRequest) *synapsev1.TurretResponse {
		close(entered)
		<-released
		return &synapsev1.TurretResponse{}
	}, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.drain = drain
	ctx, cancel := context.WithCancel(context.Background())
	serve = make(chan error, 1)
	go func() { serve <- s.Serve(ctx) }()
	payload, err := proto.Marshal(&synapsev1.CommandPayload{CommandId: "k-1", Action: synapsev1.Action_ACTION_KILL_TEMP_MALWARE, Target: "pid:4242"})
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, path)
	if err := synapsev1.WriteFrame(c, request(string(payload))); err != nil {
		t.Fatal(err)
	}
	<-entered
	return cancel, serve, func() { close(released); s.wg.Wait() }, path
}

// What comes after Serve, saving the state, must not depend on a handler.
func TestStuckHandlerDoesNotBlockShutdown(t *testing.T) {
	var logs testenv.LogBuffer
	cancel, serve, release, path := serveStuck(t, 100*time.Millisecond, &logs)
	defer release()
	cancel()
	select {
	case err := <-serve:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	for _, want := range []string{"cut off", "k-1", "ACTION_KILL_TEMP_MALWARE", "pid:4242"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %q in the log:\n%s", want, logs.String())
		}
	}
	if _, err := net.Dial("unix", path); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("connecting afterwards: %v", err)
	}
}

func TestShutdownWaitsForHandler(t *testing.T) {
	var logs testenv.LogBuffer
	cancel, serve, release, _ := serveStuck(t, time.Minute, &logs)
	cancel()
	select {
	case err := <-serve:
		t.Errorf("Serve returned before its handler: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if err := <-serve; err != nil {
		t.Error(err)
	}
	if strings.Contains(logs.String(), "cut off") {
		t.Errorf("log:\n%s", logs.String())
	}
}

// Nobody has checked the fields of a request that is cut off.
func TestLogOfCutOffRequestIsShort(t *testing.T) {
	if got := shorten(strings.Repeat("\u00e9", 100)); len(got) > 80 || !strings.HasPrefix(got, "\u00e9") {
		t.Errorf("%d bytes: %q", len(got), got)
	}
	if got := shorten("pid:4242"); got != "pid:4242" {
		t.Errorf("%q", got)
	}
}

// Requests that were answered are no longer on record.
func TestAnsweredRequestIsForgotten(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	if _, err := roundTrip(t, dial(t, s.path), "a"); err != nil {
		t.Fatal(err)
	}
	s.s.mu.Lock()
	defer s.s.mu.Unlock()
	if len(s.s.busy) != 0 {
		t.Errorf("%d requests on record", len(s.s.busy))
	}
}

// Serve must not return before the socket is closed and nobody can connect.
func TestServeWaitsUntilTheSocketIsClosed(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "turret.sock"), -1, []int{os.Getuid()}, echo, quiet)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serve := make(chan error, 1)
	go func() { serve <- s.Serve(ctx) }()
	s.mu.Lock() // keeps what closes the socket from ending
	cancel()
	select {
	case err := <-serve:
		t.Errorf("Serve returned early: %v", err)
		s.mu.Unlock()
		return
	case <-time.After(200 * time.Millisecond):
	}
	s.mu.Unlock()
	if err := <-serve; err != nil {
		t.Error(err)
	}
}
