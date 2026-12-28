package server

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/fewlogs"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func echo(req *synapsev1.TurretRequest) *synapsev1.TurretResponse {
	return &synapsev1.TurretResponse{
		Id:     string(req.GetSigned().GetPayload()),
		Result: synapsev1.TurretResult_TURRET_RESULT_APPLIED,
	}
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type srv struct {
	s    *Server
	path string
	stop func()
}

func start(t *testing.T, allowed []int) *srv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "turret.sock")
	s, err := New(path, -1, allowed, echo, quiet)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return")
		}
	}
	t.Cleanup(cancel)
	return &srv{s, path, stop}
}

func dial(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func request(id string) *synapsev1.TurretRequest {
	return &synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{Payload: []byte(id)}}}
}

func roundTrip(t *testing.T, c net.Conn, id string) (*synapsev1.TurretResponse, error) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if err := synapsev1.WriteFrame(c, request(id)); err != nil {
		return nil, err
	}
	var resp synapsev1.TurretResponse
	if err := synapsev1.ReadFrame(c, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// expectClosed asserts the server closes c without sending a response.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(make([]byte, 16))
	if n != 0 || err == nil {
		t.Fatalf("read %d bytes, err %v; want closed connection", n, err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection was not closed")
	}
}

func TestRoundTripMultipleFrames(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	c := dial(t, s.path)
	for _, id := range []string{"a", "b"} {
		r, err := roundTrip(t, c, id)
		if err != nil || r.GetId() != id || r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
			t.Fatalf("resp = %v err = %v", r, err)
		}
	}
}

func TestGarbageClosesConnectionNextClientWorks(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	c := dial(t, s.path)
	if _, err := c.Write([]byte{0, 0, 0, 5, 0xff, 0xff, 0xff, 0xff, 0xff}); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	c2 := dial(t, s.path)
	if r, err := roundTrip(t, c2, "ok"); err != nil || r.GetId() != "ok" {
		t.Fatalf("resp = %v err = %v", r, err)
	}
}

func TestOversizedHeaderClosed(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	c := dial(t, s.path)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 70000)
	if _, err := c.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
}

func TestNinthConnectionClosed(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	held := make([]*net.UnixConn, 0, MaxConns)
	for i := range MaxConns {
		c := dial(t, s.path)
		if r, err := roundTrip(t, c, "x"); err != nil || r.GetId() != "x" { // proves it holds a slot
			t.Fatalf("conn %d: %v %v", i, r, err)
		}
		held = append(held, c)
	}
	expectClosed(t, dial(t, s.path))
	// Freeing a slot lets a new client in.
	_ = held[0].Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c := dial(t, s.path)
		if r, err := roundTrip(t, c, "y"); err == nil && r.GetId() == "y" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot never freed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Clients that send nothing, or not all of a frame, must not keep their places.
func TestIdleConnectionsAreClosed(t *testing.T) {
	t.Parallel() // it takes ReadTimeout
	s := start(t, []int{os.Getuid()})
	begin := time.Now()
	held := make([]*net.UnixConn, 0, MaxConns)
	for i := range MaxConns {
		c := dial(t, s.path)
		if i%2 == 0 { // the others send nothing
			if _, err := c.Write([]byte{0, 0}); err != nil {
				t.Fatal(err)
			}
		}
		held = append(held, c)
	}
	for i, c := range held {
		_ = c.SetReadDeadline(begin.Add(ReadTimeout + 10*time.Second))
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		if err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("connection %d was not closed: %v", i, err)
		}
	}
	if d := time.Since(begin); d < ReadTimeout-time.Second {
		t.Fatalf("closed after %v already", d)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if r, err := roundTrip(t, dial(t, s.path), "y"); err == nil && r.GetId() == "y" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no place was freed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDisallowedUIDClosedWithoutResponse(t *testing.T) {
	s := start(t, []int{os.Getuid() + 1})
	c := dial(t, s.path)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_ = synapsev1.WriteFrame(c, request("nope")) // may fail if already closed
	expectClosed(t, c)
}

func TestSocketMode(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	fi, err := os.Stat(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("mode = %v", fi.Mode())
	}
}

func TestCancelStopsServe(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	c := dial(t, s.path)
	if _, err := roundTrip(t, c, "a"); err != nil {
		t.Fatal(err)
	}
	s.stop() // active connection must not block shutdown
	expectClosed(t, c)
	// The socket stays, because removing it could hang, but nobody is there.
	if _, err := net.Dial("unix", s.path); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("connecting afterwards: %v", err)
	}
}

func TestStaleSocketReplacedButNotRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "turret.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	_ = old.Close() // leaves a stale socket file
	s, err := New(path, -1, []int{os.Getuid()}, echo, quiet)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	_ = s.ln.Close()

	reg := filepath.Join(dir, "regular")
	if err := os.WriteFile(reg, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(reg, -1, nil, echo, quiet); err == nil {
		t.Fatal("regular file accepted")
	}
	if b, _ := os.ReadFile(reg); string(b) != "keep" {
		t.Fatal("regular file was modified")
	}
	if _, err := New(filepath.Join(dir, "missing", "x.sock"), -1, nil, echo, quiet); err == nil {
		t.Fatal("missing parent accepted")
	}
	if _, err := New(filepath.Join(dir, "y.sock"), -1, nil, nil, quiet); err == nil {
		t.Fatal("nil handler accepted")
	}
}

func TestLiveSocketNotReplaced(t *testing.T) {
	s := start(t, []int{os.Getuid()})
	_, err := New(s.path, -1, []int{os.Getuid()}, echo, quiet)
	if err == nil || !strings.Contains(err.Error(), "turret already running") {
		t.Fatalf("err = %v", err)
	}
	// The running server is untouched.
	c := dial(t, s.path)
	if r, err := roundTrip(t, c, "still"); err != nil || r.GetId() != "still" {
		t.Fatalf("resp = %v err = %v", r, err)
	}
}

// A daemon that is busy does not take connections for a while. Its socket is not
// stale for that.
func TestSocketWithFullQueueNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "turret.sock")
	socket := func() int {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	addr := &unix.SockaddrUnix{Name: path}
	live := socket()
	if err := errors.Join(unix.Bind(live, addr), unix.Listen(live, 0)); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		err := unix.Connect(socket(), addr)
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil || i == 10 {
			t.Fatalf("the queue does not get full: %v", err)
		}
	}
	if _, err := New(path, -1, []int{os.Getuid()}, echo, quiet); err == nil || !strings.Contains(err.Error(), "turret already running") {
		t.Fatalf("err = %v", err)
	}
}

func TestAcceptRetriesTransientErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.sock")
	srv, err := New(path, -1, []int{os.Getuid()}, echo, quiet)
	if err != nil {
		t.Fatal(err)
	}
	var fails atomic.Int32
	accept := srv.accept
	srv.accept = func() (*net.UnixConn, error) {
		if fails.Add(1) <= 3 {
			return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
		}
		return accept()
	}
	srv.sleep = func(time.Duration) {}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	c := dial(t, path)
	if r, err := roundTrip(t, c, "after-emfile"); err != nil || r.GetId() != "after-emfile" {
		t.Fatalf("resp = %v err = %v", r, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestAcceptFatalErrorEndsServe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.sock")
	srv, err := New(path, -1, nil, echo, quiet)
	if err != nil {
		t.Fatal(err)
	}
	srv.accept = func() (*net.UnixConn, error) { return nil, errors.New("fatal") }
	if err := srv.Serve(context.Background()); err == nil {
		t.Fatal("expected error")
	}
}

func TestBackoff(t *testing.T) {
	d := time.Duration(0)
	seq := make([]time.Duration, 0, 10)
	for range 10 {
		d = nextBackoff(d)
		seq = append(seq, d)
	}
	if seq[0] != 5*time.Millisecond || seq[1] != 10*time.Millisecond || seq[len(seq)-1] != time.Second {
		t.Fatalf("seq = %v", seq)
	}
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED, syscall.ENOBUFS, syscall.ENOMEM} {
		if !isTransient(&net.OpError{Err: e}) {
			t.Fatalf("%v not transient", e)
		}
	}
	if isTransient(errors.New("x")) || isTransient(net.ErrClosed) {
		t.Fatal("misclassified")
	}
}

// Who may connect can do it as fast as they want.
func TestBadConnectionsDoNotFloodTheLog(t *testing.T) {
	const n = 200
	gone := make(chan struct{}) // the client of a request "wait"
	for _, tt := range []struct {
		name, msg string
		flood     func(t *testing.T, path string)
	}{
		{"bad frames", "turret read frame", func(t *testing.T, path string) {
			for range n {
				c := dial(t, path)
				_, _ = c.Write([]byte{0, 0, 0, 5, 0xff, 0xff, 0xff, 0xff, 0xff})
				expectClosed(t, c)
			}
		}},
		{"too many connections", "turret connection limit reached", func(t *testing.T, path string) {
			for range MaxConns {
				if _, err := roundTrip(t, dial(t, path), "a"); err != nil {
					t.Fatal(err)
				}
			}
			for range n {
				expectClosed(t, dial(t, path))
			}
		}},
		{"answers that nobody takes", "turret write frame", func(t *testing.T, path string) {
			for range n {
				c := dial(t, path)
				if err := synapsev1.WriteFrame(c, request("wait")); err != nil {
					t.Fatal(err)
				}
				_ = c.Close()
				gone <- struct{}{}
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs testenv.LogBuffer
			path := filepath.Join(t.TempDir(), "turret.sock")
			s, err := New(path, -1, []int{os.Getuid()}, func(req *synapsev1.TurretRequest) *synapsev1.TurretResponse {
				resp := echo(req)
				if resp.GetId() == "wait" {
					<-gone
				}
				return resp
			}, slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx) }()
			tt.flood(t, path)
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if !strings.Contains(logs.String(), tt.msg) {
				t.Errorf("no entry %q:\n%s", tt.msg, logs.String())
			}
			if got := strings.Count(logs.String(), "\n"); got > 50 {
				t.Errorf("%d entries about %d connections", got, n)
			}
		})
	}
}

// Who may connect can bring about a panic again and again, and failed accepts
// when file handles or memory are short.
func TestServerFaultsDoNotFloodTheLog(t *testing.T) {
	const n = 200
	var logs testenv.LogBuffer
	path := filepath.Join(t.TempDir(), "turret.sock")
	s, err := New(path, -1, []int{os.Getuid()}, func(*synapsev1.TurretRequest) *synapsev1.TurretResponse {
		panic("boom")
	}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var fails atomic.Int32
	accept := s.accept
	s.accept = func() (*net.UnixConn, error) {
		if fails.Add(1) <= n {
			return nil, &net.OpError{Op: "accept", Err: syscall.ENFILE}
		}
		return accept()
	}
	s.sleep = func(time.Duration) {}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	for range n {
		c := dial(t, path)
		if err := synapsev1.WriteFrame(c, request("a")); err != nil {
			t.Fatal(err)
		}
		expectClosed(t, c)
		_ = c.Close()
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	for _, msg := range []string{"turret accept failed", "turret connection handler panic"} {
		if got := strings.Count(logs.String(), msg); got == 0 || got > fewlogs.Burst {
			t.Errorf("%d entries %q", got, msg)
		}
	}
}
