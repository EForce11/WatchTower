package link

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// fakeTurret listens on a real socket and gives every connection to serve.
func fakeTurret(t *testing.T, path string, serve func(net.Conn)) *atomic.Int32 {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	conns := new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				serve(c)
			}()
		}
	}()
	return conns
}

// courierTo has short limits and takes this user for root.
func courierTo(t *testing.T) *courier {
	return &courier{
		path: filepath.Join(t.TempDir(), "t.sock"), uid: os.Getuid(),
		connectWait: 300 * time.Millisecond, answerWait: 300 * time.Millisecond,
	}
}

func readFrame(c net.Conn) []byte {
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil
	}
	body := make([]byte, binary.BigEndian.Uint32(head))
	_, _ = io.ReadFull(c, body)
	return body
}

func wantFailed(t *testing.T, result synapsev1.TurretResult, detail, text string) {
	t.Helper()
	if result != synapsev1.TurretResult_TURRET_RESULT_FAILED || !strings.Contains(detail, text) {
		t.Fatalf("%s %q, want FAILED with %q", result, detail, text)
	}
}

func TestTurretGetsExactBytes(t *testing.T) {
	c := courierTo(t)
	cmd := command("c1")
	cmd.Payload = append(cmd.Payload, 0xa2, 0x06, 1, 'x') // a field that Sentry does not know
	got := make(chan []byte, 1)
	fakeTurret(t, c.path, func(conn net.Conn) {
		got <- readFrame(conn)
		_ = synapsev1.WriteFrame(conn, &synapsev1.TurretResponse{Id: "c1", Result: synapsev1.TurretResult_TURRET_RESULT_REFUSED_REPLAY, Detail: "seen"})
	})
	result, detail := c.carry(t.Context(), cmd)
	if result != synapsev1.TurretResult_TURRET_RESULT_REFUSED_REPLAY || detail != "seen" {
		t.Fatalf("%s %q", result, detail)
	}
	body := <-got
	req := &synapsev1.TurretRequest{}
	if err := proto.Unmarshal(body, req); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req.GetSigned().GetPayload(), cmd.Payload) || !proto.Equal(req.GetSigned(), cmd) {
		t.Fatalf("Turret got %v", req)
	}
}

func TestTurretIsNotRoot(t *testing.T) {
	c := courierTo(t)
	c.uid = os.Getuid() + 1
	got := make(chan []byte, 1)
	fakeTurret(t, c.path, func(conn net.Conn) {
		b, _ := io.ReadAll(conn)
		got <- b
	})
	result, detail := c.carry(t.Context(), command("c1"))
	wantFailed(t, result, detail, "not sent")
	if b := <-got; len(b) != 0 {
		t.Fatalf("it got %d bytes", len(b))
	}
}

func TestTurretIsNotThere(t *testing.T) {
	c := courierTo(t)
	result, detail := c.carry(t.Context(), command("c1"))
	wantFailed(t, result, detail, "nothing was done")
	wantFailed(t, result, detail, "no such file")
	// It starts while Sentry waits for it.
	c.connectWait = 10 * time.Second
	started := make(chan struct{})
	go func() {
		defer close(started)
		time.Sleep(50 * time.Millisecond)
		fakeTurret(t, c.path, func(conn net.Conn) {
			readFrame(conn)
			_ = synapsev1.WriteFrame(conn, &synapsev1.TurretResponse{Result: synapsev1.TurretResult_TURRET_RESULT_APPLIED})
		})
	}()
	if result, detail := c.carry(t.Context(), command("c1")); result != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("%s %q", result, detail)
	}
	<-started
}

// After the command was handed over, every failure is a doubt, and it is not
// sent again.
func TestTurretGivesNoAnswer(t *testing.T) {
	for name, serve := range map[string]func(net.Conn){
		"silent":  func(c net.Conn) { readFrame(c); _, _ = io.Copy(io.Discard, c) },
		"closes":  func(c net.Conn) { readFrame(c) },
		"garbage": func(c net.Conn) { readFrame(c); _, _ = c.Write([]byte{0, 0, 0, 2, 0xff, 0xff}) },
		"huge":    func(c net.Conn) { readFrame(c); _, _ = c.Write([]byte{0xff, 0xff, 0xff, 0xff}) },
		"empty":   func(c net.Conn) { readFrame(c); _, _ = c.Write(make([]byte, 4)) },
	} {
		t.Run(name, func(t *testing.T) {
			c := courierTo(t)
			conns := fakeTurret(t, c.path, serve)
			result, detail := c.carry(t.Context(), command("c1"))
			wantFailed(t, result, detail, "the action may have been taken")
			time.Sleep(50 * time.Millisecond)
			if n := conns.Load(); n != 1 {
				t.Fatalf("%d connections, want one", n)
			}
		})
	}
}

func TestEndDoesNotWaitForTurret(t *testing.T) {
	c := courierTo(t)
	c.answerWait = time.Hour
	ctx, cancel := context.WithCancel(t.Context())
	fakeTurret(t, c.path, func(conn net.Conn) {
		readFrame(conn)
		cancel()
		_, _ = io.Copy(io.Discard, conn)
	})
	result, detail := c.carry(ctx, command("c1"))
	wantFailed(t, result, detail, "may have been taken")
}

func TestLimitsOfCourier(t *testing.T) {
	c := newCourier("/x")
	// §3.4.4: 30 s for a kill, 2 s each for the IOC bundle and the chmod, and 5 s
	// to write the answer.
	if c.uid != 0 || c.connectWait != 5*time.Second || c.answerWait <= 39*time.Second {
		t.Fatalf("courier %+v", c)
	}
}
