package link

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/EForce11/WatchTower/internal/sentry/spool"
	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/testenv/fakecore"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// fixture is a Link with a fake Core. It runs in a bubble of synctest: the real
// limits hold, but the clock jumps to the next timer when everything waits.
// Nothing in it may use a socket, because a bubble does not see those wait.
type fixture struct {
	*testing.T
	core *fakecore.Core
	link *Link
	log  *testenv.LogBuffer
	stop func() // ends Run and waits for it

	mu    sync.Mutex
	dials []time.Time
	conns []*conn
	mute  bool // new connections are cut off, see conn
	next  int  // ID of the next event
}

// conn can go silent, like a cable that was pulled.
type conn struct {
	net.Conn
	once  sync.Once
	muted chan struct{}
}

func (c *conn) mute() { c.once.Do(func() { close(c.muted) }) }

func (c *conn) Write(p []byte) (int, error) {
	select {
	case <-c.muted:
		return len(p), nil
	default:
		return c.Conn.Write(p)
	}
}

func bubble(t *testing.T, f func(*fixture)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { f(newFixture(t)) })
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{T: t, log: &testenv.LogBuffer{}, stop: func() {}}
	wire := bufconn.Listen(1 << 20)
	f.core = fakecore.Start(t, fakecore.Options{Listener: wire})
	log := slog.New(slog.NewTextHandler(f.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.link = &Link{
		Address: "core.test:1", StateDir: f.private(), Version: "1.2.3", Log: log,
		dial: func(ctx context.Context, _ string) (net.Conn, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.dials = append(f.dials, time.Now())
			raw, err := wire.DialContext(ctx)
			if err != nil {
				return nil, err
			}
			c := &conn{Conn: raw, muted: make(chan struct{})}
			if f.mute {
				c.mute()
			}
			f.conns = append(f.conns, c)
			return c, nil
		},
		carry: func(context.Context, *synapsev1.SignedCommand) (synapsev1.TurretResult, string) {
			return synapsev1.TurretResult_TURRET_RESULT_APPLIED, "done"
		},
	}
	f.link.Spool = f.openSpool(f.private())
	f.enroll(1, "agent-1")
	t.Cleanup(func() {
		f.stop()
		_ = f.link.Spool.Close()
		if t.Failed() {
			t.Logf("%.6000s", f.log.String())
		}
	})
	return f
}

// private returns a folder that only its owner can use, whatever the umask is.
func (f *fixture) private() string {
	dir := f.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		f.Fatal(err)
	}
	return dir
}

func (f *fixture) openSpool(dir string) *spool.Spool {
	s, err := spool.Open(dir, 64<<20, f.link.Log)
	if err != nil {
		f.Fatal(err)
	}
	return s
}

// enroll puts identity n in place, as enroll.Enroll does.
func (f *fixture) enroll(n int, agentID string) {
	f.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.must(err)
	cert, err := f.core.Issue(&key.PublicKey, agentID, nil)
	f.must(err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	f.must(err)
	name := fmt.Sprintf("identity-%d", n)
	dir := filepath.Join(f.link.StateDir, name)
	f.must(os.Mkdir(dir, 0o700))
	for file, data := range map[string][]byte{
		"agent.key":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"agent.crt":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		"ca.crt":      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.core.CA()}),
		"agent.id":    []byte(agentID + "\n"),
		"server.name": []byte("localhost\n"),
	} {
		f.must(os.WriteFile(filepath.Join(dir, file), data, 0o600))
	}
	link := filepath.Join(f.link.StateDir, "identity")
	f.must(os.Symlink(name, link+".tmp"))
	f.must(os.Rename(link+".tmp", link))
}

func (f *fixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

// run starts the Link.
func (f *fixture) run() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.link.Run(ctx) }()
	f.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			f.Errorf("Run: %v", err)
		}
	})
}

// add stores n events with ascending IDs.
func (f *fixture) add(n int) {
	f.Helper()
	for range n {
		f.next++
		f.must(f.link.Spool.Append(&synapsev1.Event{
			EventId: fmt.Sprint(f.next), Time: timestamppb.Now(),
			Class: synapsev1.EventClass_EVENT_CLASS_AUTHENTICATION, Severity: synapsev1.Severity_SEVERITY_LOW,
		}))
	}
}

// until waits up to an hour of the bubble.
func (f *fixture) until(what string, done func() bool) {
	f.Helper()
	for end := time.Now().Add(time.Hour); !done(); time.Sleep(250 * time.Millisecond) {
		if time.Now().After(end) {
			f.Fatalf("%s: not within an hour", what)
		}
	}
}

// arrived returns the IDs of the events that Core has, without repetitions.
func (f *fixture) arrived() []string {
	seen := map[string]bool{}
	var ids []string
	for _, ev := range f.core.Events() {
		if !seen[ev.GetEventId()] {
			seen[ev.GetEventId()] = true
			ids = append(ids, ev.GetEventId())
		}
	}
	return ids
}

// wantAll waits for all events, and checks their order and that none is left.
func (f *fixture) wantAll() {
	f.Helper()
	f.until("all events", func() bool { return len(f.arrived()) == f.next })
	want := make([]string, f.next)
	for i := range want {
		want[i] = fmt.Sprint(i + 1)
	}
	if got := f.arrived(); !slices.Equal(got, want) {
		f.Fatalf("the events came in another order: %.200v", got)
	}
	f.wantEmpty()
}

func (f *fixture) wantEmpty() {
	f.Helper()
	// Core can have all events while acknowledgements are still missing, because
	// the connection broke. Then the last ones are sent again.
	time.Sleep(20 * time.Minute)
	f.stop()
	f.link.Spool.Rewind()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if b, err := f.link.Spool.Next(ctx, 1, 1); err == nil {
		f.Fatalf("the spool still has event %s", b.GetEvents()[0].GetEventId())
	}
}

func (f *fixture) calls(method string) int {
	n := 0
	for _, c := range f.core.Calls() {
		if c == method {
			n++
		}
	}
	return n
}

func (f *fixture) dialed() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.dials)
}

// unplug makes the open connections silent, and new ones too until plug.
func (f *fixture) unplug() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mute = true
	for _, c := range f.conns {
		c.mute()
	}
}

func (f *fixture) plug() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mute = false
}
