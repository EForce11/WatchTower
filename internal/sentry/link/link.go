// Package link connects the sensor to Core. It sends the events of the spool,
// reports that the sensor is alive, and carries signed commands to Turret. Core
// can be away, slow or hostile: nothing it does ends the sensor, costs more than
// a fixed amount of memory, or makes an event disappear without being counted.
package link

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	"github.com/EForce11/WatchTower/internal/sentry/enroll"
	"github.com/EForce11/WatchTower/internal/sentry/spool"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	identityPoll   = 5 * time.Second // how often a new identity is looked for
	connectTimeout = 30 * time.Second
	callTimeout    = 30 * time.Second

	// A dead connection is noticed after the sum of these at the latest.
	keepaliveTime    = 30 * time.Second
	keepaliveTimeout = 20 * time.Second

	maxAnswer = 1 << 20   // bytes of one message of Core
	maxHeader = 64 << 10  // bytes of its headers, which hold error messages
	window    = 256 << 10 // bytes that Core may send before they are read

	// settle is how long a part waits before it logs an error: if the whole
	// connection is gone, that is logged once and not by every part.
	settle = 500 * time.Millisecond
)

var errNewIdentity = errors.New("there is a new identity")

// Link is the connection to Core. Set the fields before Run.
type Link struct {
	Address string // host:port
	// ServerName is the name in Core's certificate. Empty: the one from the
	// enrollment.
	ServerName string
	// StateDir holds the identity. A new one is used without a restart.
	StateDir string
	Version  string
	Spool    *spool.Spool
	Turret   string // path of its socket
	// Sources gives the state of each source, and RuleVersion the version of the
	// rules. Both are called often and must not block. They may be nil.
	Sources     func() []*synapsev1.SourceState
	RuleVersion func() uint64
	Log         *slog.Logger

	dial  func(context.Context, string) (net.Conn, error) // test seam
	carry carrier                                         // test seam; defaults to a courier
}

// runner is the state of a Link that outlives a connection.
type runner struct {
	*Link
	notes   *notes
	enabled gate
	sent    atomic.Uint64 // the highest batch_seq given to Core
	lanes   lanes
	results *results
}

// Run keeps the connection until ctx ends, and then returns nil. An error means
// that fields are missing.
func (l *Link) Run(ctx context.Context) error {
	if l.Address == "" || l.StateDir == "" || l.Spool == nil {
		return errors.New("link: address, state folder and spool are needed")
	}
	log := l.Log
	if log == nil {
		log = slog.Default()
	}
	r := &runner{Link: l, lanes: newLanes(), results: newResults(), notes: newNotes(log)}
	r.enabled.set(true)

	var others sync.WaitGroup
	others.Go(func() { r.deliver(ctx, r.lanes.kills) })
	others.Go(func() { r.deliver(ctx, r.lanes.others) })
	others.Go(func() {
		for pause(ctx, noteInterval) {
			r.notes.tell()
		}
	})
	r.connections(ctx)
	others.Wait()
	r.notes.tell()
	if waiting, unreported := len(r.lanes.kills)+len(r.lanes.others), r.results.waiting(); waiting+unreported > 0 {
		log.Warn("link: the end cut off commands: those that wait were not given to Turret, and Core does not get the results of the others",
			"waiting", waiting, "unreported", unreported)
	}
	return nil
}

// connections makes one connection after the other.
func (r *runner) connections(ctx context.Context) {
	var d delay
	for ctx.Err() == nil {
		id, err := enroll.LoadIdentity(r.StateDir)
		if err != nil {
			r.notes.fail("the identity", err)
			pause(ctx, identityPoll)
			continue
		}
		r.notes.ok("the identity")
		// It is tried all the same, because the clock of this host can be wrong.
		end := id.TLS.Certificates[0].Leaf.NotAfter
		if time.Now().After(end) {
			d.last = maxDelay // trying more often does not help
			r.notes.fail("the certificate", fmt.Errorf("it has expired at %s by the clock of this host; enroll it again (wt-sentry enroll --force)",
				end.Format(time.RFC3339)))
		}
		worked, err := r.connection(ctx, &id)
		if ctx.Err() != nil {
			return
		}
		if !errors.Is(err, errNewIdentity) {
			r.notes.fail("the connection to Core", err)
			wait, cancel := context.WithTimeout(ctx, d.next(worked, err))
			err = r.newIdentity(wait, id.Generation)
			cancel()
		}
		if errors.Is(err, errNewIdentity) {
			r.notes.log.Info("link: a new identity is used")
			d = delay{}
		}
	}
}

// newIdentity waits for another identity. It returns errNewIdentity, or the
// error of ctx.
func (r *runner) newIdentity(ctx context.Context, current string) error {
	for pause(ctx, identityPoll) {
		if g, err := enroll.Generation(r.StateDir); err == nil && g != current {
			return errNewIdentity
		}
	}
	return ctx.Err()
}

// session is one connection.
type session struct {
	*runner
	agentID string
	client  synapsev1.AgentServiceClient

	mu   sync.Mutex
	last error // the last one that can be about the whole connection
}

// connection connects, and works until the connection or the identity is gone.
func (r *runner) connection(ctx context.Context, id *enroll.Identity) (worked time.Duration, err error) {
	conn, err := r.open(id)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	s := &session{runner: r, agentID: id.AgentID, client: synapsev1.NewAgentServiceClient(conn)}
	if err := s.connect(ctx, conn); err != nil {
		return 0, err
	}
	start := time.Now()
	r.notes.ok("the connection to Core")
	r.notes.info("connected to Core", "address", r.Address, "agent_id", id.AgentID)

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var parts sync.WaitGroup
	for _, p := range []struct {
		name string
		run  func(context.Context) (time.Duration, error)
	}{
		{"heartbeat", s.heartbeats},
		{"events", s.events},
		{"gaps", s.gaps},
		{"commands", s.commands},
	} {
		parts.Go(func() { s.keep(ctx, p.name, p.run) })
	}
	parts.Go(func() { s.report(ctx) })
	parts.Go(func() {
		if err := s.newIdentity(ctx, id.Generation); errors.Is(err, errNewIdentity) {
			cancel(err)
		}
	})
	conn.WaitForStateChange(ctx, connectivity.Ready)
	worked = time.Since(start)
	pause(ctx, settle/2) // the calls that break now say why
	cancel(nil)
	parts.Wait() // the next connection must not share the spool with them
	if errors.Is(context.Cause(ctx), errNewIdentity) {
		return worked, errNewIdentity
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = errors.New("it was closed")
	}
	return worked, s.last
}

func (r *runner) open(id *enroll.Identity) (*grpc.ClientConn, error) {
	config := id.TLS.Clone()
	if r.ServerName != "" {
		config.ServerName = r.ServerName
	}
	options := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(config)),
		grpc.WithIdleTimeout(0),
		// Core must allow pings this often, see docs/architecture.md §2.2.
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time: keepaliveTime, Timeout: keepaliveTimeout, PermitWithoutStream: true,
		}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxAnswer)),
		grpc.WithMaxHeaderListSize(maxHeader),
		grpc.WithStaticStreamWindowSize(window), grpc.WithStaticConnWindowSize(window),
	}
	dial := r.dial
	if dial == nil {
		dial = func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}
	}
	// gRPC would connect again by itself when a call comes after the connection
	// was lost, without our delay. It waits here until it is closed.
	var used atomic.Bool
	options = append(options, grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
		if used.Swap(true) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return dial(ctx, address)
	}))
	return enroll.NewClient(r.Address, options...)
}

// connect makes one attempt.
func (s *session) connect(ctx context.Context, conn *grpc.ClientConn) error {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	conn.Connect()
	for {
		switch state := conn.GetState(); state {
		case connectivity.Ready:
			return nil
		case connectivity.TransientFailure:
			// Only a call says why. It fails at once.
			if err := s.beat(ctx, s.sources()); err != nil {
				return err
			}
		default:
			if !conn.WaitForStateChange(ctx, state) {
				return fmt.Errorf("no answer within %s", connectTimeout)
			}
		}
	}
}

// keep runs one part of the connection again and again. run returns how long it
// worked.
func (s *session) keep(ctx context.Context, name string, run func(context.Context) (time.Duration, error)) {
	var d delay
	for {
		worked, err := run(ctx)
		if ctx.Err() == nil && status.Code(err) == codes.Unavailable {
			s.mu.Lock()
			s.last = err
			s.mu.Unlock()
		}
		wait := d.next(worked, err)
		if !pause(ctx, settle) {
			return
		}
		s.notes.fail(name, err)
		if !pause(ctx, wait-settle) {
			return
		}
	}
}
