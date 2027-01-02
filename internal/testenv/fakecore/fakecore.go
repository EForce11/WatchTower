// Package fakecore is a stand-in for wt-core in tests. It speaks the contract of
// proto/watchtower/synapse/v1/agent.proto over mTLS on 127.0.0.1, records what
// arrives and can misbehave on request. Only tests may import it.
package fakecore

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Options make the fake Core misbehave. The zero value is a correct one.
type Options struct {
	// ServerCert changes the server certificate before it is signed.
	ServerCert func(*x509.Certificate)
	// Chain changes the certificates sent in the handshake: leaf, then CA.
	Chain func([][]byte) [][]byte
	// MaxTLSVersion limits the TLS version; 0 means no limit.
	MaxTLSVersion uint16
	// Answer changes the answer to an enrollment. An error is sent instead of it.
	Answer func(*synapsev1.EnrollAgentRequest, *synapsev1.EnrollAgentResponse) error
	// Listener replaces the one on 127.0.0.1, for tests without a network.
	Listener net.Listener
	// MaxStreams limits the streams of one connection; 0 means no limit.
	MaxStreams uint32
}

// Core is a running fake Core. Its methods may be called from any goroutine.
type Core struct {
	o        Options
	ca       authority
	listener *listener
	commands chan *synapsev1.SignedCommand

	mu          sync.Mutex // protects the fields below
	changed     chan struct{}
	noAck       bool
	acks        func(uint64) []uint64
	hooks       map[string]func(context.Context) error // by method
	refuse      func(any) error
	clock       func() time.Time
	status      synapsev1.AgentStatus
	tokens      map[string]bool // not used yet
	agents      int
	calls       []string
	enrollments []*synapsev1.EnrollAgentRequest
	batches     []*synapsev1.EventBatch
	gaps        []*synapsev1.ReportGapsRequest
	heartbeats  []*synapsev1.HeartbeatRequest
	results     []*synapsev1.ReportCommandResultRequest
}

// Start runs a fake Core until the test ends.
func Start(t testing.TB, o Options) *Core {
	t.Helper()
	c := &Core{
		o:        o,
		ca:       newAuthority(t),
		commands: make(chan *synapsev1.SignedCommand, 64),
		changed:  make(chan struct{}),
		status:   synapsev1.AgentStatus_AGENT_STATUS_OK,
		tokens:   map[string]bool{},
		hooks:    map[string]func(context.Context) error{},
	}
	l := o.Listener
	if l == nil {
		var err error
		if l, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	c.listener = &listener{Listener: l, conns: map[net.Conn]bool{}}
	streams := o.MaxStreams
	if streams == 0 {
		streams = math.MaxUint32
	}
	s := grpc.NewServer(
		grpc.MaxConcurrentStreams(streams),
		grpc.WaitForHandlers(true), // nothing of it runs after the test
		grpc.Creds(credentials.NewTLS(c.tlsConfig(t))),
		// Without this, gRPC cuts a client whose keepalive pings come more often
		// than every 5 minutes. The real Core needs it too.
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, i *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			if err := c.admit(ctx, i.FullMethod); err != nil {
				return nil, err
			}
			if err := c.judge(req); err != nil {
				return nil, err
			}
			return h(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, i *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			if err := c.admit(ss.Context(), i.FullMethod); err != nil {
				return err
			}
			return h(srv, ss)
		}),
	)
	synapsev1.RegisterAgentServiceServer(s, service{c: c})
	go func() { _ = s.Serve(c.listener) }()
	t.Cleanup(s.Stop)
	return c
}

func (c *Core) tlsConfig(t testing.TB) *tls.Config {
	t.Helper()
	key := newKey(t)
	tmpl := serverTemplate()
	if c.o.ServerCert != nil {
		c.o.ServerCert(tmpl)
	}
	leaf, err := c.ca.sign(tmpl, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := [][]byte{leaf, c.ca.cert.Raw}
	if c.o.Chain != nil {
		chain = c.o.Chain(chain)
	}
	agents := x509.NewCertPool()
	agents.AddCert(c.ca.cert)
	return &tls.Config{ //nolint:gosec // an old version can be asked for
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
		ClientAuth:   tls.VerifyClientCertIfGiven, // admit requires it
		ClientCAs:    agents,
		Time:         c.now,
		MaxVersion:   c.o.MaxTLSVersion,
	}
}

// admit records the call and refuses one that needs a client certificate and
// has none.
func (c *Core) admit(ctx context.Context, fullMethod string) error {
	method := fullMethod[strings.LastIndexByte(fullMethod, '/')+1:]
	c.mu.Lock()
	c.calls = append(c.calls, method)
	hook := c.hooks[method]
	c.mu.Unlock()
	if method != "EnrollAgent" {
		if _, err := agentOf(ctx); err != nil {
			return err
		}
	}
	if hook != nil {
		return hook(ctx)
	}
	return nil
}

func (c *Core) judge(req any) error {
	c.mu.Lock()
	refuse := c.refuse
	c.mu.Unlock()
	if refuse == nil {
		return nil
	}
	return refuse(req)
}

// agentOf returns the agent ID in the client certificate of the call.
func agentOf(ctx context.Context) (string, error) {
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(info.State.VerifiedChains) > 0 {
			for _, u := range info.State.VerifiedChains[0][0].URIs {
				if id, found := strings.CutPrefix(u.String(), agentURI); found {
					return id, nil
				}
			}
		}
	}
	return "", status.Error(codes.Unauthenticated, "a client certificate of an agent is required")
}

// checkAgent refuses a message that names another agent than its certificate.
func checkAgent(ctx context.Context, named string) error {
	id, err := agentOf(ctx)
	if err == nil && id != named {
		err = status.Errorf(codes.PermissionDenied, "agent_id %q with the certificate of %q", named, id)
	}
	return err
}

// Address is the host:port the fake Core listens on.
func (c *Core) Address() string { return c.listener.Addr().String() }

// Token returns a new one-time enrollment token.
func (c *Core) Token() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // does not fail
	token := hex.EncodeToString(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens[token] = true
	return token
}

// Acknowledge switches the acknowledgements of batches off and on again.
func (c *Core) Acknowledge(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noAck = !on
	close(c.changed)
	c.changed = make(chan struct{})
}

// SetAcks replaces the acknowledgement of each batch by what f makes of its
// batch_seq. nil gives the usual one again.
func (c *Core) SetAcks(f func(batchSeq uint64) []uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acks = f
}

// Hook runs f before each call of a method, for example "StreamEvents". Its
// error is the answer, and it may block. nil removes it.
func (c *Core) Hook(method string, f func(context.Context) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hooks[method] = f
}

// Refuse has f look at each request that is no stream. Its error is the answer.
// nil removes it.
func (c *Core) Refuse(f func(req any) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refuse = f
}

// Clock replaces the clock that certificates of agents are checked with. nil
// gives the real one again.
func (c *Core) Clock(f func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clock = f
}

func (c *Core) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clock == nil {
		return time.Now()
	}
	return c.clock()
}

// SetStatus sets the status that heartbeats are answered with.
func (c *Core) SetStatus(s synapsev1.AgentStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status = s
}

// SendCommand sends cmd on an open command stream, or on the next one.
func (c *Core) SendCommand(cmd *synapsev1.SignedCommand) { c.commands <- cmd }

// CloseConnections cuts every open connection. New ones are accepted.
func (c *Core) CloseConnections() { c.listener.cut(false) }

// SetDown(true) cuts every connection and every new one, until SetDown(false).
func (c *Core) SetDown(down bool) { c.listener.cut(down) }

// Calls returns the names of the calls that arrived, refused ones included.
func (c *Core) Calls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.calls)
}

// Enrollments returns the enrollment requests that arrived.
func (c *Core) Enrollments() []*synapsev1.EnrollAgentRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.enrollments)
}

// Batches returns the event batches that arrived, repeated ones included.
func (c *Core) Batches() []*synapsev1.EventBatch {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.batches)
}

// Events returns the events of all batches.
func (c *Core) Events() []*synapsev1.Event {
	var events []*synapsev1.Event
	for _, b := range c.Batches() {
		events = append(events, b.GetEvents()...)
	}
	return events
}

// Gaps returns the events of the gaps that were reported.
func (c *Core) Gaps() []*synapsev1.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var events []*synapsev1.Event
	for _, r := range c.gaps {
		events = append(events, r.GetEvents()...)
	}
	return events
}

// Heartbeats returns the heartbeats that arrived.
func (c *Core) Heartbeats() []*synapsev1.HeartbeatRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.heartbeats)
}

// Results returns the reported command results.
func (c *Core) Results() []*synapsev1.ReportCommandResultRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.results)
}

// listener keeps the accepted connections, so that they can be cut.
type listener struct {
	net.Listener

	mu    sync.Mutex // protects the fields below
	conns map[net.Conn]bool
	down  bool
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		down := l.down
		if !down {
			l.conns[conn] = true
		}
		l.mu.Unlock()
		if !down {
			return conn, nil
		}
		_ = conn.Close()
	}
}

func (l *listener) cut(down bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = down
	for conn := range l.conns {
		_ = conn.Close()
	}
	clear(l.conns)
}
