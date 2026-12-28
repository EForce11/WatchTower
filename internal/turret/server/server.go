// Package server exposes the Turret engine on a Unix socket.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/fewlogs"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Server limits.
const (
	// MaxConns must stay well above the number of commands that can wait for a
	// kill (see package proc), or commands for the firewall find no connection.
	MaxConns     = 16
	ReadTimeout  = 10 * time.Second
	writeTimeout = 5 * time.Second
	// drainTimeout is how long Serve waits at the end for handlers that still
	// run. Changes of the firewall normally take less. A kill can take longer, but
	// nobody would get its answer any more: the connections are closed by then.
	drainTimeout = 5 * time.Second
)

// Handler turns one request into one response.
type Handler func(*synapsev1.TurretRequest) *synapsev1.TurretResponse

// Server accepts framed Turret requests from allowed peer UIDs.
type Server struct {
	ln      *net.UnixListener
	allowed map[int]struct{}
	h       Handler
	log     *slog.Logger
	few     *fewlogs.Logger // for what every client can cause at any time
	accepts *fewlogs.Logger // failed accepts, which a flood of connections can bring about
	panics  *fewlogs.Logger
	slots   chan struct{}
	accept  func() (*net.UnixConn, error) // test seam; defaults to ln.AcceptUnix
	sleep   func(time.Duration)           // test seam; defaults to time.Sleep
	drain   time.Duration                 // test seam; defaults to drainTimeout

	mu    sync.Mutex
	conns map[*net.UnixConn]struct{}
	busy  map[*net.UnixConn]*call
	wg    sync.WaitGroup
}

// call is a request that the handler works on.
type call struct {
	uid   int
	since time.Time
	req   *synapsev1.TurretRequest
}

// bindTimeout is how long New waits for the file system.
const bindTimeout = 10 * time.Second

// New removes a stale socket at path (only if it is a socket), listens,
// sets mode 0660 and, when running as root, chowns it to root:gid. The
// parent directory must exist. If another process makes that hang, New returns an
// error in the end.
func New(path string, gid int, allowed []int, h Handler, log *slog.Logger) (*Server, error) {
	if h == nil {
		return nil, errors.New("server: nil handler")
	}
	if log == nil {
		log = slog.Default()
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("server: socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), path) //nolint:gosec // a valid descriptor
	defer func() { _ = f.Close() }()   // the listener has a copy
	if _, err := bounded.DoWith(bounded.New("create the socket", bindTimeout), fd, func() (struct{}, error) {
		return struct{}{}, bind(fd, path, gid)
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if err := unix.Listen(fd, unix.SOMAXCONN); err != nil {
		return nil, fmt.Errorf("server: listen: %w", err)
	}
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("server: listen: %w", err)
	}
	ln, ok := l.(*net.UnixListener)
	if !ok {
		return nil, fmt.Errorf("server: listen: unexpected %T", l)
	}
	set := make(map[int]struct{}, len(allowed))
	for _, u := range allowed {
		set[u] = struct{}{}
	}
	srv := &Server{
		ln: ln, allowed: set, h: h, log: log, few: fewlogs.New(log, "connections", fewlogs.Burst),
		accepts: fewlogs.New(log, "failed accepts", fewlogs.Burst),
		panics:  fewlogs.New(log, "panics of connection handlers", fewlogs.Burst),
		slots:   make(chan struct{}, MaxConns),
		conns:   map[*net.UnixConn]struct{}{},
		busy:    map[*net.UnixConn]*call{},
		sleep:   time.Sleep, drain: drainTimeout,
	}
	srv.accept = ln.AcceptUnix
	return srv, nil
}

// bind puts the socket fd at path with its mode and owner. Nobody can connect
// before it listens.
func bind(fd int, path string, gid int) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := checkStale(path); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove stale socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return fmt.Errorf("listen: bind %s: %w", path, err)
	}
	err := os.Chmod(path, 0o660)
	if err == nil && os.Geteuid() == 0 && gid >= 0 {
		err = os.Chown(path, 0, gid)
	}
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("set up socket: %w", err)
	}
	return nil
}

// checkStale refuses to touch a socket that something is still listening on.
func checkStale(path string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("probe existing socket: %w", err)
	}
	defer unix.Close(fd)
	switch err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); {
	case err == nil, errors.Is(err, unix.EAGAIN): // or its queue is full
		return errors.New("turret already running (socket is live)")
	case errors.Is(err, unix.ECONNREFUSED), errors.Is(err, unix.ENOENT):
		return nil
	default:
		return fmt.Errorf("probe existing socket %s: %w", path, err)
	}
}

// nextBackoff doubles the accept retry delay from 5 ms up to 1 s.
func nextBackoff(d time.Duration) time.Duration {
	if d < 5*time.Millisecond {
		return 5 * time.Millisecond
	}
	return min(2*d, time.Second)
}

// isTransient reports accept errors worth retrying (resource exhaustion,
// aborted connections) as opposed to a closed listener.
func isTransient(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED, syscall.ENOBUFS, syscall.ENOMEM, syscall.EINTR} {
		if errors.Is(err, e) {
			return true
		}
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Serve accepts connections until ctx is done, then closes the listener and
// every active connection and waits for the handlers. It waits only for a bounded
// time, so a handler can still run when it returns. The socket stays, refuses
// connections, and is replaced by the next New: removing it could hang, and then
// hit the socket of the next daemon.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		<-ctx.Done()
		_ = s.ln.Close()
		s.closeAll()
	}()
	var serveErr error
	var backoff time.Duration
	for {
		c, err := s.accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			if isTransient(err) {
				backoff = nextBackoff(backoff)
				s.accepts.Warn("turret accept failed; retrying", "err", err, "backoff", backoff)
				s.sleep(backoff)
				continue
			}
			serveErr = fmt.Errorf("server: accept: %w", err)
			break
		}
		backoff = 0
		select {
		case s.slots <- struct{}{}:
		default:
			s.few.Warn("turret connection limit reached; dropping connection")
			_ = c.Close()
			continue
		}
		if !s.track(c) { // shutting down
			<-s.slots
			_ = c.Close()
			continue
		}
		s.wg.Add(1)
		go s.handle(c)
	}
	cancel()
	<-closed // a second Close would not wait until the first has ended
	s.waitHandlers()
	return serveErr
}

// waitHandlers waits for the handlers until drain is over, and logs what still
// runs then.
func (s *Server) waitHandlers() {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(s.drain)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.busy {
		var p synapsev1.CommandPayload // only for the log: its signature may be wrong
		_ = proto.Unmarshal(b.req.GetSigned().GetPayload(), &p)
		s.log.Error("shutting down: a request was cut off; whether it had an effect is unknown", "uid", b.uid,
			"running_for", time.Since(b.since).Round(time.Millisecond),
			"unverified_id", shorten(p.GetCommandId()), "action", p.GetAction().String(), "target", shorten(p.GetTarget()))
	}
}

// shorten limits a string that nobody has checked for the log.
func shorten(s string) string {
	const most = 64 // what the engine accepts
	if len(s) <= most {
		return s
	}
	return s[:most] + "..."
}

// call runs the handler and keeps the request on record meanwhile.
func (s *Server) call(c *net.UnixConn, uid int, req *synapsev1.TurretRequest) *synapsev1.TurretResponse {
	s.mu.Lock()
	s.busy[c] = &call{uid: uid, since: time.Now(), req: req}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.busy, c)
	}()
	return s.h(req)
}

func (s *Server) track(c *net.UnixConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c *net.UnixConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
}

// closeAll closes active connections and refuses new ones.
func (s *Server) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
}

func peerUID(c *net.UnixConn) (int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		cred, gerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) //nolint:gosec // fd fits int
	}); err != nil {
		return 0, err
	}
	if gerr != nil {
		return 0, gerr
	}
	return int(cred.Uid), nil
}

func (s *Server) handle(c *net.UnixConn) {
	defer s.wg.Done()
	defer func() { <-s.slots }()
	defer s.untrack(c)
	defer c.Close()
	defer func() {
		if r := recover(); r != nil {
			s.panics.Error("turret connection handler panic", "panic", fmt.Sprint(r))
		}
	}()

	uid, err := peerUID(c)
	if err != nil {
		s.few.Warn("turret peer credentials unavailable", "err", err)
		return
	}
	if _, ok := s.allowed[uid]; !ok {
		s.few.Warn("turret connection from disallowed uid", "uid", uid)
		return
	}
	for {
		_ = c.SetReadDeadline(time.Now().Add(ReadTimeout))
		var req synapsev1.TurretRequest
		if err := synapsev1.ReadFrame(c, &req); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.few.Warn("turret read frame", "uid", uid, "err", err)
			}
			return
		}
		resp := s.call(c, uid, &req)
		_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if err := synapsev1.WriteFrame(c, resp); err != nil {
			s.few.Warn("turret write frame", "uid", uid, "err", err)
			return
		}
	}
}
