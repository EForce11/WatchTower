package link

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	maxQueue     = 64  // commands that wait for Turret
	maxResults   = 256 // results that wait for Core
	maxCommandID = 64  // bytes; Turret refuses longer ones

	lostInterval = time.Minute // between two log entries about lost results
)

// carrier gives a command to Turret, once, and returns the result for Core.
type carrier func(context.Context, *synapsev1.SignedCommand) (synapsev1.TurretResult, string)

// commands takes commands from Core until the stream breaks. It never waits for
// Turret.
func (s *session) commands(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	stream, err := s.client.CommandStream(ctx, &synapsev1.CommandStreamRequest{AgentId: s.agentID})
	if err != nil {
		return 0, err
	}
	// Without a command, only time shows that the stream works.
	works := time.AfterFunc(working, func() { s.notes.ok("commands") })
	defer works.Stop()
	for {
		answer, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			err = errEnded
		}
		if err != nil {
			return time.Since(start), err
		}
		s.notes.ok("commands")
		s.accept(answer.GetCommand())
	}
}

// accept puts a command into the queue, or refuses it. Turret judges it: here
// only its size counts.
func (r *runner) accept(cmd *synapsev1.SignedCommand) {
	if cmd == nil {
		cmd = &synapsev1.SignedCommand{}
	}
	if size := proto.Size(request(cmd)); size > synapsev1.MaxFrameBytes {
		r.results.add(failure(cmd, fmt.Sprintf("the command has %d bytes, and Turret takes at most %d; it was not sent", size, synapsev1.MaxFrameBytes)))
		return
	}
	select {
	case r.queue <- cmd:
	default:
		r.results.add(failure(cmd, fmt.Sprintf("busy: %d commands wait already; this one was not sent", maxQueue)))
	}
}

// deliver gives the commands to Turret, one after the other. It goes on without
// a connection to Core: what was accepted is done.
func (r *runner) deliver(ctx context.Context) {
	carry := r.carry
	if carry == nil {
		c := newCourier(r.Turret)
		c.note = func(err error) {
			if err != nil {
				r.notes.fail("giving commands to Turret", err)
			} else {
				r.notes.ok("giving commands to Turret")
			}
		}
		carry = c.carry
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case cmd := <-r.queue:
			r.notes.log.Debug("link: command for Turret", "key_id", quote(cmd.GetKeyId(), maxKey), "bytes", proto.Size(cmd))
			result, detail := carry(ctx, cmd)
			r.results.add(&synapsev1.ReportCommandResultRequest{CommandId: commandID(cmd), Result: result, Detail: detail})
		}
	}
}

func failure(cmd *synapsev1.SignedCommand, detail string) *synapsev1.ReportCommandResultRequest {
	return &synapsev1.ReportCommandResultRequest{
		CommandId: commandID(cmd), Result: synapsev1.TurretResult_TURRET_RESULT_FAILED, Detail: detail,
	}
}

// commandID reads the ID for the result, and nothing else. It is empty if there
// is none that Turret would accept.
func commandID(cmd *synapsev1.SignedCommand) string {
	var p synapsev1.CommandPayload
	if err := proto.Unmarshal(cmd.GetPayload(), &p); err != nil || len(p.GetCommandId()) > maxCommandID {
		return ""
	}
	return p.GetCommandId()
}

// results are the results that Core does not have yet.
type results struct {
	added chan struct{}

	mu    sync.Mutex // protects the fields below
	items []*synapsev1.ReportCommandResultRequest
	lost  int
	told  time.Time // when takeLost gave a number last
}

func newResults() *results { return &results{added: make(chan struct{}, 1)} }

// add keeps a result. If there are too many, the oldest one is lost.
func (q *results) add(r *synapsev1.ReportCommandResultRequest) {
	q.mu.Lock()
	if len(q.items) == maxResults {
		q.items = slices.Delete(q.items, 0, 1)
		q.lost++
	}
	q.items = append(q.items, r)
	q.mu.Unlock()
	select {
	case q.added <- struct{}{}:
	default:
	}
}

func (q *results) all() []*synapsev1.ReportCommandResultRequest {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.items)
}

// remove forgets a result that Core has.
func (q *results) remove(r *synapsev1.ReportCommandResultRequest) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if i := slices.Index(q.items, r); i >= 0 { // it may be lost meanwhile
		q.items = slices.Delete(q.items, i, i+1)
	}
}

// takeLost returns how many were lost and not logged yet. A Core that floods the
// sensor with commands must not flood its log, so there is a number only once
// per interval.
func (q *results) takeLost() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.lost == 0 || !q.told.IsZero() && time.Since(q.told) < lostInterval {
		return 0
	}
	n := q.lost
	q.lost, q.told = 0, time.Now()
	return n
}

// report sends the results to Core.
func (s *session) report(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	for {
		if err := s.reportAll(ctx); err != nil {
			return time.Since(start), err
		}
		select {
		case <-ctx.Done():
			return time.Since(start), ctx.Err()
		case <-s.results.added:
		}
	}
}

// reportAll tries each result once. One that Core does not take does not hold
// up the others, unless Core takes none at the moment.
func (s *session) reportAll(ctx context.Context) error {
	var failed error
	for _, r := range s.results.all() {
		err := s.reportOne(ctx, r)
		code := status.Code(err)
		switch code {
		case codes.OK:
			s.results.remove(r)
			s.notes.ok("results of commands")
			if n := s.results.takeLost(); n > 0 {
				s.notes.log.Error("link: results of commands were lost, because too many waited for Core", "lost", n)
			}
		case codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.FailedPrecondition:
			s.results.remove(r) // another attempt would end the same way
			s.notes.fail("a result that Core refuses; it is dropped", err)
		case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled, codes.Unauthenticated, codes.PermissionDenied:
			return err
		default:
			failed = err
		}
	}
	return failed
}

func (s *session) reportOne(ctx context.Context, r *synapsev1.ReportCommandResultRequest) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	_, err := s.client.ReportCommandResult(ctx, r)
	return err
}
