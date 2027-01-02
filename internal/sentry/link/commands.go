package link

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	maxQueue     = 64  // commands of one lane that wait for Turret
	maxResults   = 256 // results that wait for Core
	maxCommandID = 64  // bytes; Turret refuses longer ones

	// resultWait is how long one result can hold up the others.
	resultWait = 10 * time.Second
	// maxTries is how long Core is asked to take a result. It counts from the
	// first attempt, so a Core that was away for longer still gets it.
	maxTries = 24 * time.Hour
)

// carrier gives a command to Turret, once, and returns the result for Core.
type carrier func(context.Context, *synapsev1.SignedCommand) (synapsev1.TurretResult, string)

// order is a command and the agent that Core sent it to.
type order struct {
	cmd     *synapsev1.SignedCommand
	id      string // empty if there is none that Turret would accept
	agentID string
}

// lanes are the commands that wait for Turret. A kill can take 30 s, and must
// not hold up a ban that is valid for two minutes only.
type lanes struct{ kills, others chan order }

func newLanes() lanes {
	return lanes{kills: make(chan order, maxQueue), others: make(chan order, maxQueue)}
}

// commands takes commands from Core until the stream breaks. It never waits for
// Turret.
func (s *session) commands(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stream, err := openStream(cancel, func() (grpc.ServerStreamingClient[synapsev1.CommandStreamResponse], error) {
		return s.client.CommandStream(ctx, &synapsev1.CommandStreamRequest{AgentId: s.agentID})
	})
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

// accept puts a command into its lane, or refuses it. Turret judges it: here
// only its size counts. What the payload says about itself is not verified, and
// at worst chooses the wrong lane.
func (s *session) accept(cmd *synapsev1.SignedCommand) {
	if cmd == nil {
		cmd = &synapsev1.SignedCommand{}
	}
	o := order{cmd: cmd, agentID: s.agentID}
	lane := s.lanes.others
	var p synapsev1.CommandPayload
	if err := proto.Unmarshal(cmd.GetPayload(), &p); err == nil {
		if len(p.GetCommandId()) <= maxCommandID {
			o.id = p.GetCommandId()
		}
		switch p.GetAction() {
		case synapsev1.Action_ACTION_KILL_TEMP_MALWARE, synapsev1.Action_ACTION_KILL_PROCESS:
			lane = s.lanes.kills
		}
	}
	if size := proto.Size(request(cmd)); size > synapsev1.MaxFrameBytes {
		s.finished(o, synapsev1.TurretResult_TURRET_RESULT_FAILED,
			fmt.Sprintf("the command has %d bytes, and Turret takes at most %d; it was not sent", size, synapsev1.MaxFrameBytes))
		return
	}
	select {
	case lane <- o:
	default:
		s.finished(o, synapsev1.TurretResult_TURRET_RESULT_FAILED,
			fmt.Sprintf("busy: %d commands wait already; this one was not sent", maxQueue))
	}
}

// finished keeps the result of a command for Core.
func (r *runner) finished(o order, res synapsev1.TurretResult, detail string) {
	if !r.results.add(&result{
		agentID: o.agentID,
		request: &synapsev1.ReportCommandResultRequest{CommandId: o.id, Result: res, Detail: detail},
	}) {
		r.loseResult("too many waited for Core")
	}
}

func (r *runner) loseResult(reason string) { r.notes.lose("results of commands", 1, reason) }

// deliver gives the commands of a lane to Turret, one after the other. It goes
// on without a connection to Core: what was accepted is done.
func (r *runner) deliver(ctx context.Context, lane <-chan order) {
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
		case o := <-lane:
			res, detail := carry(ctx, o.cmd)
			r.finished(o, res, detail)
		}
	}
}

// result is a result that Core does not have yet.
type result struct {
	agentID string // who got the command; for another one Core would refuse it
	request *synapsev1.ReportCommandResultRequest

	delay delay
	first time.Time // attempt
	next  time.Time // attempt; zero before the first one
}

// results are in the order in which they are tried.
type results struct {
	added chan struct{}

	mu    sync.Mutex // protects items and the times in them
	items []*result
}

func newResults() *results { return &results{added: make(chan struct{}, 1)} }

// add keeps a result. If there are too many, the oldest one goes, and add
// returns false.
func (q *results) add(r *result) bool {
	q.mu.Lock()
	full := len(q.items) == maxResults
	if full {
		q.items = slices.Delete(q.items, 0, 1)
	}
	q.items = append(q.items, r)
	q.mu.Unlock()
	select {
	case q.added <- struct{}{}:
	default:
	}
	return !full
}

// due returns the result whose turn it is, new ones first, or how long to wait.
func (q *results) due() (*result, time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil, time.Hour // add ends the wait
	}
	r := slices.MinFunc(q.items, func(a, b *result) int { return a.next.Compare(b.next) })
	if wait := time.Until(r.next); wait > 0 {
		return nil, wait
	}
	return r, 0
}

// remove forgets a result and says whether it was still there.
func (q *results) remove(r *result) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	i := slices.Index(q.items, r)
	if i >= 0 {
		q.items = slices.Delete(q.items, i, i+1)
	}
	return i >= 0
}

// later moves a result to the end.
func (q *results) later(r *result, wait time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if i := slices.Index(q.items, r); i >= 0 { // it may be lost meanwhile
		r.next = time.Now().Add(wait)
		q.items = append(slices.Delete(q.items, i, i+1), r)
	}
}

func (q *results) waiting() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// report sends the results to Core until ctx ends. Each has its own fate, so
// that one that Core does not take does not hold up the others.
func (s *session) report(ctx context.Context) {
	for ctx.Err() == nil {
		r, wait := s.results.due()
		if r == nil {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
			case <-s.results.added:
			case <-t.C:
			}
			t.Stop()
			continue
		}
		if r.agentID != s.agentID {
			s.drop(r, "this sensor has a new identity")
			continue
		}
		s.reportOne(ctx, r)
	}
}

func (s *session) reportOne(ctx context.Context, r *result) {
	if r.first.IsZero() {
		r.first = time.Now()
	}
	call, cancel := context.WithTimeout(ctx, resultWait)
	_, err := s.client.ReportCommandResult(call, r.request)
	cancel()
	switch {
	case err == nil || status.Code(err) == codes.AlreadyExists: // Core has it
		s.results.remove(r)
		s.notes.ok("results of commands")
	case final(err):
		s.drop(r, explain(err))
	case !pause(ctx, settle): // the connection is gone, and not the fault of r
	case time.Since(r.first) > maxTries:
		s.drop(r, explain(err))
	default:
		s.notes.fail("results of commands", err)
		s.results.later(r, r.delay.next(0, err))
	}
}

func (s *session) drop(r *result, reason string) {
	if s.results.remove(r) {
		s.loseResult(reason)
	}
}
