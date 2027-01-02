package link

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/sentry/spool"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	maxOpen   = 4   // batches without an acknowledgement
	batchSize = 500 // events
	ackWait   = time.Minute
	readAgain = time.Second // after the spool could not be read

	// A batch has this many bytes at least, if there are enough events, and at
	// most. Each stream begins with the smallest.
	minBatch = 32 << 10
	maxBatch = 1 << 20
	// Batches double if an acknowledgement took less than quick, and are halved
	// if it took more than slow. Heartbeats wait behind what is open: at most
	// maxOpen batches of twice the size that was quick, so 12 s, or the smallest
	// ones, which need longer below 11 KB/s.
	quick = 1500 * time.Millisecond
	slow  = 10 * time.Second
)

var (
	errNoAck  = fmt.Errorf("Core did not acknowledge any events for %s", ackWait)
	errBadAck = errors.New("Core acknowledged events that were never sent")
	errEnded  = errors.New("Core ended the stream")
	errPlaces = fmt.Errorf("the stream could not be opened within %s: Core allows too few streams at once", callTimeout)
)

type eventStream = grpc.BidiStreamingClient[synapsev1.StreamEventsRequest, synapsev1.StreamEventsResponse]

// openStream gives up after callTimeout. gRPC would wait for ever, and say
// nothing, if Core allows no further stream.
func openStream[S any](cancel context.CancelCauseFunc, open func() (S, error)) (S, error) {
	late := time.AfterFunc(callTimeout, func() { cancel(errPlaces) })
	stream, err := open()
	if !late.Stop() {
		err = errPlaces
	}
	return stream, err
}

// events sends the events of the spool on one stream until it breaks.
func (s *session) events(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stream, err := openStream(cancel, func() (eventStream, error) { return s.client.StreamEvents(ctx) })
	if err != nil {
		return 0, err
	}
	s.Spool.Rewind()
	open := newOpenBatches(func() { cancel(errNoAck) })
	defer open.stop()
	var sender sync.WaitGroup
	sender.Go(func() {
		if err := s.send(ctx, stream, open); err != nil {
			cancel(err)
		}
	})
	cancel(s.receive(stream, open)) // has no effect if something else was first
	// A sender that still took batches from the spool after the next Rewind would
	// keep them from being sent, and a later acknowledgement would cover them.
	sender.Wait()
	err = context.Cause(ctx)
	if errors.Is(err, errNoAck) || errors.Is(err, errBadAck) {
		return open.worked(start), err // the time without an answer does not count
	}
	return time.Since(start), err
}

// send sends batches until ctx ends. An error of the stream shows in receive.
func (s *session) send(ctx context.Context, stream eventStream, open *openBatches) error {
	for open.reserve(ctx) {
		batch, err := s.nextBatch(ctx, open.batchBytes())
		if err != nil {
			return err
		}
		if !s.enabled.wait(ctx) {
			return nil
		}
		batch.AgentId = s.agentID
		for _, ev := range batch.GetEvents() {
			ev.AgentId = s.agentID
		}
		// Before Send, because the answer can come before it returns.
		open.add(batch.GetBatchSeq(), proto.Size(batch))
		s.sent.Store(max(s.sent.Load(), batch.GetBatchSeq()))
		if err := stream.Send(&synapsev1.StreamEventsRequest{Batch: batch}); err != nil {
			return nil //nolint:nilerr // receive gets the reason
		}
		open.progress()
	}
	return nil
}

func (s *session) nextBatch(ctx context.Context, size int) (*synapsev1.EventBatch, error) {
	for {
		batch, err := s.Spool.Next(ctx, batchSize, size)
		if err == nil {
			s.notes.ok("reading the spool")
			return batch, nil
		}
		if ctx.Err() != nil || errors.Is(err, spool.ErrClosed) {
			return nil, err
		}
		s.notes.fail("reading the spool", err)
		pause(ctx, readAgain)
	}
}

// receive takes acknowledgements until the stream ends.
func (s *session) receive(stream eventStream, open *openBatches) error {
	for {
		answer, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return errEnded
		}
		if err != nil {
			return err
		}
		if err := s.acknowledged(answer.GetLastBatchSeq()); err != nil {
			return err
		}
		if open.done(answer.GetLastBatchSeq()) {
			s.notes.ok("events")
		}
	}
}

// acknowledged passes the number on to the spool, which then forgets the events.
// It can be above what was sent on this stream: Core may have kept batches of an
// earlier one whose answer was lost.
func (s *session) acknowledged(seq uint64) error {
	if sent := s.sent.Load(); seq > sent {
		return fmt.Errorf("%w: number %d, the highest sent is %d", errBadAck, seq, sent)
	}
	return s.Spool.Ack(seq)
}

type openBatch struct {
	seq  uint64
	size int // bytes
	sent time.Time
}

// openBatches are the batches of a stream that Core has not acknowledged. It
// calls expired if there is no progress for ackWait.
type openBatches struct {
	places chan struct{}

	mu      sync.Mutex // protects the fields below
	batches []openBatch
	size    int       // bytes that the next batch may have
	last    time.Time // of an acknowledgement that closed a batch
	timer   *time.Timer
	since   time.Time // when the timer was started last
}

func newOpenBatches(expired func()) *openBatches {
	o := &openBatches{places: make(chan struct{}, maxOpen), size: minBatch}
	o.timer = time.AfterFunc(ackWait, func() {
		// An acknowledgement can have come after the timer fired.
		o.mu.Lock()
		late := len(o.batches) > 0 && time.Since(o.since) >= ackWait
		o.mu.Unlock()
		if late {
			expired()
		}
	})
	o.timer.Stop()
	return o
}

// restart gives Core ackWait from now on. o.mu is held.
func (o *openBatches) restart() {
	o.since = time.Now()
	o.timer.Reset(ackWait)
}

// reserve waits until another batch may be open.
func (o *openBatches) reserve(ctx context.Context) bool {
	select {
	case o.places <- struct{}{}:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (o *openBatches) batchBytes() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.size
}

func (o *openBatches) add(seq uint64, size int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.batches = append(o.batches, openBatch{seq, size, time.Now()})
	if len(o.batches) == 1 {
		o.restart()
	}
}

// progress says that the transport has taken a batch. Without acknowledgements
// that happens at most maxOpen times.
func (o *openBatches) progress() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.batches) > 0 {
		o.restart()
	}
}

// done closes the batches up to seq and says whether there was one.
func (o *openBatches) done(seq uint64) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for n < len(o.batches) && o.batches[n].seq <= seq {
		o.adapt(o.batches[n])
		<-o.places
		n++
	}
	if n == 0 {
		return false
	}
	o.batches = o.batches[n:]
	o.last = time.Now()
	o.timer.Stop()
	if len(o.batches) > 0 {
		o.restart()
	}
	return true
}

// adapt changes the size of the next batches by how long b took. It compares with
// the size of b and not with the last one, so the batches that are open together
// change it only once, and one with few events does not raise it. o.mu is held.
func (o *openBatches) adapt(b openBatch) {
	switch took := time.Since(b.sent); {
	case took < quick:
		o.size = max(o.size, min(2*b.size, maxBatch))
	case took > slow:
		o.size = min(o.size, max(b.size/2, minBatch))
	}
}

func (o *openBatches) worked(start time.Time) time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	return max(o.last.Sub(start), 0)
}

func (o *openBatches) stop() { o.timer.Stop() }

// gate holds the events back while Core has disabled the sensor, and from the
// start until the first heartbeat has shown whether it has.
type gate struct {
	mu     sync.Mutex
	isSet  bool // Core has said something
	open   bool
	opened chan struct{} // closed when it opens; nil if nobody waits
}

func (g *gate) set(open bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.isSet = true
	g.change(open)
}

// openUnlessSet opens the gate if Core has never said whether it should be.
func (g *gate) openUnlessSet() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.isSet {
		g.change(true)
	}
}

// change is called with g.mu held.
func (g *gate) change(open bool) {
	if open && g.opened != nil {
		close(g.opened)
		g.opened = nil
	}
	g.open = open
}

// wait returns when the gate is open, or false when ctx ends.
func (g *gate) wait(ctx context.Context) bool {
	for {
		g.mu.Lock()
		if g.open {
			g.mu.Unlock()
			return ctx.Err() == nil
		}
		if g.opened == nil {
			g.opened = make(chan struct{})
		}
		opened := g.opened
		g.mu.Unlock()
		select {
		case <-opened:
		case <-ctx.Done():
			return false
		}
	}
}
