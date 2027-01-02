package spool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	info     = synapsev1.Severity_SEVERITY_INFO
	low      = synapsev1.Severity_SEVERITY_LOW
	high     = synapsev1.Severity_SEVERITY_HIGH
	critical = synapsev1.Severity_SEVERITY_CRITICAL
	login    = synapsev1.EventClass_EVENT_CLASS_AUTHENTICATION
	web      = synapsev1.EventClass_EVENT_CLASS_HTTP_ACTIVITY
)

func event(id int, sev synapsev1.Severity, size int) *synapsev1.Event {
	return &synapsev1.Event{
		EventId: fmt.Sprint(id), Severity: sev, Class: login,
		Time:       timestamppb.New(testTime.Add(time.Duration(id) * time.Second)),
		RawExcerpt: string(bytes.Repeat([]byte{'x'}, size)),
	}
}

// memSpool opens a spool on d without its goroutine; the test calls sync.
func memSpool(t testing.TB, d disk, maxBytes, segment int64, boot string, log *slog.Logger) *Spool {
	t.Helper()
	s, err := tryMemSpool(d, maxBytes, segment, boot, log)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func tryMemSpool(d disk, maxBytes, segment int64, boot string, log *slog.Logger) (*Spool, error) {
	return memSpoolAt(testTime, d, maxBytes, segment, boot, log)
}

func memSpoolAt(now time.Time, d disk, maxBytes, segment int64, boot string, log *slog.Logger) (*Spool, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Spool{
		d: d, log: log, now: func() time.Time { return now }, boot: boot,
		maxBytes: maxBytes, segmentSize: segment, unlock: func() {},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	close(s.done)
	return s, nil
}

// realSpool opens a spool on the real disk.
func realSpool(t testing.TB, dir string, maxBytes int64) *Spool {
	t.Helper()
	s, err := Open(dir, maxBytes, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// abandon ends a real spool as a kill does: nothing is written, and the lock is
// gone.
func abandon(s *Spool) {
	close(s.stop)
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for i := range s.queues {
		if w := s.queues[i].w; w != nil {
			_ = w.Close()
		}
	}
	_ = s.state.f.Close()
	s.unlock()
}

func appendAll(t testing.TB, s *Spool, events ...*synapsev1.Event) {
	t.Helper()
	for _, ev := range events {
		if err := s.Append(ev); err != nil {
			t.Fatalf("append %s: %v", ev.EventId, err)
		}
	}
}

// try returns the next batch, or nil if there is nothing now.
func try(t testing.TB, s *Spool, limit int) *synapsev1.EventBatch {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.collect(limit, maxBatch)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// drain returns the IDs of everything that can be had now, and the last batch
// sequence.
func drain(t testing.TB, s *Spool) (ids []string, seq uint64) {
	t.Helper()
	for {
		b := try(t, s, 7)
		if b == nil {
			return ids, seq
		}
		if b.BatchSeq <= seq {
			t.Fatalf("batch %d after %d", b.BatchSeq, seq)
		}
		seq = b.BatchSeq
		for _, ev := range b.Events {
			ids = append(ids, ev.EventId)
		}
	}
}

func numbers(from, to int) (ids []string) {
	for i := from; i <= to; i++ {
		ids = append(ids, fmt.Sprint(i))
	}
	return ids
}

func gapsOf(t testing.TB, s *Spool) (gaps []*synapsev1.Health) {
	t.Helper()
	err := s.ReportGaps(func(h *synapsev1.Health) error { gaps = append(gaps, h); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return gaps
}

// lostIn sums the gaps with a reason.
func lostIn(gaps []*synapsev1.Health, reason string) (n uint64, found bool) {
	for _, g := range gaps {
		if g.Reason == reason {
			n, found = n+g.Lost, true
		}
	}
	return n, found
}

func wantClosed(t testing.TB, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrClosed) {
		t.Errorf("%s after Close: %v", what, err)
	}
}

func next(t testing.TB, s *Spool, limit int) *synapsev1.EventBatch {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := s.Next(ctx, limit, maxBatch)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
