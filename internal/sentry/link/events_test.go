package link

import (
	"context"
	"math/rand/v2"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func TestEventsArriveInOrder(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.add(4000)
		f.run()
		f.add(6000)
		f.wantAll()
		for _, b := range f.core.Batches() {
			if b.GetAgentId() != "agent-1" || len(b.GetEvents()) > 500 {
				f.Fatalf("batch of %q with %d events", b.GetAgentId(), len(b.GetEvents()))
			}
			for _, ev := range b.GetEvents() {
				if ev.GetAgentId() != "agent-1" {
					f.Fatalf("event of %q", ev.GetAgentId())
				}
			}
		}
	})
}

func TestCoreGoneLosesNothing(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.run()
		f.add(1000)
		time.Sleep(time.Minute)
		f.core.SetDown(true)
		for range 20 {
			f.add(100)
			time.Sleep(time.Minute)
		}
		f.core.SetDown(false)
		f.wantAll()
	})
}

func TestSilentCore(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.Acknowledge(false)
		f.add(5000)
		f.run()
		time.Sleep(59 * time.Second)
		if n, calls := len(f.core.Batches()), f.calls("StreamEvents"); n != 4 || calls != 1 {
			f.Fatalf("%d batches on %d streams without an acknowledgement, want 4 on 1", n, calls)
		}
		time.Sleep(4 * time.Second)
		if n, calls := len(f.core.Batches()), f.calls("StreamEvents"); n != 8 || calls != 2 {
			f.Fatalf("%d batches on %d streams after a minute, want 8 on 2", n, calls)
		}
		// 60 s each, and the delay between them grows although each stream was
		// open for a minute.
		time.Sleep(30 * time.Minute)
		if calls := f.calls("StreamEvents"); calls < 9 || calls > 13 {
			f.Fatalf("%d streams in half an hour", calls)
		}
		if n := strings.Count(f.log.String(), "did not acknowledge"); n != 1 {
			f.Fatalf("logged %d times, want once", n)
		}
		f.core.Acknowledge(true)
		f.wantAll()
	})
}

// A Core that answers, but confirms nothing, is silent too.
func TestUselessAcknowledgements(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.SetAcks(func(uint64) []uint64 { return make([]uint64, 10_000) })
		f.add(3000)
		f.run()
		time.Sleep(70 * time.Second)
		if calls := f.calls("StreamEvents"); calls != 2 {
			f.Fatalf("%d streams, want a second one after a minute", calls)
		}
		f.core.SetAcks(nil)
		f.wantAll()
	})
}

// Old numbers that keep coming do not count as an answer either.
func TestSlowUselessAcknowledgements(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.SetAcks(func(uint64) []uint64 {
			time.Sleep(25 * time.Second)
			return []uint64{0}
		})
		f.add(3000)
		f.run()
		time.Sleep(70 * time.Second)
		if calls := f.calls("StreamEvents"); calls != 2 {
			f.Fatalf("%d streams, want a second one after a minute", calls)
		}
		f.core.SetAcks(nil)
		f.wantAll()
	})
}

// One answer does not excuse the silence after it.
func TestCoreFallsSilent(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.add(3000)
		f.core.SetAcks(func(seq uint64) []uint64 { return []uint64{min(seq, f.firstBatch())} })
		f.run()
		time.Sleep(70 * time.Second)
		if calls := f.calls("StreamEvents"); calls != 2 {
			f.Fatalf("%d streams, want a second one after a minute", calls)
		}
		f.core.SetAcks(nil)
		f.wantAll()
	})
}

func (f *fixture) firstBatch() uint64 { return f.core.Batches()[0].GetBatchSeq() }

func TestAcknowledgementAboveWhatWasSent(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.SetAcks(func(seq uint64) []uint64 { return []uint64{seq + 1_000_000} })
		f.add(700)
		f.run()
		time.Sleep(10 * time.Second)
		if calls := f.calls("StreamEvents"); calls < 2 || calls > 5 {
			f.Fatalf("%d streams in 10 s, want a few", calls)
		}
		if !strings.Contains(f.log.String(), "never sent") {
			f.Fatal("the error of Core is not in the log")
		}
		f.core.SetAcks(nil)
		f.wantAll()
	})
}

// What Next handed out but is held back is not sent.
func TestAcknowledgementOfHeldBatch(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.run()
		f.add(1)
		time.Sleep(time.Minute)
		first := f.core.Batches()[0].GetBatchSeq()
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_DISABLED)
		time.Sleep(time.Minute)
		f.add(1)
		time.Sleep(time.Second)
		r := &runner{Link: f.link}
		r.sent.Store(first)
		s := &session{runner: r}
		if err := s.acknowledged(first + 1); err == nil {
			f.Fatal("a batch that was not sent counts as acknowledged")
		}
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_OK)
		f.wantAll()
	})
}

func TestDisabled(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_DISABLED)
		f.run()
		time.Sleep(time.Minute)
		f.add(2000)
		f.lose()
		f.core.SendCommand(command("c1"))
		time.Sleep(10 * time.Minute)
		if len(f.core.Batches()) != 0 || len(f.core.Gaps()) != 0 {
			f.Fatal("a disabled sensor sent events")
		}
		if len(f.core.Results()) != 1 || len(f.core.Heartbeats()) < 20 {
			f.Fatalf("%d results, %d heartbeats", len(f.core.Results()), len(f.core.Heartbeats()))
		}
		// The state outlives a connection.
		f.core.CloseConnections()
		time.Sleep(10 * time.Second)
		if len(f.core.Batches()) != 0 {
			f.Fatal("a disabled sensor sent events after it connected again")
		}
		// An answer without a status says nothing.
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_UNSPECIFIED)
		time.Sleep(2 * time.Minute)
		if len(f.core.Batches()) != 0 {
			f.Fatal("an unknown status started the events")
		}
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_OK)
		f.until("gaps", func() bool { return len(f.core.Gaps()) == 1 })
		f.wantAll()
	})
}

// Events that waited from before the start must not go out before Core could say
// that the sensor is disabled.
func TestDisabledFromTheStart(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_DISABLED)
		f.core.Hook("Heartbeat", func(context.Context) error { time.Sleep(3 * time.Second); return nil })
		f.add(2000)
		f.run()
		time.Sleep(10 * time.Minute)
		if n := len(f.core.Batches()); n != 0 {
			f.Fatalf("a disabled sensor sent %d batches", n)
		}
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_OK)
		f.wantAll()
	})
}

// lose makes the spool count a loss.
func (f *fixture) lose() {
	f.Helper()
	if f.link.Spool.Append(&synapsev1.Event{RawExcerpt: strings.Repeat("x", 2<<20)}) == nil {
		f.Fatal("the spool took an event of 2 MiB")
	}
}

func TestGaps(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.Hook("ReportGaps", func(context.Context) error { return status.Error(codes.Internal, "full") })
		f.run()
		f.add(10)
		f.lose()
		time.Sleep(5 * time.Minute)
		if calls := f.calls("ReportGaps"); calls < 3 || len(f.core.Gaps()) != 0 {
			f.Fatalf("%d calls, %d gaps", calls, len(f.core.Gaps()))
		}
		f.core.Hook("ReportGaps", nil)
		f.until("the gap", func() bool { return len(f.core.Gaps()) > 0 })
		time.Sleep(10 * time.Minute)
		gaps := f.core.Gaps()
		if len(gaps) != 1 {
			f.Fatalf("%d gaps, want it once", len(gaps))
		}
		g := gaps[0]
		if g.GetAgentId() != "agent-1" || g.GetClass() != synapsev1.EventClass_EVENT_CLASS_AGENT_HEALTH || g.GetHealth().GetLost() != 1 {
			f.Fatalf("gap %v", g)
		}
		f.must(synapsev1.ValidateEvent(g))
		f.wantAll() // no gap is in a batch
	})
}

func TestGapID(t *testing.T) {
	h := &synapsev1.Health{Source: "spool", Reason: "full", Lost: 1}
	a := gapEvent("a", h).GetEventId()
	if len(a) != 36 || a[14] != '7' || !strings.ContainsRune("89ab", rune(a[19])) {
		t.Fatalf("%q is not a UUIDv7", a)
	}
	if gapEvent("a", h).GetEventId() != a {
		t.Fatal("the same gap has another ID")
	}
	h.Lost = 2
	if gapEvent("a", h).GetEventId() == a {
		t.Fatal("another gap has the same ID")
	}
}

// The model: whatever happens to the connection, to Core and to the process,
// every event arrives, in order on each stream, and none is left.
func TestStress(t *testing.T) {
	for seed := range uint64(6) {
		bubble(t, func(f *fixture) {
			r := rand.New(rand.NewPCG(seed, 0))
			dir := f.private()
			f.must(f.link.Spool.Close())
			f.link.Spool = f.openSpool(dir)
			f.run()
			for f.next < 10_000 {
				f.add(1 + r.IntN(400))
				switch r.IntN(8) {
				case 0:
					f.core.CloseConnections()
				case 1:
					f.core.SetDown(true)
				case 2:
					f.core.SetDown(false)
				case 3:
					f.core.Acknowledge(r.IntN(2) == 0)
				case 4:
					f.unplug()
				case 5:
					f.plug()
				case 6:
					f.stop()
					f.must(f.link.Spool.Close())
					f.link.Spool = f.openSpool(dir)
					f.run()
				case 7:
					time.Sleep(time.Duration(r.IntN(200)) * time.Second)
				}
				time.Sleep(time.Duration(r.IntN(3000)) * time.Millisecond)
			}
			f.core.SetDown(false)
			f.core.Acknowledge(true)
			f.plug()
			f.wantAll()
		})
	}
}

// slow runs a sensor with a backlog on an uplink of rate bytes per second. It
// returns how long the events took, and the longest time without a heartbeat.
func (f *fixture) slow(rate int64, events int) (took, silent time.Duration) {
	f.throttled = true
	f.rate.Store(rate)
	f.big(events)
	f.run()
	start, last, n := time.Now(), time.Now(), 0
	f.until("all events", func() bool {
		if h := len(f.core.Heartbeats()); h > n {
			n, last = h, time.Now()
		}
		silent = max(silent, time.Since(last))
		return len(f.arrived()) == f.next
	})
	return time.Since(start), silent
}

func TestSlowUplink(t *testing.T) {
	for _, c := range []struct {
		rate   int64
		silent time.Duration // at most, without a heartbeat
	}{
		{5_000, 60 * time.Second},
		{10_000, 50 * time.Second},
		{20_000, 46 * time.Second}, // one waits about 15 s
		{100_000, 46 * time.Second},
	} {
		bubble(t, func(f *fixture) {
			took, silent := f.slow(c.rate, 1500)
			needed := time.Duration(f.next) * 2150 * time.Second / time.Duration(c.rate)
			f.Logf("%d B/s: all events after %s, %s are needed; longest time without a heartbeat %s", c.rate, took, needed, silent)
			if took > needed*5/4+10*time.Second {
				f.Errorf("%d B/s: the events took %s, %s are needed", c.rate, took, needed)
			}
			if silent > c.silent {
				f.Errorf("%d B/s: %s without a heartbeat", c.rate, silent)
			}
			if s, d := f.calls("StreamEvents"), len(f.dialed()); s != 1 || d != 1 {
				f.Errorf("%d B/s: %d streams on %d connections, want one", c.rate, s, d)
			}
			f.wantAll()
		})
	}
}

// Batches that were fine before must get smaller, or they never arrive.
func TestUplinkBecomesSlow(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.throttled = true
		f.rate.Store(3_000_000)
		f.big(8000)
		f.run()
		f.until("large batches", func() bool { return f.largest() > 700<<10 })
		f.rate.Store(5_000)
		n := len(f.arrived())
		time.Sleep(20 * time.Minute)
		// About 2,800 fit into that time.
		if got := len(f.arrived()) - n; got < 1500 {
			f.Errorf("%d events in 20 minutes", got)
		}
		f.rate.Store(0)
		f.wantAll()
	})
}

func (f *fixture) largest() (size int) {
	for _, b := range f.core.Batches() {
		size = max(size, proto.Size(b))
	}
	return size
}

func TestBatchesGrow(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.big(5000)
		f.run()
		f.wantAll()
		if n := f.largest(); n < 900<<10 || n > 1100<<10 {
			f.Fatalf("the largest batch has %d bytes, want about 1 MiB", n)
		}
	})
}

// One gap that Core never takes must not hide the others.
func TestUnwantedGap(t *testing.T) {
	for _, code := range []codes.Code{codes.InvalidArgument, codes.PermissionDenied, codes.NotFound, codes.FailedPrecondition} {
		bubble(t, func(f *fixture) {
			for class := range synapsev1.EventClass(3) {
				if f.link.Spool.Append(&synapsev1.Event{Class: class + 1, RawExcerpt: strings.Repeat("x", 1<<20)}) == nil {
					f.Fatal("the spool took an event of 1 MiB")
				}
			}
			f.core.Refuse(func(req any) error {
				if r, ok := req.(*synapsev1.ReportGapsRequest); ok && r.GetEvents()[0].GetHealth().GetLostClass() == 1 {
					return status.Error(code, "bad")
				}
				return nil
			})
			f.run()
			time.Sleep(10 * time.Minute)
			if got, calls := len(f.core.Gaps()), f.calls("ReportGaps"); got != 2 || calls != 3 {
				f.Errorf("%s: %d gaps in %d calls, want 2 in 3", code, got, calls)
			}
			if f.logged("Core refused the report") != 1 || f.logged("too large") != 1 {
				f.Errorf("%s: the loss is not in the log once", code)
			}
		})
	}
}

// A batch that is on its way for long is no silence, as long as others follow.
func TestProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var expired atomic.Bool
		open := newOpenBatches(func() { expired.Store(true) })
		defer open.stop()
		open.add(1, 100)
		for range 3 {
			time.Sleep(50 * time.Second)
			open.progress()
		}
		time.Sleep(59 * time.Second)
		synctest.Wait()
		if expired.Load() {
			t.Error("gave up although the transport took batches")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if !expired.Load() {
			t.Error("waits for ever")
		}
	})
}

func TestBatchSize(t *testing.T) {
	const kib = 1 << 10
	for _, c := range []struct {
		size, batch int
		took        time.Duration
		want        int
	}{
		{32 * kib, 32 * kib, time.Second, 64 * kib},
		{64 * kib, 32 * kib, time.Second, 64 * kib}, // open since before the last change
		{64 * kib, 1 * kib, time.Second, 64 * kib},  // few events
		{1024 * kib, 1024 * kib, time.Second, 1024 * kib},
		{256 * kib, 256 * kib, 5 * time.Second, 256 * kib},
		{256 * kib, 256 * kib, 11 * time.Second, 128 * kib},
		{128 * kib, 256 * kib, 11 * time.Second, 128 * kib},
		{32 * kib, 32 * kib, 11 * time.Second, 32 * kib},
	} {
		synctest.Test(t, func(t *testing.T) {
			open := newOpenBatches(func() {})
			defer open.stop()
			open.size = c.size
			open.places <- struct{}{}
			open.add(1, c.batch)
			time.Sleep(c.took)
			open.done(1)
			if open.batchBytes() != c.want {
				t.Errorf("%+v: got %d", c, open.batchBytes())
			}
		})
	}
}
