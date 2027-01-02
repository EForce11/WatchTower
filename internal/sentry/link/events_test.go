package link

import (
	"context"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
