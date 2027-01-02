package link

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	applied = synapsev1.TurretResult_TURRET_RESULT_APPLIED
	failed  = synapsev1.TurretResult_TURRET_RESULT_FAILED
)

func command(id string) *synapsev1.SignedCommand {
	payload, err := proto.Marshal(&synapsev1.CommandPayload{CommandId: id, Target: "203.0.113.77"})
	if err != nil {
		panic(err)
	}
	return &synapsev1.SignedCommand{Payload: payload, Signature: []byte("signature"), KeyId: "key-1"}
}

// turretOf records the commands and holds each one until release says so.
type turretOf struct {
	release chan struct{}

	mu  sync.Mutex
	ids []string
}

func (tr *turretOf) got() []string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return slices.Clone(tr.ids)
}

func (f *fixture) turret() *turretOf {
	tr := &turretOf{release: make(chan struct{}, 10_000)}
	f.link.carry = func(ctx context.Context, cmd *synapsev1.SignedCommand) (synapsev1.TurretResult, string) {
		tr.mu.Lock()
		tr.ids = append(tr.ids, commandID(cmd))
		tr.mu.Unlock()
		select {
		case <-tr.release:
			return applied, ""
		case <-ctx.Done():
			return failed, "no answer"
		}
	}
	return tr
}

func TestCommandsInOrder(t *testing.T) {
	bubble(t, func(f *fixture) {
		tr := f.turret()
		f.core.Hook("StreamEvents", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
		f.add(5000) // commands do not wait for them
		f.run()
		for i := range 20 {
			f.core.SendCommand(command(fmt.Sprint(i)))
		}
		time.Sleep(time.Second)
		if len(tr.got()) != 1 {
			f.Fatalf("%d commands at once", len(tr.got()))
		}
		for range 20 {
			tr.release <- struct{}{}
		}
		time.Sleep(time.Second)
		results := f.core.Results()
		if len(results) != 20 {
			f.Fatalf("%d results", len(results))
		}
		for i, r := range results {
			if r.GetCommandId() != fmt.Sprint(i) || tr.got()[i] != fmt.Sprint(i) || r.GetResult() != applied {
				f.Fatalf("result %d: %v, Turret got %s", i, r, tr.got()[i])
			}
		}
		if log := f.log.String(); strings.Contains(log, "203.0.113.77") || strings.Contains(log, "signature") {
			f.Fatal("the content of a command is in the log")
		}
	})
}

func TestTooManyCommands(t *testing.T) {
	bubble(t, func(f *fixture) {
		tr := f.turret()
		f.run()
		for i := range 100 { // 1 at Turret, 64 wait, 35 too many
			f.core.SendCommand(command(fmt.Sprint(i)))
			time.Sleep(time.Millisecond)
		}
		time.Sleep(time.Second)
		if n := len(f.core.Results()); n != 35 {
			f.Fatalf("%d commands refused, want 35", n)
		}
		for _, r := range f.core.Results() {
			if r.GetResult() != failed || !strings.Contains(r.GetDetail(), "busy") {
				f.Fatalf("result %v", r)
			}
		}
		for range 65 {
			tr.release <- struct{}{}
		}
		time.Sleep(time.Second)
		if len(tr.got()) != 65 || len(f.core.Results()) != 100 {
			f.Fatalf("%d commands at Turret, %d results", len(tr.got()), len(f.core.Results()))
		}
	})
}

func TestLargeAndUnreadableCommands(t *testing.T) {
	bubble(t, func(f *fixture) {
		tr := f.turret()
		for range 10 {
			tr.release <- struct{}{}
		}
		f.run()
		large := command("large")
		large.Signature = make([]byte, synapsev1.MaxFrameBytes)
		f.core.SendCommand(large)
		f.core.SendCommand(&synapsev1.SignedCommand{Payload: []byte("\xff\xff garbage")})
		f.core.SendCommand(nil)
		f.core.SendCommand(command(strings.Repeat("i", 65)))
		f.core.SendCommand(command("last"))
		time.Sleep(time.Second)
		results := f.core.Results()
		if len(results) != 5 || len(tr.got()) != 4 {
			f.Fatalf("%d results, %d commands at Turret", len(results), len(tr.got()))
		}
		byID := map[string]int{}
		for _, r := range results {
			byID[r.GetCommandId()]++
			if r.GetCommandId() == "large" && (r.GetResult() != failed || !strings.Contains(r.GetDetail(), "65536")) {
				f.Fatalf("result %v", r)
			}
		}
		if byID["large"] != 1 || byID[""] != 3 || byID["last"] != 1 {
			f.Fatalf("results %v", byID)
		}
		// One that is over the limit of an answer breaks only its stream.
		large.Signature = make([]byte, 2<<20)
		f.core.SendCommand(large)
		time.Sleep(10 * time.Second)
		f.core.SendCommand(command("after"))
		time.Sleep(10 * time.Second)
		if len(tr.got()) != 5 || len(f.dialed()) != 1 {
			f.Fatalf("%d commands at Turret, %d connections", len(tr.got()), len(f.dialed()))
		}
		if n := len(f.core.Results()); n != 6 {
			f.Fatalf("%d results: the command of 2 MiB was read", n)
		}
	})
}

// A command that Turret has is not disturbed by the loss of the connection, and
// its result comes with the next one.
func TestResultWaitsForConnection(t *testing.T) {
	bubble(t, func(f *fixture) {
		tr := f.turret()
		f.run()
		f.core.SendCommand(command("a"))
		f.core.SendCommand(command("b"))
		time.Sleep(time.Second)
		f.core.SetDown(true)
		time.Sleep(time.Second)
		tr.release <- struct{}{}
		tr.release <- struct{}{}
		time.Sleep(time.Hour)
		f.core.SetDown(false)
		f.until("the results", func() bool { return len(f.core.Results()) == 2 })
		time.Sleep(time.Hour)
		if len(tr.got()) != 2 || len(f.core.Results()) != 2 {
			f.Fatalf("%d commands at Turret, %d results", len(tr.got()), len(f.core.Results()))
		}
	})
}

func TestTooManyResults(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.Hook("ReportCommandResult", func(context.Context) error { return status.Error(codes.Unavailable, "later") })
		f.run()
		for i := range 300 {
			f.core.SendCommand(command(fmt.Sprint(i)))
			time.Sleep(time.Millisecond)
		}
		time.Sleep(time.Minute)
		f.core.Hook("ReportCommandResult", nil)
		time.Sleep(10 * time.Minute)
		results := f.core.Results()
		if len(results) != 256 || results[0].GetCommandId() != "44" {
			f.Fatalf("%d results, the first is %q", len(results), results[0].GetCommandId())
		}
		if !strings.Contains(f.log.String(), "lost=44") {
			f.Fatal("the lost results are not counted in the log")
		}
	})
}

// A result that Core does not want must not hold up the others.
func TestUnwantedResult(t *testing.T) {
	for _, code := range []codes.Code{codes.InvalidArgument, codes.Internal} {
		bubble(t, func(f *fixture) {
			var calls atomic.Int32
			f.core.Hook("ReportCommandResult", func(context.Context) error {
				if calls.Add(1) == 1 {
					return status.Error(code, "no")
				}
				return nil
			})
			f.run()
			for i := range 3 {
				f.core.SendCommand(command(fmt.Sprint(i)))
			}
			time.Sleep(time.Minute)
			want := 3
			if code == codes.InvalidArgument {
				want = 2 // it would never be accepted
			}
			if n := len(f.core.Results()); n != want {
				f.Fatalf("%s: %d results, want %d", code, n, want)
			}
		})
	}
}

func TestEndCutsCommand(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.turret()
		f.run()
		f.core.SendCommand(command("a"))
		f.core.SendCommand(command("b"))
		time.Sleep(time.Second)
		start := time.Now()
		f.stop()
		if d := time.Since(start); d > time.Second {
			f.Fatalf("the end took %s", d)
		}
		if !strings.Contains(f.log.String(), "waiting=1 unreported=1") {
			f.Fatal("the log does not say that commands were cut off")
		}
	})
}

// A flood costs neither memory nor log entries, and the sensor goes on.
func TestFloodOfCommands(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.turret()
		f.run()
		f.core.Hook("ReportCommandResult", func(context.Context) error {
			time.Sleep(50 * time.Millisecond) // Core answers slower than it sends
			return nil
		})
		for i := range 20_000 {
			f.core.SendCommand(command(fmt.Sprint(i)))
			if i%100 == 0 {
				time.Sleep(100 * time.Millisecond)
			}
		}
		f.add(1000)
		f.until("the events", func() bool { return len(f.arrived()) == 1000 })
		if log := f.log.String(); strings.Count(log, "\n") > 5 || !strings.Contains(log, "were lost") {
			f.Fatalf("log: %.3000s", log)
		}
	})
}
