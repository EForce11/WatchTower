//go:build netns

package nft

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// steppedFW is a firewall whose clock jumps by the returned value.
func steppedFW(t *testing.T) (*nftFW, *atomic.Int64) {
	t.Helper()
	fw, ok := newFW(t).(*nftFW)
	if !ok {
		t.Fatal("NewNFT returned another type")
	}
	var step atomic.Int64
	system := fw.now
	fw.now = func() time.Time { return system().Add(time.Duration(step.Load())) }
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	return fw, &step
}

// A machine without a clock of its own starts with a wrong time and corrects it
// later. A ban must then end by the new time.
func TestExpiryFollowsCorrectedClock(t *testing.T) {
	old := maxExpiryWait
	t.Cleanup(func() { maxExpiryWait = old })
	maxExpiryWait = 200 * time.Millisecond
	fw, step := steppedFW(t)
	t.Cleanup(func() { _ = fw.Close() })
	ban := Entry{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: time.Unix(time.Now().Add(time.Hour).Unix(), 0)}
	if err := fw.Replace([]Entry{ban}); err != nil {
		t.Fatal(err)
	}
	before := rulesetGen(t)
	time.Sleep(5 * maxExpiryWait)
	if n := rulesetGen(t) - before; n != 0 || !hasStart(t, "ban4", ban.Prefix.Addr()) {
		t.Fatalf("%d rewrites with nothing to expire, ban there: %v", n, hasStart(t, "ban4", ban.Prefix.Addr()))
	}
	step.Store(int64(2 * time.Hour))
	eventually(t, 10*time.Second, "the ban to end", func() bool { return !hasStart(t, "ban4", ban.Prefix.Addr()) })
}

// The kernel counts down what was left when an element was written. When the
// clock is set back, more is left, and the kernel would end the ban early.
func TestBansOutlastBackwardClockStep(t *testing.T) {
	const back = time.Hour
	p := mp("203.0.113.9/32")
	for name, tc := range map[string]struct {
		set  string
		k    Kind
		wait time.Duration // maxExpiryWait
		then func(t *testing.T, fw *nftFW)
	}{
		"ban":        {"ban4", KindBan, 200 * time.Millisecond, nil},
		"rate limit": {"ratelim4", KindRateLimit, 200 * time.Millisecond, nil},
		// Any change points the timer at the next deadline, now an hour away.
		"another change": {"ban4", KindBan, time.Minute, func(t *testing.T, fw *nftFW) {
			t.Helper()
			if err := fw.Add(KindBan, mp("2001:db8::1/128"), 10*time.Hour); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			old := maxExpiryWait
			t.Cleanup(func() { maxExpiryWait = old })
			maxExpiryWait = tc.wait
			fw, step := steppedFW(t)
			t.Cleanup(func() { _ = fw.Close() })
			if err := fw.Add(tc.k, p, time.Minute); err != nil {
				t.Fatal(err)
			}
			step.Store(-int64(back))
			if tc.then != nil {
				tc.then(t, fw)
			}
			eventually(t, 5*time.Second, "the rewrite", func() bool { return expiresOf(t, tc.set, p.Addr()) > back })
			if left := expiresOf(t, tc.set, p.Addr()); left > back+time.Minute+expiryMargin {
				t.Fatalf("the kernel holds it for %v", left)
			}
			before := rulesetGen(t)
			time.Sleep(time.Second)
			if n := rulesetGen(t) - before; n != 0 {
				t.Fatalf("%d more rewrites", n)
			}
		})
	}
}

// Only a step back counts. The kernel's countdown stands still during suspend,
// so a ban does not end early then; the timer ends it by the clock.
func TestNoRewriteForOtherClockChanges(t *testing.T) {
	old := maxExpiryWait
	t.Cleanup(func() { maxExpiryWait = old })
	maxExpiryWait = 100 * time.Millisecond
	fw, step := steppedFW(t)
	t.Cleanup(func() { _ = fw.Close() })
	if err := errors.Join(fw.Add(KindBan, mp("203.0.113.9/32"), 10*time.Hour), fw.Add(KindPerm, mp("203.0.113.8/32"), 0)); err != nil {
		t.Fatal(err)
	}
	before := rulesetGen(t)
	for _, d := range []time.Duration{-clockSlack / 2, time.Hour /* suspend, or a step forward */} {
		step.Store(int64(d))
		time.Sleep(500 * time.Millisecond)
	}
	if n := rulesetGen(t) - before; n != 0 {
		t.Fatalf("%d rewrites", n)
	}
	// Permanent bans have no countdown.
	if err := fw.Remove(mp("203.0.113.9/32")); err != nil {
		t.Fatal(err)
	}
	before = rulesetGen(t)
	step.Store(0)
	time.Sleep(500 * time.Millisecond)
	if n := rulesetGen(t) - before; n != 0 {
		t.Fatalf("%d rewrites with only a permanent ban", n)
	}
}

// bans.json records when a ban ends by the clock, so a ban added while Turret
// runs must follow a correction too.
func TestAddedBanFollowsCorrectedClock(t *testing.T) {
	fw := ensured(t).(*nftFW)
	if err := fw.Add(KindBan, mp("203.0.113.9/32"), time.Hour); err != nil {
		t.Fatal(err)
	}
	for sp, deadline := range fw.recs["ban4"] {
		if deadline != deadline.Round(0) {
			t.Fatalf("the deadline of %v is measured with the clock that is never set: %v", sp, deadline)
		}
	}
}

func TestExpiryTimerWaitsAMinuteAtMost(t *testing.T) {
	if maxExpiryWait != time.Minute {
		t.Fatalf("maxExpiryWait = %v", maxExpiryWait)
	}
}

// The timer has not run yet, but the ban is over by the clock: Overlap no
// longer names it, so an UNBAN is answered with APPLIED. Remove must then take it
// out of the kernel, also when only an address inside it is lifted.
func TestRemoveOfJustExpiredBan(t *testing.T) {
	for name, target := range map[string]netip.Prefix{"the ban": mp("203.0.113.0/24"), "inside it": mp("203.0.113.9/32")} {
		t.Run(name, func(t *testing.T) {
			fw, step := steppedFW(t)
			if err := fw.Add(KindBan, mp("203.0.113.0/24"), time.Hour); err != nil {
				t.Fatal(err)
			}
			step.Store(int64(2 * time.Hour))
			if o, err := fw.Overlap(target); err != nil || len(o.Covering) != 0 {
				t.Fatalf("overlap = %+v, %v", o, err)
			}
			if !hasStart(t, "ban4", netip.MustParseAddr("203.0.113.0")) {
				t.Fatal("the test needs the ban still in the kernel")
			}
			if err := fw.Remove(target); err != nil {
				t.Fatal(err)
			}
			if hasStart(t, "ban4", netip.MustParseAddr("203.0.113.0")) {
				t.Fatal("the kernel still blocks the address")
			}
		})
	}
}

// Every operation points the timer at the next deadline. After Close it must
// stay off, or Turret would go on changing the firewall while it shuts down.
func TestTimerStaysOffAfterClose(t *testing.T) {
	fw, _ := steppedFW(t)
	if err := fw.Add(KindBan, mp("203.0.113.8/32"), time.Second); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindBan, mp("203.0.113.9/32"), time.Second); err != nil { // as a late command would
		t.Fatal(err)
	}
	fw.mu.Lock()
	armed := fw.timer != nil
	fw.mu.Unlock()
	if armed {
		t.Fatal("the expiry timer runs after Close")
	}
	before := rulesetGen(t)
	fw.expire() // a callback that was already on its way
	time.Sleep(1500 * time.Millisecond)
	if n := rulesetGen(t) - before; n != 0 {
		t.Fatalf("%d changes after Close", n)
	}
}
