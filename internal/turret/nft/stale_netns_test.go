//go:build netns

package nft

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const staleLimit = 64 << 10

// overfull returns a firewall with more bans than fit and an allow list that
// could not be updated, the bans in the kernel and the others.
func overfull(t *testing.T, extra ...Entry) (fw Firewall, in, out []Entry) {
	t.Helper()
	fw = ensured(t)
	LimitTransactions(t, staleLimit)
	bans := append(separateBans("20.0.0.0", 2000), extra...)
	if err := fw.Replace(bans); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	slices.SortStableFunc(bans, func(a, b Entry) int { return b.Deadline.Compare(a.Deadline) })
	n := len(setElems(t, "ban4")) / 2
	in, out = bans[:n], bans[n:]
	mustHoldExactly(t, "ban4", in)
	if err := fw.SetAllow([]netip.Prefix{{}}); err == nil {
		t.Fatal("SetAllow accepted an invalid prefix")
	}
	return fw, in, out
}

// Every way to rewrite a set, while the allow list may lack an address that a
// left-out ban covers.
func TestLeftOutBansStayOutWhileAllowListIsStale(t *testing.T) {
	// released checks that the bans come in once the allow list is current.
	released := func(t *testing.T, fw Firewall, remove Entry, all []Entry) {
		t.Helper()
		if err := fw.SetAllow([]netip.Prefix{mp("192.0.2.1/32")}); err != nil {
			t.Fatal(err)
		}
		if err := fw.Remove(remove.Prefix); err != nil {
			t.Fatal(err)
		}
		mustHoldWhatFits(t, fw, "ban4", all, staleLimit)
	}
	t.Run("remove", func(t *testing.T) {
		fw, in, out := overfull(t)
		for _, e := range in[:20] {
			if err := fw.Remove(e.Prefix); err != nil {
				t.Fatal(err)
			}
		}
		mustHoldExactly(t, "ban4", in[20:])
		if n := fw.Unenforced(); n != len(out) {
			t.Fatalf("Unenforced = %d, want %d", n, len(out))
		}
		// One that is left out can be lifted too, and does not come back.
		if err := fw.Remove(out[0].Prefix); err != nil {
			t.Fatal(err)
		}
		released(t, fw, in[20], slices.Concat(in[21:], out[1:]))
	})
	t.Run("expiry", func(t *testing.T) {
		short := Entry{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: time.Now().Add(4 * time.Second)}
		fw, in, out := overfull(t, short)
		LimitTransactions(t, 1<<17) // room for all
		before := rulesetGen(t)
		eventually(t, 30*time.Second, "the expiry rewrite", func() bool { return rulesetGen(t) != before })
		mustHoldExactly(t, "ban4", in)
		if n := fw.Unenforced(); n != len(out)-1 {
			t.Fatalf("Unenforced = %d, want %d", n, len(out)-1)
		}
	})
	t.Run("add", func(t *testing.T) {
		fw, in, out := overfull(t)
		LimitTransactions(t, 1<<17)
		added := Entry{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: time.Now().Add(time.Hour)}
		if err := fw.Add(KindBan, added.Prefix, time.Hour); err != nil {
			t.Fatal(err)
		}
		// The caller checked this one against the current protected addresses.
		out[0].Deadline = time.Now().Add(400 * time.Hour)
		if err := fw.Add(KindBan, out[0].Prefix, 400*time.Hour); err != nil {
			t.Fatal(err)
		}
		mustHoldExactly(t, "ban4", append(slices.Clone(in), added, out[0]))
	})
	t.Run("replace", func(t *testing.T) {
		fw, in, out := overfull(t)
		LimitTransactions(t, 1<<17)
		if err := fw.Replace(slices.Concat(in[1:], out)); !errors.Is(err, ErrAllowStale) {
			t.Fatalf("err = %v, want ErrAllowStale", err)
		}
		mustHoldExactly(t, "ban4", in[1:])
	})
	t.Run("lost answer", func(t *testing.T) {
		fw, in, out := overfull(t)
		undo := loseAnswers(t)
		if err := fw.Remove(in[0].Prefix); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
		}
		undo()
		if err := fw.Replace(slices.Concat(in[1:], out)); !errors.Is(err, ErrAllowStale) {
			t.Fatalf("err = %v, want ErrAllowStale", err)
		}
		mustHoldExactly(t, "ban4", in[1:])
		released(t, fw, in[1], slices.Concat(in[2:], out))
	})
}

// A left-out ban does not count as enforced because a wider one covers it: it
// would get an element of its own once the wider one is gone.
func TestLeftOutBanUnderWiderBanStaysOut(t *testing.T) {
	narrow := Entry{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: time.Now().Add(30 * time.Minute)} // ends first
	wide := func(ttl time.Duration) Entry {
		return Entry{Kind: KindBan, Prefix: mp("203.0.113.0/24"), Deadline: time.Now().Add(ttl)}
	}
	// under returns a firewall with room for all bans, narrow left out under w.
	under := func(t *testing.T, w Entry) (fw Firewall, in, out []Entry) {
		t.Helper()
		fw, in, out = overfull(t, narrow)
		if !slices.Contains(out, narrow) {
			t.Fatal("the test needs the narrow ban left out")
		}
		LimitTransactions(t, 1<<17)
		if err := fw.Add(KindBan, w.Prefix, time.Until(w.Deadline)); err != nil {
			t.Fatal(err)
		}
		return fw, in, out
	}
	sync := func(t *testing.T, fw Firewall, w Entry, in, out []Entry) {
		t.Helper()
		if err := fw.Replace(slices.Concat(in, out, []Entry{w})); !errors.Is(err, ErrAllowStale) {
			t.Fatalf("err = %v, want ErrAllowStale", err)
		}
		mustHoldExactly(t, "ban4", append(slices.Clone(in), w))
	}
	lift := func(t *testing.T, fw Firewall, w Entry) {
		t.Helper()
		if err := fw.Remove(w.Prefix); err != nil {
			t.Fatal(err)
		}
	}
	// released checks that narrow waits for the allow list, and only for that.
	released := func(t *testing.T, fw Firewall, in, out []Entry) {
		t.Helper()
		mustHoldExactly(t, "ban4", in)
		if n := fw.Unenforced(); n != len(out) {
			t.Fatalf("Unenforced = %d, want %d", n, len(out))
		}
		if err := fw.SetAllow([]netip.Prefix{mp("192.0.2.1/32")}); err != nil {
			t.Fatal(err)
		}
		if err := fw.Replace(slices.Concat(in, out)); err != nil {
			t.Fatal(err)
		}
		mustHoldExactly(t, "ban4", slices.Concat(in, out))
	}
	t.Run("wider one removed", func(t *testing.T) {
		w := wide(time.Hour)
		fw, in, out := under(t, w)
		sync(t, fw, w, in, out)
		sync(t, fw, w, in, out) // it is still known to be left out
		lift(t, fw, w)
		released(t, fw, in, out)
	})
	t.Run("wider one expires", func(t *testing.T) {
		w := wide(8 * time.Second)
		fw, in, out := under(t, w)
		sync(t, fw, w, in, out)
		eventually(t, 30*time.Second, "the expiry", func() bool { return !hasStart(t, "ban4", w.Prefix.Addr()) })
		released(t, fw, in, out)
	})
	t.Run("outlives the wider one", func(t *testing.T) {
		w := wide(20 * time.Minute)
		fw, in, out := under(t, w)
		sync(t, fw, w, in, out)
		lift(t, fw, w)
		released(t, fw, in, out)
	})
	// Which bans are left out is unknown then; the deadline tells.
	t.Run("outlives the wider one, lost answer", func(t *testing.T) {
		w := wide(20 * time.Minute)
		fw, in, out := under(t, w)
		undo := loseAnswers(t)
		if err := fw.Remove(in[0].Prefix); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
		}
		undo()
		sync(t, fw, w, in[1:], out)
		lift(t, fw, w)
		released(t, fw, in[1:], out)
	})
}

// A repeated ban needs no new room.
func TestAddAgainInFullSet(t *testing.T) {
	fw := ensured(t)
	LimitTransactions(t, staleLimit)
	bans := separateBans("20.0.0.0", 2000)
	if err := fw.Replace(bans); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	slices.SortStableFunc(bans, func(a, b Entry) int { return b.Deadline.Compare(a.Deadline) })
	n := len(setElems(t, "ban4")) / 2
	if err := fw.Add(KindBan, bans[0].Prefix, time.Minute); err != nil {
		t.Fatalf("shorter ban on an enforced prefix: %v", err)
	}
	mustHoldExactly(t, "ban4", bans[:n])
	bans[1].Deadline = time.Now().Add(500 * time.Hour)
	if err := fw.Add(KindBan, bans[1].Prefix, 500*time.Hour); err != nil {
		t.Fatalf("longer ban on an enforced prefix: %v", err)
	}
	mustHoldExactly(t, "ban4", bans[:n])

	// Recorded, but not in the kernel: no success may be reported.
	last := bans[len(bans)-1]
	if err := fw.Add(KindBan, last.Prefix, time.Minute); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v for a ban that is not enforced, want ErrTooLarge", err)
	}
	mustHoldExactly(t, "ban4", bans[:n])
	if u := fw.Unenforced(); u != len(bans)-n {
		t.Fatalf("Unenforced = %d, want %d", u, len(bans)-n)
	}
	// The number in the message is what the set holds.
	if err := fw.Add(KindBan, mp("203.0.113.9/32"), time.Hour); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), " 2000 entries") {
		t.Fatalf("err = %v, want ErrTooLarge naming 2000 entries", err)
	}
}
