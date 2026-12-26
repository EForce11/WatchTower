//go:build netns

package nft

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/config"
)

// separateBans returns n single-address bans with a gap after each one, so
// that nothing is merged, and with different deadlines.
func separateBans(first string, n int) []Entry {
	a := netip.MustParseAddr(first)
	end := time.Now().Add(time.Hour)
	out := make([]Entry, 0, n)
	for i := range n {
		out = append(out, Entry{Kind: KindBan, Prefix: netip.PrefixFrom(a, a.BitLen()), Deadline: end.Add(time.Duration(i%1000) * time.Minute)})
		a = a.Next().Next()
	}
	return out
}

// mustHoldExactly checks every span and deadline of a set in the kernel.
func mustHoldExactly(t *testing.T, set string, want []Entry) {
	t.Helper()
	now := time.Now()
	spans, err := parseSpans(setElems(t, set), false)
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	if len(spans) != len(want) {
		t.Fatalf("%s holds %d bans, want %d", set, len(spans), len(want))
	}
	want = slices.Clone(want)
	slices.SortFunc(want, func(a, b Entry) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	for i, s := range spans { // in address order
		if s.span != prefixSpan(want[i].Prefix) {
			t.Fatalf("%s: span %d is %+v, want %s", set, i, s.span, want[i].Prefix)
		}
		// Never early, except for the resolution of the kernel's timers. It may be
		// late by the time the transactions took, but the next deadline is a
		// minute away.
		left := want[i].Deadline.Add(expiryMargin)
		if s.expires < left.Sub(after)-20*time.Millisecond || s.expires > left.Sub(now)+30*time.Second {
			t.Fatalf("%s: %s expires in %v, want %v", set, want[i].Prefix, s.expires, left.Sub(now))
		}
	}
}

// requireSendBuffer skips t unless a transaction of size bytes can be sent.
func requireSendBuffer(t *testing.T, size int) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, size) != nil {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, size); err != nil {
			t.Fatal(err)
		}
	}
	got, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF)
	if err != nil {
		t.Fatal(err)
	}
	if got < size {
		testenv.Skip(t, fmt.Sprintf("the netlink send buffer is limited to %d bytes, need %d: raise net.core.wmem_max and rmem_max on the host (docs/ci.md)", got, size))
	}
}

func TestBansAtScale(t *testing.T) {
	for _, tc := range []struct {
		set, first, extra string
		n                 int
	}{
		// More than the default socket buffer takes, and possible everywhere.
		{"ban4", "20.0.0.0", "203.0.113.9/32", 5000},
		{"ban6", "2001:db8::", "2001:db9::9/128", 4000},
		{"ban4", "20.0.0.0", "203.0.113.9/32", 50_000},
		{"ban6", "2001:db8::", "2001:db9::9/128", 50_000},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.set, tc.n), func(t *testing.T) {
			if tc.n == 50_000 {
				requireSendBuffer(t, 8<<20)
			}
			timed := func(what string, f func() error) {
				t.Helper()
				start := time.Now()
				if err := f(); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				t.Logf("%s: %v", what, time.Since(start))
			}
			fw := ensured(t)
			bans := separateBans(tc.first, tc.n)
			timed("Replace", func() error { return fw.Replace(bans) })
			mustHoldExactly(t, tc.set, bans)

			extra := mp(tc.extra)
			timed("Add", func() error { return fw.Add(KindBan, extra, time.Hour) })
			if e := expiresOf(t, tc.set, extra.Addr()); e < 59*time.Minute {
				t.Fatalf("the added ban expires in %v", e)
			}
			timed("Remove", func() error { return fw.Remove(extra) })
			timed("Remove", func() error { return fw.Remove(bans[0].Prefix) })
			mustHoldExactly(t, tc.set, bans[1:])

			_ = fw.Close()
			timed("rebuild", func() error { restartedWith(t, FloodPolicy{Mode: config.FloodOff}); return nil })
			assertLayout(t, FloodPolicy{Mode: config.FloodOff})
			mustHoldExactly(t, tc.set, bans[1:])
		})
	}
}

// LimitTransactions makes every transaction over about size bytes too large. It
// is exported for the tests of package nft_test.
func LimitTransactions(t *testing.T, size int) (undo func()) {
	t.Helper()
	old := sendBuffer.Load()
	undo = func() { sendBuffer.Store(old) }
	t.Cleanup(undo)
	sendBuffer.Store(int64(size / 2)) // the kernel doubles it
	return undo
}

func unenforced(fw Firewall) int {
	n, _ := fw.Unenforced()
	return n
}

// mustHoldWhatFits checks that the kernel holds bans of want only, the ones that
// last longest, that they fill most of a transaction of limit bytes, and that
// the firewall knows the number of the others.
func mustHoldWhatFits(t *testing.T, fw Firewall, set string, want []Entry, limit int) {
	t.Helper()
	want = slices.Clone(want)
	slices.SortStableFunc(want, func(a, b Entry) int { return b.Deadline.Compare(a.Deadline) })
	n := len(setElems(t, set)) / 2
	if n > len(want) || n*52 < limit*9/10 {
		t.Fatalf("%s holds %d of %d bans, want most of what fits into %d bytes", set, n, len(want), limit)
	}
	mustHoldExactly(t, set, want[:n])
	if u := unenforced(fw); u != len(want)-n {
		t.Fatalf("Unenforced = %d, want %d", u, len(want)-n)
	}
}

func TestBanWithoutRoomChangesNothing(t *testing.T) {
	const limit = 80 << 10
	fw := ensured(t)
	undo := LimitTransactions(t, limit)
	bans := separateBans("20.0.0.0", 1550)
	if err := fw.Replace(bans); err != nil {
		t.Fatal(err)
	}
	added := 0
	var err error
	for _, e := range separateBans("30.0.0.0", 100) {
		if err = fw.Add(KindBan, e.Prefix, time.Until(e.Deadline)); err != nil {
			break
		}
		bans = append(bans, e)
		added++
	}
	if !errors.Is(err, ErrTooLarge) || added == 0 {
		t.Fatalf("err = %v after %d more bans, want ErrTooLarge", err, added)
	}
	mustHoldExactly(t, "ban4", bans)
	extra := mp("203.0.113.9/32")
	if err := fw.Add(KindBan, extra, time.Hour); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	// Longer is not more, and other sets are not affected.
	bans[0].Deadline = time.Now().Add(48 * time.Hour)
	if err := fw.Add(KindBan, bans[0].Prefix, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindPerm, extra, 0); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", bans)
	// Nothing of the failed bans is remembered.
	undo()
	if err := fw.Remove(bans[1].Prefix); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", slices.Delete(slices.Clone(bans), 1, 2))
}

// The estimate decides what is accepted, so it must be what the kernel sees.
func TestTransactionSizeIsExact(t *testing.T) {
	fw := ensured(t).(*nftFW)
	for i := range recordSets {
		w := &recordSets[i]
		for _, n := range []int{250, 251, 700} { // elements in one, two and more messages
			rs := recordSet{}
			first := "20.0.0.0"
			if w.v6 {
				first = "2001:db8::"
			}
			for _, e := range separateBans(first, n) {
				if !w.timeout {
					e.Deadline = time.Time{}
				}
				rs.add(prefixSpan(e.Prefix), e.Deadline)
			}
			size := w.maxSize(rs, time.Now())
			write := func(limit int) error {
				defer LimitTransactions(t, limit+32)()
				c, err := openConn()
				if err != nil {
					t.Fatal(err)
				}
				s, err := fw.set(c, ourTable(), w.name)
				if err != nil {
					t.Fatal(err)
				}
				return fw.write(c, time.Now(), 0, setContent{name: w.name, set: s, elems: rs.elements(w.interval, time.Now())})
			}
			if err := write(size); err != nil {
				t.Errorf("%s with %d entries does not fit into %d bytes: %v", w.name, n, size, err)
			}
			if err := write(size - 4); !errors.Is(err, ErrTooLarge) {
				t.Errorf("%s with %d entries: err = %v with less than %d bytes, want ErrTooLarge", w.name, n, err, size)
			}
		}
	}
}

// Every set fits, but not all of them together.
func TestReplaceFallsBackToOneTransactionPerSet(t *testing.T) {
	old := ensured(t)
	ban4 := separateBans("20.0.0.0", 1000)
	ban6 := separateBans("2001:db8::", 700)
	perm := Entry{Kind: KindPerm, Prefix: mp("203.0.113.9/32")}
	all := append(slices.Concat(ban4, ban6), perm)
	if err := old.Replace(all); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	LimitTransactions(t, 64<<10)
	fw := restarted(t)
	all = slices.Delete(all, 0, 1)
	if err := fw.Replace(all); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", ban4[1:])
	mustHoldExactly(t, "ban6", ban6)
	if !hasStart(t, "perm4", perm.Prefix.Addr()) || unenforced(fw) != 0 {
		t.Fatal("not everything is enforced")
	}
	if o, err := fw.Overlap(ban4[1].Prefix); err != nil || o.Merged || len(o.Covering) != 1 {
		t.Fatalf("overlap = %+v, %v", o, err)
	}
}

func TestBansHiddenUnderWiderOne(t *testing.T) {
	const limit = 64 << 10
	wide := Entry{Kind: KindBan, Prefix: mp("20.0.0.0/16"), Deadline: time.Now().Add(100 * 24 * time.Hour)}
	t.Run("add counts them", func(t *testing.T) {
		fw := ensured(t)
		LimitTransactions(t, limit)
		hidden := separateBans("20.0.0.0", 1200)
		if err := fw.Replace(append(hidden, wide)); err != nil {
			t.Fatal(err)
		}
		var err error
		added := 0
		for _, e := range separateBans("20.0.200.0", 200) {
			if err = fw.Add(KindBan, e.Prefix, time.Hour); err != nil {
				break
			}
			added++
		}
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v after %d hidden bans, want ErrTooLarge", err, added)
		}
		if err := fw.Remove(wide.Prefix); err != nil {
			t.Fatal(err)
		}
		if n := len(setElems(t, "ban4")) / 2; n != 1200+added || unenforced(fw) != 0 {
			t.Fatalf("%d bans in the kernel, %d unenforced, want all %d", n, unenforced(fw), 1200+added)
		}
	})
	hidden := separateBans("20.0.0.0", 2000)
	t.Run("removing the wide one", func(t *testing.T) {
		fw := ensured(t)
		LimitTransactions(t, limit)
		if err := fw.Replace(append(slices.Clone(hidden), wide)); err != nil { // they are hidden: this fits
			t.Fatal(err)
		}
		if err := fw.Add(KindBan, mp("203.0.113.9/32"), time.Hour); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v, want ErrTooLarge", err)
		}
		if err := fw.Remove(wide.Prefix); err != nil {
			t.Fatal(err)
		}
		mustHoldWhatFits(t, fw, "ban4", hidden, limit)
		// Room is used at once. The last one that fits is replaced by the next.
		n := len(setElems(t, "ban4")) / 2
		longest := slices.Clone(hidden)
		slices.SortStableFunc(longest, func(a, b Entry) int { return b.Deadline.Compare(a.Deadline) })
		if err := fw.Remove(longest[0].Prefix); err != nil {
			t.Fatal(err)
		}
		mustHoldExactly(t, "ban4", longest[1:n+1])
	})
}

func TestExpiryInSetThatIsTooLarge(t *testing.T) {
	const limit = 64 << 10
	hidden := separateBans("20.0.0.0", 2000)
	fw := ensured(t)
	LimitTransactions(t, limit)
	troubles := make(chan error, 100)
	fw.OnExpiry(func(err error) { troubles <- err })
	short := Entry{Kind: KindBan, Prefix: mp("20.0.0.0/16"), Deadline: time.Now().Add(3 * time.Second)}
	// A wide ban hides only bans that end before it, so its expiry uncovers
	// nothing. But the set can be too large for other reasons.
	if err := fw.Replace(append(slices.Clone(hidden), short)); err != nil && !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	before := rulesetGen(t)
	select {
	case err := <-troubles:
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v, want ErrTooLarge", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("OnExpiry was not called")
	}
	mustHoldWhatFits(t, fw, "ban4", hidden, limit)
	time.Sleep(3 * expiryInterval)
	if n := rulesetGen(t) - before; n != 1 {
		t.Fatalf("%d rewrites for one expiry", n)
	}
}

func TestFailedExpiryBacksOff(t *testing.T) {
	fw := ensured(t).(*nftFW)
	troubles := make(chan error, 100)
	fw.OnExpiry(func(err error) { troubles <- err })
	if err := fw.Add(KindBan, mp("203.0.113.9/32"), time.Second); err != nil {
		t.Fatal(err)
	}
	c := newConn(t)
	c.DelTable(inetTable(TableName))
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for range 3 {
		<-troubles
	}
	// The second attempt comes a second after the first, the third two later.
	if d := time.Since(start); d < 3*expiryInterval {
		t.Fatalf("three attempts in %v", d)
	}
}

func TestRebuildThatDoesNotFit(t *testing.T) {
	const limit = 128 << 10
	for _, tc := range []struct {
		name        string
		n           int
		restoreFits bool
	}{
		// 52 bytes a ban: with the layout too large, without it not.
		{"restore fits", 2450, true},
		{"restore does not fit", 4000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := ensured(t)
			bans := separateBans("20.0.0.0", tc.n)
			if err := old.Replace(bans); err != nil {
				t.Fatal(err)
			}
			if err := old.SetAllow([]netip.Prefix{mp("192.0.2.1/32")}); err != nil {
				t.Fatal(err)
			}
			_ = old.Close()

			LimitTransactions(t, limit)
			p := auditPolicy()
			p.SynRate++
			fw := newFWWith(t, p)
			count := fmt.Sprintf("%d ", tc.n)
			if err := fw.Ensure(); !errors.Is(err, ErrStateLost) || !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), count) {
				t.Fatalf("err = %v, want ErrStateLost with ErrTooLarge and the number of entries", err)
			}
			assertLayout(t, p)
			if !hasStart(t, "allow4", netip.MustParseAddr("192.0.2.1")) {
				t.Fatal("the allow entries were not kept")
			}
			if got := fw.Imported(); len(got) != tc.n {
				t.Fatalf("Imported returns %d entries, want all %d", len(got), tc.n)
			}
			err := fw.Replace(bans)
			if tc.restoreFits {
				if err != nil {
					t.Fatal(err)
				}
				mustHoldExactly(t, "ban4", bans)
				return
			}
			mustHoldWhatFits(t, fw, "ban4", bans, limit)
			if want := fmt.Sprintf("%d of %d ", unenforced(fw), tc.n); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want ErrTooLarge and %q", err, want)
			}
		})
	}
}

// The table is kept, so the kernel first holds older, merged bans.
func TestTooLargeReplaceOnKeptTable(t *testing.T) {
	const limit = 80 << 10
	old := ensured(t)
	bans := separateBans("20.0.0.0", 2000)
	bans[1].Deadline = bans[0].Deadline
	neighbor := Entry{Kind: KindBan, Prefix: mp("20.0.0.1/32"), Deadline: bans[0].Deadline} // between the two: one interval
	if err := old.Replace(append(slices.Clone(bans), neighbor)); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	fw := restarted(t)
	o, err := fw.Overlap(neighbor.Prefix)
	if err != nil || !o.Merged || len(o.Covering) != 1 || !slices.Equal(o.Covering[0].Prefixes, []netip.Prefix{mp("20.0.0.0/31"), mp("20.0.0.2/32")}) {
		t.Fatalf("overlap = %+v, %v, want the merged range", o, err)
	}
	undo := LimitTransactions(t, limit)
	bans[7].Deadline = bans[7].Deadline.Add(100 * time.Hour)
	perm := Entry{Kind: KindPerm, Prefix: mp("203.0.113.9/32")}
	err = fw.Replace(append(slices.Clone(bans), perm))
	mustHoldWhatFits(t, fw, "ban4", bans, limit)
	if want := fmt.Sprintf("%d of 2001 ", unenforced(fw)); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want ErrTooLarge and %q", err, want)
	}
	if !hasStart(t, "perm4", perm.Prefix.Addr()) {
		t.Fatal("a set that fits was not written")
	}
	if o, err := fw.Overlap(neighbor.Prefix); err != nil || o.Merged || len(o.Covering) != 0 || o.Inside != 0 {
		t.Fatalf("overlap = %+v, %v, want none", o, err)
	}
	undo()
	if err := fw.Replace(append(slices.Clone(bans), perm)); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", bans)
}

// loseAnswers makes the kernel drop the acknowledgements of large transactions,
// which it has committed by then.
func loseAnswers(t *testing.T) (undo func()) {
	t.Helper()
	old := receiveBuffer.Load()
	undo = func() { receiveBuffer.Store(old) }
	t.Cleanup(undo)
	receiveBuffer.Store(1) // the kernel raises it to its minimum
	return undo
}

func TestLostAnswerReloadsRecords(t *testing.T) {
	bans := separateBans("20.0.0.0", 5000)
	extra := Entry{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: time.Now().Add(time.Hour)}
	lost := func(t *testing.T) Firewall {
		t.Helper()
		fw := ensured(t)
		undo := loseAnswers(t)
		if err := fw.Replace(bans); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
		}
		undo()
		mustHoldExactly(t, "ban4", bans) // committed all the same
		return fw
	}
	t.Run("next change", func(t *testing.T) {
		fw := lost(t)
		if err := fw.Add(KindBan, extra.Prefix, time.Hour); err != nil {
			t.Fatal(err)
		}
		mustHoldExactly(t, "ban4", append(slices.Clone(bans), extra))
	})
	t.Run("remove", func(t *testing.T) {
		fw := lost(t)
		undo := loseAnswers(t)
		if err := fw.Remove(bans[0].Prefix); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
		}
		undo()
		if o, err := fw.Overlap(bans[0].Prefix); err != nil || len(o.Covering) != 0 {
			t.Fatalf("overlap = %+v, %v, want what the kernel holds", o, err)
		}
		if o, err := fw.Overlap(bans[1].Prefix); err != nil || len(o.Covering) != 1 || !o.Merged {
			t.Fatalf("overlap = %+v, %v, want what the kernel holds", o, err)
		}
	})
	t.Run("expiry goes on", func(t *testing.T) {
		fw := ensured(t)
		short := slices.Clone(bans)
		short[0].Deadline = time.Now().Add(3 * time.Second)
		undo := loseAnswers(t)
		if err := fw.Replace(short); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
		}
		undo()
		// The kernel alone would drop the start element, but not the end one.
		eventually(t, 30*time.Second, "the short ban to end", func() bool { return len(setElems(t, "ban4")) == 2*(len(bans)-1) })
	})
}

// Many bans that end shortly after each other must not cost a rewrite each.
func TestExpiryRewritesAreCoalesced(t *testing.T) {
	fw := ensured(t)
	start := time.Now()
	bans := separateBans("20.0.0.0", 100)
	for i := range bans {
		bans[i].Deadline = start.Add(time.Second + time.Duration(i)*20*time.Millisecond)
	}
	if err := fw.Replace(bans); err != nil {
		t.Fatal(err)
	}
	before := rulesetGen(t)
	eventually(t, 20*time.Second, "all bans to end", func() bool { return len(setElems(t, "ban4")) == 0 })
	if n, most := rulesetGen(t)-before, uint32(time.Since(start)/expiryInterval)+1; n > most {
		t.Fatalf("%d rewrites in %v, want at most %d", n, time.Since(start), most)
	}
}

// ---- reading sets changed by hand ------------------------------------------

// addByHand adds elements like the nft tool does.
func addByHand(t *testing.T, set string, timeouts bool, el ...nftables.SetElement) {
	t.Helper()
	c := newConn(t)
	if err := c.SetAddElements(&nftables.Set{Table: inetTable(TableName), Name: set, HasTimeout: timeouts}, el); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("add to %s: %v", set, err)
	}
}

// eachRestart runs f after a restart that keeps the table and after one that
// replaces it. start returns the new instance and what it logged.
func eachRestart(t *testing.T, f func(t *testing.T, start func() (Firewall, string))) {
	other := auditPolicy()
	other.SynRate++
	for name, p := range map[string]FloodPolicy{"table kept": auditPolicy(), "table replaced": other} {
		t.Run(name, func(t *testing.T) {
			_ = ensured(t).Close()
			f(t, func() (Firewall, string) {
				t.Helper()
				var logs bytes.Buffer
				fw, err := NewNFT(p, slog.New(slog.NewTextHandler(&logs, nil)))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = fw.Close() })
				if err := fw.Ensure(); err != nil {
					t.Fatal(err)
				}
				return fw, logs.String()
			})
		})
	}
}

func TestElementWithoutTimeoutIsKept(t *testing.T) {
	eachRestart(t, func(t *testing.T, start func() (Firewall, string)) {
		hand := []struct {
			set string
			p   netip.Prefix
		}{{"ban4", mp("203.0.113.0/24")}, {"ban6", mp("2001:db8::/64")}, {"ratelim4", mp("203.0.113.7/32")}, {"ratelim6", mp("2001:db8::7/128")}}
		for _, h := range hand {
			el := prefixSpan(h.p).elems(0)
			if strings.HasPrefix(h.set, "ratelim") {
				el = el[:1]
			}
			addByHand(t, h.set, true, el...)
		}
		fw, logs := start()
		imported := fw.Imported()
		for _, h := range hand {
			if !strings.Contains(logs, "set="+h.set) || !strings.Contains(logs, h.p.Addr().String()) {
				t.Errorf("%s %s is not in the log: %s", h.set, h.p, logs)
			}
			i := slices.IndexFunc(imported, func(e Entry) bool { return e.Prefix == h.p })
			if i < 0 {
				t.Errorf("%s not imported: %v", h.p, imported)
			} else if left := time.Until(imported[i].Deadline); left > maxUntimed || left < maxUntimed-time.Minute {
				t.Errorf("%s ends in %v, want %v", h.p, left, maxUntimed)
			}
		}
		if err := fw.Replace(imported); err != nil {
			t.Fatal(err)
		}
		for _, h := range hand {
			if e := expiresOf(t, h.set, h.p.Addr()); e > maxUntimed+expiryMargin || e < maxUntimed-time.Minute {
				t.Errorf("%s: %s expires in %v, want %v", h.set, h.p, e, maxUntimed)
			}
		}
	})
}

func TestZeroEndElementIsIgnored(t *testing.T) {
	eachRestart(t, func(t *testing.T, start func() (Firewall, string)) {
		for set, p := range map[string]string{
			"perm4": "203.0.113.9/32", "allow4": "192.0.2.1/32", "perm6": "2001:db8::9/128", "allow6": "2001:db8::1/128",
		} {
			zero := netip.IPv4Unspecified()
			if mp(p).Addr().Is6() {
				zero = netip.IPv6Unspecified()
			}
			addByHand(t, set, false, append(prefixSpan(mp(p)).elems(0), nftables.SetElement{Key: zero.AsSlice(), IntervalEnd: true})...)
		}
		fw, _ := start()
		if !hasStart(t, "allow4", netip.MustParseAddr("192.0.2.1")) || !hasStart(t, "allow6", netip.MustParseAddr("2001:db8::1")) {
			t.Fatal("allow entry lost")
		}
		for _, p := range []string{"203.0.113.10/32", "2001:db8::10/128"} {
			if err := fw.Add(KindPerm, mp(p), 0); err != nil {
				t.Fatal(err)
			}
		}
		// Neighbors were merged with what was there.
		if !hasStart(t, "perm4", netip.MustParseAddr("203.0.113.9")) || len(setElems(t, "perm4")) != 2 ||
			!hasStart(t, "perm6", netip.MustParseAddr("2001:db8::9")) {
			t.Fatalf("perm4 = %v, perm6 = %v", setElems(t, "perm4"), setElems(t, "perm6"))
		}
	})
}

// A table that cannot be compared is replaced, and the log says why.
func TestRebuildLogsComparisonError(t *testing.T) {
	c := newConn(t)
	unknown := nftables.SetDatatype{Name: "unknown", Bytes: 4}
	unknown.SetNFTMagic(63)
	if err := c.AddSet(&nftables.Set{Table: c.AddTable(inetTable(TableName)), Name: "odd", KeyType: unknown}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	fw, err := NewNFT(auditPolicy(), slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Flush(); _ = fw.Close() })
	if err := fw.Ensure(); err != nil && !errors.Is(err, ErrStateLost) {
		t.Fatal(err)
	}
	assertLayout(t, auditPolicy())
	if !strings.Contains(logs.String(), "could not determine data type") {
		t.Fatalf("log = %s", logs.String())
	}
}

// A longer deadline for a ban under a wider one takes more ranges. If they do
// not fit, no ban that is enforced may give way.
func TestExtendingABanPushesNoOtherOut(t *testing.T) {
	fw := ensured(t)
	SetHooks(Hooks{Limit: 124 + 2*52}) // two ranges
	t.Cleanup(func() { SetHooks(Hooks{}) })
	wide, inner, single := mp("203.0.0.0/16"), mp("203.0.113.0/30"), mp("203.0.113.1/32")
	if err := fw.Replace([]Entry{
		{Kind: KindBan, Prefix: wide, Deadline: time.Now().Add(2 * time.Hour)},
		{Kind: KindBan, Prefix: inner, Deadline: time.Now().Add(time.Hour)},
		{Kind: KindBan, Prefix: single, Deadline: time.Now().Add(90 * time.Minute)},
	}); err != nil {
		t.Fatal(err)
	}
	before := setElems(t, "ban4")
	if err := fw.Add(KindBan, inner, 24*time.Hour); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Add = %v, want ErrTooLarge", err)
	}
	if after := setElems(t, "ban4"); len(after) != len(before) || !bytes.Equal(after[0].Key, before[0].Key) {
		t.Errorf("the kernel held %v, now %v", before, after)
	}
	if n := unenforced(fw); n != 0 {
		t.Errorf("%d bans are not enforced", n)
	}
	// Refused means that nothing is recorded either.
	SetHooks(Hooks{})
	if err := fw.Remove(wide); err != nil {
		t.Fatal(err)
	}
	if n := len(setElems(t, "ban4")); n != 6 { // the single address and what is on both sides of it
		t.Fatalf("%d elements without the wide ban, want 6", n)
	}
	if err := fw.Add(KindBan, inner, 24*time.Hour); err != nil { // there is room now
		t.Fatal(err)
	}
}

// A longer deadline for a ban that is not enforced must not be reported as a
// success when there is still no room for it.
func TestExtendingALeftOutBanNeedsRoom(t *testing.T) {
	fw := ensured(t)
	SetHooks(Hooks{Limit: recordSpec("ban4").transactionSize(2, 2)}) // two separate bans
	t.Cleanup(func() { SetHooks(Hooks{}) })
	now := time.Now()
	bans := []Entry{
		{Kind: KindBan, Prefix: mp("203.0.113.1/32"), Deadline: now.Add(9 * time.Hour)},
		{Kind: KindBan, Prefix: mp("203.0.113.5/32"), Deadline: now.Add(8 * time.Hour)},
		{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: now.Add(2 * time.Hour)},
	}
	if err := fw.Replace(bans); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Replace = %v, want ErrTooLarge", err)
	}
	mustHoldExactly(t, "ban4", bans[:2])
	if err := fw.Add(KindBan, bans[2].Prefix, 3*time.Hour); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Add = %v, want ErrTooLarge", err)
	}
	mustHoldExactly(t, "ban4", bans[:2])
	if n := unenforced(fw); n != 1 {
		t.Errorf("%d bans are not enforced, want 1", n)
	}
}
