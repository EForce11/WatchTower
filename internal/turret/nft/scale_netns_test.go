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

// limitTransactions makes every transaction over size bytes too large.
func limitTransactions(t *testing.T, size int) (undo func()) {
	t.Helper()
	old := sendBuffer
	undo = func() { sendBuffer = old }
	t.Cleanup(undo)
	sendBuffer = size / 2 // the kernel doubles it
	return undo
}

func TestTooLargeChangeFailsAndChangesNothing(t *testing.T) {
	fw := ensured(t)
	bans := separateBans("20.0.0.0", 2000) // about 104 kB
	if err := fw.Replace(bans); err != nil {
		t.Fatal(err)
	}
	extra := mp("203.0.113.9/32")
	undo := limitTransactions(t, 80<<10)
	for what, err := range map[string]error{
		"Add":         fw.Add(KindBan, extra, time.Hour),
		"longer ban":  fw.Add(KindBan, bans[0].Prefix, 48*time.Hour),
		"Remove":      fw.Remove(bans[0].Prefix),
		"bigger list": fw.Replace(append(slices.Clone(bans), Entry{Kind: KindPerm, Prefix: extra})),
	} {
		if !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: err = %v, want ErrTooLarge", what, err)
		} else if what == "bigger list" && !strings.Contains(err.Error(), "1 of 2001 ") {
			t.Errorf("%s: err = %v, want the number of entries that are not enforced", what, err)
		}
	}
	mustHoldExactly(t, "ban4", bans)
	// Other sets are not affected.
	if err := fw.Add(KindPerm, extra, 0); err != nil {
		t.Fatal(err)
	}
	// Nothing of the failed changes is remembered either.
	undo()
	if err := fw.Add(KindBan, extra, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw.Remove(extra); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", bans)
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

			limitTransactions(t, limit)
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
			if want := fmt.Sprintf("%d of %d ", tc.n, tc.n); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want ErrTooLarge and %q", err, want)
			}
			if err := fw.Add(KindBan, mp("203.0.113.9/32"), time.Hour); err != nil {
				t.Fatalf("firewall unusable: %v", err)
			}
		})
	}
}

// The table is kept, so the kernel holds the older, merged bans.
func TestTooLargeReplaceOnKeptTable(t *testing.T) {
	old := ensured(t)
	bans := separateBans("20.0.0.0", 2000)
	neighbor := Entry{Kind: KindBan, Prefix: mp("20.0.0.1/32"), Deadline: bans[0].Deadline} // 20.0.0.0 has the same deadline
	bans[1].Deadline = bans[0].Deadline                                                     // and 20.0.0.2 too: one interval
	if err := old.Replace(append(slices.Clone(bans), neighbor)); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	fw := restarted(t)
	undo := limitTransactions(t, 80<<10)
	longer := slices.Clone(bans)
	longer[7].Deadline = longer[7].Deadline.Add(time.Hour)
	longer = append(longer, Entry{Kind: KindPerm, Prefix: mp("203.0.113.9/32")})
	// One is not enforced for long enough, one not at all.
	if err := fw.Replace(longer); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "2 of 2001 ") {
		t.Fatalf("err = %v, want ErrTooLarge and 2 of 2001", err)
	}
	o, err := fw.Overlap(mp("20.0.0.1/32"))
	if err != nil || !o.Merged || len(o.Covering) != 1 || !slices.Equal(o.Covering[0].Prefixes, []netip.Prefix{mp("20.0.0.0/31"), mp("20.0.0.2/32")}) {
		t.Fatalf("overlap = %+v, %v, want the merged range", o, err)
	}
	undo()
	if err := fw.Replace(longer); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", longer[:2000])
	if o, err := fw.Overlap(mp("20.0.0.1/32")); err != nil || o.Merged || len(o.Covering) != 0 || o.Inside != 0 {
		t.Fatalf("overlap = %+v, %v, want none", o, err)
	}
}

// loseAnswers makes the kernel drop the acknowledgements of large transactions,
// which it has committed by then.
func loseAnswers(t *testing.T) (undo func()) {
	t.Helper()
	old := receiveBuffer
	undo = func() { receiveBuffer = old }
	t.Cleanup(undo)
	receiveBuffer = 1 // the kernel raises it to its minimum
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
		if o, err := fw.Overlap(bans[0].Prefix); err != nil || len(o.Covering) != 0 || !o.Merged {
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
