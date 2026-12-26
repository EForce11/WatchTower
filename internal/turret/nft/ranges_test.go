package nft

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/nftables"
)

// The reference implementation of the never-shorten rule: look at every address
// of a small space on its own.

const refSize = 64 // addresses; the space ends where the address space ends

func refAddrs(v6 bool) []netip.Addr {
	a := netip.MustParseAddr("255.255.255.192")
	if v6 {
		a = netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffc0")
	}
	out := make([]netip.Addr, 0, refSize)
	for ; a.IsValid(); a = a.Next() {
		out = append(out, a)
	}
	return out
}

type refBan struct {
	p        netip.Prefix
	deadline time.Time
}

func refSegments(addrs []netip.Addr, bans []refBan, now time.Time) []segment {
	var out []segment
	open := false // the last segment ends at the current address
	for _, a := range addrs {
		var latest time.Time
		banned, forever := false, false
		for _, b := range bans {
			switch {
			case !b.p.Contains(a):
			case b.deadline.IsZero():
				banned, forever = true, true
			case b.deadline.After(now):
				banned = true
				if b.deadline.After(latest) {
					latest = b.deadline
				}
			}
		}
		if forever {
			latest = time.Time{}
		}
		if open && banned && out[len(out)-1].deadline.Equal(latest) {
			continue
		}
		if open {
			out[len(out)-1].hi, out[len(out)-1].open = a, false
		}
		if open = banned; banned {
			out = append(out, segment{span{lo: a, open: true}, latest})
		}
	}
	return out
}

func TestSegmentsMatchReference(t *testing.T) {
	const seed = 7
	rnd := rand.New(rand.NewPCG(seed, seed))
	now := time.Unix(1_700_000_000, 0)
	for round := range 4000 {
		addrs := refAddrs(round%2 == 1)
		rs := recordSet{}
		var bans []refBan
		for range rnd.IntN(24) {
			a := addrs[rnd.IntN(refSize)]
			b := refBan{p: netip.PrefixFrom(a, a.BitLen()-rnd.IntN(7)).Masked()}
			if s := rnd.IntN(10); s > 0 { // few different deadlines, so that some are equal; 1 and 2 are over
				b.deadline = now.Add(time.Duration(s-2) * time.Minute)
			}
			bans = append(bans, b)
			rs.add(prefixSpan(b.p), b.deadline)
		}
		want := refSegments(addrs, bans, now)
		got := rs.segments(now)
		if !slices.EqualFunc(got, want, func(a, b segment) bool { return a.span == b.span && a.deadline.Equal(b.deadline) }) {
			t.Fatalf("seed %d round %d: bans %v\n got %v\nwant %v", seed, round, bans, got, want)
		}
		for range 8 {
			a := addrs[rnd.IntN(refSize)]
			p := netip.PrefixFrom(a, a.BitLen()-rnd.IntN(7)).Masked()
			var until time.Time
			if m := rnd.IntN(8); m > 0 {
				until = now.Add(time.Duration(m) * time.Minute)
			}
			longEnough := func(s segment) bool {
				return s.deadline.IsZero() || (!until.IsZero() && !s.deadline.Before(until))
			}
			all := true
			for _, a := range addrs {
				all = all && (!p.Contains(a) || slices.ContainsFunc(want, func(s segment) bool { return s.covers(a) && longEnough(s) }))
			}
			if c := covered(got, prefixSpan(p), until); c != all {
				t.Fatalf("seed %d round %d: covered(%v, %s, %v) = %v", seed, round, got, p, until, c)
			}
		}
		assertPrefixes(t, addrs, got)
	}
}

func TestMaxSegmentsBoundsEveryPart(t *testing.T) {
	const seed = 11
	rnd := rand.New(rand.NewPCG(seed, seed))
	now := time.Unix(1_700_000_000, 0)
	addrs := refAddrs(false)
	for round := range 4000 {
		rs := recordSet{}
		for range rnd.IntN(16) {
			s := prefixSpan(netip.PrefixFrom(addrs[rnd.IntN(refSize)], 32-rnd.IntN(7)).Masked())
			if round%2 == 1 { // any range, as read from a kernel set
				i := rnd.IntN(refSize - 1)
				s = span{lo: addrs[i], hi: addrs[i+1+rnd.IntN(refSize-1-i)]}
			}
			var deadline time.Time
			if m := rnd.IntN(8); m > 0 {
				deadline = now.Add(time.Duration(m) * time.Minute)
			}
			rs.add(s, deadline)
		}
		bound := rs.maxSegments(now)
		for range 20 {
			part := recordSet{}
			for s, deadline := range rs {
				if rnd.IntN(3) > 0 {
					part[s] = deadline
				}
			}
			at := now.Add(time.Duration(rnd.IntN(4)) * time.Minute)
			if n := len(part.segments(at)); n > bound {
				t.Fatalf("seed %d round %d: %d segments, bound %d\n all %v\npart %v", seed, round, n, bound, rs, part)
			}
		}
	}
	// Exact for what bans usually are, so that no room is wasted.
	rs := recordSet{}
	for i := range 32 {
		rs.add(prefixSpan(netip.PrefixFrom(addrs[2*i], 32)), now.Add(time.Minute))
	}
	rs.add(prefixSpan(mp("255.255.255.0/24")), now.Add(time.Hour))
	if n := rs.maxSegments(now); n != 33 {
		t.Fatalf("bound = %d for 32 bans hidden under one, want 33", n)
	}
}

// assertPrefixes checks that the prefixes of every segment cover exactly it,
// without overlap.
func assertPrefixes(t *testing.T, addrs []netip.Addr, segs []segment) {
	t.Helper()
	for _, seg := range segs {
		ps := seg.prefixes()
		for _, a := range addrs {
			n := 0
			for _, p := range ps {
				if p.Contains(a) {
					n++
				}
			}
			if (n == 1) != seg.covers(a) || n > 1 {
				t.Fatalf("prefixes of %v = %v: %s is in %d of them", seg.span, ps, a, n)
			}
		}
	}
}

func TestSpanPrefixes(t *testing.T) {
	for _, tc := range []struct {
		lo, hi string // hi "" means open
		want   []netip.Prefix
	}{
		{"10.0.0.1", "10.0.0.2", []netip.Prefix{mp("10.0.0.1/32")}},
		{"10.0.0.1", "10.0.0.4", []netip.Prefix{mp("10.0.0.1/32"), mp("10.0.0.2/31")}},
		{"0.0.0.0", "", []netip.Prefix{mp("0.0.0.0/0")}},
		{"::1", "::3", []netip.Prefix{mp("::1/128"), mp("::2/128")}},
	} {
		s := span{lo: netip.MustParseAddr(tc.lo), open: tc.hi == ""}
		if tc.hi != "" {
			s.hi = netip.MustParseAddr(tc.hi)
		}
		if got := s.prefixes(); !slices.Equal(got, tc.want) {
			t.Errorf("[%s, %s): %v, want %v", tc.lo, tc.hi, got, tc.want)
		}
	}
}

// The nft tool leaves an end element at the all-zero address.
func TestParseSpansIgnoresZeroEnd(t *testing.T) {
	for _, tc := range []struct{ zero, ban string }{{"0.0.0.0", "10.0.0.1/32"}, {"::", "2001:db8::1/128"}} {
		zero := nftables.SetElement{Key: netip.MustParseAddr(tc.zero).AsSlice(), IntervalEnd: true}
		want := prefixSpan(mp(tc.ban))
		got, err := parseSpans(append(want.elems(0), zero), false)
		if err != nil || len(got) != 1 || got[0].span != want {
			t.Errorf("%s: spans = %+v, %v", tc.zero, got, err)
		}
	}
}
