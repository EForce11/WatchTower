package safety

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

// reads makes the gateways and the interface addresses come from these lists, one
// for each read. The last one goes on. An empty one is an error.
func (f *fixture) reads(lists ...[]string) {
	next := func() func() ([]netip.Addr, error) {
		left := lists
		return func() ([]netip.Addr, error) {
			l := left[0]
			if len(left) > 1 {
				left = left[1:]
			}
			if len(l) == 0 {
				return nil, errors.New("boom")
			}
			as := make([]netip.Addr, 0, len(l))
			for _, s := range l {
				as = append(as, netip.MustParseAddr(s))
			}
			return as, nil
		}
	}
	f.src.Gateways = next()
	addrs := next()
	f.src.InterfaceAddrs = func() (ps []netip.Prefix, _ error) {
		as, err := addrs()
		for _, a := range as { // others than the gateways
			b := a.As4()
			b[0]++
			ps = append(ps, netip.PrefixFrom(netip.AddrFrom4(b), 24))
		}
		return ps, err
	}
}

// both expects the gateways and the interface addresses, see reads.
func both(t *testing.T, p *Protected, want bool, last ...int) {
	t.Helper()
	for _, n := range last {
		expect(t, p, want, fmt.Sprintf("198.18.0.%d", n), fmt.Sprintf("199.18.0.%d", n))
	}
}

func gw(last ...int) (out []string) {
	for _, n := range last {
		out = append(out, fmt.Sprintf("198.18.0.%d", n))
	}
	return out
}

// The kernel does not always say that a list changed while it wrote it. So one
// list that lacks an address proves nothing.
func TestAddressesMissingInOneList(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	advance := f.clock()

	// At the start nothing is known, so it reads until there is nothing new.
	f.reads(gw(1), gw(2), gw(1, 3), gw(2), gw(9))
	p := f.next(t, readTimeout)
	both(t, p, true, 1, 2, 3)
	both(t, p, false, 9)
	f.src.Previous = nil
	f.reads(gw(1), gw(2), gw(3), gw(4), gw(5), gw(6)) // not for ever
	p = f.next(t, readTimeout)
	both(t, p, true, 1, 2, 3, 4, 5)
	both(t, p, false, 6)

	// Later, what either of two reads has is there.
	f.reads(gw(1), gw(2), gw(3))
	p = f.next(t, readTimeout)
	both(t, p, true, 1, 2)
	f.reads(gw(1), gw(1, 2))
	f.next(t, readTimeout)
	f.next(t, readTimeout)
	advance(Hold)
	p = f.next(t, readTimeout)
	both(t, p, true, 1, 2)
	both(t, p, false, 3, 4, 5)

	// Missing in one refresh is not enough, however long that is ago. No answer does
	// not count.
	advance(Hold)
	f.reads(gw(1))
	both(t, f.next(t, readTimeout), true, 1, 2)
	f.reads(nil)
	both(t, f.next(t, readTimeout), true, 1, 2)
	f.reads(gw(1), nil) // half an answer is none
	both(t, f.next(t, readTimeout), true, 1, 2)
	f.reads(gw(2))
	both(t, f.next(t, readTimeout), true, 1, 2)
	f.reads(gw(1))
	both(t, f.next(t, readTimeout), true, 1, 2) // it was there in between
	advance(Hold)
	p = f.next(t, readTimeout)
	both(t, p, true, 1)
	both(t, p, false, 2)
}

func TestKeptGatewaysDoNotCount(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	advance := f.clock()
	some := func(net int) (out []string) {
		for i := range maxGateways {
			out = append(out, fmt.Sprintf("198.18.%d.%d", net, i))
		}
		return out
	}
	stable := "198.18.99.99"
	f.reads(append(some(1)[1:], stable))
	f.next(t, readTimeout)
	f.reads(some(2))
	p := f.next(t, readTimeout)
	if len(p.Missing()) != 0 {
		t.Fatalf("missing = %q: new bans would be refused", p.Missing())
	}
	expect(t, p, true, stable, "198.18.1.1", "198.18.2.0", "198.18.2.255")

	// Too many: the ones known for longest come first, also if they were missing.
	f.reads(append(some(3), append(some(2), stable)...))
	for range 3 {
		advance(Hold)
		p = f.next(t, readTimeout)
		if !slices.Contains(p.Missing(), fromRoutes) {
			t.Fatalf("missing = %q", p.Missing())
		}
		expect(t, p, true, stable, "198.18.2.0")
		if n := len(p.files[fileGateways].last); n > 2*maxGateways {
			t.Fatalf("%d gateways", n)
		}
	}
	if n := len(p.files[fileGateways].last); n != maxGateways {
		t.Fatalf("%d gateways, want %d", n, maxGateways)
	}
}
