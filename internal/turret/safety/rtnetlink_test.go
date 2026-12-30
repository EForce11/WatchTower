package safety

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// attr is a netlink attribute with its padding.
func attr(typ uint16, data ...byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(data)))
	b = append(binary.NativeEndian.AppendUint16(b, typ), data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func ip(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func u32(n uint32) []byte { return binary.NativeEndian.AppendUint32(nil, n) }

// via is a struct rtvia.
func via(family uint16, addr string) []byte {
	return append(binary.NativeEndian.AppendUint16(nil, family), ip(addr)...)
}

// hop is a struct rtnexthop with attributes.
func hop(attrs ...[]byte) []byte {
	b := slices.Concat(attrs...)
	return append(append(binary.NativeEndian.AppendUint16(nil, uint16(8+len(b))), make([]byte, 6)...), b...)
}

func route(family, dstLen byte, attrs ...[]byte) []byte {
	return append(append([]byte{family, dstLen}, make([]byte, unix.SizeofRtMsg-2)...), slices.Concat(attrs...)...)
}

func nexthop(family byte, attrs ...[]byte) []byte {
	return append(append([]byte{family}, make([]byte, unix.SizeofNhmsg-1)...), slices.Concat(attrs...)...)
}

// answers replaces the kernel: lists has the messages for each request, by its
// type. errs come first, one for each request.
func answers(t *testing.T, lists map[uint16][][]byte, errs ...error) (asked map[uint16]int) {
	t.Helper()
	asked = map[uint16]int{}
	old := dump
	t.Cleanup(func() { dump = old })
	dump = func(get, _ uint16, _ nl.NetlinkRequestData, each func([]byte) error) error {
		asked[get]++
		for _, m := range lists[get] { // of all families, like a kernel without IPv6
			if err := each(m); err != nil {
				return err
			}
		}
		if len(errs) > 0 {
			err := errs[0]
			errs = errs[1:]
			return err
		}
		return nil
	}
	return asked
}

const (
	v4 = unix.AF_INET
	v6 = unix.AF_INET6
)

func TestGateways(t *testing.T) {
	objects := [][]byte{
		nexthop(v4, attr(unix.NHA_ID, u32(1)...), attr(unix.NHA_GATEWAY, ip("192.0.2.1")...)),
		nexthop(v6, attr(unix.NHA_ID, u32(2)...), attr(unix.NHA_GATEWAY, ip("2001:db8::2")...)),
		nexthop(0, attr(unix.NHA_ID, u32(3)...), attr(unix.NHA_GROUP, append(append(u32(1), 0, 0, 0, 0), append(u32(2), 0, 0, 0, 0)...)...)),
		nexthop(v4, attr(unix.NHA_ID, u32(4)...), attr(unix.NHA_OIF, u32(1)...)),
		nexthop(v4, attr(unix.NHA_ID, u32(5)...), attr(99, 1)),
		nexthop(0, attr(unix.NHA_ID, u32(6)...), attr(unix.NHA_GROUP, append(u32(77), 0, 0, 0, 0)...)),
		nexthop(0, attr(unix.NHA_ID, u32(7)...), attr(unix.NHA_GROUP, append(u32(7), 0, 0, 0, 0)...)),
	}
	for name, tc := range map[string]struct {
		routes [][]byte
		want   []string
		fails  string
	}{
		"none":         {},
		"IPv4":         {routes: [][]byte{route(v4, 0, attr(unix.RTA_GATEWAY, ip("192.0.2.9")...))}, want: []string{"192.0.2.9"}},
		"IPv6":         {routes: [][]byte{route(v6, 0, attr(unix.RTA_GATEWAY, ip("2001:db8::9")...))}, want: []string{"2001:db8::9"}},
		"not default":  {routes: [][]byte{route(v4, 24, attr(unix.RTA_GATEWAY, ip("192.0.2.9")...), attr(99))}},
		"other family": {routes: [][]byte{route(unix.AF_MPLS, 0, attr(unix.RTA_GATEWAY, 1, 2))}},
		"no gateway":   {routes: [][]byte{route(v4, 0, attr(unix.RTA_OIF, u32(1)...)), route(v4, 0, attr(unix.RTA_GATEWAY, 0, 0, 0, 0))}},
		"via inet6":    {routes: [][]byte{route(v4, 0, attr(unix.RTA_VIA, via(v6, "2001:db8::9")...))}, want: []string{"2001:db8::9"}},
		"multipath": {routes: [][]byte{route(v4, 0, attr(unix.RTA_MULTIPATH, slices.Concat(
			hop(attr(unix.RTA_GATEWAY, ip("192.0.2.1")...)),
			hop(),
			hop(attr(unix.RTA_VIA, via(v6, "2001:db8::9")...)),
			hop(attr(unix.RTA_FLOW, 1, 2, 3, 4), attr(unix.RTA_GATEWAY, ip("192.0.2.2")...)))...))},
			want: []string{"192.0.2.1", "2001:db8::9", "192.0.2.2"}},
		"nexthop object":      {routes: [][]byte{route(v4, 0, attr(rtaNHID, u32(1)...))}, want: []string{"192.0.2.1"}},
		"nexthop group":       {routes: [][]byte{route(v6, 0, attr(rtaNHID, u32(3)...))}, want: []string{"192.0.2.1", "2001:db8::2"}},
		"object without one":  {routes: [][]byte{route(v4, 0, attr(rtaNHID, u32(4)...))}},
		"group in itself":     {routes: [][]byte{route(v4, 0, attr(rtaNHID, u32(7)...))}},
		"unknown attribute":   {routes: [][]byte{route(v4, 0, attr(32, 1))}, fails: "unknown attribute 32"},
		"unknown in a hop":    {routes: [][]byte{route(v4, 0, attr(unix.RTA_MULTIPATH, hop(attr(32, 1))...))}, fails: "unknown attribute 32"},
		"unknown in object":   {routes: [][]byte{route(v4, 0, attr(rtaNHID, u32(5)...))}, fails: "unknown attribute 99"},
		"missing object":      {routes: [][]byte{route(v4, 0, attr(rtaNHID, u32(88)...))}, fails: "no nexthop object 88"},
		"missing member":      {routes: [][]byte{route(v4, 0, attr(rtaNHID, u32(6)...))}, fails: "no nexthop object 77"},
		"short gateway":       {routes: [][]byte{route(v4, 0, attr(unix.RTA_GATEWAY, 1, 2, 3))}, fails: "no address"},
		"IPv6 in IPv4":        {routes: [][]byte{route(v4, 0, attr(unix.RTA_GATEWAY, ip("2001:db8::9")...))}, fails: "no address"},
		"via unknown family":  {routes: [][]byte{route(v4, 0, attr(unix.RTA_VIA, via(258, "192.0.2.1")...))}, fails: "no address"},
		"short via":           {routes: [][]byte{route(v4, 0, attr(unix.RTA_VIA, 1))}, fails: "RTA_VIA"},
		"short id":            {routes: [][]byte{route(v4, 0, attr(rtaNHID, 1))}, fails: "RTA_NH_ID"},
		"short hop":           {routes: [][]byte{route(v4, 0, attr(unix.RTA_MULTIPATH, 1, 2, 3))}, fails: "hop"},
		"hop of length zero":  {routes: [][]byte{route(v4, 0, attr(unix.RTA_MULTIPATH, make([]byte, 8)...))}, fails: "hop"},
		"hop beyond the end":  {routes: [][]byte{route(v4, 0, attr(unix.RTA_MULTIPATH, append(binary.NativeEndian.AppendUint16(nil, 200), 0, 0, 0, 0, 0, 0)...))}, fails: "hop"},
		"attribute too long":  {routes: [][]byte{append(route(v4, 0), 200, 0, 5, 0)}, fails: "attribute"},
		"rest of a few bytes": {routes: [][]byte{append(route(v4, 0), 8, 0)}, fails: "attribute"},
		"short message":       {routes: [][]byte{{v4, 0, 0}}, fails: "short route"},
	} {
		t.Run(name, func(t *testing.T) {
			asked := answers(t, map[uint16][][]byte{unix.RTM_GETROUTE: tc.routes, unix.RTM_GETNEXTHOP: objects})
			got, err := systemGateways()
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) || got != nil {
					t.Fatalf("got %v, %v, want an error with %q", got, err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := make([]netip.Addr, 0, len(tc.want))
			for _, a := range tc.want {
				want = append(want, netip.MustParseAddr(a))
			}
			slices.SortFunc(got, netip.Addr.Compare)
			slices.SortFunc(want, netip.Addr.Compare)
			if !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			if n := asked[unix.RTM_GETNEXTHOP]; !strings.Contains(name, "object") && !strings.Contains(name, "group") && n != 0 {
				t.Errorf("asked %d times for nexthop objects: older kernels have none", n)
			}
		})
	}
}

func TestInterfaceAddrs(t *testing.T) {
	msg := func(family byte, attrs ...[]byte) []byte {
		return append(append([]byte{family}, make([]byte, unix.SizeofIfAddrmsg-1)...), slices.Concat(attrs...)...)
	}
	answers(t, map[uint16][][]byte{unix.RTM_GETADDR: {
		msg(v4, attr(unix.IFA_ADDRESS, ip("192.0.2.1")...), attr(unix.IFA_LOCAL, ip("192.0.2.2")...)), // point to point
		msg(v6, attr(unix.IFA_ADDRESS, ip("2001:db8::1")...)),
		msg(unix.AF_PHONET, attr(unix.IFA_LOCAL, 1)),
	}})
	got, err := systemInterfaceAddrs()
	if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("2001:db8::1/128")}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v, want %v", got, err, want)
	}
	for name, bad := range map[string][]byte{
		"no address":    msg(v4, attr(unix.IFA_LABEL, 'x')),
		"short address": msg(v4, attr(unix.IFA_LOCAL, 1, 2)),
		"short message": {v4, 0},
	} {
		answers(t, map[uint16][][]byte{unix.RTM_GETADDR: {bad}})
		if got, err := systemInterfaceAddrs(); err == nil {
			t.Errorf("%s: got %v and no error", name, got)
		}
	}
}

// A list that changed while it was written is never taken for a complete one.
func TestInterruptedDumps(t *testing.T) {
	addrMsg := append(make([]byte, unix.SizeofIfAddrmsg), attr(unix.IFA_LOCAL, ip("192.0.2.1")...)...)
	addrMsg[0] = v4
	lists := map[uint16][][]byte{
		unix.RTM_GETROUTE: {route(v4, 0, attr(unix.RTA_GATEWAY, ip("192.0.2.1")...))},
		unix.RTM_GETADDR:  {addrMsg},
	}
	for name, read := range map[string]func() (int, error){
		"addresses": func() (int, error) { l, err := systemInterfaceAddrs(); return len(l), err },
		"routes":    func() (int, error) { l, err := systemGateways(); return len(l), err },
	} {
		interrupted := slices.Repeat([]error{nl.ErrDumpInterrupted}, maxDumps)
		answers(t, lists, interrupted[1:]...)
		if n, err := read(); err != nil || n != 1 {
			t.Errorf("%s, right in the end: %d, %v", name, n, err)
		}
		answers(t, lists, interrupted...)
		if n, err := read(); !errors.Is(err, nl.ErrDumpInterrupted) || n != 0 {
			t.Errorf("%s, interrupted every time: %d, %v", name, n, err)
		}
		answers(t, lists, unix.EPERM)
		if n, err := read(); !errors.Is(err, unix.EPERM) || n != 0 {
			t.Errorf("%s, refused: %d, %v", name, n, err)
		}
		// Without IPv6. The same answer for IPv4 is an error.
		answers(t, lists, nil, unix.EOPNOTSUPP)
		if n, err := read(); err != nil || n != 1 {
			t.Errorf("%s, no IPv6: %d, %v", name, n, err)
		}
		answers(t, lists, unix.EOPNOTSUPP)
		if n, err := read(); err == nil {
			t.Errorf("%s, no IPv4: %d and no error", name, n)
		}
	}
}

// dump must report an interrupted or failed dump even when the callback saw no
// error, and prefer the dump error over a callback error so complete retries it.
func TestDumpErrors(t *testing.T) {
	cbErr := errors.New("bad message")
	for name, tc := range map[string]struct {
		iterErr error
		cbErr   error
		want    error
		seen    int
	}{
		"ok":                  {seen: 2},
		"interrupted, no bad": {iterErr: nl.ErrDumpInterrupted, want: nl.ErrDumpInterrupted, seen: 2},
		"interrupted and bad": {iterErr: nl.ErrDumpInterrupted, cbErr: cbErr, want: nl.ErrDumpInterrupted, seen: 1},
		"bad only":            {cbErr: cbErr, want: cbErr, seen: 1},
	} {
		t.Run(name, func(t *testing.T) {
			old := executeIter
			t.Cleanup(func() { executeIter = old })
			executeIter = func(_ *nl.NetlinkRequest, _ uint16, f func([]byte) bool) error {
				for range 2 {
					if !f([]byte{1}) {
						break
					}
				}
				return tc.iterErr
			}
			calls := 0
			err := dump(unix.RTM_GETROUTE, unix.RTM_NEWROUTE, &nl.RtMsg{}, func([]byte) error {
				calls++
				return tc.cbErr
			})
			if !errors.Is(err, tc.want) || calls != tc.seen {
				t.Fatalf("err = %v (want %v), calls = %d (want %d)", err, tc.want, calls, tc.seen)
			}
		})
	}
}
