package safety

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// This file reads the addresses and routes of the network namespace with
// rtnetlink. Each request waits for a lock that any user can hold
// (docs/architecture.md §9), so all of this runs only in a bounded.Call, which
// also opens the socket.

// maxDumps is how often a list that changed while the kernel wrote it is asked for.
const maxDumps = 5

// errChanged means that lists that belong together do not match.
var errChanged = errors.New("the routes changed while they were read")

// executeIter runs req against NETLINK_ROUTE; replaced in tests.
var executeIter = func(req *nl.NetlinkRequest, reply uint16, f func(msg []byte) bool) error {
	return req.ExecuteIter(unix.NETLINK_ROUTE, reply, f)
}

// dump asks for all objects of one family, or of all if the kernel does not know
// that one, and hands them to each. Replaced in tests.
var dump = func(get, reply uint16, header nl.NetlinkRequestData, each func(msg []byte) error) error {
	req := nl.NewNetlinkRequest(int(get), unix.NLM_F_DUMP)
	req.AddData(header)
	var bad error
	err := executeIter(req, reply, func(msg []byte) bool {
		bad = each(msg)
		return bad == nil
	})
	if err != nil { // first: an interrupted list is asked for again
		return err
	}
	return bad
}

// complete repeats read while the kernel says that what it read was changing.
func complete[T any](read func() ([]T, error)) (out []T, err error) {
	for range maxDumps {
		out, err = read()
		if !errors.Is(err, nl.ErrDumpInterrupted) && !errors.Is(err, errChanged) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// noIPv6 reports whether err is the answer of a kernel without that family.
func noIPv6(family uint8, err error) bool {
	return family == unix.AF_INET6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP))
}

var families = []uint8{unix.AF_INET, unix.AF_INET6}

// systemInterfaceAddrs returns the addresses of all interfaces.
func systemInterfaceAddrs() ([]netip.Prefix, error) {
	return complete(func() ([]netip.Prefix, error) {
		var out []netip.Prefix
		for _, family := range families {
			err := dump(unix.RTM_GETADDR, unix.RTM_NEWADDR, nl.NewIfAddrmsg(int(family)), func(msg []byte) error {
				if len(msg) < unix.SizeofIfAddrmsg {
					return errors.New("short address message")
				}
				if msg[0] != family {
					return nil // all families, see dump
				}
				a, err := parseIfAddr(msg[unix.SizeofIfAddrmsg:], family)
				if err == nil {
					out = append(out, netip.PrefixFrom(a, a.BitLen()))
				}
				return err
			})
			if err != nil && !noIPv6(family, err) {
				return nil, fmt.Errorf("list the interface addresses: %w", err)
			}
		}
		return out, nil
	})
}

// parseIfAddr returns the host's own address. IFA_ADDRESS is the one of the other
// end if there is also an IFA_LOCAL.
func parseIfAddr(attrs []byte, family uint8) (local netip.Addr, err error) {
	ad, err := netlink.NewAttributeDecoder(attrs)
	if err != nil {
		return local, err
	}
	var address netip.Addr
	for ad.Next() {
		var err error
		switch ad.Type() {
		case unix.IFA_LOCAL:
			local, err = addrOf(family, ad.Bytes())
		case unix.IFA_ADDRESS:
			address, err = addrOf(family, ad.Bytes())
		}
		if err != nil {
			return netip.Addr{}, err
		}
	}
	if err := ad.Err(); err != nil {
		return netip.Addr{}, err
	}
	if !local.IsValid() {
		local = address
	}
	if !local.IsValid() {
		return local, errors.New("an interface address without an address")
	}
	return local, nil
}

func addrOf(family uint8, b []byte) (netip.Addr, error) {
	a, ok := netip.AddrFromSlice(b)
	if !ok || (family != unix.AF_INET && family != unix.AF_INET6) || a.Is4() != (family == unix.AF_INET) {
		return netip.Addr{}, fmt.Errorf("%d bytes are no address of family %d", len(b), family)
	}
	return a, nil
}

// systemGateways returns every next hop of every default route, in all routing
// tables. Anything there that it does not understand is an error, because it
// could be one more.
func systemGateways() ([]netip.Addr, error) {
	return complete(func() ([]netip.Addr, error) {
		var h hops
		for _, family := range families {
			header := &nl.RtMsg{RtMsg: unix.RtMsg{Family: family}}
			err := dump(unix.RTM_GETROUTE, unix.RTM_NEWROUTE, header, func(msg []byte) error {
				if len(msg) < unix.SizeofRtMsg {
					return errors.New("short route message")
				}
				if msg[0] != family || msg[1] != 0 { // the length of the destination
					return nil
				}
				return h.parse(msg[unix.SizeofRtMsg:], family)
			})
			if err != nil && !noIPv6(family, err) {
				return nil, fmt.Errorf("list the default routes: %w", err)
			}
		}
		if len(h.objects) > 0 {
			if err := h.resolve(); err != nil {
				return nil, fmt.Errorf("list the nexthop objects: %w", err)
			}
		}
		return h.gateways, nil
	})
}

// hops are the next hops of routes.
type hops struct {
	gateways []netip.Addr
	objects  []uint32 // the ids of nexthop objects, which have gateways of their own
}

func (h *hops) add(a netip.Addr) {
	if !a.IsUnspecified() && !slices.Contains(h.gateways, a) {
		h.gateways = append(h.gateways, a)
	}
}

// Attributes of rtnetlink that package unix lacks.
const (
	rtaNHID = 30 // RTA_NH_ID
	lastRTA = 31 // RTA_FLOWLABEL, the last one of Linux 6.18
	lastNHA = 17 // NHA_HW_STATS_USED, the last one of Linux 6.18
)

// parse adds what the attributes of a route, or of one hop of it, lead to.
func (h *hops) parse(attrs []byte, family uint8) error {
	ad, err := netlink.NewAttributeDecoder(attrs)
	if err != nil {
		return err
	}
	for ad.Next() {
		b := ad.Bytes()
		var a netip.Addr
		var err error
		switch typ := ad.Type(); {
		case typ == unix.RTA_GATEWAY:
			if a, err = addrOf(family, b); err == nil {
				h.add(a)
			}
		case typ == unix.RTA_VIA: // of another family: struct rtvia
			if len(b) < 2 {
				return errors.New("short RTA_VIA")
			}
			if a, err = addrOf(uint8(min(nl.NativeEndian().Uint16(b), 255)), b[2:]); err == nil { //nolint:gosec // limited
				h.add(a)
			}
		case typ == unix.RTA_MULTIPATH:
			err = h.parseMultipath(b, family)
		case typ == rtaNHID:
			if len(b) != 4 {
				return errors.New("malformed RTA_NH_ID")
			}
			h.objects = append(h.objects, nl.NativeEndian().Uint32(b))
		case typ == unix.RTA_UNSPEC || typ > lastRTA:
			return fmt.Errorf("a default route has the unknown attribute %d", typ)
		}
		if err != nil {
			return err
		}
	}
	return ad.Err()
}

// parseMultipath reads a list of struct rtnexthop, each followed by attributes.
func (h *hops) parseMultipath(b []byte, family uint8) error {
	for len(b) > 0 {
		if len(b) < unix.SizeofRtNexthop {
			return errors.New("short hop of a route")
		}
		n := int(nl.NativeEndian().Uint16(b))
		if n < unix.SizeofRtNexthop || n > len(b) {
			return errors.New("malformed hop of a route")
		}
		if err := h.parse(b[unix.SizeofRtNexthop:n], family); err != nil {
			return err
		}
		b = b[min((n+3)&^3, len(b)):]
	}
	return nil
}

// object is a nexthop object: one hop, or a group of others.
type object struct {
	gateway netip.Addr
	members []uint32
	err     error // counts only if a default route uses it
}

// resolve adds the gateways of h.objects.
func (h *hops) resolve() error {
	all := map[uint32]object{}
	header := &nhMsg{}
	err := dump(unix.RTM_GETNEXTHOP, unix.RTM_NEWNEXTHOP, header, func(msg []byte) error {
		if len(msg) < unix.SizeofNhmsg {
			return errors.New("short nexthop message")
		}
		id, o := parseObject(msg[unix.SizeofNhmsg:], msg[0])
		if id == 0 {
			return errors.Join(errors.New("a nexthop object without an id"), o.err)
		}
		all[id] = o
		return nil
	})
	if err != nil {
		return err
	}
	seen := map[uint32]bool{}
	for todo := h.objects; len(todo) > 0; {
		id := todo[0]
		todo = todo[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		o, ok := all[id]
		if !ok {
			return fmt.Errorf("%w: there is no nexthop object %d", errChanged, id)
		}
		if o.err != nil {
			return fmt.Errorf("nexthop object %d: %w", id, o.err)
		}
		if o.gateway.IsValid() {
			h.add(o.gateway)
		}
		todo = append(slices.Clip(todo), o.members...)
	}
	return nil
}

// nhMsg is a struct nhmsg of zeros, which asks for all objects.
type nhMsg struct{}

func (*nhMsg) Len() int          { return unix.SizeofNhmsg }
func (*nhMsg) Serialize() []byte { return make([]byte, unix.SizeofNhmsg) }

func parseObject(attrs []byte, family uint8) (id uint32, o object) {
	ad, err := netlink.NewAttributeDecoder(attrs)
	if err != nil {
		return 0, object{err: err}
	}
	for ad.Next() {
		b := ad.Bytes()
		var err error
		switch typ := ad.Type(); {
		case typ == unix.NHA_ID && len(b) == 4:
			id = nl.NativeEndian().Uint32(b)
		case typ == unix.NHA_GATEWAY:
			o.gateway, err = addrOf(family, b)
		case typ == unix.NHA_GROUP: // a list of struct nexthop_grp
			if len(b)%unix.SizeofNexthopGrp != 0 {
				err = errors.New("malformed NHA_GROUP")
				break
			}
			for ; len(b) > 0; b = b[unix.SizeofNexthopGrp:] {
				o.members = append(o.members, nl.NativeEndian().Uint32(b))
			}
		case typ == unix.NHA_UNSPEC || typ > lastNHA:
			err = fmt.Errorf("unknown attribute %d", typ)
		}
		o.err = errors.Join(o.err, err)
	}
	o.err = errors.Join(o.err, ad.Err())
	return id, o
}
