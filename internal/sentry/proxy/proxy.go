// Package proxy finds the client of a request that came through trusted
// proxies (architecture.md, §3.3.7).
package proxy

import (
	"net/netip"
	"slices"
	"strings"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// maxHops is how many trusted proxies in a row a header may name.
const maxHops = 32

// Set is the proxies that are trusted. It is not changed after New. A nil *Set
// trusts nobody.
type Set struct {
	listed     []netip.Prefix // by the operator
	cloudflare []netip.Prefix // nil without the preset
}

// New returns the set of the prefixes that the operator listed, with the ranges
// of Cloudflare if cloudflare is true.
func New(trusted []netip.Prefix, cloudflare bool) *Set {
	s := &Set{listed: slices.Clone(trusted)}
	for i, p := range s.listed {
		// Addresses are compared unmapped, so the prefixes must be too.
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			s.listed[i] = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
	}
	if cloudflare {
		s.cloudflare = cloudflareRanges
	}
	return s
}

// Resolve sets the client of an event whose src is a trusted proxy. The proxy
// becomes via, and src the client that forwarded, the header X-Forwarded-For,
// names. If it names none, there is no src and attrs["client"] is "unknown": a
// proxy must never appear as the attacker. Any other event is left alone.
func (s *Set) Resolve(ev *synapsev1.Event, forwarded string) {
	if s == nil {
		return
	}
	peer, err := netip.ParseAddr(ev.GetSrc().GetIp())
	if err != nil {
		return
	}
	peer = peer.WithZone("").Unmap() // a Prefix contains no address with a zone
	c := chain{set: s}
	if !c.trusts(peer) {
		return
	}
	ev.Via = &synapsev1.Endpoint{Ip: peer.String(), Port: ev.Src.Port}
	ev.Src = c.client(forwarded)
	if ev.Src == nil {
		if ev.Attrs == nil {
			ev.Attrs = map[string]string{}
		}
		ev.Attrs["client"] = "unknown"
	}
}

// chain is the proxies that one request came through.
type chain struct {
	set        *Set
	cloudflare bool // one hop was trusted as Cloudflare's
}

// trusts reports whether a is a proxy of the chain, seen from its end.
//
// The ranges of Cloudflare also hold clients, such as Workers. Cloudflare
// appends such an address as that of the client, and what stands before it is
// the client's text. So only one hop is trusted for being in the ranges, and a
// Worker never. An address that the operator listed counts any number of times.
func (c *chain) trusts(a netip.Addr) bool {
	if contains(c.set.listed, a) {
		return true
	}
	if c.cloudflare || cloudflareWorkers.Contains(a) || !contains(c.set.cloudflare, a) {
		return false
	}
	c.cloudflare = true
	return true
}

// client returns the client that the header names, or nil. Only the end of the
// header is written by proxies, so it is read from right to left, and what is
// left of the first address that is not trusted is never looked at.
func (c *chain) client(forwarded string) *synapsev1.Endpoint {
	for range maxHops {
		i := strings.LastIndexByte(forwarded, ',')
		a, port, ok := entry(forwarded[i+1:])
		if !ok {
			return nil
		}
		if !c.trusts(a) {
			if contains(c.set.cloudflare, a) {
				return nil // a client in the ranges of Cloudflare
			}
			return &synapsev1.Endpoint{Ip: a.String(), Port: uint32(port)}
		}
		if i < 0 {
			break
		}
		forwarded = forwarded[:i]
	}
	return nil
}

// entry reads one entry of the header: an address, which may have a port, and
// brackets if it is IPv6. The port is 0 if there is none.
func entry(s string) (a netip.Addr, port uint16, ok bool) {
	s = strings.Trim(s, " ")
	a, err := netip.ParseAddr(s)
	if err != nil {
		if inner, found := strings.CutPrefix(s, "["); found && strings.HasSuffix(inner, "]") {
			a, err = netip.ParseAddr(strings.TrimSuffix(inner, "]"))
			if err == nil && !a.Is6() {
				return a, 0, false
			}
		} else {
			var ap netip.AddrPort
			ap, err = netip.ParseAddrPort(s)
			a, port = ap.Addr(), ap.Port()
		}
	}
	if err != nil || a.Zone() != "" || a.Unmap().IsUnspecified() {
		return a, 0, false
	}
	return a.Unmap(), port, true
}

func contains(prefixes []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
}
