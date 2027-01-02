package proxy

import (
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	nginx  = "172.18.0.2"  // listed
	edge   = "162.158.1.1" // Cloudflare
	warp   = "104.28.1.1"  // a client of WARP, not in the published ranges
	worker = "2a06:98c0:3600::103"
	within = "104.16.5.5" // a client in the IPv4 ranges of Cloudflare
	client = "203.0.113.9"
	forged = "198.51.100.1"
)

var listed = []netip.Prefix{
	netip.MustParsePrefix("172.18.0.0/16"),
	netip.MustParsePrefix("127.0.0.1/32"),
	netip.MustParsePrefix("fd00::/8"),
}

// header joins n times the entry behind what comes before.
func header(before, entry string, n int) string {
	return before + strings.Repeat(", "+entry, n)
}

func TestResolve(t *testing.T) {
	const unknown = "unknown"
	tests := []struct {
		name          string
		peer, header  string
		src           string // "": the event stays as it is
		noCloudflare  bool
		trustedInAlso string
	}{
		{name: "untrusted peer", peer: "203.0.113.5", header: forged},
		{name: "untrusted peer, no header", peer: "203.0.113.5"},
		{name: "one proxy", peer: nginx, header: forged + ", " + client, src: client},
		{name: "two hops", peer: nginx, header: client + ", 172.18.0.3", src: client},
		{name: "no spaces", peer: nginx, header: forged + "," + client + ",172.18.0.3", src: client},
		{name: "many spaces", peer: nginx, header: "  " + client + "   ", src: client},
		{name: "private client", peer: nginx, header: "10.0.0.7", src: "10.0.0.7"},

		{name: "garbage", peer: nginx, header: "garbage", src: unknown},
		{name: "garbage before the client", peer: nginx, header: "garbage, " + client, src: client},
		{name: "forged long header", peer: nginx, header: header(forged, "172.18.0.9", 100) + ", " + client, src: client},
		{name: "forged long header of junk", peer: nginx, header: header("x", "x", 100) + ", " + client, src: client},
		{name: "31 trusted hops", peer: nginx, header: header(client, "172.18.0.9", 31), src: client},
		{name: "32 trusted hops", peer: nginx, header: header(client, "172.18.0.9", 32), src: unknown},
		{name: "only trusted hops", peer: nginx, header: "172.18.0.3, 127.0.0.1", src: unknown},
		{name: "empty", peer: nginx, src: unknown},
		{name: "empty last entry", peer: nginx, header: client + ",", src: unknown},
		{name: "empty entry behind a hop", peer: nginx, header: client + ",, 172.18.0.3", src: unknown},
		{name: "unknown", peer: nginx, header: client + ", unknown", src: unknown},
		{name: "hidden", peer: nginx, header: client + ", _hidden, 172.18.0.3", src: unknown},
		{name: "unspecified IPv4", peer: nginx, header: "0.0.0.0", src: unknown},
		{name: "unspecified IPv6", peer: nginx, header: "::", src: unknown},
		{name: "unspecified mapped", peer: nginx, header: "::ffff:0.0.0.0", src: unknown},
		{name: "zone", peer: nginx, header: "fe80::1%eth0", src: unknown},
		{name: "zone with port", peer: nginx, header: "[fe80::1%eth0]:80", src: unknown},
		{name: "two addresses", peer: nginx, header: client + " " + forged, src: unknown},
		{name: "tab", peer: nginx, header: "\t" + client, src: unknown},
		{name: "IPv4 in brackets", peer: nginx, header: "[" + client + "]", src: unknown},
		{name: "open bracket", peer: nginx, header: "[2001:db8::1", src: unknown},
		{name: "bad port", peer: nginx, header: client + ":65536", src: unknown},
		{name: "empty port", peer: nginx, header: client + ":", src: unknown},

		{name: "port", peer: nginx, header: client + ":4711", src: client + ":4711"},
		{name: "IPv6", peer: nginx, header: "2001:DB8:0::1", src: "2001:db8::1"},
		{name: "IPv6 with port", peer: nginx, header: "[2001:db8::1]:4711", src: "[2001:db8::1]:4711"},
		{name: "IPv6 in brackets", peer: nginx, header: "[2001:db8::1]", src: "2001:db8::1"},
		{name: "hop with port", peer: nginx, header: client + ", 172.18.0.3:80", src: client},

		{name: "mapped peer", peer: "::ffff:172.18.0.2", header: client, src: client},
		{name: "mapped entry", peer: nginx, header: "::ffff:" + client, src: client},
		{name: "mapped entry with port", peer: nginx, header: "[::ffff:" + client + "]:4711", src: client + ":4711"},
		{name: "mapped hop", peer: nginx, header: client + ", ::ffff:172.18.0.3", src: client},
		{name: "mapped prefix", peer: "10.1.2.3", header: client, src: client, trustedInAlso: "::ffff:10.0.0.0/104"},
		{name: "mapped Cloudflare", peer: "::ffff:" + edge, header: client, src: client},
		{name: "mapped client in the ranges", peer: edge, header: forged + ", ::ffff:" + within, src: unknown},

		{name: "Cloudflare", peer: edge, header: forged + ", " + client, src: client},
		{name: "Cloudflare IPv6", peer: "2606:4700::1", header: client, src: client},
		{name: "Cloudflare behind nginx", peer: nginx, header: forged + ", " + client + ", " + edge, src: client},
		{name: "Cloudflare without preset", peer: edge, header: client, noCloudflare: true},
		{name: "Cloudflare entry without preset", peer: nginx, header: forged + ", " + edge, src: edge, noCloudflare: true},
		{name: "WARP behind Cloudflare", peer: edge, header: forged + ", " + warp, src: warp},
		{name: "WARP behind Cloudflare and nginx", peer: nginx, header: forged + ", " + warp + ", " + edge, src: warp},
		{name: "WARP direct", peer: warp, header: forged},
		{name: "Worker behind Cloudflare", peer: edge, header: forged + ", " + worker, src: unknown},
		{name: "Worker behind Cloudflare and nginx", peer: nginx, header: forged + ", " + worker + ", " + edge, src: unknown},
		{name: "client in the ranges", peer: edge, header: forged + ", " + within, src: unknown},
		{name: "listed hop between", peer: edge, header: forged + ", " + within + ", 172.18.0.3", src: unknown},
		{name: "Worker through a tunnel with preset", peer: "127.0.0.1", header: forged + ", " + worker, src: unknown},
		{name: "Worker direct", peer: worker, header: forged},
		// A tunnel client is listed and no address of Cloudflare's servers is
		// in the chain, so the preset takes another client in the ranges for
		// one. The preset is not for tunnels (architecture.md, §9).
		{name: "client in the ranges through a tunnel with preset", peer: "127.0.0.1", header: forged + ", " + within, src: forged},
		{name: "Worker through a tunnel", peer: "127.0.0.1", header: forged + ", " + worker, src: worker, noCloudflare: true},
		{name: "listed range of Cloudflare", peer: edge, header: client + ", " + within + ", " + within, src: client,
			trustedInAlso: "104.16.0.0/16"},
		{name: "listed address of Cloudflare does not use up the hop", peer: within, header: client + ", " + edge, src: client,
			trustedInAlso: within + "/32"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			trusted := listed
			if tt.trustedInAlso != "" {
				trusted = append([]netip.Prefix{netip.MustParsePrefix(tt.trustedInAlso)}, listed...)
			}
			ev := &synapsev1.Event{
				Src:   &synapsev1.Endpoint{Ip: tt.peer, Port: 50000},
				Attrs: map[string]string{"cut": "true"},
			}
			want := proto.Clone(ev).(*synapsev1.Event)
			if tt.src != "" {
				want.Via = &synapsev1.Endpoint{Ip: netip.MustParseAddr(tt.peer).Unmap().String(), Port: 50000}
				want.Src = nil
				if tt.src == unknown {
					want.Attrs["client"] = unknown
				} else {
					want.Src = endpoint(t, tt.src)
				}
			}
			New(trusted, !tt.noCloudflare).Resolve(ev, tt.header)
			if !proto.Equal(ev, want) {
				t.Errorf("Resolve(%q) from %s:\n got %v\nwant %v", tt.header, tt.peer, ev, want)
			}
		})
	}
}

func endpoint(t *testing.T, s string) *synapsev1.Endpoint {
	t.Helper()
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return &synapsev1.Endpoint{Ip: s}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return &synapsev1.Endpoint{Ip: host, Port: uint32(n)}
}

func TestResolveLeavesAlone(t *testing.T) {
	var none *Set
	for _, tt := range []struct {
		name string
		set  *Set
		ev   *synapsev1.Event
	}{
		{"no src", New(listed, true), &synapsev1.Event{Attrs: map[string]string{"src_host": "a.example"}}},
		{"no address", New(listed, true), &synapsev1.Event{Src: &synapsev1.Endpoint{Ip: "a.example"}}},
		{"nil set", none, &synapsev1.Event{Src: &synapsev1.Endpoint{Ip: nginx}}},
		{"empty set", New(nil, false), &synapsev1.Event{Src: &synapsev1.Endpoint{Ip: nginx}}},
	} {
		want := proto.Clone(tt.ev)
		tt.set.Resolve(tt.ev, client)
		if !proto.Equal(tt.ev, want) {
			t.Errorf("%s: got %v, want %v", tt.name, tt.ev, want)
		}
	}
}

func TestResolveNoAttrs(t *testing.T) {
	ev := &synapsev1.Event{Src: &synapsev1.Endpoint{Ip: nginx}}
	New(listed, false).Resolve(ev, "")
	if want := map[string]string{"client": "unknown"}; !maps.Equal(ev.Attrs, want) {
		t.Errorf("attrs = %v, want %v", ev.Attrs, want)
	}
}

func TestNewCopiesAndIsShared(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}
	s := New(trusted, true)
	trusted[0] = netip.MustParsePrefix("203.0.113.0/24")
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev := &synapsev1.Event{Src: &synapsev1.Endpoint{Ip: nginx}}
			s.Resolve(ev, client+", "+edge)
			if ev.GetSrc().GetIp() != client {
				t.Errorf("src = %v, want %s", ev.GetSrc(), client)
			}
		}()
	}
	wg.Wait()
}

func FuzzResolve(f *testing.F) {
	for _, peer := range []string{nginx, edge, within, warp, "203.0.113.5", "::ffff:127.0.0.1", "fe80::1%eth0", "x", ""} {
		for _, h := range []string{
			"", client, forged + ", " + warp, forged + ", " + worker + ", " + edge, "garbage, " + client,
			client + ",", "[2001:db8::1]:4711", "::ffff:172.18.0.3, ::ffff:" + edge, "fe80::1%eth0, ::",
			header(client, "172.18.0.9", 40),
		} {
			f.Add(peer, h, true)
			f.Add(peer, h, false)
		}
	}
	f.Fuzz(func(t *testing.T, peer, forwarded string, cloudflare bool) {
		s := New(listed, cloudflare)
		ev := &synapsev1.Event{Src: &synapsev1.Endpoint{Ip: peer, Port: 50000}}
		before := proto.Clone(ev)
		s.Resolve(ev, forwarded)

		trusted := func(a netip.Addr) bool {
			a = a.WithZone("").Unmap()
			return contains(listed, a) || cloudflare && contains(cloudflareRanges, a)
		}
		a, err := netip.ParseAddr(peer)
		if err != nil || !trusted(a) {
			if !proto.Equal(ev, before) {
				t.Fatalf("changed without a trusted peer: %v", ev)
			}
			return
		}
		if via := ev.GetVia(); via.GetIp() != a.WithZone("").Unmap().String() || via.GetPort() != 50000 {
			t.Fatalf("via = %v, want the peer %s", via, peer)
		}
		if ev.Src == nil {
			if ev.Attrs["client"] != "unknown" {
				t.Fatalf("no src and attrs %v", ev.Attrs)
			}
			return
		}
		src, err := netip.ParseAddr(ev.Src.Ip)
		if err != nil || !canonical(src, ev.Src.Ip) || trusted(src) {
			t.Fatalf("src = %q is trusted or not canonical", ev.Src.Ip)
		}
	})
}

func canonical(a netip.Addr, s string) bool {
	return a.String() == s && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified()
}
