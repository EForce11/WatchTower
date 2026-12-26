//go:build netns

package nft

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

// lowPolicy has rates a test can exceed at once and a short block. Its
// connection limit stays out of the way of the tests of the other meters.
func lowPolicy(mode config.FloodMode) FloodPolicy {
	return FloodPolicy{
		Mode: mode, SynRate: 20, SynBurst: 20, PktRate: 200, PktBurst: 200,
		ConnLimit: 10000, BlockFor: 3 * time.Second,
	}
}

// releaseSlack is how much later than block_for a source may be released.
const releaseSlack = 2 * time.Second

// family is one address family of the test network.
type family struct {
	name              string
	server            string // A
	host, other       string // B: the source under test and a bystander
	container         string // C
	suffix            string // of the set names
	hostPfx, otherPfx netip.Prefix
}

var families = []family{
	{"ipv4", "10.99.0.1", bHost, bOther, "10.98.0.2", "4", mp("10.99.0.2/32"), mp("10.99.0.3/32")},
	{"ipv6", "fd99::1", "fd99::2", "fd99::3", "fd98::2", "6", mp("fd99::2/128"), mp("fd99::3/128")},
}

func eachFamily(t *testing.T, f func(t *testing.T, fam *family)) {
	t.Helper()
	for i := range families {
		t.Run(families[i].name, func(t *testing.T) { f(t, &families[i]) })
	}
}

func floodFW(t *testing.T, p FloodPolicy) Firewall {
	t.Helper()
	fw := newFWWith(t, p)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	return fw
}

func offenders(t *testing.T, fw Firewall) []Offender {
	t.Helper()
	os, err := fw.Offenders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return os
}

func isOffender(t *testing.T, fw Firewall, m Meter, addr string) bool {
	t.Helper()
	return slices.ContainsFunc(offenders(t, fw), func(o Offender) bool {
		return o.Meter == m && o.Addr == netip.MustParseAddr(addr)
	})
}

func mustOffend(t *testing.T, fw Firewall, m Meter, addr string) {
	t.Helper()
	if !isOffender(t, fw, m, addr) {
		t.Fatalf("%s is not a %s offender: %+v", addr, m, offenders(t, fw))
	}
}

func mustHaveNoOffenders(t *testing.T, fw Firewall) {
	t.Helper()
	if os := offenders(t, fw); len(os) != 0 {
		t.Fatalf("unexpected offenders %+v", os)
	}
}

// echoIn serves TCP echo in p's netns (nil: the current one).
func echoIn(t *testing.T, p *peer, ip string) string {
	t.Helper()
	var l net.Listener
	listen := func() (err error) {
		l, err = net.Listen("tcp", net.JoinHostPort(ip, "0"))
		return err
	}
	if err := inNS(p, listen); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

// udpIn binds a UDP socket in p's netns that echoes, or stays silent.
func udpIn(t *testing.T, p *peer, ip string, echo bool) string {
	t.Helper()
	var c net.PacketConn
	listen := func() (err error) {
		c, err = net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
		return err
	}
	if err := inNS(p, listen); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if echo {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = c.WriteTo(buf[:n], from)
			}
		}()
	}
	return c.LocalAddr().String()
}

func inNS(p *peer, f func() error) error {
	if p == nil {
		return f()
	}
	return p.in(f)
}

func mustOpen(t *testing.T, p *peer, network, local, addr string) net.Conn {
	t.Helper()
	c, err := p.open(network, local, addr)
	if err != nil {
		t.Fatalf("%s %s -> %s: %v", network, local, addr, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// synBurst sends n connection attempts without waiting for any answer.
func (p *peer) synBurst(n int, local, addr string) error {
	src, err := netip.ParseAddr(local)
	if err != nil {
		return err
	}
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		return err
	}
	af := unix.AF_INET
	if src.Is6() {
		af = unix.AF_INET6
	}
	return p.in(func() error {
		for range n {
			fd, err := unix.Socket(af, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			err = unix.Bind(fd, sockaddr(src, 0))
			if err == nil {
				err = unix.Connect(fd, sockaddr(dst.Addr(), int(dst.Port())))
			}
			_ = unix.Close(fd) // the SYN is out; closing stops retransmissions
			if err != nil && err != unix.EINPROGRESS {
				return err
			}
		}
		return nil
	})
}

func sockaddr(a netip.Addr, port int) unix.Sockaddr {
	if a.Is4() {
		return &unix.SockaddrInet4{Addr: a.As4(), Port: port}
	}
	return &unix.SockaddrInet6{Addr: a.As16(), Port: port}
}

func mustSynBurst(t *testing.T, p *peer, local, addr string) {
	t.Helper()
	if err := p.synBurst(60, local, addr); err != nil {
		t.Fatal(err)
	}
}

// udpBurst sends n datagrams that nobody answers.
func udpBurst(t *testing.T, p *peer, n int, local, addr string) {
	t.Helper()
	c := mustOpen(t, p, "udp", local, addr)
	for range n {
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
}

// mustLast fails if a block that began at or after since is already over
// clearly before blockFor has passed.
func mustLast(t *testing.T, since time.Time, blockFor time.Duration) {
	t.Helper()
	const margin = 500 * time.Millisecond
	if d := time.Since(since); d < blockFor-margin {
		t.Fatalf("block ended %v after the last flood packets, want about %v", d, blockFor)
	}
}

// mustReleaseWithin keeps connecting every 500 ms until it succeeds.
func mustReleaseWithin(t *testing.T, p *peer, local, addr string, d time.Duration) {
	t.Helper()
	start := time.Now()
	for {
		attempt := time.Now()
		if p.dialFrom(local, addr) == nil {
			t.Logf("released after %v", time.Since(start).Round(time.Millisecond))
			return
		}
		if time.Since(start) > d {
			t.Fatalf("%s still blocked after %v", local, time.Since(start))
		}
		time.Sleep(time.Until(attempt.Add(dialTimeout)))
	}
}

func TestOffendersStopsWhenCanceled(t *testing.T) {
	fw := floodFW(t, lowPolicy(config.FloodAudit))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fw.Offenders(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestSynFloodAudit(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	fw := floodFW(t, lowPolicy(config.FloodAudit))
	eventually(t, 10*time.Second, "the flood to be recorded", func() bool {
		mustSynBurst(t, p, bHost, addr)
		return isOffender(t, fw, MeterSYN, bHost)
	})
	// Still flooding, and nothing is dropped.
	for i := range 20 {
		mustSynBurst(t, p, bHost, addr)
		if err := p.dialFrom(bHost, addr); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	mustOffend(t, fw, MeterSYN, bHost)
}

// The SYN rate is judged per source, and a block ends block_for after the
// flood does even though the client keeps retrying below every threshold.
func TestSynFloodEnforceAndRetryDoesNotExtendBlock(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		addr := echoIn(t, nil, fam.server)
		pol := lowPolicy(config.FloodEnforce)
		fw := floodFW(t, pol)
		mustReachFrom(t, p, fam.host, addr)
		mustHaveNoOffenders(t, fw)

		flood := time.Now()
		mustSynBurst(t, p, fam.host, addr)
		mustOffend(t, fw, MeterSYN, fam.host)
		mustBeBlockedFrom(t, p, fam.host, addr)
		mustReachFrom(t, p, fam.other, addr)
		// The failed dial above is part of the retrying; the block started
		// before it, so this bound is generous only by that dial.
		mustReleaseWithin(t, p, fam.host, addr, pol.BlockFor+releaseSlack)
		mustLast(t, flood, pol.BlockFor)
	})
}

// The meters see packets of a blocked source: the block outlives block_for
// while the flood continues, and ends after it.
func TestSustainedFloodStaysBlocked(t *testing.T) {
	p := newPeer(t)
	addr := echoIn(t, nil, "10.99.0.1")
	pol := lowPolicy(config.FloodEnforce)
	fw := floodFW(t, pol)
	mustSynBurst(t, p, bHost, addr)
	mustOffend(t, fw, MeterSYN, bHost)
	var last time.Time
	for end := time.Now().Add(2*pol.BlockFor + pol.BlockFor/2); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		last = time.Now()
		// 200 SYN/s unless the machine is ten times too slow.
		if err := p.synBurst(10, bHost, addr); err != nil {
			t.Fatal(err)
		}
		mustOffend(t, fw, MeterSYN, bHost)
	}
	mustBeBlockedFrom(t, p, bHost, addr)
	mustReleaseWithin(t, p, bHost, addr, pol.BlockFor+releaseSlack)
	mustLast(t, last, pol.BlockFor)
}

func TestPacketFloodEnforce(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		addr := echoIn(t, nil, fam.server)
		sink := udpIn(t, nil, fam.server, false)
		fw := floodFW(t, lowPolicy(config.FloodEnforce))
		udpBurst(t, p, 100, fam.host, sink)
		mustHaveNoOffenders(t, fw) // below the burst
		udpBurst(t, p, 1000, fam.host, sink)
		mustOffend(t, fw, MeterPkt, fam.host)
		mustBeBlockedFrom(t, p, fam.host, addr)
		mustReachFrom(t, p, fam.other, addr)
	})
}

// udpFlows sends n datagrams from as many source ports: n new connections.
func (p *peer) udpFlows(t *testing.T, n int, local, addr string) {
	t.Helper()
	if err := p.newFlows(n, 0, local, addr); err != nil {
		t.Fatal(err)
	}
}

// newFlows is udpFlows with a pause after each datagram.
func (p *peer) newFlows(n int, pause time.Duration, local, addr string) error {
	src, dst := netip.MustParseAddr(local), netip.MustParseAddrPort(addr)
	af := unix.AF_INET
	if src.Is6() {
		af = unix.AF_INET6
	}
	return p.in(func() error {
		fds := make([]int, 0, n) // kept open, so that no port is used twice
		defer func() {
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
		}()
		for range n {
			fd, err := unix.Socket(af, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			fds = append(fds, fd)
			if err := unix.Bind(fd, sockaddr(src, 0)); err != nil {
				return err
			}
			if err := unix.Sendto(fd, []byte("x"), 0, sockaddr(dst.Addr(), int(dst.Port()))); err != nil {
				return err
			}
			time.Sleep(pause)
		}
		return nil
	})
}

// received waits until a silent UDP socket of the test got n datagrams and
// fails if it does not: something dropped them.
func received(t *testing.T, c net.PacketConn, n int) {
	t.Helper()
	buf := make([]byte, 16)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for i := range n {
		if _, _, err := c.ReadFrom(buf); err != nil {
			t.Fatalf("datagram %d of %d: %v", i+1, n, err)
		}
	}
}

func listenUDP(t *testing.T, ip string) net.PacketConn {
	t.Helper()
	c, err := net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestPacketFloodAudit(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		addr := echoIn(t, nil, fam.server)
		sink := listenUDP(t, fam.server)
		fw := floodFW(t, lowPolicy(config.FloodAudit))
		eventually(t, 10*time.Second, "the flood to be recorded", func() bool {
			udpBurst(t, p, 1000, fam.host, udpIn(t, nil, fam.server, false))
			return isOffender(t, fw, MeterPkt, fam.host)
		})
		// Few enough for the socket's buffer: whatever is missing was dropped.
		udpBurst(t, p, 50, fam.host, sink.LocalAddr().String())
		received(t, sink, 50)
		mustReachFrom(t, p, fam.host, addr)
		mustOffend(t, fw, MeterPkt, fam.host)
	})
}

func TestConnLimitAudit(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		addr := echoIn(t, nil, fam.server)
		pol := lowPolicy(config.FloodAudit)
		pol.ConnLimit = 10
		pol.BlockFor = time.Minute
		fw := floodFW(t, pol)
		held := make([]net.Conn, 0, 3*pol.ConnLimit)
		for i := range 3 * pol.ConnLimit {
			if i == pol.ConnLimit {
				mustHaveNoOffenders(t, fw) // exactly at the limit
			}
			held = append(held, mustOpen(t, p, "tcp", fam.host, addr))
		}
		mustOffend(t, fw, MeterConn, fam.host)
		for _, c := range held {
			pingPong(t, c, 1)
		}
	})
}

// countBefore puts a counter right before the statement that adds to set, so it
// sees every packet that gets there. Call it before Ensure.
func countBefore(t *testing.T, fw Firewall, set string) {
	t.Helper()
	impl, ok := fw.(*nftFW)
	if !ok {
		t.Fatal("NewNFT returned another type")
	}
	for i := range impl.layout.rules {
		r := &impl.layout.rules[i]
		if at := meterIndex(r.exprs, set); at >= 0 {
			r.exprs = slices.Insert(slices.Clone(r.exprs), at, expr.Any(&expr.Counter{}))
		}
	}
}

// counted returns what the counter of countBefore saw in the input chain.
func counted(t *testing.T, set string) uint64 {
	t.Helper()
	rules, err := newConn(t).GetRules(inetTable(TableName), &nftables.Chain{Name: "input"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		at := meterIndex(r.Exprs, set)
		if at < 0 {
			continue
		}
		c, ok := r.Exprs[at-1].(*expr.Counter)
		if !ok {
			t.Fatalf("no counter in %s", describeRule(r.Exprs))
		}
		return c.Packets
	}
	t.Fatalf("no rule uses %s", set)
	return 0
}

// The kernel walks the list of a source's connections for every new one it
// counts. In audit nothing is dropped, so without a bound a single source could
// keep a CPU core busy.
func TestListedSourceIsNotCounted(t *testing.T) {
	const flows = 300
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		pol := lowPolicy(config.FloodAudit)
		pol.ConnLimit = 10
		pol.BlockFor = time.Minute
		fw := newFWWith(t, pol)
		set := "fgconn" + fam.suffix
		countBefore(t, fw, set)
		if err := fw.Ensure(); err != nil {
			t.Fatal(err)
		}
		sink := listenUDP(t, fam.server)
		for range flows / 50 {
			p.udpFlows(t, 50, fam.host, sink.LocalAddr().String())
			received(t, sink, 50) // audit drops nothing
		}
		mustOffend(t, fw, MeterConn, fam.host)
		// The one over the limit lists the source.
		if got, want := counted(t, set), uint64(pol.ConnLimit)+1; got != want {
			t.Fatalf("%d of %d connections were counted, want %d", got, flows, want)
		}
	})
}

// addSources gives the peer n more addresses and returns them.
func (p *peer) addSources(t *testing.T, fam *family, n int) []string {
	t.Helper()
	h, err := netlink.NewHandleAt(p.ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	l, err := h.LinkByName("wtb0")
	if err != nil {
		t.Fatal(err)
	}
	format, bits := "10.99.0.%d", 24
	if fam.suffix == "6" {
		format, bits = "fd99::1:%d", 64
	}
	out := make([]string, 0, n)
	for i := range n {
		ip := fmt.Sprintf(format, 100+i)
		a := &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(bits, netip.MustParseAddr(ip).BitLen())}, Flags: unix.IFA_F_NODAD}
		if err := h.AddrAdd(l, a); err != nil {
			t.Fatal(err)
		}
		out = append(out, ip)
	}
	return out
}

// Many sources, each below conn_limit, must not add up to an unbounded number of
// list walks. What is over the total limit passes uncounted, the other meters
// still see it, and the meter works again after the flood.
func TestConnMeterTotalIsLimited(t *testing.T) {
	const sources, flows, perSecond, burst = 100, 40, 250, 250
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		addrs := p.addSources(t, fam, sources)
		pol := auditPolicy()
		pol.ConnLimit = 100
		fw := newFWWith(t, pol)
		set := "fgconn" + fam.suffix
		countBefore(t, fw, set)
		if err := fw.Ensure(); err != nil {
			t.Fatal(err)
		}
		sink := listenUDP(t, fam.server)
		start := time.Now()
		for _, a := range addrs {
			p.udpFlows(t, flows, a, sink.LocalAddr().String())
			received(t, sink, flows) // an uncounted connection passes
		}
		elapsed := time.Since(start)
		got, limit := counted(t, set), uint64(burst+perSecond*elapsed.Seconds())+1
		t.Logf("%d of %d new connections in %v were counted, at most %d allowed", got, sources*flows, elapsed.Round(time.Millisecond), limit)
		if sources*flows < 2*limit {
			t.Fatal("too slow: proves nothing")
		}
		if got < burst || got > limit {
			t.Fatalf("counted %d, want %d to %d", got, burst, limit)
		}
		mustHaveNoOffenders(t, fw)
		for _, a := range addrs {
			if !hasStart(t, "fgpkt"+fam.suffix, netip.MustParseAddr(a)) {
				t.Fatalf("the packet meter missed %s", a)
			}
		}

		time.Sleep(burst * time.Second / perSecond) // the full burst is available again
		p.udpFlows(t, int(pol.ConnLimit), fam.host, sink.LocalAddr().String())
		mustHaveNoOffenders(t, fw) // exactly at the limit
		// One more would do, but it can get a source port of the ones before, which
		// the kernel still knows. That is no new connection.
		p.udpFlows(t, int(pol.ConnLimit)+1, fam.host, sink.LocalAddr().String())
		mustOffend(t, fw, MeterConn, fam.host)
	})
}

// A source that another meter blocks must not use up what the connection meter
// can count, or a flood would hide all other sources from it.
func TestBlockedFlooderLeavesRoomInConnMeter(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		tcp, udp := echoIn(t, nil, fam.server), udpIn(t, nil, fam.server, false)
		// Thousands of new connections per second; the meter counts 250.
		for meter, flood := range map[Meter]func() error{
			MeterSYN: func() error { return p.synBurst(200, fam.host, tcp) },
			MeterPkt: func() error { return p.newFlows(200, 0, fam.host, udp) },
		} {
			t.Run(string(meter), func(t *testing.T) {
				pol := lowPolicy(config.FloodEnforce)
				pol.ConnLimit, pol.PktBurst, pol.BlockFor = 100, 50, time.Minute
				fw := floodFW(t, pol)
				if err := flood(); err != nil {
					t.Fatal(err)
				}
				mustOffend(t, fw, meter, fam.host)
				stop, done := make(chan struct{}), make(chan error, 1)
				go func() {
					for {
						select {
						case <-stop:
							done <- nil
							return
						default:
						}
						if err := flood(); err != nil {
							done <- err
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}()
				// The bystander stays below the packet meter.
				err := p.newFlows(int(pol.ConnLimit)+1, 6*time.Millisecond, fam.other, udp)
				close(stop)
				if err := errors.Join(err, <-done); err != nil {
					t.Fatal(err)
				}
				mustOffend(t, fw, MeterConn, fam.other)
				if isOffender(t, fw, MeterPkt, fam.other) || isOffender(t, fw, MeterConn, fam.host) {
					t.Fatalf("offenders = %+v", offenders(t, fw))
				}
			})
		}
		// The other two meters go on: a block lasts while the flood does.
		t.Run("still metered", func(t *testing.T) {
			pol := lowPolicy(config.FloodEnforce)
			pol.BlockFor = time.Minute
			fw := floodFW(t, pol)
			mustSynBurst(t, p, fam.host, tcp)
			mustOffend(t, fw, MeterSYN, fam.host)
			udpBurst(t, p, 1000, fam.host, udp)
			mustOffend(t, fw, MeterPkt, fam.host)
			before := offenders(t, fw)[0].Expires // of the SYN block
			time.Sleep(time.Second)
			mustSynBurst(t, p, fam.host, tcp)
			if d := offenders(t, fw)[0].Expires.Sub(before); d < 500*time.Millisecond {
				t.Fatalf("a flood during the block extended it by %v, want about a second", d)
			}
		})
	})
}

// meterIndex returns where exprs adds to the given set, or -1.
func meterIndex(exprs []expr.Any, set string) int {
	return slices.IndexFunc(exprs, func(e expr.Any) bool {
		d, ok := e.(*expr.Dynset)
		return ok && d.SetName == set
	})
}

func TestConnLimitEnforce(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		addr := echoIn(t, nil, fam.server)
		pol := lowPolicy(config.FloodEnforce)
		pol.ConnLimit = 10
		fw := floodFW(t, pol)
		held := make([]net.Conn, 0, pol.ConnLimit)
		for range pol.ConnLimit {
			held = append(held, mustOpen(t, p, "tcp", fam.host, addr))
		}
		mustHaveNoOffenders(t, fw) // exactly at the limit
		listed := time.Now()
		mustBeBlockedFrom(t, p, fam.host, addr)
		mustOffend(t, fw, MeterConn, fam.host)
		mustReachFrom(t, p, fam.other, addr)

		// Further attempts do not extend the block: a listed source is not counted.
		ends := offenders(t, fw)[0].Expires
		time.Sleep(time.Second)
		if err := p.synBurst(5, fam.host, addr); err != nil {
			t.Fatal(err)
		}
		for _, o := range offenders(t, fw) {
			if o.Expires.Sub(ends) > 500*time.Millisecond {
				t.Fatalf("the block was extended by %v", o.Expires.Sub(ends))
			}
		}
		eventually(t, pol.BlockFor+releaseSlack, "conn block to end", func() bool { return len(offenders(t, fw)) == 0 })
		mustLast(t, listed, pol.BlockFor)
		// It is judged again at once: still over the limit, nothing gets through.
		mustBeBlockedFrom(t, p, fam.host, addr)
		mustOffend(t, fw, MeterConn, fam.host)
		// The dropped attempts do not count for good: once a held connection is
		// gone there is room for one more.
		pingPong(t, held[0], 1) // the held connections survived the block
		_ = held[0].Close()
		mustReleaseWithin(t, p, fam.host, addr, 2*pol.BlockFor+releaseSlack)
	})
}

func TestAllowedSourceNeverMetered(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	sink := udpIn(t, nil, "10.99.0.1", false)
	fw := floodFW(t, lowPolicy(config.FloodEnforce))
	if err := fw.SetAllow([]netip.Prefix{mp("10.99.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		if err := p.dialFrom(bHost, addr); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	mustSynBurst(t, p, bHost, addr)
	udpBurst(t, p, 1000, bHost, sink)
	mustHaveNoOffenders(t, fw)
	for _, set := range []string{"fgsyn4", "fgpkt4", "fgconn4"} {
		if hasStart(t, set, netip.MustParseAddr(bHost)) {
			t.Errorf("allowed source was metered in %s", set)
		}
	}
	mustReachFrom(t, p, bHost, addr)
}

// pingPong sends n one-byte messages, each after the answer to the previous
// one, so every message is a packet of its own whatever the offloads do.
func pingPong(t *testing.T, c net.Conn, n int) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	buf := []byte{'x'}
	for i := range n {
		if _, err := c.Write(buf); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("answer %d: %v", i, err)
		}
	}
}

func rxPackets(t *testing.T) uint64 {
	t.Helper()
	l, err := netlink.LinkByName("wta0")
	if err != nil {
		t.Fatal(err)
	}
	return l.Attrs().Statistics.RxPackets
}

// In both chains only packets outside established connections count.
func TestPacketMeterIgnoresEstablished(t *testing.T) {
	const messages = 5000
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		c := newContainer(t, p)
		direct := func(_ *testing.T, _, addr string) string { return addr }
		for _, at := range []struct {
			chain string
			ns    *peer
			ip    string
			via   func(t *testing.T, network, to string) string
		}{{"input", nil, fam.server, direct}, {"forward", c, fam.container, publish}} {
			t.Run(at.chain, func(t *testing.T) {
				pol := lowPolicy(config.FloodEnforce)
				pol.BlockFor = time.Minute // an offender would still be listed at the end
				fw := floodFW(t, pol)
				for network, addr := range map[string]string{
					"tcp": at.via(t, "tcp", echoIn(t, at.ns, at.ip)),
					"udp": at.via(t, "udp", udpIn(t, at.ns, at.ip, true)),
				} {
					conn := mustOpen(t, p, network, fam.host, addr)
					before, start := rxPackets(t), time.Now()
					pingPong(t, conn, messages)
					got, allowed := rxPackets(t)-before, 200+200*time.Since(start).Seconds()
					if float64(got) < 2*allowed {
						t.Fatalf("%s: only %d packets where the meter allows %.0f: proves nothing", network, got, allowed)
					}
					t.Logf("%s: %d packets, a counting meter would allow %.0f", network, got, allowed)
					mustHaveNoOffenders(t, fw)
				}
				// Control: the same number of packets that nobody answers.
				udpBurst(t, p, messages, fam.host, at.via(t, "udp", udpIn(t, at.ns, at.ip, false)))
				mustOffend(t, fw, MeterPkt, fam.host)
			})
		}
	})
}

func TestRateLimitIsPerSource(t *testing.T) {
	const probes = 20
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		addr := udpIn(t, nil, fam.server, true)
		fw := floodFW(t, FloodPolicy{Mode: config.FloodOff}) // not part of the Flood Guard
		host := mustOpen(t, p, "udp", fam.host, addr)
		other := mustOpen(t, p, "udp", fam.other, addr)
		// Neighbor discovery of the limited address must not need the bucket.
		pingPong(t, host, 1)
		pingPong(t, other, 1)
		// probe interleaves both sources and returns how many answers each got
		// and the most a 2/s burst 4 bucket can have let through.
		probe := func() (h, o, limit int) {
			start := time.Now()
			for range probes {
				for _, c := range []net.Conn{host, other} {
					if _, err := c.Write([]byte("x")); err != nil {
						t.Fatal(err)
					}
				}
			}
			limit = 5 + int(2*time.Since(start).Seconds())
			return answers(host), answers(other), limit
		}
		if err := fw.Add(KindRateLimit, fam.hostPfx, time.Minute); err != nil {
			t.Fatal(err)
		}
		if h, o, limit := probe(); h < 1 || h > limit || o != probes {
			t.Fatalf("answers: limited %d (want 1..%d), other %d (want %d)", h, limit, o, probes)
		}
		// Limiting the other source too gives it a full bucket of its own,
		// while the first one's is still nearly empty.
		if err := fw.Add(KindRateLimit, fam.otherPfx, time.Minute); err != nil {
			t.Fatal(err)
		}
		h, o, limit := probe()
		if o < 4 || o > limit || h > limit {
			t.Fatalf("answers: %d and %d, want at most %d each and a full burst for the second", h, o, limit)
		}
	})
}

// answers counts the datagrams that arrive until none does for a while.
func answers(c net.Conn) int {
	buf := make([]byte, 16)
	for n := 0; ; n++ {
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := c.Read(buf); err != nil {
			return n
		}
	}
}

// A full meter set fails open.
func TestFullMeterFailsOpen(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	fw := newFWWith(t, lowPolicy(config.FloodEnforce))
	impl, ok := fw.(*nftFW)
	if !ok {
		t.Fatal("NewNFT returned another type")
	}
	for i := range impl.layout.sets {
		if impl.layout.sets[i].name == "fgsyn4" {
			impl.layout.sets[i].size = 1
		}
	}
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	mustReachFrom(t, p, bOther, addr) // takes the only slot
	mustSynBurst(t, p, bHost, addr)
	if isOffender(t, fw, MeterSYN, bHost) {
		t.Fatal("a source without a meter element became an offender")
	}
	mustReachFrom(t, p, bHost, addr)
	mustSynBurst(t, p, bOther, addr)
	mustOffend(t, fw, MeterSYN, bOther)
}

func TestOffendersListing(t *testing.T) {
	t.Run("expiry", func(t *testing.T) {
		p := newPeer(t)
		addr, addr6 := listenA(t), echoIn(t, nil, "fd99::1")
		pol := lowPolicy(config.FloodAudit)
		fw := floodFW(t, pol)
		mustHaveNoOffenders(t, fw)
		before := time.Now()
		mustSynBurst(t, p, bHost, addr)
		mustSynBurst(t, p, "fd99::2", addr6)
		got := offenders(t, fw)
		after := time.Now()
		if len(got) != 2 || got[0].Addr != netip.MustParseAddr(bHost) || got[1].Addr != netip.MustParseAddr("fd99::2") {
			t.Fatalf("offenders = %+v", got)
		}
		for _, o := range got {
			if o.Expires.Before(before.Add(pol.BlockFor-time.Second)) || o.Expires.After(after.Add(pol.BlockFor)) {
				t.Errorf("%s expires %v after the burst began, want about %v", o.Addr, o.Expires.Sub(before), pol.BlockFor)
			}
		}
		eventually(t, pol.BlockFor+releaseSlack, "offenders to expire", func() bool { return len(offenders(t, fw)) == 0 })
	})
	t.Run("mapped address is plain IPv4", func(t *testing.T) {
		fw := floodFW(t, lowPolicy(config.FloodAudit))
		c := newConn(t)
		s, err := c.GetSetByName(inetTable(TableName), "offpkt6")
		if err != nil {
			t.Fatal(err)
		}
		key := netip.MustParseAddr("::ffff:192.0.2.1").AsSlice()
		if err := c.SetAddElements(s, []nftables.SetElement{{Key: key, Timeout: time.Minute}}); err != nil {
			t.Fatal(err)
		}
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
		mustOffend(t, fw, MeterPkt, "192.0.2.1")
	})
	t.Run("off", func(t *testing.T) {
		mustHaveNoOffenders(t, floodFW(t, FloodPolicy{Mode: config.FloodOff}))
	})
	t.Run("missing table is an error", func(t *testing.T) {
		if os, err := newFWWith(t, lowPolicy(config.FloodAudit)).Offenders(context.Background()); err == nil {
			t.Fatalf("offenders without a table = %+v", os)
		}
	})
}

// Flood Guard state must neither be imported as bans nor be touched by them.
func TestBansAndOffendersAreIndependent(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	pol := lowPolicy(config.FloodEnforce)
	pol.BlockFor = time.Minute
	fw1 := floodFW(t, pol)
	mustSynBurst(t, p, bHost, addr)
	fw2 := restartedWith(t, pol)
	if err := fw2.Replace(nil); err != nil {
		t.Fatal(err)
	}
	if err := fw2.Add(KindBan, mp("10.99.0.3/32"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw2.Remove(mp("10.99.0.2/32")); err != nil {
		t.Fatal(err)
	}
	mustOffend(t, fw1, MeterSYN, bHost)
	if hasStart(t, "ban4", netip.MustParseAddr(bHost)) || !hasStart(t, "ban4", netip.MustParseAddr(bOther)) {
		t.Fatal("ban4 must hold exactly the requested ban")
	}
}

// ---- forwarded traffic -----------------------------------------------------

// newContainer creates netns C behind A (10.98.0.2, fd98::2), turns on
// forwarding in A and waits until p and C reach each other. Call it before Ensure.
func newContainer(t *testing.T, p *peer) *peer {
	t.Helper()
	c := newLinkedNS(t, "wtc0", []string{"10.98.0.1/24", "fd98::1/64"}, "wtd0", []string{"10.98.0.2/24", "fd98::2/64"})
	for _, f := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err := os.WriteFile("/proc/sys/net/"+f, []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
	}
	waitRoute(t, p, "10.98.0.2", "fd98::2")
	waitRoute(t, c, peerIPs...)
	return c
}

var publishedPorts atomic.Uint32

// publish makes the container address to reachable at a port of A, like a
// container runtime would, in a table of its own. It returns the published
// address. The port is a new one each time: connection tracking still knows the
// connections of earlier tests, and would send a packet with the same addresses
// and ports to their container.
func publish(t *testing.T, network, to string) string {
	t.Helper()
	port := uint16(20000 + publishedPorts.Add(1)%10000) //nolint:gosec // below 65536, and below the ports for clients
	dst := netip.MustParseAddrPort(to)
	family, server := byte(unix.NFPROTO_IPV4), families[0].server
	if dst.Addr().Is6() {
		family, server = unix.NFPROTO_IPV6, families[1].server
	}
	proto := map[string]byte{"tcp": unix.IPPROTO_TCP, "udp": unix.IPPROTO_UDP}[network]
	c := newConn(t)
	tab := c.AddTable(inetTable("testnat"))
	ch := c.AddChain(&nftables.Chain{Name: "prerouting", Table: tab, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest})
	c.AddRule(&nftables.Rule{Table: tab, Chain: ch, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
		&expr.Immediate{Register: 1, Data: dst.Addr().AsSlice()},
		&expr.Immediate{Register: 2, Data: binaryutil.BigEndian.PutUint16(dst.Port())},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: uint32(family), RegAddrMin: 1, RegProtoMin: 2, Specified: true},
	}})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cc := newConn(t)
		cc.DelTable(inetTable("testnat"))
		_ = cc.Flush() // an earlier cleanup may have deleted it
	})
	return netip.AddrPortFrom(netip.MustParseAddr(server), port).String()
}

func TestForwardChainCoversDNAT(t *testing.T) {
	p := newPeer(t)
	c := newContainer(t, p)
	published := publish(t, "tcp", echoIn(t, c, "10.98.0.2"))
	mustReachFrom(t, p, bHost, published)

	fw := floodFW(t, lowPolicy(config.FloodEnforce))
	mustReachFrom(t, p, bHost, published)
	ban := mp("10.99.0.2/32")
	if err := fw.Add(KindBan, ban, time.Minute); err != nil {
		t.Fatal(err)
	}
	mustBeBlockedFrom(t, p, bHost, published)
	mustReachFrom(t, p, bOther, published)
	if err := fw.Remove(ban); err != nil {
		t.Fatal(err)
	}
	mustReachFrom(t, p, bHost, published)

	mustSynBurst(t, p, bHost, published)
	mustOffend(t, fw, MeterSYN, bHost)
	mustBeBlockedFrom(t, p, bHost, published)
	mustReachFrom(t, p, bOther, published)

	if err := fw.Flush(); err != nil {
		t.Fatal(err)
	}
	mustReachFrom(t, p, bHost, published) // and testnat still translates
}

func TestForwardChainIPv6(t *testing.T) {
	p := newPeer(t)
	c := newContainer(t, p)
	addr := echoIn(t, c, "fd98::2")
	fw := floodFW(t, lowPolicy(config.FloodEnforce))
	mustReachFrom(t, p, "fd99::2", addr)
	ban := mp("fd99::2/128")
	if err := fw.Add(KindBan, ban, time.Minute); err != nil {
		t.Fatal(err)
	}
	mustBeBlockedFrom(t, p, "fd99::2", addr)
	mustReachFrom(t, p, "fd99::3", addr)
	if err := fw.Remove(ban); err != nil {
		t.Fatal(err)
	}
	mustSynBurst(t, p, "fd99::2", addr)
	mustHaveNoOffenders(t, fw) // reached without DNAT: not metered
	if err := fw.Add(KindRateLimit, mp("fd99::3/128"), time.Minute); err != nil {
		t.Fatal(err)
	}
	echo := mustOpen(t, p, "udp", "fd99::3", udpIn(t, c, "fd98::2", true))
	for range 20 {
		_, _ = fmt.Fprint(echo, "x")
	}
	if n := answers(echo); n < 1 || n > 7 {
		t.Fatalf("%d of 20 probes answered through the forward chain, want about 4", n)
	}
}

// strictPolicy enforces limits that every test below exceeds, with blocks that
// outlast it.
func strictPolicy() FloodPolicy {
	pol := lowPolicy(config.FloodEnforce)
	pol.ConnLimit = 10
	pol.BlockFor = time.Minute
	return pol
}

// A container that opens many connections, like a torrent client, must not be
// cut off from the network.
func TestOutboundContainerTrafficIsNotMetered(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		c := newContainer(t, p)
		addr := echoIn(t, p, fam.host)
		pol := strictPolicy()
		fw := floodFW(t, pol)

		held := make([]net.Conn, 0, 3*pol.ConnLimit)
		for range cap(held) {
			held = append(held, mustOpen(t, c, "tcp", fam.container, addr))
		}
		mustSynBurst(t, c, fam.container, addr)
		udpBurst(t, c, 1000, fam.container, udpIn(t, p, fam.host, false))
		mustHaveNoOffenders(t, fw)
		for _, set := range []string{"fgsyn", "fgpkt", "fgconn"} {
			if hasStart(t, set+fam.suffix, netip.MustParseAddr(fam.container)) {
				t.Errorf("outbound traffic was metered in %s", set)
			}
		}

		// Nothing is dropped, on old and on new connections.
		for _, h := range held {
			pingPong(t, h, 1)
		}
		mustReachFrom(t, c, fam.container, addr)
		var sink net.PacketConn
		if err := p.in(func() (err error) {
			sink, err = net.ListenPacket("udp", net.JoinHostPort(fam.host, "0"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		defer sink.Close()
		udpBurst(t, c, 50, fam.container, sink.LocalAddr().String())
		received(t, sink, 50)
	})
}

// The same rates from outside toward a published port are listed and dropped.
func TestPublishedPortIsMetered(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		c := newContainer(t, p)
		published := publish(t, "tcp", echoIn(t, c, fam.container))
		silent := publish(t, "udp", udpIn(t, c, fam.container, false))
		pol := strictPolicy()
		for _, tc := range []struct {
			meter Meter
			flood func(t *testing.T)
		}{
			{MeterSYN, func(t *testing.T) { mustSynBurst(t, p, fam.host, published) }},
			{MeterPkt, func(t *testing.T) { udpBurst(t, p, 1000, fam.host, silent) }},
			{MeterConn, func(t *testing.T) {
				for range pol.ConnLimit {
					mustOpen(t, p, "tcp", fam.host, published)
				}
			}},
		} {
			t.Run(string(tc.meter), func(t *testing.T) {
				fw := floodFW(t, pol)
				mustReachFrom(t, p, fam.other, published)
				mustHaveNoOffenders(t, fw)
				tc.flood(t)
				mustBeBlockedFrom(t, p, fam.host, published) // one connection more
				mustOffend(t, fw, tc.meter, fam.host)
				mustReachFrom(t, p, fam.other, published)
				if isOffender(t, fw, tc.meter, fam.other) {
					t.Fatal("the bystander is listed")
				}
			})
		}
	})
}

// The offenders sets are shared by both chains.
func TestOffenderListedThroughInput(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		c := newContainer(t, p)
		host, outside := echoIn(t, nil, fam.server), echoIn(t, p, fam.other)
		published := publish(t, "tcp", echoIn(t, c, fam.container))
		fw := floodFW(t, strictPolicy())

		mustSynBurst(t, p, fam.host, host)
		mustOffend(t, fw, MeterSYN, fam.host)
		mustBeBlockedFrom(t, p, fam.host, published)
		mustReachFrom(t, p, fam.other, published)

		mustSynBurst(t, c, fam.container, host)
		mustOffend(t, fw, MeterSYN, fam.container)
		mustBeBlockedFrom(t, c, fam.container, host)
		mustReachFrom(t, c, fam.container, outside)
		// It still answers on its own published ports: those are not connections
		// that it opened.
		mustReachFrom(t, p, fam.other, published)
	})
}

// Bans are not limited to published ports.
func TestBanCoversAllForwardedTraffic(t *testing.T) {
	eachFamily(t, func(t *testing.T, fam *family) {
		p := newPeer(t)
		c := newContainer(t, p)
		outside, direct := echoIn(t, p, fam.host), echoIn(t, c, fam.container)
		published := publish(t, "tcp", direct)
		fw := floodFW(t, lowPolicy(config.FloodEnforce))
		containerPfx := netip.PrefixFrom(netip.MustParseAddr(fam.container), fam.hostPfx.Bits())
		for _, ban := range []netip.Prefix{fam.hostPfx, containerPfx} {
			t.Run(ban.String(), func(t *testing.T) {
				reach := func(check func(*testing.T, *peer, string, string)) {
					t.Helper()
					check(t, c, fam.container, outside)
					check(t, p, fam.host, published)
					check(t, p, fam.host, direct)
				}
				reach(mustReachFrom)
				if err := fw.Add(KindBan, ban, time.Minute); err != nil {
					t.Fatal(err)
				}
				reach(mustBeBlockedFrom)
				if err := fw.Remove(ban); err != nil {
					t.Fatal(err)
				}
				reach(mustReachFrom)
			})
		}
	})
}
