//go:build netns

package nft

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

const dialTimeout = 500 * time.Millisecond

// ---- helpers -------------------------------------------------------------

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		if f() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func newConn(t *testing.T) *nftables.Conn {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatalf("nftables.New: %v", err)
	}
	return c
}

func inetTable(name string) *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: name}
}

func tableExists(t *testing.T, name string) bool {
	t.Helper()
	tabs, err := newConn(t).ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range tabs {
		if tb.Name == name {
			return true
		}
	}
	return false
}

func setElems(t *testing.T, set string) []nftables.SetElement {
	t.Helper()
	c := newConn(t)
	s, err := c.GetSetByName(inetTable(TableName), set)
	if err != nil {
		t.Fatalf("GetSetByName(%s): %v", set, err)
	}
	el, err := c.GetSetElements(s)
	if err != nil {
		t.Fatalf("GetSetElements(%s): %v", set, err)
	}
	return el
}

// hasStart reports whether set holds a (start) element with the given address.
func hasStart(t *testing.T, set string, a netip.Addr) bool {
	t.Helper()
	el := setElems(t, set)
	for i := range el {
		if !el[i].IntervalEnd && bytes.Equal(el[i].Key, a.AsSlice()) {
			return true
		}
	}
	return false
}

// auditPolicy is what most tests run with: thresholds they never reach.
func auditPolicy() FloodPolicy {
	return FloodPolicy{
		Mode: config.FloodAudit, SynRate: 100, SynBurst: 200, PktRate: 5000, PktBurst: 10000,
		ConnLimit: 512, BlockFor: time.Minute,
	}
}

func newFW(t *testing.T) Firewall { t.Helper(); return newFWWith(t, auditPolicy()) }

func newFWWith(t *testing.T, p FloodPolicy) Firewall {
	t.Helper()
	fw, err := NewNFT(p, slog.Default())
	if err != nil {
		t.Fatalf("NewNFT: %v", err)
	}
	t.Cleanup(func() { _ = fw.Flush(); _ = fw.Close() })
	return fw
}

type peer struct {
	ns netns.NsHandle
}

// newPeer creates netns B connected to the current netns (A) by a veth pair:
// A is 10.99.0.1 and fd99::1, B is 10.99.0.2, 10.99.0.3, fd99::2 and fd99::3.
func newPeer(t *testing.T) *peer {
	t.Helper()
	p := newLinkedNS(t, "wta0", []string{"10.99.0.1/24", "fd99::1/64"},
		"wtb0", []string{"10.99.0.2/24", "10.99.0.3/24", "fd99::2/64", "fd99::3/64"})
	waitRoute(t, p, "10.99.0.1", "fd99::1")
	waitRoute(t, nil, peerIPs...)
	return p
}

var peerIPs = []string{"10.99.0.2", "10.99.0.3", "fd99::2", "fd99::3"}

// waitRoute waits until p, or A if it is nil, gets an answer from every address:
// IPv6 on a new link works only some time after the link is up, and the search
// for a neighbor can take longer than dialTimeout. The refused port needs no
// server.
func waitRoute(t *testing.T, p *peer, ips ...string) {
	t.Helper()
	for _, ip := range ips {
		eventually(t, 10*time.Second, "a route to "+ip, func() bool {
			return errors.Is(inNS(p, func() error {
				c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "1"), dialTimeout)
				if err == nil {
					_ = c.Close()
				}
				return err
			}), unix.ECONNREFUSED)
		})
	}
}

// newLinkedNS creates a netns joined to the current one by a veth pair with
// the given addresses. The new netns routes everything through the first
// address of each family on the near side.
func newLinkedNS(t *testing.T, near string, nearIPs []string, far string, farIPs []string) *peer {
	t.Helper()
	// The thread stays locked until we are back in the origin netns; if
	// restoring fails the test goroutine exits locked and the runtime
	// discards the thread instead of reusing it in the wrong namespace.
	runtime.LockOSThread()
	origin, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	ns, err := netns.New()
	if err != nil {
		t.Fatalf("netns.New: %v", err)
	}
	if err := netns.Set(origin); err != nil {
		t.Fatal(err) // deliberately still locked
	}
	runtime.UnlockOSThread()
	t.Cleanup(func() { ns.Close() })

	la := netlink.NewLinkAttrs()
	la.Name = near
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: far}); err != nil {
		t.Fatalf("veth add: %v", err)
	}
	t.Cleanup(func() {
		if l, err := netlink.LinkByName(near); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	fl, err := netlink.LinkByName(far)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(fl, int(ns)); err != nil {
		t.Fatalf("move peer: %v", err)
	}
	here, err := netlink.NewHandle()
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	configureLink(t, here, near, nearIPs)
	there, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer there.Close()
	fl = configureLink(t, there, far, farIPs)
	for _, ip := range nearIPs {
		r := &netlink.Route{LinkIndex: fl.Attrs().Index, Gw: netip.MustParsePrefix(ip).Addr().AsSlice()}
		if err := there.RouteAdd(r); err != nil {
			t.Fatalf("default route via %s: %v", ip, err)
		}
	}
	return &peer{ns: ns}
}

func configureLink(t *testing.T, h *netlink.Handle, name string, ips []string) netlink.Link {
	t.Helper()
	l, err := h.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ips {
		p := netip.MustParsePrefix(s)
		a := &netlink.Addr{IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
		if p.Addr().Is6() {
			a.Flags = unix.IFA_F_NODAD // usable at once
		}
		if err := h.AddrAdd(l, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	return l
}

// in runs f on a thread inside the peer's netns. Sockets f creates stay in that
// netns. The goroutine exits still locked, so the runtime discards the thread.
func (p *peer) in(f func() error) error {
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := netns.Set(p.ns); err != nil {
			ch <- err
			return
		}
		ch <- f()
	}()
	return <-ch
}

// dial connects from B to addr.
func (p *peer) dial(addr string) error { return p.dialFrom("", addr) }

// dialFrom is dial with an explicit source address ("" = default).
func (p *peer) dialFrom(local, addr string) error {
	c, err := p.open("tcp", local, addr)
	if err == nil {
		_ = c.Close()
	}
	return err
}

// open connects a "tcp" or "udp" socket from B and leaves it open.
func (p *peer) open(network, local, addr string) (c net.Conn, err error) {
	err = p.in(func() error {
		d := net.Dialer{Timeout: dialTimeout}
		switch {
		case local == "":
		case network == "udp":
			d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(local)}
		default:
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
		}
		var err error
		c, err = d.Dial(network, addr)
		return err
	})
	return c, err
}

func listenA(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "10.99.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.Addr().String()
}

func mustReach(t *testing.T, p *peer, addr string) {
	t.Helper()
	if err := p.dial(addr); err != nil {
		t.Fatalf("expected connect to succeed: %v", err)
	}
}

func mustBeBlocked(t *testing.T, p *peer, addr string) {
	t.Helper()
	mustBeBlockedFrom(t, p, "", addr)
}

func mustReachFrom(t *testing.T, p *peer, local, addr string) {
	t.Helper()
	if err := p.dialFrom(local, addr); err != nil {
		t.Fatalf("expected connect from %s to succeed: %v", local, err)
	}
}

func mustBeBlockedFrom(t *testing.T, p *peer, local, addr string) {
	t.Helper()
	err := p.dialFrom(local, addr)
	if err == nil {
		t.Fatal("expected connect to be blocked")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout, got %v", err)
	}
}

// ---- layout --------------------------------------------------------------

type wantSet struct {
	name              string
	key               nftables.SetDatatype
	interval, dynamic bool
	timeout           bool
	defaultTimeout    time.Duration
	size              uint32
}

// wantSets is the set list of docs/architecture.md §3.4.2 for policy p.
func wantSets(p FloodPolicy) []wantSet {
	out := make([]wantSet, 0, 22)
	for _, f := range []struct {
		suffix string
		key    nftables.SetDatatype
	}{{"4", nftables.TypeIPAddr}, {"6", nftables.TypeIP6Addr}} {
		meter := func(name string, timeout time.Duration) wantSet {
			return wantSet{name: name + f.suffix, key: f.key, dynamic: true, timeout: timeout != 0, defaultTimeout: timeout, size: 65535}
		}
		out = append(out,
			wantSet{name: "ban" + f.suffix, key: f.key, interval: true, timeout: true},
			wantSet{name: "perm" + f.suffix, key: f.key, interval: true},
			wantSet{name: "ratelim" + f.suffix, key: f.key, timeout: true},
			wantSet{name: "allow" + f.suffix, key: f.key, interval: true})
		if !p.NoRateLimit {
			out = append(out, meter("rlmeter", time.Minute))
		}
		if p.Mode != config.FloodOff {
			out = append(out, meter("fgsyn", time.Minute), meter("fgpkt", time.Minute), meter("fgconn", 0),
				meter("offsyn", p.BlockFor), meter("offpkt", p.BlockFor), meter("offconn", p.BlockFor))
		}
	}
	return out
}

// wantRules is the rule list of the chain for policy p, as describeRule renders
// it: the §3.4.2 text with the address family check first.
func wantRules(p FloodPolicy, chain string) []string {
	out := []string{
		"ip saddr @allow4 accept", "ip6 saddr @allow6 accept",
		"ip saddr @perm4 drop", "ip6 saddr @perm6 drop",
		"ip saddr @ban4 drop", "ip6 saddr @ban6 drop",
	}
	if p.NoRateLimit {
		return out
	}
	out = append(out,
		"ip saddr @ratelim4 update @rlmeter4 { ip saddr limit rate over 2/1s burst 4 } drop",
		"ip6 saddr @ratelim6 update @rlmeter6 { ip6 saddr limit rate over 2/1s burst 4 } drop")
	if p.Mode == config.FloodOff {
		return out
	}
	// The forward chain meters only DNAT-ed connections, and blocks only their
	// original direction.
	published, original := "", ""
	if chain == "forward" {
		published = "ct status&32!=0 "
		original = published + "ct direction==0 "
	}
	for _, f := range []struct{ a, n string }{{"ip saddr", "4"}, {"ip6 saddr", "6"}} {
		over := func(rate, burst uint32) string {
			return fmt.Sprintf("{ %s limit rate over %d/1s burst %d }", f.a, rate, burst)
		}
		drop := func(sets ...string) {
			for _, set := range sets {
				if p.Mode == config.FloodEnforce {
					out = append(out, original+f.a+" @"+set+f.n+" drop")
				}
			}
		}
		out = append(out,
			published+"tcp flags&2!=0 ct state&8!=0 update @fgsyn"+f.n+" "+over(p.SynRate, p.SynBurst)+" update @offsyn"+f.n+" { "+f.a+" }",
			published+"ct state&6==0 update @fgpkt"+f.n+" "+over(p.PktRate, p.PktBurst)+" update @offpkt"+f.n+" { "+f.a+" }")
		drop("offsyn", "offpkt") // before the connection meter
		out = append(out,
			published+fmt.Sprintf("ct state&8!=0 %s @offconn%s inverted limit rate 250/1s burst 250 add @fgconn%s { %s ct count over %d } update @offconn%s { %s }", f.a, f.n, f.n, f.a, p.ConnLimit, f.n, f.a))
		drop("offconn")
	}
	return out
}

// describeRule renders the expressions read back from the kernel. Anything it
// does not know, or an address loaded without the matching family check, shows
// up in the text and so fails the comparison.
func describeRule(exprs []expr.Any) string {
	var out []string
	reg, family := "", byte(0)
	for _, e := range exprs {
		switch x := e.(type) {
		case *expr.Meta, *expr.Ct, *expr.Payload, *expr.Bitwise:
			reg = describeLoad(e, reg, family)
		case *expr.Cmp:
			if reg == "nfproto" && x.Op == expr.CmpOpEq && len(x.Data) == 1 {
				family = x.Data[0]
				continue
			}
			out = append(out, describeCmp(x, reg))
		case *expr.Lookup:
			out = append(out, reg+" @"+x.SetName)
			if x.Invert {
				out = append(out, "inverted")
			}
		case *expr.Dynset:
			out = append(out, describeDynset(x, reg))
		case *expr.Limit:
			out = append(out, describeStateful(e))
		case *expr.Verdict:
			out = append(out, map[expr.VerdictKind]string{expr.VerdictAccept: "accept", expr.VerdictDrop: "drop"}[x.Kind])
		default:
			out = append(out, fmt.Sprintf("%T", e))
		}
	}
	return strings.Join(out, " ")
}

// describeLoad names what the register holds after e.
func describeLoad(e expr.Any, reg string, family byte) string {
	switch x := e.(type) {
	case *expr.Meta:
		return map[expr.MetaKey]string{expr.MetaKeyNFPROTO: "nfproto", expr.MetaKeyL4PROTO: "l4proto"}[x.Key]
	case *expr.Ct:
		switch x.Key {
		case expr.CtKeySTATE:
			return "ct state"
		case expr.CtKeySTATUS:
			return "ct status"
		case expr.CtKeyDIRECTION:
			return "ct direction"
		}
	case *expr.Payload:
		switch loc := [3]uint32{uint32(x.Base), x.Offset, x.Len}; {
		case loc == [3]uint32{uint32(expr.PayloadBaseNetworkHeader), 12, 4} && family == unix.NFPROTO_IPV4:
			return "ip saddr"
		case loc == [3]uint32{uint32(expr.PayloadBaseNetworkHeader), 8, 16} && family == unix.NFPROTO_IPV6:
			return "ip6 saddr"
		case loc == [3]uint32{uint32(expr.PayloadBaseTransportHeader), 13, 1}:
			return "flags"
		}
	case *expr.Bitwise:
		if bytes.Equal(x.Xor, make([]byte, x.Len)) {
			mask := append(slices.Clone(x.Mask), 0, 0, 0)
			return fmt.Sprintf("%s&%d", reg, binaryutil.NativeEndian.Uint32(mask[:4]))
		}
	}
	return fmt.Sprintf("%T%+v family %d", e, e, family)
}

func describeCmp(x *expr.Cmp, reg string) string {
	switch {
	case reg == "l4proto" && x.Op == expr.CmpOpEq && bytes.Equal(x.Data, []byte{unix.IPPROTO_TCP}):
		return "tcp"
	case x.Op == expr.CmpOpEq && bytes.Equal(x.Data, make([]byte, len(x.Data))):
		return reg + "==0"
	case x.Op == expr.CmpOpNeq && bytes.Equal(x.Data, make([]byte, len(x.Data))):
		return reg + "!=0"
	default:
		return fmt.Sprintf("%s cmp %d %x", reg, x.Op, x.Data)
	}
}

func describeDynset(x *expr.Dynset, reg string) string {
	op := map[uint32]string{unix.NFT_DYNSET_OP_ADD: "add", unix.NFT_DYNSET_OP_UPDATE: "update"}[x.Operation]
	if x.Timeout != 0 || x.Invert {
		op += fmt.Sprintf("(timeout %s invert %v)", x.Timeout, x.Invert)
	}
	out := []string{op, "@" + x.SetName, "{", reg}
	for _, in := range x.Exprs {
		out = append(out, describeStateful(in))
	}
	return strings.Join(append(out, "}"), " ")
}

func describeStateful(e expr.Any) string {
	switch x := e.(type) {
	case *expr.Limit:
		over := ""
		if x.Over {
			over = "over "
		}
		if x.Type != expr.LimitTypePkts {
			return "limit in bytes"
		}
		return fmt.Sprintf("limit rate %s%d/%ds burst %d", over, x.Rate, x.Unit, x.Burst)
	case *expr.Connlimit:
		if x.Flags == expr.NFT_CONNLIMIT_F_INV {
			return fmt.Sprintf("ct count over %d", x.Count)
		}
		return fmt.Sprintf("ct count %d flags %d", x.Count, x.Flags)
	default:
		return fmt.Sprintf("%T", e)
	}
}

func assertLayout(t *testing.T, p FloodPolicy) {
	t.Helper()
	if !tableExists(t, TableName) {
		t.Fatal("table inet watchtower missing")
	}
	c := newConn(t)
	assertSets(t, c, p)
	assertChains(t, c)
	for _, chain := range []string{"input", "forward"} {
		if got, want := kernelRules(t, chain), wantRules(p, chain); !slices.Equal(got, want) {
			t.Errorf("chain %s:\n%s\nwant:\n%s", chain, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func kernelRules(t *testing.T, chain string) []string {
	t.Helper()
	rules, err := newConn(t).GetRules(inetTable(TableName), &nftables.Chain{Name: chain})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, describeRule(r.Exprs))
	}
	return out
}

func assertSets(t *testing.T, c *nftables.Conn, p FloodPolicy) {
	t.Helper()
	sets, err := c.GetSets(inetTable(TableName))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*nftables.Set{}
	for _, s := range sets {
		byName[s.Name] = s
	}
	want := wantSets(p)
	if len(sets) != len(want) {
		t.Errorf("got %d sets, want %d", len(sets), len(want))
	}
	for _, w := range want {
		s := byName[w.name]
		if s == nil {
			t.Fatalf("set %s missing", w.name)
		}
		got := wantSet{s.Name, w.key, s.Interval, s.Dynamic, s.HasTimeout, s.Timeout, s.Size}
		if s.KeyType.Name != w.key.Name || got != w {
			t.Errorf("set %s: key %s, %+v; want %+v", w.name, s.KeyType.Name, got, w)
		}
	}
}

func assertChains(t *testing.T, c *nftables.Conn) {
	t.Helper()
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	hooks := map[string]nftables.ChainHook{"input": *nftables.ChainHookInput, "forward": *nftables.ChainHookForward}
	n := 0
	for _, ch := range chains {
		if ch.Table.Name != TableName {
			continue
		}
		n++
		if hook, ok := hooks[ch.Name]; !ok || ch.Hooknum == nil || *ch.Hooknum != hook ||
			ch.Priority == nil || *ch.Priority != -10 ||
			ch.Policy == nil || *ch.Policy != nftables.ChainPolicyAccept ||
			ch.Type != nftables.ChainTypeFilter {
			t.Errorf("chain mismatch: %+v", ch)
		}
	}
	if n != len(hooks) {
		t.Errorf("%d chains, want input and forward", n)
	}
}

func TestEnsureLayoutV2(t *testing.T) {
	for _, mode := range []config.FloodMode{config.FloodOff, config.FloodAudit, config.FloodEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			p := auditPolicy()
			p.Mode = mode
			fw := newFWWith(t, p)
			if err := fw.Ensure(); err != nil {
				t.Fatal(err)
			}
			assertLayout(t, p)
		})
	}
}

// rulesetGen returns the kernel's nf_tables generation, which every committed
// transaction in this netns increases by one.
func rulesetGen(t *testing.T) uint32 {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	ne := binary.NativeEndian
	req := ne.AppendUint32(nil, 20) // nlmsghdr + nfgenmsg
	req = ne.AppendUint16(req, unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETGEN)
	req = ne.AppendUint16(req, unix.NLM_F_REQUEST)
	req = append(req, make([]byte, 12)...)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		t.Fatal(err)
	}
	// NFTA_GEN_ID is the first attribute after the two headers.
	if n < 28 || ne.Uint16(buf[22:]) != unix.NFTA_GEN_ID {
		t.Fatalf("unexpected GETGEN reply %x", buf[:n])
	}
	return binary.BigEndian.Uint32(buf[24:])
}

// installV040 creates the table exactly as wt-turret v0.4.0 did.
func installV040(t *testing.T) {
	t.Helper()
	c := newConn(t)
	tab := c.AddTable(inetTable(TableName))
	sets := map[string]*nftables.Set{}
	for _, w := range wantSets(FloodPolicy{Mode: config.FloodOff}) {
		if w.dynamic {
			continue
		}
		s := &nftables.Set{Table: tab, Name: w.name, KeyType: w.key, Interval: w.interval, HasTimeout: w.timeout}
		if err := c.AddSet(s, nil); err != nil {
			t.Fatal(err)
		}
		sets[w.name] = s
	}
	pol := nftables.ChainPolicyAccept
	ch := c.AddChain(&nftables.Chain{Name: "input", Table: tab, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityRef(-10), Policy: &pol})
	for _, base := range []string{"allow", "perm", "ban", "ratelim"} {
		for _, f := range []struct {
			n       string
			proto   byte
			off, ln uint32
		}{{"4", unix.NFPROTO_IPV4, 12, 4}, {"6", unix.NFPROTO_IPV6, 8, 16}} {
			s := sets[base+f.n]
			e := []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{f.proto}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: f.off, Len: f.ln},
				&expr.Lookup{SourceRegister: 1, SetName: s.Name, SetID: s.ID},
			}
			verdict := expr.VerdictDrop
			switch base {
			case "allow":
				verdict = expr.VerdictAccept
			case "ratelim":
				e = append(e, &expr.Limit{Type: expr.LimitTypePkts, Rate: 2, Unit: expr.LimitTimeSecond, Burst: 4, Over: true})
			}
			c.AddRule(&nftables.Rule{Table: tab, Chain: ch, Exprs: append(e, &expr.Verdict{Kind: verdict})})
		}
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureReplacesV040TableAtomically(t *testing.T) {
	for _, mode := range []config.FloodMode{config.FloodOff, config.FloodAudit, config.FloodEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			peer := newPeer(t)
			addr, addr6 := listenA(t), echoIn(t, nil, "fd99::1")
			p := auditPolicy()
			p.Mode = mode
			installV040(t)
			before := newFW(t) // only used to fill the sets, which v0.4.0 has too
			old := seedOldTable(t, before)
			_ = before.Close()
			if len(kernelRules(t, "input")) != 8 {
				t.Fatal("setup: not a v0.4.0 table any more")
			}
			gen := rulesetGen(t)
			fw := restartedWith(t, p)
			// One transaction: at no point was there no table, or one without
			// the bans.
			if got := rulesetGen(t) - gen; got != 1 {
				t.Errorf("Ensure took %d transactions, want 1", got)
			}
			assertLayout(t, p)
			old.mustBeEnforced(t, peer, addr, addr6)
			// The imported records are what later changes build on.
			if err := fw.Add(KindBan, mp("203.0.113.7/32"), time.Hour); err != nil {
				t.Fatal(err)
			}
			old.mustBeListed(t)
		})
	}
}

// An earlier layout had the rules of the input chain in the forward chain too.
func TestEnsureReplacesTableThatMetersAllForwardedTraffic(t *testing.T) {
	peer := newPeer(t)
	addr, addr6 := listenA(t), echoIn(t, nil, "fd99::1")
	p := auditPolicy()
	p.Mode = config.FloodEnforce
	fw := newFWWith(t, p)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	old := seedOldTable(t, fw)
	_ = fw.Close()
	c := newConn(t)
	tab := inetTable(TableName)
	rules, err := c.GetRules(tab, &nftables.Chain{Name: "input"})
	if err != nil {
		t.Fatal(err)
	}
	forward := &nftables.Chain{Name: "forward", Table: tab}
	c.FlushChain(forward)
	for _, r := range rules {
		c.AddRule(&nftables.Rule{Table: tab, Chain: forward, Exprs: r.Exprs})
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	gen := rulesetGen(t)
	restartedWith(t, p)
	if got := rulesetGen(t) - gen; got != 1 {
		t.Errorf("Ensure took %d transactions, want 1", got)
	}
	assertLayout(t, p)
	old.mustBeEnforced(t, peer, addr, addr6)
}

func TestEnsureKeepsTableWhenPolicyUnchanged(t *testing.T) {
	odd := auditPolicy()
	odd.Mode = config.FloodEnforce
	odd.SynRate, odd.SynBurst, odd.PktRate, odd.PktBurst, odd.ConnLimit = 7, 11, 1234567, 7654321, 13
	odd.BlockFor = 1001*time.Millisecond + 300*time.Microsecond // not a whole number of jiffies on most kernels
	off := FloodPolicy{Mode: config.FloodOff}
	for name, p := range map[string]FloodPolicy{"audit": auditPolicy(), "enforce with odd values": odd, "off": off} {
		t.Run(name, func(t *testing.T) {
			fw := newFWWith(t, p)
			if err := fw.Ensure(); err != nil {
				t.Fatal(err)
			}
			gen := rulesetGen(t)
			restartedWith(t, p)
			if got := rulesetGen(t); got != gen {
				t.Fatalf("restart with the same policy changed the ruleset (%d transactions)", got-gen)
			}
		})
	}
}

// A changed policy rebuilds the table in one transaction, entries included.
// What Replace then says wins.
func TestEnsureRecreatesOnPolicyChange(t *testing.T) {
	for name, change := range map[string]func(*FloodPolicy){
		"enforce":    func(p *FloodPolicy) { p.Mode = config.FloodEnforce },
		"off":        func(p *FloodPolicy) { p.Mode = config.FloodOff },
		"syn_rate":   func(p *FloodPolicy) { p.SynRate++ },
		"syn_burst":  func(p *FloodPolicy) { p.SynBurst++ },
		"pkt_rate":   func(p *FloodPolicy) { p.PktRate++ },
		"pkt_burst":  func(p *FloodPolicy) { p.PktBurst++ },
		"conn_limit": func(p *FloodPolicy) { p.ConnLimit++ },
		"block_for":  func(p *FloodPolicy) { p.BlockFor += time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			peer := newPeer(t)
			addr, addr6 := listenA(t), echoIn(t, nil, "fd99::1")
			first := ensured(t)
			old := seedOldTable(t, first)
			_ = first.Close()
			p := auditPolicy()
			change(&p)
			// There and back, so both directions are covered.
			for _, to := range []FloodPolicy{p, auditPolicy()} {
				gen := rulesetGen(t)
				fw := restartedWith(t, to)
				if got := rulesetGen(t) - gen; got != 1 {
					t.Fatalf("Ensure took %d transactions, want one rebuild", got)
				}
				assertLayout(t, to)
				old.mustBeListed(t)
				if to.Mode != config.FloodAudit {
					old.mustBeEnforced(t, peer, addr, addr6)
				}
				_ = fw.Close()
			}
			ban := Entry{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: time.Now().Add(time.Hour)}
			if err := restarted(t).Replace([]Entry{ban}); err != nil {
				t.Fatal(err)
			}
			if !hasStart(t, "ban4", ban.Prefix.Addr()) || hasStart(t, "ban4", netip.MustParseAddr(bHost)) || len(setElems(t, "perm6")) != 0 {
				t.Fatal("Replace must win over the carried-over entries")
			}
		})
	}
}

func TestEnsureUnsupportedLeavesTableUnchanged(t *testing.T) {
	prefix := netip.MustParsePrefix("203.0.113.9/32")
	for _, tc := range []struct {
		name, feature string
		spoil         func(*nftFW) // makes the kernel reject one feature's rules
	}{
		{"limit", featureSYN, func(f *nftFW) {
			p := auditPolicy()
			p.SynRate = 0 // EINVAL
			f.layout = newLayout(p)
		}},
		{"ct count", featureConn, func(f *nftFW) {
			for i := range f.layout.sets {
				if f.layout.sets[i].name == "fgconn6" { // EOPNOTSUPP: ct count needs a set without timeouts
					f.layout.sets[i].timeout, f.layout.sets[i].defaultTimeout = true, time.Minute
				}
			}
		}},
		{"rate limit of an address", featureRateLimit, func(f *nftFW) {
			for i := range f.layout.sets {
				if f.layout.sets[i].name == "rlmeter4" { // dynset needs a dynamic set
					f.layout.sets[i].interval, f.layout.sets[i].dynamic, f.layout.sets[i].size = true, false, 0
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := auditPolicy()
			before.ConnLimit = 99
			old := newFWWith(t, before)
			if err := old.Ensure(); err != nil {
				t.Fatal(err)
			}
			if err := old.Add(KindBan, prefix, time.Hour); err != nil {
				t.Fatal(err)
			}
			fw, ok := newFW(t).(*nftFW)
			if !ok {
				t.Fatal("NewNFT returned another type")
			}
			tc.spoil(fw)
			err := fw.Ensure()
			if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), tc.feature) {
				t.Fatalf("err = %v, want ErrUnsupported naming %q", err, tc.feature)
			}
			t.Log(err)
			assertLayout(t, before)
			if !hasStart(t, "ban4", prefix.Addr()) {
				t.Fatal("failed Ensure lost the ban")
			}
		})
	}
}

// A rejection that has nothing to do with the metering expressions must not be
// reported as a missing kernel feature.
func TestEnsureOtherFailureIsNotUnsupported(t *testing.T) {
	fw, ok := newFW(t).(*nftFW)
	if !ok {
		t.Fatal("NewNFT returned another type")
	}
	fw.layout.add("", saddr(false), lookup("missing", false), verdict(expr.VerdictDrop))
	if err := fw.Ensure(); err == nil || errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want a plain error", err)
	}
	if tableExists(t, TableName) {
		t.Fatal("failed Ensure left a table")
	}
}

func TestEnsureCreatesLayout(t *testing.T) {
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	assertLayout(t, auditPolicy())

	if err := fw.Add(KindBan, netip.MustParsePrefix("203.0.113.7/32"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	assertLayout(t, auditPolicy())
	if !hasStart(t, "ban4", netip.MustParseAddr("203.0.113.7")) {
		t.Fatal("second Ensure must keep existing elements")
	}
}

// setTableFlags sends one NEWTABLE transaction for our table, which the library
// can only send without flags. The socket stays open until the test ends.
func setTableFlags(t *testing.T, flags uint32) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	ne := binary.NativeEndian
	msg := func(typ, hdrFlags uint16, seq uint32, body []byte) []byte {
		m := ne.AppendUint32(nil, uint32(16+len(body)))
		m = ne.AppendUint16(m, typ)
		m = ne.AppendUint16(m, unix.NLM_F_REQUEST|hdrFlags)
		m = ne.AppendUint32(m, seq)
		return append(append(m, 0, 0, 0, 0), body...)
	}
	attr := func(typ uint16, data []byte) []byte {
		a := ne.AppendUint16(nil, uint16(4+len(data)))
		a = append(ne.AppendUint16(a, typ), data...)
		return append(a, make([]byte, (4-len(a)%4)%4)...)
	}
	batch := []byte{0, 0, 0, unix.NFNL_SUBSYS_NFTABLES}
	table := slices.Concat([]byte{unix.NFPROTO_INET, 0, 0, 0},
		attr(unix.NFTA_TABLE_NAME, []byte(TableName+"\x00")),
		attr(unix.NFTA_TABLE_FLAGS, binary.BigEndian.AppendUint32(nil, flags)))
	req := slices.Concat(msg(unix.NFNL_MSG_BATCH_BEGIN, 0, 1, batch),
		msg(unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWTABLE, unix.NLM_F_ACK|unix.NLM_F_CREATE, 2, table),
		msg(unix.NFNL_MSG_BATCH_END, 0, 3, batch))
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil || n < 20 || int32(ne.Uint32(buf[16:])) != 0 {
		t.Fatalf("NEWTABLE flags %d: err=%v reply %x", flags, err, buf[:n])
	}
	if tab, err := findTable(newConn(t)); err != nil || tab == nil || tab.Flags == 0 {
		t.Fatalf("setup: table %+v err=%v, want flags %d (in any byte order)", tab, err, flags)
	}
}

func TestEnsureRecreatesOnMismatch(t *testing.T) {
	t.Run("dormant table", func(t *testing.T) {
		p, addr, fw := neverShortenSetup(t)
		if err := fw.Add(KindBan, mp("10.99.0.2/32"), time.Hour); err != nil {
			t.Fatal(err)
		}
		mustBeBlockedFrom(t, p, bHost, addr)
		setTableFlags(t, unix.NFT_TABLE_F_DORMANT)
		mustReachFrom(t, p, bHost, addr) // nothing is enforced
		restarted(t)
		assertLayout(t, auditPolicy())
		mustBeBlockedFrom(t, p, bHost, addr)
		mustReachFrom(t, p, bOther, addr)
	})
	// Another process owns the table: the kernel lets nobody else replace it.
	t.Run("owned table is an error", func(t *testing.T) {
		const owner = 0x2 // NFT_TABLE_F_OWNER
		setTableFlags(t, owner)
		fw, err := NewNFT(auditPolicy(), slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		if err := fw.Ensure(); !errors.Is(err, unix.EPERM) {
			t.Fatalf("err = %v, want EPERM", err)
		}
	})
	t.Run("missing rule", func(t *testing.T) {
		fw := ensured(t)
		c := newConn(t)
		rules, err := c.GetRules(inetTable(TableName), &nftables.Chain{Name: "input"})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.DelRule(rules[len(rules)-1]); err != nil {
			t.Fatal(err)
		}
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := fw.Ensure(); err != nil {
			t.Fatal(err)
		}
		assertLayout(t, auditPolicy())
	})
}

// Each case differs from the wanted table in a single property.
func TestEnsureRecreatesOnSingleTamperedProperty(t *testing.T) {
	set := func(name string, change func(*setSpec)) func(*nftables.Conn, *layout) {
		return func(_ *nftables.Conn, l *layout) {
			i := slices.IndexFunc(l.sets, func(s setSpec) bool { return s.name == name })
			change(&l.sets[i])
		}
	}
	chain := func(ch *nftables.Chain) func(*nftables.Conn, *layout) {
		return func(c *nftables.Conn, l *layout) {
			l.build(c)
			ch.Table = inetTable(TableName)
			c.AddChain(ch)
		}
	}
	accept, drop := nftables.ChainPolicyAccept, nftables.ChainPolicyDrop
	for _, tc := range []struct {
		name   string
		tamper func(*nftables.Conn, *layout) // changes l, or queues more on c
		lost   string                        // the set Ensure must report
	}{
		{"set size", set("fgsyn4", func(s *setSpec) { s.size = 100 }), ""},
		{"set timeout", set("offpkt6", func(s *setSpec) { s.defaultTimeout += time.Second }), ""},
		{"set flags", set("perm4", func(s *setSpec) { s.timeout = true }), "perm4"},
		{"extra set", func(_ *nftables.Conn, l *layout) { l.sets = append(l.sets, setSpec{name: "extra"}) }, ""},
		{"extra chain", chain(&nftables.Chain{Name: "extra"}), ""},
		{"extra base chain", chain(&nftables.Chain{Name: "extra", Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityRef(0), Policy: &accept}), ""},
		{"chain policy", chain(&nftables.Chain{Name: "forward", Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityRef(-10), Policy: &drop}), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw := newFW(t)
			l := newLayout(auditPolicy())
			c := newConn(t)
			tc.tamper(c, &l)
			l.build(c) // adding what is already queued changes nothing
			if err := c.Flush(); err != nil {
				t.Fatal(err)
			}
			gen := rulesetGen(t)
			err := fw.Ensure()
			if tc.lost == "" && err != nil {
				t.Fatal(err)
			}
			if tc.lost != "" && (!errors.Is(err, ErrStateLost) || !strings.Contains(err.Error(), tc.lost)) {
				t.Fatalf("err = %v, want ErrStateLost naming %s", err, tc.lost)
			}
			if got := rulesetGen(t) - gen; got != 1 {
				t.Errorf("Ensure took %d transactions, want 1", got)
			}
			assertLayout(t, auditPolicy())
		})
	}
}

// oldEntries are put into a table that Ensure then has to replace. The timed
// ban, the permanent ban and the allow entry inside it are each visible in the
// traffic of newPeer's addresses.
type oldEntries struct{ banExpires, limitExpires time.Duration }

func seedOldTable(t *testing.T, fw Firewall) oldEntries {
	t.Helper()
	for _, err := range []error{
		fw.Add(KindBan, mp("10.99.0.2/32"), time.Hour),
		fw.Add(KindPerm, mp("fd99::/64"), 0),
		fw.Add(KindRateLimit, mp("10.99.0.3/32"), time.Hour),
		fw.SetAllow([]netip.Prefix{mp("fd99::2/128")}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return oldEntries{
		expiresOf(t, "ban4", netip.MustParseAddr("10.99.0.2")),
		expiresOf(t, "ratelim4", netip.MustParseAddr("10.99.0.3")),
	}
}

func (o oldEntries) mustBeListed(t *testing.T) {
	t.Helper()
	for _, w := range []struct{ set, addr string }{
		{"ban4", "10.99.0.2"}, {"perm6", "fd99::"}, {"ratelim4", "10.99.0.3"}, {"allow6", "fd99::2"},
	} {
		if !hasStart(t, w.set, netip.MustParseAddr(w.addr)) {
			t.Errorf("%s lost %s", w.set, w.addr)
		}
	}
	for _, w := range []struct {
		set, addr string
		before    time.Duration
	}{{"ban4", "10.99.0.2", o.banExpires}, {"ratelim4", "10.99.0.3", o.limitExpires}} {
		if now := expiresOf(t, w.set, netip.MustParseAddr(w.addr)); now > w.before || now < w.before-30*time.Second {
			t.Errorf("%s expires in %v, was %v before", w.set, now, w.before)
		}
	}
}

func (o oldEntries) mustBeEnforced(t *testing.T, p *peer, addr, addr6 string) {
	t.Helper()
	o.mustBeListed(t)
	mustBeBlockedFrom(t, p, bHost, addr)
	mustReachFrom(t, p, bOther, addr)
	mustBeBlockedFrom(t, p, "fd99::3", addr6)
	mustReachFrom(t, p, "fd99::2", addr6) // allowed inside the banned /64
}

// A record set that cannot be read must not stop the rebuild or cost the other
// sets their entries, and the caller must hear about it.
func TestEnsureReportsLostSets(t *testing.T) {
	c := newConn(t)
	l := newLayout(FloodPolicy{Mode: config.FloodOff, NoRateLimit: true})
	l.sets = slices.DeleteFunc(l.sets, func(s setSpec) bool { return s.name == "ban4" || s.name == "ratelim6" })
	l.rules = nil
	l.build(c)
	wrong := &nftables.Set{Table: inetTable(TableName), Name: "ban4", KeyType: nftables.TypeInetService}
	if err := c.AddSet(wrong, []nftables.SetElement{{Key: []byte{0, 22}}}); err != nil {
		t.Fatal(err)
	}
	perm := &nftables.Set{Table: inetTable(TableName), Name: "perm4", Interval: true, KeyType: nftables.TypeIPAddr}
	if err := c.SetAddElements(perm, prefixSpan(mp("203.0.113.9/32")).elems(0)); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	fw := newFW(t)
	err := fw.Ensure()
	if !errors.Is(err, ErrStateLost) || !strings.Contains(err.Error(), "ban4") || !strings.Contains(err.Error(), "ratelim6") ||
		strings.Contains(err.Error(), "perm4") {
		t.Fatalf("err = %v, want ErrStateLost naming ban4 and ratelim6 only", err)
	}
	t.Log(err)
	assertLayout(t, auditPolicy())
	if !hasStart(t, "perm4", netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("readable perm4 was not kept")
	}
	if err := fw.Add(KindBan, mp("203.0.113.10/32"), time.Hour); err != nil {
		t.Fatalf("firewall unusable after a lossy rebuild: %v", err)
	}
	if err := fw.Ensure(); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
}

// Turret's own timer, not only the kernel backstop, ends a carried-over ban.
func TestRebuildKeepsExpiryTimer(t *testing.T) {
	old := ensured(t)
	a := netip.MustParseAddr("198.51.100.20")
	start := time.Now()
	if err := old.Add(KindBan, netip.PrefixFrom(a, 32), 3*time.Second); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	p := auditPolicy()
	p.Mode = config.FloodEnforce
	restartedWith(t, p)
	eventually(t, 6*time.Second, "the ban to end", func() bool { return !hasStart(t, "ban4", a) })
	if d := time.Since(start); d < 2900*time.Millisecond || d > 3*time.Second+expiryMargin-time.Second {
		t.Fatalf("ban lasted %v, want 3s; the kernel alone would take %v", d, 3*time.Second+expiryMargin)
	}
}

// The library cuts an element list over 64 KiB without an error, so a big set
// needs several messages.
func TestManyBansSurviveReplaceAndRebuild(t *testing.T) {
	const n = 2000
	entries := make([]Entry, 0, n)
	a := netip.MustParseAddr("2001:db8::")
	for range n {
		a = a.Next().Next() // not adjacent, so nothing is merged
		entries = append(entries, Entry{Kind: KindBan, Prefix: netip.PrefixFrom(a, 128), Deadline: time.Now().Add(time.Hour)})
	}
	count := func() (starts int) {
		for _, e := range setElems(t, "ban6") {
			if !e.IntervalEnd {
				starts++
			}
		}
		return starts
	}
	if err := ensured(t).Replace(entries); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != n {
		t.Fatalf("%d bans in the kernel after Replace, want %d", got, n)
	}
	restartedWith(t, FloodPolicy{Mode: config.FloodOff})
	if got := count(); got != n {
		t.Fatalf("%d bans in the kernel after a rebuild, want %d", got, n)
	}
}

// Without the metering expressions (§3.4.6) bans work and rate limit entries
// are kept for a kernel that has them.
func TestLayoutWithoutRateLimit(t *testing.T) {
	p := newPeer(t)
	addr, addr6 := listenA(t), echoIn(t, nil, "fd99::1")
	pol := FloodPolicy{Mode: config.FloodOff, NoRateLimit: true}
	fw := newFWWith(t, pol)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	for _, chain := range []string{"input", "forward"} {
		for _, r := range kernelRules(t, chain) {
			if strings.Contains(r, "limit") || strings.Contains(r, "update") || strings.Contains(r, "ct ") {
				t.Errorf("%s has a metering rule: %s", chain, r)
			}
		}
	}
	assertLayout(t, pol)
	seedOldTable(t, fw).mustBeEnforced(t, p, addr, addr6)
	entry := Entry{Kind: KindRateLimit, Prefix: mp("10.99.0.3/32"), Deadline: time.Now().Add(time.Hour)}
	if err := fw.Replace([]Entry{entry}); err != nil {
		t.Fatal(err)
	}
	gen := rulesetGen(t)
	restartedWith(t, pol)
	if rulesetGen(t) != gen {
		t.Fatal("restart rebuilt the table")
	}
	restartedWith(t, FloodPolicy{Mode: config.FloodOff}) // the kernel can do it now
	assertLayout(t, FloodPolicy{Mode: config.FloodOff})
	if !hasStart(t, "ratelim4", netip.MustParseAddr("10.99.0.3")) {
		t.Fatal("rate limit entry lost")
	}
}

func TestEnsureRecreatesOnTamperedRule(t *testing.T) {
	for _, chain := range []string{"input", "forward"} {
		t.Run(chain, func(t *testing.T) { testTamperedRule(t, chain) })
	}
}

func testTamperedRule(t *testing.T, chain string) {
	t.Helper()
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	c := newConn(t)
	tab := inetTable(TableName)
	ch, err := c.ListChain(tab, chain)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := c.GetRules(tab, ch)
	if err != nil {
		t.Fatal(err)
	}
	last := rules[len(rules)-1]
	for _, e := range last.Exprs {
		if pl, ok := e.(*expr.Payload); ok {
			pl.Offset = 24 // ip6 daddr instead of saddr
		}
	}
	if err := c.DelRule(last); err != nil {
		t.Fatal(err)
	}
	c.AddRule(&nftables.Rule{Table: tab, Chain: ch, Exprs: last.Exprs})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	// Sanity: the tampered table has the same rule/set/verdict shape.
	if rs, _ := newConn(t).GetRules(tab, ch); len(rs) != len(wantRules(auditPolicy(), chain)) {
		t.Fatalf("setup: %d rules", len(rs))
	}
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	assertLayout(t, auditPolicy())
}

// ---- behavior -----------------------------------------------------------

func TestBanBlocksTrafficAndAllowWins(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	b := netip.MustParsePrefix("10.99.0.2/32")

	mustReach(t, p, addr)
	if err := fw.Add(KindBan, b, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	mustBeBlocked(t, p, addr)

	if err := fw.SetAllow([]netip.Prefix{b}); err != nil {
		t.Fatal(err)
	}
	mustReach(t, p, addr)

	if err := fw.SetAllow(nil); err != nil {
		t.Fatal(err)
	}
	mustBeBlocked(t, p, addr)
	if err := fw.Remove(b); err != nil {
		t.Fatal(err)
	}
	mustReach(t, p, addr)
}

func TestPermBlocksUntilRemoved(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	b := netip.MustParsePrefix("10.99.0.2/32")
	if err := fw.Add(KindPerm, b, 0); err != nil {
		t.Fatal(err)
	}
	mustBeBlocked(t, p, addr)
	if err := fw.Remove(b); err != nil {
		t.Fatal(err)
	}
	mustReach(t, p, addr)
}

func TestTimeoutExpires(t *testing.T) {
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("198.51.100.20")
	if err := fw.Add(KindBan, netip.PrefixFrom(a, 32), 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if !hasStart(t, "ban4", a) {
		t.Fatal("ban not present after Add")
	}
	// The kernel timeout is a backstop (ttl + margin)...
	if e := expiresOf(t, "ban4", a); e <= 2*time.Second+expiryMargin-time.Second || e > 2*time.Second+expiryMargin {
		t.Fatalf("kernel timeout = %v, want ~%v", e, 2*time.Second+expiryMargin)
	}
	// ...the element is removed by Turret's own rewrite at the deadline,
	// well before the kernel would expire it.
	eventually(t, 2*time.Second+time.Second, "ban to expire", func() bool { return !hasStart(t, "ban4", a) })
}

func TestCloseStopsExpiryRewrite(t *testing.T) {
	fw := ensured(t)
	a := netip.MustParseAddr("198.51.100.21")
	if err := fw.Add(KindBan, netip.PrefixFrom(a, 32), time.Second); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if !hasStart(t, "ban4", a) {
		t.Fatal("element removed after Close (only the kernel backstop should expire it)")
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestFlushRestoresConnectivity(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	fw := newFW(t)
	if err := fw.Flush(); err != nil {
		t.Fatalf("Flush on missing table: %v", err)
	}
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindBan, netip.MustParsePrefix("10.99.0.2/32"), time.Minute); err != nil {
		t.Fatal(err)
	}
	mustBeBlocked(t, p, addr)
	if err := fw.Flush(); err != nil {
		t.Fatal(err)
	}
	mustReach(t, p, addr)
	if tableExists(t, TableName) {
		t.Fatal("table still exists after Flush")
	}
	if err := fw.Flush(); err != nil {
		t.Fatalf("second Flush: %v", err)
	}
}

func TestCIDRBan(t *testing.T) {
	p := newPeer(t)
	addr := listenA(t)
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	cidr := netip.MustParsePrefix("10.99.0.0/24")
	if err := fw.Add(KindBan, cidr, time.Minute); err != nil {
		t.Fatal(err)
	}
	mustBeBlocked(t, p, addr)
	if err := fw.Remove(cidr); err != nil {
		t.Fatal(err)
	}
	mustReach(t, p, addr)
}

// Peer B owns 10.99.0.2 (default source) and 10.99.0.3.
const (
	bHost  = "10.99.0.2"
	bOther = "10.99.0.3"
)

func neverShortenSetup(t *testing.T) (*peer, string, Firewall) {
	t.Helper()
	p := newPeer(t)
	addr := listenA(t)
	return p, addr, ensured(t)
}

func TestNarrowerLongerInsideWiderShorter(t *testing.T) {
	p, addr, fw := neverShortenSetup(t)
	if err := fw.Add(KindBan, netip.MustParsePrefix("10.99.0.0/24"), 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindBan, netip.MustParsePrefix("10.99.0.2/32"), 8*time.Second); err != nil {
		t.Fatal(err)
	}
	mustBeBlockedFrom(t, p, bOther, addr)
	time.Sleep(3 * time.Second) // /24 (2 s) is over, /32 (8 s) is not
	mustBeBlockedFrom(t, p, bHost, addr)
	mustReachFrom(t, p, bOther, addr)
}

func TestWiderShorterOverNarrowerLonger(t *testing.T) {
	p, addr, fw := neverShortenSetup(t)
	if err := fw.Add(KindBan, netip.MustParsePrefix("10.99.0.2/32"), 8*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindBan, netip.MustParsePrefix("10.99.0.0/24"), 2*time.Second); err != nil {
		t.Fatal(err)
	}
	mustBeBlockedFrom(t, p, bOther, addr)
	time.Sleep(3 * time.Second)
	mustBeBlockedFrom(t, p, bHost, addr)
	mustReachFrom(t, p, bOther, addr)
}

func TestRemoveWiderKeepsNarrower(t *testing.T) {
	p, addr, fw := neverShortenSetup(t)
	wide := netip.MustParsePrefix("10.99.0.0/24")
	if err := fw.Add(KindBan, netip.MustParsePrefix("10.99.0.2/32"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindBan, wide, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := fw.Remove(wide); err != nil {
		t.Fatal(err)
	}
	mustBeBlockedFrom(t, p, bHost, addr)
	mustReachFrom(t, p, bOther, addr)
}

func TestRemoveNarrowerInsideWiderKeepsBlocking(t *testing.T) {
	p, addr, fw := neverShortenSetup(t)
	host := netip.MustParsePrefix("10.99.0.2/32")
	if err := fw.Add(KindBan, netip.MustParsePrefix("10.99.0.0/24"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindBan, host, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := fw.Remove(host); err != nil {
		t.Fatal(err)
	}
	mustBeBlockedFrom(t, p, bHost, addr)
}

func TestEnsureImportsExistingContent(t *testing.T) {
	fw1 := ensured(t)
	x := netip.MustParsePrefix("203.0.113.1/32")
	y := netip.MustParsePrefix("203.0.113.2/32")
	if err := fw1.Add(KindBan, x, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw1.Add(KindPerm, netip.MustParsePrefix("198.18.0.0/15"), 0); err != nil {
		t.Fatal(err)
	}
	// A fresh instance (daemon restart) must adopt the kernel contents and
	// not lose them on its first rewrite.
	fw2, err := NewNFT(auditPolicy(), slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw2.Close() })
	if err := fw2.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := fw2.Add(KindBan, y, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw2.Add(KindPerm, netip.MustParsePrefix("192.0.2.0/24"), 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ set, addr string }{
		{"ban4", "203.0.113.1"}, {"ban4", "203.0.113.2"}, {"perm4", "198.18.0.0"}, {"perm4", "192.0.2.0"},
	} {
		if !hasStart(t, c.set, netip.MustParseAddr(c.addr)) {
			t.Errorf("%s lost %s", c.set, c.addr)
		}
	}
	if e := expiresOf(t, "ban4", x.Addr()); e < 50*time.Minute {
		t.Fatalf("imported ban lost its timeout: %v", e)
	}
}

// expiresOf returns the remaining lifetime of the element starting at a.
func expiresOf(t *testing.T, set string, a netip.Addr) time.Duration {
	t.Helper()
	el := setElems(t, set)
	for i := range el {
		if !el[i].IntervalEnd && bytes.Equal(el[i].Key, a.AsSlice()) {
			return el[i].Expires
		}
	}
	t.Fatalf("no element %s in %s", a, set)
	return 0
}

func ensured(t *testing.T) Firewall {
	t.Helper()
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	return fw
}

func TestAddNeverShortensTimeout(t *testing.T) {
	fw := ensured(t)
	one := netip.MustParsePrefix("192.0.2.1/32")
	if err := fw.Add(KindBan, one, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if e := expiresOf(t, "ban4", one.Addr()); e < 10*time.Second || e > 10*time.Second+expiryMargin {
		t.Fatalf("timeout %v, want 10s plus at most the %v margin", e, expiryMargin)
	}
	if err := fw.Add(KindBan, one, time.Hour); err != nil {
		t.Fatalf("extend: %v", err)
	}
	if e := expiresOf(t, "ban4", one.Addr()); e < 59*time.Minute {
		t.Fatalf("timeout not extended: %v", e)
	}
	if err := fw.Add(KindBan, one, 5*time.Second); err != nil {
		t.Fatalf("shorter re-add: %v", err)
	}
	if e := expiresOf(t, "ban4", one.Addr()); e < 59*time.Minute {
		t.Fatalf("shorter re-add shortened the ban: %v", e)
	}
	rl := netip.MustParsePrefix("192.0.2.9/32")
	if err := fw.Add(KindRateLimit, rl, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := fw.Add(KindRateLimit, rl, time.Second); err != nil {
		t.Fatalf("ratelim re-add: %v", err)
	}
	if e := expiresOf(t, "ratelim4", rl.Addr()); e < 59*time.Minute {
		t.Fatalf("ratelim shortened: %v", e)
	}
}

func TestAddPicksSetByFamilyAndKind(t *testing.T) {
	fw := ensured(t)
	cases := []struct {
		k    Kind
		p    string
		set  string
		addr string
	}{
		{KindBan, "::ffff:192.0.2.2/128", "ban4", "192.0.2.2"},
		{KindBan, "2001:db8::/32", "ban6", "2001:db8::"},
		{KindPerm, "2001:db9::/32", "perm6", "2001:db9::"},
		{KindPerm, "198.18.0.0/15", "perm4", "198.18.0.0"},
		{KindRateLimit, "192.0.2.9/32", "ratelim4", "192.0.2.9"},
		{KindRateLimit, "2001:db8:1::5/128", "ratelim6", "2001:db8:1::5"},
	}
	for _, tc := range cases {
		if err := fw.Add(tc.k, netip.MustParsePrefix(tc.p), time.Hour); err != nil {
			t.Fatalf("%v %s: %v", tc.k, tc.p, err)
		}
		if !hasStart(t, tc.set, netip.MustParseAddr(tc.addr)) {
			t.Errorf("%v %s: not found in %s", tc.k, tc.p, tc.set)
		}
	}
	rl := netip.MustParsePrefix("192.0.2.9/32")
	if err := fw.Remove(rl); err != nil {
		t.Fatal(err)
	}
	if hasStart(t, "ratelim4", rl.Addr()) {
		t.Fatal("ratelim4 element not removed")
	}
	// Removing something that is not there is fine.
	if err := fw.Remove(netip.MustParsePrefix("192.0.2.200/32")); err != nil {
		t.Fatal(err)
	}
}

func TestAddValidationErrors(t *testing.T) {
	fw := ensured(t)
	one := netip.MustParsePrefix("192.0.2.1/32")
	if err := fw.Add(KindRateLimit, netip.MustParsePrefix("192.0.2.0/24"), time.Minute); err == nil {
		t.Fatal("ratelimit of a prefix must fail")
	}
	if err := fw.Add(KindBan, one, 0); err == nil {
		t.Fatal("ban with zero ttl must fail")
	}
	if err := fw.Add(KindBan, one, -time.Second); err == nil {
		t.Fatal("ban with negative ttl must fail")
	}
}

func TestSetAllowReplacesAndMergesOverlap(t *testing.T) {
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	// Overlapping and duplicate input must not break the transaction.
	err := fw.SetAllow([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasStart(t, "allow4", netip.MustParseAddr("10.0.0.0")) || hasStart(t, "allow4", netip.MustParseAddr("10.1.0.0")) {
		t.Fatal("allow4 should hold only the merged /8")
	}
	if !hasStart(t, "allow6", netip.MustParseAddr("fd00::")) {
		t.Fatal("allow6 missing")
	}
	if err := fw.SetAllow([]netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}); err != nil {
		t.Fatal(err)
	}
	if hasStart(t, "allow4", netip.MustParseAddr("10.0.0.0")) || hasStart(t, "allow6", netip.MustParseAddr("fd00::")) {
		t.Fatal("old allow entries must be replaced")
	}
	if !hasStart(t, "allow4", netip.MustParseAddr("172.16.0.0")) {
		t.Fatal("new allow entry missing")
	}
}

func TestOtherTablesUntouched(t *testing.T) {
	c := newConn(t)
	c.AddTable(inetTable("other"))
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cc := newConn(t)
		cc.DelTable(inetTable("other"))
		_ = cc.Flush()
	})
	fw := newFW(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	if !tableExists(t, "other") {
		t.Fatal("other table lost after Ensure")
	}
	if err := fw.SetAllow([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}); err != nil {
		t.Fatal(err)
	}
	if !tableExists(t, "other") {
		t.Fatal("other table lost after SetAllow")
	}
	if err := fw.Flush(); err != nil {
		t.Fatal(err)
	}
	if !tableExists(t, "other") {
		t.Fatal("other table lost after Flush")
	}
	if tableExists(t, TableName) {
		t.Fatal("watchtower table should be gone")
	}
}

// restarted simulates a daemon restart: a fresh instance that imports the
// kernel contents on Ensure.
func restarted(t *testing.T) Firewall { t.Helper(); return restartedWith(t, auditPolicy()) }

func restartedWith(t *testing.T, p FloodPolicy) Firewall {
	t.Helper()
	fw, err := NewNFT(p, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Close() })
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	return fw
}

func TestReplaceSplitsMergedAdjacentPerms(t *testing.T) {
	p, addr, fw1 := neverShortenSetup(t)
	for _, s := range []string{"10.99.0.2/32", "10.99.0.3/32"} {
		if err := fw1.Add(KindPerm, netip.MustParsePrefix(s), 0); err != nil {
			t.Fatal(err)
		}
	}
	mustBeBlockedFrom(t, p, bHost, addr)
	mustBeBlockedFrom(t, p, bOther, addr)
	fw2 := restarted(t) // imports the merged [.2,.4) interval
	if err := fw2.Replace([]Entry{{Kind: KindPerm, Prefix: netip.MustParsePrefix("10.99.0.3/32")}}); err != nil {
		t.Fatal(err)
	}
	mustReachFrom(t, p, bHost, addr)
	mustBeBlockedFrom(t, p, bOther, addr)
	// Later mutations stay consistent with the replaced records.
	if err := fw2.Remove(netip.MustParsePrefix("10.99.0.3/32")); err != nil {
		t.Fatal(err)
	}
	mustReachFrom(t, p, bOther, addr)
}

func TestReplaceDropsNarrowerSplitOfWider(t *testing.T) {
	p, addr, fw1 := neverShortenSetup(t)
	if err := fw1.Add(KindPerm, netip.MustParsePrefix("10.99.0.0/24"), 0); err != nil {
		t.Fatal(err)
	}
	if err := fw1.Add(KindPerm, netip.MustParsePrefix("10.99.0.3/32"), 0); err != nil {
		t.Fatal(err)
	}
	fw2 := restarted(t)
	if err := fw2.Replace([]Entry{{Kind: KindPerm, Prefix: netip.MustParsePrefix("10.99.0.3/32")}}); err != nil {
		t.Fatal(err)
	}
	mustReachFrom(t, p, bHost, addr)
	mustBeBlockedFrom(t, p, bOther, addr)
}

func TestReplaceTimedRatelimAndExpired(t *testing.T) {
	fw := ensured(t)
	if err := fw.Add(KindPerm, netip.MustParsePrefix("203.0.113.9/32"), 0); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	err := fw.Replace([]Entry{
		{Kind: KindBan, Prefix: netip.MustParsePrefix("203.0.113.1/32"), Deadline: now.Add(time.Hour)},
		{Kind: KindBan, Prefix: netip.MustParsePrefix("203.0.113.2/32"), Deadline: now.Add(-time.Second)}, // expired: skipped
		{Kind: KindRateLimit, Prefix: netip.MustParsePrefix("2001:db8::1/128"), Deadline: now.Add(time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasStart(t, "ban4", netip.MustParseAddr("203.0.113.1")) ||
		hasStart(t, "ban4", netip.MustParseAddr("203.0.113.2")) ||
		len(setElems(t, "perm4")) != 0 || len(setElems(t, "ratelim6")) != 1 {
		t.Fatal("Replace did not produce exactly the given entries")
	}
	if e := expiresOf(t, "ban4", netip.MustParseAddr("203.0.113.1")); e < 50*time.Minute {
		t.Fatalf("timeout lost: %v", e)
	}
	if err := fw.Replace([]Entry{{Kind: KindRateLimit, Prefix: netip.MustParsePrefix("10.0.0.0/24"), Deadline: now.Add(time.Hour)}}); err == nil {
		t.Fatal("non-single ratelimit entry must be rejected")
	}
}

// TestEnsureImportsAfterKernelExpiry simulates Turret having been down past
// the kernel backstop: the kernel expired the starts of the outer segments
// and left their end elements behind. A restart must still import the live
// segment (and the first rewrite cleans the leftovers up).
func TestEnsureImportsAfterKernelExpiry(t *testing.T) {
	p, addr, _ := neverShortenSetup(t)
	c := newConn(t)
	s, err := c.GetSetByName(inetTable(TableName), "ban4")
	if err != nil {
		t.Fatal(err)
	}
	k := func(a string) []byte { return netip.MustParseAddr(a).AsSlice() }
	// Raw elements without margin: [.0,.2)@1s [.2,.3)@1h [.3,1.0)@1s.
	if err := c.SetAddElements(s, []nftables.SetElement{
		{Key: k("10.99.0.0"), Timeout: time.Second},
		{Key: k("10.99.0.2"), IntervalEnd: true},
		{Key: k("10.99.0.2"), Timeout: time.Hour},
		{Key: k("10.99.0.3"), IntervalEnd: true},
		{Key: k("10.99.0.3"), Timeout: time.Second},
		{Key: k("10.99.1.0"), IntervalEnd: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "kernel to expire the outer starts", func() bool {
		return !hasStart(t, "ban4", netip.MustParseAddr("10.99.0.0"))
	})
	fw := restarted(t)
	if err := fw.Add(KindBan, netip.MustParsePrefix("192.0.2.1/32"), time.Hour); err != nil {
		t.Fatal(err) // forces a rewrite of ban4 from the imported records
	}
	mustBeBlockedFrom(t, p, bHost, addr)
	mustReachFrom(t, p, bOther, addr)
	for _, e := range setElems(t, "ban4") {
		if a, _ := netip.AddrFromSlice(e.Key); e.IntervalEnd && (a.String() == "10.99.1.0") {
			t.Fatal("leftover end element survived the rewrite")
		}
	}
}
