package nft

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

// chainPriority runs before the default filter chains (priority 0).
const chainPriority = -10

type chainSpec struct {
	name    string
	hook    *nftables.ChainHook
	forward bool // see ruleSpec.forwarded
}

// chainSpecs are the two base chains. DNAT-ed container traffic never reaches
// input, so forward has the same rules. What containers send out passes through
// forward too: bans apply to it, but the Flood Guard does not, or a container
// that opens many connections would be cut off from the network. Nor does it
// drop what a listed container answers on its published ports.
var chainSpecs = []chainSpec{
	{"input", nftables.ChainHookInput, false},
	{"forward", nftables.ChainHookForward, true},
}

// exprs returns the rule r as it is in this chain.
func (cs *chainSpec) exprs(r *ruleSpec) []expr.Any {
	if cs.forward {
		return slices.Concat(r.forwarded, r.exprs)
	}
	return r.exprs
}

const (
	meterTimeout   = time.Minute // idle time after which a source's bucket is dropped
	dynamicSetSize = 65535       // bounds kernel memory; a full set fails open
)

// The connection meter counts at most this many new connections, of all sources
// together, per rule (two chains, two address families). To count one, the
// kernel walks the list of its source's connections, which has about conn_limit
// entries at most. Many sources that each stay below conn_limit are never
// listed, so without this limit their walks add up to a whole CPU core. With it,
// a rule visits at most about connCountRate * conn_limit entries per second:
// 128 000 with the default of 512. New connections beyond the limit pass
// uncounted.
const (
	connCountRate  = 250 // per second
	connCountBurst = 250
)

type setSpec struct {
	name           string
	kind           Kind // of the entries, in recordSets
	v6             bool
	interval       bool
	timeout        bool
	dynamic        bool
	defaultTimeout time.Duration // of elements added by packets
	size           uint32
}

// recordSets hold what Turret was asked to enforce. They are the only sets
// that are imported, rewritten and expired from userspace.
var recordSets = []setSpec{
	{name: "ban4", kind: KindBan, interval: true, timeout: true},
	{name: "ban6", kind: KindBan, v6: true, interval: true, timeout: true},
	{name: "perm4", kind: KindPerm, interval: true},
	{name: "perm6", kind: KindPerm, v6: true, interval: true},
	{name: "ratelim4", kind: KindRateLimit, timeout: true},
	{name: "ratelim6", kind: KindRateLimit, v6: true, timeout: true},
}

// recordSetNames lists recordSets in the order they are written if each needs
// its own transaction: permanent bans first.
var recordSetNames = []string{"perm4", "perm6", "ban4", "ban6", "ratelim4", "ratelim6"}

func recordSpec(name string) *setSpec {
	return &recordSets[slices.IndexFunc(recordSets, func(s setSpec) bool { return s.name == name })]
}

// transactionSize returns the bytes of the transaction that replaces the
// content of the set with that many start (or single) and end elements.
func (w *setSpec) transactionSize(starts, ends int) int {
	attr := func(n int) int { return 4 + (n+3)&^3 }
	header := 16 + 4 + attr(len(TableName)+1) + attr(len(w.name)+1) // nlmsghdr, nfgenmsg, names
	key := attr(attr(int(keyType(w.v6).Bytes)))
	start, end := 4+key, 4+key+attr(4) // the list entry, the key, the flags
	if w.timeout {
		start += attr(8)
	}
	messages := (starts + ends + maxElementsPerMessage - 1) / maxElementsPerMessage
	return 2*(16+4) + header + messages*(header+attr(4)+4) + starts*start + ends*end
}

// maxSize bounds the size for rs and for every part of it.
func (w *setSpec) maxSize(rs recordSet, now time.Time) int {
	if !w.interval {
		return w.transactionSize(len(rs), 0)
	}
	n := rs.maxSegments(now)
	return w.transactionSize(n, n)
}

// allowSets mirror the protected addresses. SetAllow owns them; they are read
// only to carry them over when the table is replaced.
var allowSets = []setSpec{
	{name: "allow4", interval: true},
	{name: "allow6", v6: true, interval: true},
}

// Features the kernel may lack, as named in ErrUnsupported errors.
const (
	featureRateLimit = "per-source rate limit (dynamic set with limit)"
	featureSYN       = "flood guard SYN meter (dynamic set with limit, ct state, ct status)"
	featurePkt       = "flood guard packet meter (dynamic set with limit, ct state, ct status)"
	featureConn      = "flood guard connection meter (limit, dynamic set with ct count, ct state, ct status)"
	featureDrop      = "flood guard drops (ct status, ct direction)"
)

type ruleSpec struct {
	feature   string     // "" for rules every nf_tables kernel accepts
	forwarded []expr.Any // comes before exprs in the forward chain
	exprs     []expr.Any
}

// layout is the complete content of the table except set elements.
type layout struct {
	sets  []setSpec
	rules []ruleSpec // of every chain, in order; see chainSpec.exprs
}

// newLayout returns the layout of docs/architecture.md §3.4.2 for p.
func newLayout(p FloodPolicy) layout {
	var l layout
	l.sets = slices.Concat(recordSets, allowSets)
	// Allow wins over everything: nothing may be metered or dropped before it.
	for _, r := range []struct {
		set     string
		verdict expr.VerdictKind
	}{{"allow", expr.VerdictAccept}, {"perm", expr.VerdictDrop}, {"ban", expr.VerdictDrop}} {
		for _, v6 := range []bool{false, true} {
			l.add("", saddr(v6), lookup(r.set, v6), verdict(r.verdict))
		}
	}
	if p.NoRateLimit {
		return l // ratelim4/6 stay, unused: their records must not get lost
	}
	for _, v6 := range []bool{false, true} {
		l.sets = append(l.sets, dynamicSet("rlmeter", v6, meterTimeout))
		l.add(featureRateLimit, saddr(v6), lookup("ratelim", v6),
			update("rlmeter", v6, limitOver(2, 4)), verdict(expr.VerdictDrop))
	}
	if p.Mode == config.FloodOff {
		return l
	}
	for _, v6 := range []bool{false, true} {
		l.addFloodGuard(p, v6)
	}
	return l
}

// addFloodGuard adds the meters and, in enforce mode only, the drops for one
// address family. The SYN and packet meters come first and carry no verdict, so
// they also see the packets of a blocked source: its block lasts as long as the
// flood plus BlockFor, and no longer. The connection meter lists a source for
// BlockFor and judges it again on its next new connection. It comes after the
// drops of the other two, so that a source they block does not use up
// connCountRate.
func (l *layout) addFloodGuard(p FloodPolicy, v6 bool) {
	l.sets = append(l.sets,
		dynamicSet("fgsyn", v6, meterTimeout),
		dynamicSet("fgpkt", v6, meterTimeout),
		dynamicSet("fgconn", v6, 0), // the kernel rejects ct count in a set with timeouts
		dynamicSet("offsyn", v6, p.BlockFor),
		dynamicSet("offpkt", v6, p.BlockFor),
		dynamicSet("offconn", v6, p.BlockFor))

	isNew := ctState(expr.CtStateBitNEW, expr.CmpOpNeq)
	unestablished := ctState(expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED, expr.CmpOpEq)
	// A meter breaks off the rule unless the source is over its limit.
	l.addMeter(featureSYN, tcpSYN(), isNew, saddr(v6),
		update("fgsyn", v6, limitOver(p.SynRate, p.SynBurst)), update("offsyn", v6))
	l.addMeter(featurePkt, unestablished, saddr(v6),
		update("fgpkt", v6, limitOver(p.PktRate, p.PktBurst)), update("offpkt", v6))
	enforce := p.Mode == config.FloodEnforce
	if enforce {
		l.addDrop("offsyn", v6)
		l.addDrop("offpkt", v6)
	}
	// ct count walks the source's list of connections for every new one. In audit
	// nothing is dropped, so the list would grow to the size of the conntrack
	// table and one source could keep a CPU core busy. A listed source is
	// therefore not counted until its entry expires, and all other sources
	// together only up to a limit. The limit breaks off the rule before the
	// address is added to the set, so an uncounted connection leaves no trace.
	l.addMeter(featureConn, isNew, saddr(v6), notIn("offconn", v6), []expr.Any{limitTo(connCountRate, connCountBurst)},
		dynset(unix.NFT_DYNSET_OP_ADD, "fgconn", v6, &expr.Connlimit{Count: p.ConnLimit, Flags: expr.NFT_CONNLIMIT_F_INV}),
		update("offconn", v6))

	if enforce {
		l.addDrop("offconn", v6)
	}
}

// offenderSets maps each meter to the base name of its offenders sets.
var offenderSets = []struct {
	meter Meter
	set   string
}{{MeterSYN, "offsyn"}, {MeterPkt, "offpkt"}, {MeterConn, "offconn"}}

func dynamicSet(base string, v6 bool, timeout time.Duration) setSpec {
	return setSpec{
		name: setName(base, v6), v6: v6, dynamic: true, size: dynamicSetSize,
		timeout: timeout != 0, defaultTimeout: timeout,
	}
}

func keyType(v6 bool) nftables.SetDatatype {
	if v6 {
		return nftables.TypeIP6Addr
	}
	return nftables.TypeIPAddr
}

func setName(base string, v6 bool) string {
	if v6 {
		return base + "6"
	}
	return base + "4"
}

// ---- rule parts -------------------------------------------------------------
//
// Every part works on register 1. The expressions are exactly what the kernel
// returns for the installed rule, which is what layout.matches relies on.

func (l *layout) add(feature string, parts ...[]expr.Any) {
	r := ruleSpec{feature: feature}
	for _, p := range parts {
		r.exprs = append(r.exprs, p...)
	}
	l.rules = append(l.rules, r)
}

// addMeter adds a Flood Guard meter. In the forward chain it sees only
// connections to published ports.
func (l *layout) addMeter(feature string, parts ...[]expr.Any) {
	l.add(feature, parts...)
	l.rules[len(l.rules)-1].forwarded = ctStatusDNAT()
}

// addDrop drops the sources in an offenders set. In the forward chain it drops
// only what they send to published ports, not what they answer on their own.
func (l *layout) addDrop(set string, v6 bool) {
	l.add(featureDrop, saddr(v6), lookup(set, v6), verdict(expr.VerdictDrop))
	l.rules[len(l.rules)-1].forwarded = slices.Concat(ctStatusDNAT(), ctOriginal())
}

// saddr matches the address family and loads the source address, which stays
// in the register for the parts after it.
func saddr(v6 bool) []expr.Any {
	proto, off, n := byte(unix.NFPROTO_IPV4), uint32(12), uint32(4) // ip saddr
	if v6 {
		proto, off, n = unix.NFPROTO_IPV6, 8, 16 // ip6 saddr
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: n},
	}
}

func lookup(base string, v6 bool) []expr.Any {
	return []expr.Any{&expr.Lookup{SourceRegister: 1, SetName: setName(base, v6)}}
}

// notIn matches when the loaded address is not in the set.
func notIn(base string, v6 bool) []expr.Any {
	return []expr.Any{&expr.Lookup{SourceRegister: 1, SetName: setName(base, v6), Invert: true}}
}

func verdict(k expr.VerdictKind) []expr.Any { return []expr.Any{&expr.Verdict{Kind: k}} }

func update(base string, v6 bool, stateful ...expr.Any) []expr.Any {
	return dynset(unix.NFT_DYNSET_OP_UPDATE, base, v6, stateful...)
}

// dynset adds the loaded address to a set. With a stateful expression, kept
// per element, the rule continues only if that expression matches.
func dynset(op uint32, base string, v6 bool, stateful ...expr.Any) []expr.Any {
	return []expr.Any{&expr.Dynset{SrcRegKey: 1, SetName: setName(base, v6), Operation: op, Exprs: stateful}}
}

// limitOver matches the packets beyond the limit, limitTo those within it.
func limitOver(perSecond, burst uint32) expr.Any { return limit(perSecond, burst, true) }
func limitTo(perSecond, burst uint32) expr.Any   { return limit(perSecond, burst, false) }

func limit(perSecond, burst uint32, over bool) expr.Any {
	return &expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(perSecond), Unit: expr.LimitTimeSecond, Burst: burst, Over: over}
}

// tcpSYN is "tcp flags syn": the SYN bit is set, whatever the others are.
func tcpSYN() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x02}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0}},
	}
}

// ctState matches when some (CmpOpNeq) or none (CmpOpEq) of bits is the
// packet's conntrack state.
func ctState(bits uint32, op expr.CmpOp) []expr.Any {
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(bits), Xor: make([]byte, 4)},
		&expr.Cmp{Op: op, Register: 1, Data: make([]byte, 4)},
	}
}

// ctStatusDNAT is "ct status dnat": the destination of the packet's connection
// was translated, as for a published container port. It matches the packets of
// both directions, and none without a connection.
func ctStatusDNAT() []expr.Any {
	const ipsDstNAT = 1 << 5 // IPS_DST_NAT, linux/netfilter/nf_conntrack_common.h
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(ipsDstNAT), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
	}
}

// ctOriginal is "ct direction original": the packet comes from the side that
// opened the connection.
func ctOriginal() []expr.Any {
	const ipCtDirOriginal = 0 // IP_CT_DIR_ORIGINAL, linux/netfilter/nf_conntrack_tuple_common.h
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{ipCtDirOriginal}},
	}
}

// ---- install and compare ------------------------------------------------------

// build queues the creation of the whole table on c and returns its sets by
// name, for adding elements in the same transaction.
func (l *layout) build(c *nftables.Conn) map[string]*nftables.Set {
	tab := c.AddTable(ourTable())
	sets := make(map[string]*nftables.Set, len(l.sets))
	for i := range l.sets {
		s := &l.sets[i]
		set := &nftables.Set{
			Table:      tab,
			Name:       s.name,
			KeyType:    keyType(s.v6),
			Interval:   s.interval,
			HasTimeout: s.timeout,
			Dynamic:    s.dynamic,
			Timeout:    s.defaultTimeout,
			Size:       s.size,
		}
		_ = c.AddSet(set, nil) // only fails on anonymous sets
		sets[s.name] = set
	}
	policy := nftables.ChainPolicyAccept
	for i := range chainSpecs {
		cs := &chainSpecs[i]
		ch := c.AddChain(&nftables.Chain{
			Name:     cs.name,
			Table:    tab,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  cs.hook,
			Priority: nftables.ChainPriorityRef(chainPriority),
			Policy:   &policy,
		})
		for j := range l.rules {
			c.AddRule(&nftables.Rule{Table: tab, Chain: ch, Exprs: cs.exprs(&l.rules[j])})
		}
	}
	return sets
}

func (l *layout) hasSet(name string) bool {
	return slices.ContainsFunc(l.sets, func(s setSpec) bool { return s.name == name })
}

// matches reports whether the existing table is exactly this layout: no table
// flags, the sets with their types, flags, timeouts and sizes, both chains, and
// every rule in order with every expression, limits included.
func (l *layout) matches(c *nftables.Conn, t *nftables.Table) (bool, error) {
	// Turret sets no table flag, so none is accepted. Dormant means no chain is
	// hooked: nothing is enforced. Owner means the table belongs to another
	// process and vanishes with it; the kernel then refuses to replace it and
	// Ensure fails. Persist only occurs together with owner; once the owner is
	// gone the table can be replaced like any other. (The library returns the
	// flags in the wrong byte order: compare with zero only.)
	if t.Flags != 0 {
		return false, nil
	}
	if ok, err := l.setsMatch(c, t); !ok || err != nil {
		return false, err
	}
	if ok, err := chainsMatch(c); !ok || err != nil {
		return false, err
	}
	for i := range chainSpecs {
		cs := &chainSpecs[i]
		rules, err := c.GetRules(t, &nftables.Chain{Name: cs.name})
		if err != nil || len(rules) != len(l.rules) {
			return false, err
		}
		for j, r := range rules {
			if !reflect.DeepEqual(r.Exprs, cs.exprs(&l.rules[j])) {
				return false, nil
			}
		}
	}
	return true, nil
}

func (l *layout) setsMatch(c *nftables.Conn, t *nftables.Table) (bool, error) {
	sets, err := c.GetSets(t)
	if err != nil || len(sets) != len(l.sets) {
		return false, err
	}
	byName := make(map[string]*nftables.Set, len(sets))
	for _, s := range sets {
		byName[s.Name] = s
	}
	for i := range l.sets {
		w := &l.sets[i]
		s := byName[w.name]
		if s == nil || !w.matches(s) {
			return false, nil
		}
	}
	return true, nil
}

func (w *setSpec) matches(s *nftables.Set) bool {
	return s.KeyType.Name == keyType(w.v6).Name && !s.IsMap && !s.Anonymous &&
		s.Interval == w.interval && s.HasTimeout == w.timeout && s.Dynamic == w.dynamic &&
		s.Size == w.size && sameTimeout(s.Timeout, w.defaultTimeout)
}

// sameTimeout allows for the kernel rounding a timeout down to its timer
// resolution (at worst 10 ms, plus the millisecond of the netlink unit).
func sameTimeout(kernel, want time.Duration) bool {
	d := want - kernel
	return d >= 0 && d <= 11*time.Millisecond
}

// chainsMatch reports whether the table has exactly our base chains.
func chainsMatch(c *nftables.Conn) (bool, error) {
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, err
	}
	ours := map[string]*nftables.Chain{}
	for _, ch := range chains {
		if ch.Table != nil && ch.Table.Name == TableName {
			ours[ch.Name] = ch
		}
	}
	if len(ours) != len(chainSpecs) {
		return false, nil
	}
	for _, w := range chainSpecs {
		ch := ours[w.name]
		if ch == nil || ch.Type != nftables.ChainTypeFilter ||
			ch.Hooknum == nil || *ch.Hooknum != *w.hook ||
			ch.Priority == nil || *ch.Priority != chainPriority ||
			ch.Policy == nil || *ch.Policy != nftables.ChainPolicyAccept {
			return false, nil
		}
	}
	return true, nil
}

// ---- unsupported features --------------------------------------------------

// explain turns the error of a rejected install into one wrapping
// ErrUnsupported if the kernel refuses the rules of one feature while it
// accepts the rest of the layout. The library does not say which message of a
// transaction failed, so each feature is tried in a transaction of its own
// that is always aborted: nothing is ever installed.
func (l *layout) explain(cause error) error {
	base := layout{sets: l.sets}
	byFeature := map[string][]ruleSpec{}
	var features []string
	for _, r := range l.rules {
		if r.feature == "" {
			base.rules = append(base.rules, r)
			continue
		}
		if byFeature[r.feature] == nil {
			features = append(features, r.feature)
		}
		byFeature[r.feature] = append(byFeature[r.feature], r)
	}
	if rejected(&base) != nil {
		return cause
	}
	for _, name := range features {
		if err := rejected(&layout{sets: l.sets, rules: byFeature[name]}); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrUnsupported, name, err)
		}
	}
	return cause
}

// rejected returns the first thing the kernel objects to when l replaces
// whatever table there is, without changing anything.
func rejected(l *layout) error {
	c, err := openConn()
	if err != nil {
		return err
	}
	c.DelTable(c.AddTable(ourTable())) // adding first makes the delete valid either way
	l.build(c)
	// Deleting a set that does not exist fails, which aborts the transaction.
	c.DelSet(&nftables.Set{Table: ourTable(), Name: "wt_abort"})
	var joined interface{ Unwrap() []error }
	if err := c.Flush(); !errors.As(err, &joined) {
		return err
	}
	// One error per refused message, in order; the last one is deliberate.
	if errs := joined.Unwrap(); len(errs) > 1 {
		return errs[0]
	}
	return nil
}
