package nft

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// expiryMargin is added to every kernel element timeout. While Turret runs,
// the expiry timer (see schedule) rewrites a set at the earliest record
// deadline, so the kernel never expires an element itself: kernel GC of an
// interval element adjacent to another one is not something to depend on.
// The kernel timeout stays as a backstop when Turret is down, so a ban lasts
// at most expiryMargin longer than requested and never shorter.
const expiryMargin = 5 * time.Second

// expiryInterval is the least time between two expiry rewrites. A rewrite costs
// up to half a second with 50 000 bans, so expiring each ban on its own would
// keep Turret busy. A ban can last that much longer.
const expiryInterval = time.Second

// maxExpiryBackoff limits the time to the next attempt after failed ones, which
// starts at expiryInterval and doubles.
const maxExpiryBackoff = time.Minute

// maxExpiryWait limits how long the expiry timer runs. Timers do not notice when
// the clock is set, but the deadlines are times of day: on a machine that starts
// with a wrong time, a ban would last longer by the correction. A variable for
// tests.
var maxExpiryWait = time.Minute

// maxUntimed is how long an element without a timeout, which Turret never
// writes into a timed set, is kept: as long as the longest automatic ban.
const maxUntimed = 7 * 24 * time.Hour

// clockSlack is how far the clock may go back before timed sets are written
// again. It is well below expiryMargin, so that no ban ends early.
const clockSlack = time.Second

type nftFW struct {
	layout layout // immutable, like now, mono and log
	now    func() time.Time
	mono   func() time.Duration // a clock that is never set, and stops during suspend
	log    *slog.Logger

	// The sets are always written so that they fit: removing a record, by command
	// or expiry, never fails for lack of room. Together with Add, which accepts
	// only what fits even when nothing hides it, this is what lets the engine
	// promise that every ban can be lifted.
	//
	// What is known about the sets is spread over these fields:
	//
	//	field     meaning                                  set by                         cleared by
	//	recs      the entries as requested, enforced or    Add, Remove, Replace,          (nil) a lost answer, a failed Ensure, Flush
	//	          not; nil: read them from the kernel      Reinstall, or read back
	//	left      the part of recs that was not written    every rewrite of a set, for    a rewrite that writes all of the set;
	//	          to the kernel                            lack of room or while stale    unknown (nil) after a lost answer
	//	written   per set: wall clock minus mono when     every write or read of a set   -
	//	          its kernel timeouts were computed
	//	stale     the kernel's allow list may be old, so   a failed SetAllow, a lost      a successful SetAllow or Reinstall
	//	          what is in left must stay out            answer of Reinstall
	//	merged    per set: recs was read back, and the     reading the kernel, if it      Replace, Reinstall
	//	          kernel had merged and cut the entries    held anything
	//	unknown   recs is nil because an answer was lost:  a lost answer, a Reinstall     reading the kernel, Reinstall, Flush
	//	          the expiry timer reads it again          that ends with ErrNotFilled
	//	imported  what Ensure found, for the engine to     Ensure                         Replace, Reinstall, Flush
	//	          take over if it has no bans.json
	//
	// left means "not written by us", not "not blocked": a wider entry can cover
	// such an address, and unenforced does not count it then. It is still in
	// left, because it must not get an element of its own when the wider one ends.
	mu        sync.Mutex           // serializes read-modify-write sequences; guards the fields below
	recs      map[string]recordSet // by set name, like the other maps
	left      map[string]recordSet
	written   map[string]time.Duration
	stale     bool
	merged    map[string]bool
	unknown   bool
	imported  map[string]recordSet
	handle    uint64        // of the table that Ensure or Reinstall left in place; 0 if unknown
	timer     *time.Timer   // fires at the earliest record deadline; nil if none
	notBefore time.Duration // of the next expiry rewrite, by mono
	failures  int           // expiry rewrites that failed in a row
	onExpiry  func(error)
	closed    bool
}

// NewNFT returns the nftables-backed Firewall whose Ensure installs the layout
// for p. It verifies that the kernel accepts nftables netlink requests.
func NewNFT(p FloodPolicy, log *slog.Logger) (Firewall, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	c, err := openConn()
	if err != nil {
		return nil, fmt.Errorf("nft: open netlink: %w", err)
	}
	if _, err := c.ListTablesOfFamily(nftables.TableFamilyINet); err != nil {
		return nil, fmt.Errorf("nft: nftables unavailable: %w", err)
	}
	start := time.Now()
	mono := func() time.Duration { return time.Since(start) }
	// Round(0): deadlines are times of day, like in bans.json. With its monotonic
	// part a deadline would not follow when the clock is set.
	now := func() time.Time { return time.Now().Round(0) }
	return &nftFW{layout: newLayout(p), now: now, mono: mono, log: log, written: map[string]time.Duration{}}, nil
}

// clock returns the time and how far it is ahead of mono, which shows later
// whether the clock was set back.
func (f *nftFW) clock() (now time.Time, ahead time.Duration) {
	now = f.now()
	return now, time.Duration(now.UnixNano()) - f.mono()
}

// endsEarly reports whether the clock was set back since the kernel timeouts of
// a set were computed: more is left of its bans now than the kernel counts down.
// A step forward or a suspend, during which that countdown stands still, has
// the opposite effect, and the expiry timer ends the bans.
func (f *nftFW) endsEarly(sp *setSpec) bool {
	_, ahead := f.clock()
	return sp.timeout && len(f.recs[sp.name]) > 0 && ahead < f.written[sp.name]-clockSlack
}

// sendBuffer is the limit for one transaction, receiveBuffer the one for its
// unread acknowledgements. The kernel allocates only what is used. 50 000 IPv6
// bans take 4 MB. Variables for tests.
var sendBuffer, receiveBuffer = bufferSize(32 << 20), bufferSize(32 << 20)

func bufferSize(n int64) *atomic.Int64 {
	v := new(atomic.Int64)
	v.Store(n)
	return v
}

// dialKernel returns a netlink connection that can carry a large transaction.
// SetWriteBuffer and SetReadBuffer exceed net.core.{w,r}mem_max if Turret is
// root in the initial user namespace, and are cut to them otherwise. A failure
// is not an error: whatever does not fit is reported by commit.
func dialKernel() (*nftables.Conn, error) {
	return nftables.New(nftables.WithSockOptions(setBuffers))
}

func setBuffers(c *netlink.Conn) error {
	_ = c.SetWriteBuffer(int(sendBuffer.Load()))
	_ = c.SetReadBuffer(int(receiveBuffer.Load()))
	return nil
}

// socketLimit returns the size of the largest transaction the kernel accepts.
func socketLimit() (int, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, fmt.Errorf("nft: open netlink: %w", err)
	}
	defer func() { _ = c.Close() }()
	_ = setBuffers(c)
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("nft: send buffer: %w", err)
	}
	var n int
	var optErr error
	if err := rc.Control(func(fd uintptr) { n, optErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF) }); err != nil || optErr != nil { //nolint:gosec // fd fits int
		return 0, fmt.Errorf("nft: send buffer: %w", errors.Join(err, optErr))
	}
	return n - 32, nil // netlink_sendmsg keeps 32 bytes back
}

// commit applies everything queued on c as one transaction. After an error
// nothing has changed, unless it wraps ErrOutcomeUnknown.
func commit(c *nftables.Conn) error {
	err := flush(c)
	var op *netlink.OpError
	var call *os.SyscallError // a failed system call, not a refusal by nf_tables
	if errors.As(err, &op) && errors.As(op.Err, &call) {
		switch {
		case op.Op == "receive":
			return fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
		case errors.Is(err, unix.EMSGSIZE) || errors.Is(err, unix.ENOBUFS):
			return fmt.Errorf("%w: %w", ErrTooLarge, err)
		}
	}
	switch {
	case errors.Is(err, unix.ENOMEM):
		return fmt.Errorf("%w: %w", ErrTooLarge, err)
	case errors.Is(err, unix.ENOENT):
		return missingPart(c, err)
	}
	return err
}

// missingPart names the reason for an error if it is that something Turret
// installed is not there. The library hides some errors in text, so a missing
// table is looked for whatever the error is.
func missingPart(c *nftables.Conn, err error) error {
	if t, terr := findTable(c); terr == nil && t == nil {
		return fmt.Errorf("%w: %w", ErrNoTable, err)
	}
	if errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: %w", ErrTableChanged, err)
	}
	return err
}

func ourTable() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
}

// findTable returns our table if it exists.
func findTable(c *nftables.Conn) (*nftables.Table, error) {
	tabs, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, err
	}
	for _, t := range tabs {
		if t.Name == TableName {
			return t, nil
		}
	}
	return nil, nil
}

// attrTableHandle is NFTA_TABLE_HANDLE, which package unix lacks.
const attrTableHandle = 4

// tableHandle returns the number the kernel gave our table when it was created.
// It is never used twice, so it tells a table from a copy of it. The library
// does not read it.
func tableHandle() (uint64, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, fmt.Errorf("nft: open netlink: %w", err)
	}
	defer func() { _ = c.Close() }()
	name, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_TABLE_NAME, Data: []byte(TableName + "\x00")}})
	if err != nil {
		return 0, err
	}
	reply, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETTABLE, Flags: netlink.Request},
		Data:   append([]byte{unix.NFPROTO_INET, unix.NFNETLINK_V0, 0, 0}, name...),
	})
	if err != nil {
		return 0, err
	}
	for _, m := range reply {
		if len(m.Data) < 4 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[4:])
		if err != nil {
			return 0, err
		}
		ad.ByteOrder = binary.BigEndian
		for ad.Next() {
			if ad.Type() == attrTableHandle {
				return ad.Uint64(), nil
			}
		}
	}
	return 0, errors.New("nft: the kernel reported no table handle")
}

// TableExists reports whether the Turret table is in the kernel. It changes
// nothing.
func TableExists() (bool, error) {
	c, err := openConn()
	if err != nil {
		return false, err
	}
	t, err := findTable(c)
	return t != nil, err
}

// ---- Ensure, Verify, Reinstall ---------------------------------------------

func (f *nftFW) Ensure() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handle = 0
	err := f.ensure()
	if err == nil || errors.Is(err, ErrStateLost) {
		f.noteHandle()
	}
	return err
}

// noteHandle remembers which table is ours. Without a handle Verify compares
// only the layout.
func (f *nftFW) noteHandle() {
	h, err := currentHandle()
	if err != nil {
		h = 0
		f.log.Warn("cannot tell the firewall table from a copy of it", "err", err)
	}
	f.handle = h
}

func (f *nftFW) ensure() error {
	c, err := openConn()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil {
		return err
	}
	if t == nil {
		return f.install(c, emptyRecords(), nil)
	}
	ok, err := f.layout.matches(c, t)
	if ok && err == nil {
		// Keep contents, remember them for later rewrites.
		if err := f.load(c, t); err != nil {
			return err
		}
		f.imported = f.recs
		f.schedule()
		return nil
	}
	// A table that cannot be compared is not ours in its current form either.
	if err != nil {
		f.log.Warn("replacing the firewall table: comparing it failed", "err", err)
	} else {
		f.log.Warn("replacing the firewall table: its layout is not the wanted one")
	}
	recs, allow, lost := f.salvage(c, t)
	f.imported = recs
	c.DelTable(t) // same transaction as the re-create
	err = f.install(c, recs, allow)
	if errors.Is(err, ErrTooLarge) {
		lost = errors.Join(lost, fmt.Errorf("%d bans and rate limits: %w", count(recs), err))
		c.DelTable(t)
		err = f.install(c, emptyRecords(), allow)
	}
	if err != nil {
		return err
	}
	if lost != nil {
		return fmt.Errorf("%w: %w", ErrStateLost, lost)
	}
	return nil
}

// Verify implements Firewall.
func (f *nftFW) Verify() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.verify()
	if errors.Is(err, ErrNoTable) || errors.Is(err, ErrTableChanged) {
		// The kernel lists the ruleset in parts. A change by another program in
		// between, to its own tables, can make a part look wrong or missing.
		err = f.verify()
	}
	return err
}

func (f *nftFW) verify() error {
	c, err := openConn()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil {
		return err
	}
	if t == nil {
		return ErrNoTable
	}
	h, handleErr := currentHandle()
	switch {
	case errors.Is(handleErr, unix.ENOENT):
		return ErrNoTable
	case handleErr == nil && f.handle != 0 && h != f.handle:
		return fmt.Errorf("%w: it was created anew", ErrTableChanged)
	}
	ok, err := f.layout.matches(c, t)
	switch {
	case err != nil: // like in Ensure: not ours in its current form
		return fmt.Errorf("%w: comparing it failed: %w", ErrTableChanged, err)
	case !ok:
		return fmt.Errorf("%w: its layout is not the wanted one", ErrTableChanged)
	case handleErr != nil: // it could be a copy
		return fmt.Errorf("nft: tell the firewall table from a copy of it: %w", handleErr)
	}
	return nil
}

// Reinstall implements Firewall.
func (f *nftFW) Reinstall(allow []netip.Prefix, entries []Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("nft: closed")
	}
	defer f.schedule()
	allowed, err := allowRecords(allow)
	if err != nil {
		return err
	}
	es, err := validateEntries(entries, f.now())
	if err != nil {
		return err
	}
	c, err := openConn()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil {
		return err
	}
	install := func(recs map[string]recordSet) error {
		if t != nil {
			c.DelTable(t) // same transaction as the re-create
		}
		return f.install(c, recs, allowed)
	}
	recs, left, merged := f.recs, f.left, f.merged
	err = install(wantedRecords(es))
	tooLarge := errors.Is(err, ErrTooLarge)
	if tooLarge {
		err = install(emptyRecords())
	}
	if err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			// Either table may be there, and either allow list.
			f.left, f.unknown, f.stale, f.handle = nil, true, true, 0
		} else {
			f.recs, f.left, f.merged = recs, left, merged
		}
		return err
	}
	f.stale, f.imported = false, nil
	clear(f.merged) // recs are the requested entries
	f.noteHandle()
	if !tooLarge {
		return nil
	}
	err = f.replace(c, es)
	if err != nil && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrOutcomeUnknown) {
		// Perhaps another program put its own table there: read what is in it.
		f.recs, f.left, f.unknown = nil, nil, true
		return fmt.Errorf("%w: %w", ErrNotFilled, err)
	}
	return err
}

func allowRecords(ps []netip.Prefix) (map[string]recordSet, error) {
	nps, err := normalizeAll(ps)
	if err != nil {
		return nil, err
	}
	out := map[string]recordSet{}
	for i := range allowSets {
		out[allowSets[i].name] = recordSet{}
	}
	for _, p := range nps {
		out[setName("allow", p.Addr().Is6())].add(prefixSpan(p), time.Time{})
	}
	return out, nil
}

func wantedRecords(es []Entry) map[string]recordSet {
	out := emptyRecords()
	for _, e := range es {
		out[entrySet(e.Kind, e.Prefix)].add(prefixSpan(e.Prefix), e.Deadline)
	}
	return out
}

// Imported implements Firewall.
func (f *nftFW) Imported() []Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	var out []Entry
	for _, sp := range recordSets {
		out = append(out, f.imported[sp.name].entries(sp.kind, now)...)
	}
	return out
}

// install commits whatever is queued on c together with the whole layout,
// already holding recs and allow, and adopts recs.
func (f *nftFW) install(c *nftables.Conn, recs, allow map[string]recordSet) error {
	now, ahead := f.clock()
	sets := f.layout.build(c)
	for _, group := range []map[string]recordSet{recs, allow} {
		for name, rs := range group {
			rs.prune(now)
			if err := addElements(c, sets[name], rs.elements(sets[name].Interval, now)); err != nil {
				return err
			}
		}
	}
	if err := commit(c); err != nil {
		f.recs = nil
		if errors.Is(err, ErrTooLarge) || errors.Is(err, ErrOutcomeUnknown) {
			return err
		}
		return f.layout.explain(err)
	}
	f.adopt(recs, ahead)
	f.schedule()
	return nil
}

// adopt makes recs, which the kernel holds exactly, the records. ahead is from
// clock, at the latest when they were written or read.
func (f *nftFW) adopt(recs map[string]recordSet, ahead time.Duration) {
	f.recs, f.left, f.merged, f.unknown = recs, map[string]recordSet{}, map[string]bool{}, false
	for name, rs := range recs {
		f.merged[name] = len(rs) > 0
		f.written[name] = ahead
	}
}

// salvage reads what a table about to be replaced enforces: the records and
// the allow sets. A set that is missing, has another shape than ours or cannot
// be read is left empty and named in lost.
func (f *nftFW) salvage(c *nftables.Conn, t *nftables.Table) (recs, allow map[string]recordSet, lost error) {
	read := func(specs []setSpec) map[string]recordSet {
		out := make(map[string]recordSet, len(specs))
		for i := range specs {
			rs, err := f.readSet(c, t, &specs[i])
			if err != nil {
				lost = errors.Join(lost, err)
				rs = recordSet{}
			}
			out[specs[i].name] = rs
		}
		return out
	}
	recs, allow = read(recordSets), read(allowSets)
	return recs, allow, lost
}

func emptyRecords() map[string]recordSet {
	recs := make(map[string]recordSet, len(recordSets))
	for _, sp := range recordSets {
		recs[sp.name] = recordSet{}
	}
	return recs
}

func count(recs map[string]recordSet) (n int) {
	for _, rs := range recs {
		n += len(rs)
	}
	return n
}

// ---- Flush ---------------------------------------------------------------

func (f *nftFW) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, err := openConn()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil {
		return err
	}
	if t != nil {
		c.DelTable(t)
		if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	f.recs, f.left, f.imported, f.unknown, f.handle = nil, nil, nil, false, 0
	f.schedule()
	return nil
}

// ---- records and rewrites -------------------------------------------------
//
// The kernel rejects overlapping interval elements, and an overlapping
// narrower entry would otherwise shorten or drop a longer ban. So every
// mutation updates an in-process record of what was requested (exact span ->
// absolute deadline) and then rewrites the whole affected set in one
// transaction from a sweep over all records (see recordSet.segments).

func baseName(k Kind) string {
	switch k {
	case KindPerm:
		return "perm"
	case KindRateLimit:
		return "ratelim"
	default:
		return "ban"
	}
}

func (f *nftFW) set(c *nftables.Conn, t *nftables.Table, name string) (*nftables.Set, error) {
	s, err := c.GetSetByName(t, name)
	if err != nil {
		return nil, fmt.Errorf("nft: set %s: %w", name, missingPart(c, err))
	}
	return s, nil
}

// load imports the kernel's current ban/perm/ratelim elements as records.
func (f *nftFW) load(c *nftables.Conn, t *nftables.Table) error {
	recs := make(map[string]recordSet, len(recordSets))
	_, ahead := f.clock()
	for i := range recordSets {
		rs, err := f.readSet(c, t, &recordSets[i])
		if err != nil {
			return err
		}
		recs[recordSets[i].name] = rs
	}
	f.adopt(recs, ahead)
	return nil
}

// readSet imports one set, which must have the shape sp.
func (f *nftFW) readSet(c *nftables.Conn, t *nftables.Table, sp *setSpec) (recordSet, error) {
	s, err := f.set(c, t, sp.name)
	if err != nil {
		return nil, err
	}
	if !sp.matches(s) {
		return nil, fmt.Errorf("nft: import %s: unexpected set type or flags", sp.name)
	}
	el, err := c.GetSetElements(s)
	if err != nil {
		return nil, fmt.Errorf("nft: import %s: %w", sp.name, err)
	}
	// After the listing, which takes up to a second for a big set: an earlier
	// time would end the bans too early.
	now := f.now()
	rs := recordSet{}
	var untimed []string
	add := func(e *spanElem) {
		switch {
		case !sp.timeout:
			rs.add(e.span, time.Time{})
		case e.noTimeout:
			rs.add(e.span, now.Add(maxUntimed))
			untimed = append(untimed, e.lo.String())
		default:
			// The kernel timeout carries expiryMargin on top of the requested
			// deadline; an element left only with its margin is already due
			// and is pruned by the first rewrite.
			rs.add(e.span, now.Add(e.expires-expiryMargin))
		}
	}
	if sp.interval {
		spans, err := parseSpans(el, sp.timeout)
		if err != nil {
			return nil, fmt.Errorf("nft: import %s: %w", sp.name, err)
		}
		for i := range spans {
			add(&spans[i])
		}
	} else {
		for i := range el {
			a, ok := netip.AddrFromSlice(el[i].Key)
			if !ok {
				return nil, fmt.Errorf("nft: import %s: malformed key", sp.name)
			}
			add(&spanElem{span: prefixSpan(netip.PrefixFrom(a, a.BitLen())), expires: el[i].Expires, noTimeout: el[i].Timeout == 0})
		}
	}
	if len(untimed) > 0 {
		f.log.Warn("firewall set has elements without a timeout, which Turret did not add: limiting them to the longest automatic ban (an existing bans.json replaces them)",
			"set", sp.name, "count", len(untimed), "first", untimed[:min(len(untimed), 10)], "timeout", maxUntimed)
	}
	return rs, nil
}

// ensureLoaded imports records on first use (table must exist).
func (f *nftFW) ensureLoaded(c *nftables.Conn) (*nftables.Table, error) {
	t, err := findTable(c)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrNoTable
	}
	if f.recs == nil {
		if err := f.load(c, t); err != nil {
			return nil, err
		}
		if f.handle == 0 { // the answer to Reinstall was lost
			f.noteHandle()
		}
	}
	return t, nil
}

// rewrite replaces the contents of the named sets with the sweep of their
// records, in one transaction or, if that is too large, one for each set. If
// the records of a set do not fit, the ones that last longest are written and
// the others noted in f.left. It returns the sets it wrote; the others are
// unchanged. ErrOutcomeUnknown drops all records: they are read from the kernel
// before the next change.
func (f *nftFW) rewrite(c *nftables.Conn, t *nftables.Table, names ...string) (done []string, err error) {
	r, err := f.render(c, t, names...)
	if err != nil {
		return nil, err
	}
	return f.writeAll(c, r)
}

// rendered is the new content of sets, with the time it was computed at.
type rendered struct {
	parts []setContent
	now   time.Time
	ahead time.Duration // see clock
	limit int           // bytes that fit into a transaction
}

// render is the part of rewrite that changes nothing yet.
func (f *nftFW) render(c *nftables.Conn, t *nftables.Table, names ...string) (r rendered, err error) {
	if r.limit, err = sendLimit(); err != nil {
		return r, err
	}
	r.now, r.ahead = f.clock()
	for _, name := range names {
		p := setContent{name: name}
		if p.set, err = f.set(c, t, name); err != nil {
			return r, err
		}
		p.elems, p.left, p.size = f.fitting(recordSpec(name), r.now, r.limit)
		r.parts = append(r.parts, p)
	}
	return r, nil
}

// writeAll is the other part, see rewrite.
func (f *nftFW) writeAll(c *nftables.Conn, r rendered) (done []string, err error) {
	total := 0
	names := make([]string, 0, len(r.parts))
	for _, p := range r.parts {
		total += p.size
		names = append(names, p.name)
	}
	if total <= r.limit {
		err = f.write(c, r.now, r.ahead, r.parts...)
		if err == nil {
			return names, nil
		}
		if len(r.parts) == 1 || !errors.Is(err, ErrTooLarge) {
			return nil, err
		}
	}
	err = nil
	for _, p := range r.parts {
		werr := f.write(c, r.now, r.ahead, p)
		switch {
		case werr == nil:
			done = append(done, p.name)
		case errors.Is(werr, ErrTooLarge): // short of memory: the other sets may still work
			err = errors.Join(err, werr)
		default:
			return done, werr
		}
	}
	return done, err
}

// setContent is what rewrite puts into one set.
type setContent struct {
	name  string
	set   *nftables.Set
	elems []nftables.SetElement
	left  recordSet
	size  int
}

// write commits the parts, rendered at the time given like clock returns it, as
// one transaction and forgets expired records.
func (f *nftFW) write(c *nftables.Conn, now time.Time, ahead time.Duration, parts ...setContent) error {
	for _, p := range parts {
		c.FlushSet(p.set)
		if err := addElements(c, p.set, p.elems); err != nil {
			return err
		}
	}
	if err := commit(c); err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			f.recs, f.left, f.unknown = nil, nil, true
		}
		return err
	}
	for _, p := range parts {
		f.recs[p.name].prune(now)
		f.left[p.name] = p.left
		f.written[p.name] = ahead
	}
	return nil
}

// fitting renders the records of a set for a transaction of at most limit
// bytes, and returns the ones it had to leave out. Every record that gets into
// a set passes through here, unless install puts it into a new table together
// with an allow list. While the allow list is stale, the ones already left out
// stay out: they may cover an address that is protected by now, and the kernel
// would drop its traffic. Add takes its record out of f.left first, because its
// caller has checked that one.
func (f *nftFW) fitting(w *setSpec, now time.Time, limit int) (el []nftables.SetElement, left recordSet, size int) {
	render := func(rs recordSet) ([]nftables.SetElement, int) {
		el := rs.elements(w.interval, now)
		ends := 0
		for i := range el {
			if el[i].IntervalEnd {
				ends++
			}
		}
		return el, w.transactionSize(len(el)-ends, ends)
	}
	rs := f.recs[w.name]
	left = recordSet{}
	if f.stale {
		rs = maps.Clone(rs)
		for sp := range f.left[w.name] {
			if deadline, ok := rs[sp]; ok && live(deadline, now) {
				left[sp] = deadline
				delete(rs, sp)
			}
		}
	}
	if el, size = render(rs); size <= limit {
		return el, left, size
	}
	order := rs.longest(now)
	first := func(n int) recordSet {
		part := make(recordSet, n)
		for _, r := range order[:n] {
			part[r.span] = r.deadline
		}
		return part
	}
	most := min(len(order), limit/minElementSize)
	n := sort.Search(most, func(n int) bool { return w.maxSize(first(n+1), now) > limit })
	for _, r := range order[n:] {
		left[r.span] = r.deadline
	}
	el, size = render(first(n))
	return el, left, size
}

// minElementSize is less than any record needs in a transaction.
const minElementSize = 16

// maxElementsPerMessage keeps the element list, a netlink attribute with a
// 16-bit length, far below 64 KiB. The library does not check: a longer list is
// silently cut and the transaction still succeeds.
const maxElementsPerMessage = 500

// addElements queues el on c in as many messages as it takes.
func addElements(c *nftables.Conn, s *nftables.Set, el []nftables.SetElement) error {
	for part := range slices.Chunk(el, maxElementsPerMessage) {
		if err := c.SetAddElements(s, part); err != nil {
			return err
		}
	}
	return nil
}

// Replace makes entries the whole content of the ban, perm and ratelim sets
// (bans.json as the source of truth wins over whatever Ensure imported).
func (f *nftFW) Replace(entries []Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.schedule()
	es, err := validateEntries(entries, f.now())
	if err != nil {
		return err
	}
	c, err := openConn()
	if err != nil {
		return err
	}
	return f.replace(c, es)
}

func (f *nftFW) replace(c *nftables.Conn, es []Entry) error {
	t, err := f.ensureLoaded(c)
	if err != nil {
		return err
	}
	old, wanted := f.recs, wantedRecords(es)
	oldLeft := f.left
	if f.stale {
		f.left = f.notBlocked(wanted)
	}
	f.recs = maps.Clone(wanted)
	done, err := f.rewrite(c, t, recordSetNames...)
	if errors.Is(err, ErrOutcomeUnknown) {
		return err
	}
	missing := 0
	for _, name := range recordSetNames {
		if slices.Contains(done, name) {
			f.merged[name] = false
		} else {
			f.recs[name], f.left[name] = old[name], oldLeft[name]
		}
		missing += f.missing(name, wanted[name])
	}
	if err != nil && !errors.Is(err, ErrTooLarge) {
		return err
	}
	f.imported = nil
	if missing > 0 || err != nil {
		return errors.Join(fmt.Errorf("%w: %d of %d bans and rate limits are not enforced", f.leftOutReason(), missing, len(es)), err)
	}
	return nil
}

func entrySet(k Kind, p netip.Prefix) string { return setName(baseName(k), p.Addr().Is6()) }

// leftOutReason is the error for entries that are recorded, but left out.
func (f *nftFW) leftOutReason() error {
	if f.stale {
		return ErrAllowStale
	}
	return ErrTooLarge
}

// enforced returns what the kernel blocks through a set.
func (f *nftFW) enforced(name string, now time.Time) []segment {
	return f.recs[name].without(f.left[name]).segments(now)
}

// notBlocked returns the wanted records that are left out already, or cover
// something the kernel does not block for as long as they last. A wider ban over
// a left-out one does not enforce it: the left-out one would get an element of
// its own when the wider one ends.
//
// So while the allow list is stale, extending an enforced ban by more than
// deadlineSlack leaves it out, including the time it had left, until a SetAllow
// succeeds and the engine writes the records again.
//
// Known gap: after a lost answer f.left is unknown, so a left-out record under a
// wider one that ends no earlier counts as enforced. It cannot block longer than
// the wider one would have.
func (f *nftFW) notBlocked(wanted map[string]recordSet) map[string]recordSet {
	now := f.now()
	out := make(map[string]recordSet, len(wanted))
	for name, rs := range wanted {
		segs := f.enforced(name, now)
		out[name] = recordSet{}
		for sp, deadline := range rs {
			if _, was := f.left[name][sp]; was || !covered(segs, sp, deadline) {
				out[name][sp] = deadline
			}
		}
	}
	return out
}

// missing counts the entries wanted in a set that the kernel does not enforce,
// or not for as long as wanted.
func (f *nftFW) missing(name string, wanted recordSet) int {
	now := f.now()
	segs := f.enforced(name, now)
	n := 0
	for sp, deadline := range wanted {
		if live(deadline, now) && !covered(segs, sp, deadline) {
			n++
		}
	}
	return n
}

// Unenforced implements Firewall.
func (f *nftFW) Unenforced() (n int, reason error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unenforced(), f.leftOutReason()
}

func (f *nftFW) unenforced() (n int) {
	for name, left := range f.left {
		if len(left) > 0 {
			n += f.missing(name, left)
		}
	}
	return n
}

// Add never shortens: the address stays blocked until the latest deadline of
// any entry covering it, and re-adding keeps the later of old and new.
func (f *nftFW) Add(k Kind, p netip.Prefix, ttl time.Duration) error {
	np, err := validateAdd(k, p, ttl)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.schedule()
	c, err := openConn()
	if err != nil {
		return err
	}
	t, err := f.ensureLoaded(c)
	if err != nil {
		return err
	}
	name := entrySet(k, np)
	var deadline time.Time
	if k != KindPerm {
		deadline = f.now().Add(ttl)
	}
	rs, sp := f.recs[name], prefixSpan(np)
	left := f.left[name]
	old, had := rs[sp]
	_, wasLeft := left[sp]
	rs.add(sp, deadline)
	delete(left, sp)
	undo := func() {
		if had {
			rs[sp] = old
		} else {
			delete(rs, sp)
		}
		if wasLeft {
			left[sp] = old
		}
	}
	if err := f.hasRoom(name, sp, old, had); err != nil {
		undo()
		return err
	}
	r, err := f.render(c, t, name)
	if err != nil {
		undo()
		return err
	}
	if out := r.parts[0].left; len(out) > 0 {
		// A prefix that was not recorded before gets here only while the allow list
		// is stale, which keeps others out: it had to have room for everything.
		will := rs.without(out).segments(r.now)
		longer := rs[sp]
		undo()
		if !covered(will, sp, longer) {
			return fmt.Errorf("%w: %s is recorded, but there is no room to enforce it for that long", ErrTooLarge, np)
		}
		if n := f.pushedOut(name, will, r.now); n > 0 {
			return fmt.Errorf("%w: %s would last longer, but %d other bans or rate limits would end early", ErrTooLarge, np, n)
		}
		rs.add(sp, deadline)
		delete(left, sp)
	}
	if _, err := f.writeAll(c, r); err != nil {
		undo()
		return err
	}
	return nil
}

// pushedOut counts the entries of a set that are enforced now, but would not be
// for as long, or at all, if the kernel held only will.
func (f *nftFW) pushedOut(name string, will []segment, now time.Time) (n int) {
	is := f.enforced(name, now)
	for sp, deadline := range f.recs[name] {
		if live(deadline, now) && covered(is, sp, deadline) && !covered(will, sp, deadline) {
			n++
		}
	}
	return n
}

// hasRoom returns an error unless the records of the set, and whatever is left
// of them after any removal or expiry, fit into one transaction. The record sp
// was just added, or changed from the deadline old if had is set. A change that
// needs no more room than before gets no error.
func (f *nftFW) hasRoom(name string, sp span, old time.Time, had bool) error {
	limit, err := sendLimit()
	if err != nil {
		return err
	}
	w, rs := recordSpec(name), f.recs[name]
	if w.transactionSize(2*len(rs), 2*len(rs)) <= limit { // never more than two segments each
		return nil
	}
	now := f.now()
	size := w.maxSize(rs, now)
	if size <= limit {
		return nil
	}
	held := len(rs)
	if had {
		before := maps.Clone(rs)
		before[sp] = old
		if size <= w.maxSize(before, now) {
			return nil
		}
	} else {
		held--
	}
	return fmt.Errorf("%w: %s holds %d entries and has no room for more", ErrTooLarge, name, held)
}

// Remove deletes exactly the record p. Addresses still covered by other
// (wider or narrower-overlapping) records stay blocked.
func (f *nftFW) Remove(p netip.Prefix) error {
	np, err := normalize(p)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.schedule()
	c, err := openConn()
	if err != nil {
		return err
	}
	sp, now := prefixSpan(np), f.now()
	t, err := f.ensureLoaded(c)
	if errors.Is(err, ErrNoTable) {
		// Nothing is blocked. The record must go all the same: Overlap would go on
		// naming it, and a table that comes back would hold it.
		for _, k := range []Kind{KindBan, KindPerm, KindRateLimit} {
			delete(f.recs[entrySet(k, np)], sp)
			delete(f.left[entrySet(k, np)], sp)
		}
	}
	if err != nil {
		return err
	}
	type removal struct {
		name     string
		from     recordSet
		deadline time.Time
	}
	var names []string
	var removed []removal
	for _, k := range []Kind{KindBan, KindPerm, KindRateLimit} {
		name := entrySet(k, np)
		rs := f.recs[name]
		if deadline, ok := rs[sp]; ok {
			delete(rs, sp)
			removed = append(removed, removal{name, rs, deadline})
			names = append(names, name)
		} else if rs.expiredOver(sp, now) {
			names = append(names, name) // still in the kernel until the expiry timer fires
		}
	}
	if len(names) == 0 {
		return nil
	}
	done, err := f.rewrite(c, t, names...)
	if err != nil {
		for _, r := range removed {
			if !slices.Contains(done, r.name) {
				r.from[sp] = r.deadline
			}
		}
	}
	return err
}

// Overlap implements Firewall.
func (f *nftFW) Overlap(p netip.Prefix) (Overlap, error) {
	np, err := normalize(p)
	if err != nil {
		return Overlap{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recs == nil {
		if err := f.reload(); err != nil {
			return Overlap{}, err
		}
	}
	var o Overlap
	for _, k := range []Kind{KindBan, KindPerm} {
		name := entrySet(k, np)
		before := len(o.Covering) + o.Inside
		f.recs[name].overlap(&o, k, prefixSpan(np), f.now())
		if len(o.Covering)+o.Inside > before && f.merged[name] {
			o.Merged = true
		}
	}
	return o, nil
}

// reload reads the records from the kernel.
func (f *nftFW) reload() error {
	c, err := openConn()
	if err != nil {
		return err
	}
	_, err = f.ensureLoaded(c)
	return err
}

// mergePrefixes drops duplicates and prefixes covered by a wider one, so the
// interval set never receives overlapping ranges.
func mergePrefixes(ps []netip.Prefix) []netip.Prefix {
	s := slices.Clone(ps)
	sort.Slice(s, func(i, j int) bool {
		if c := s[i].Addr().Compare(s[j].Addr()); c != 0 {
			return c < 0
		}
		return s[i].Bits() < s[j].Bits()
	})
	out := make([]netip.Prefix, 0, len(s))
	for _, p := range s {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) {
			continue // sorted: the earlier one is the wider (or equal)
		}
		out = append(out, p)
	}
	return out
}

func (f *nftFW) SetAllow(ps []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.setAllow(ps)
	f.stale = err != nil
	if err == nil && f.handle == 0 { // the answer to Reinstall was lost
		f.noteHandle()
	}
	return err
}

func (f *nftFW) setAllow(ps []netip.Prefix) error {
	nps, err := normalizeAll(ps)
	if err != nil {
		return err
	}
	var v4, v6 []netip.Prefix
	for _, p := range nps {
		if p.Addr().Is6() {
			v6 = append(v6, p)
		} else {
			v4 = append(v4, p)
		}
	}
	c, err := openConn()
	if err != nil {
		return err
	}
	t := ourTable()
	for _, g := range []struct {
		name string
		ps   []netip.Prefix
	}{{"allow4", mergePrefixes(v4)}, {"allow6", mergePrefixes(v6)}} {
		s, err := f.set(c, t, g.name)
		if err != nil {
			return err
		}
		c.FlushSet(s)
		var el []nftables.SetElement
		for _, p := range g.ps {
			el = append(el, prefixSpan(p).elems(0)...)
		}
		if err := addElements(c, s, el); err != nil {
			return err
		}
	}
	return commit(c)
}

// ---- offenders -----------------------------------------------------------

// Offenders does not take f.mu: it reads only kernel state, and listing large
// sets once a second must not hold up a ban.
func (f *nftFW) Offenders(ctx context.Context) ([]Offender, error) {
	c, err := openConn()
	if err != nil {
		return nil, err
	}
	var out []Offender
	for _, m := range offenderSets {
		for _, v6 := range []bool{false, true} {
			name := setName(m.set, v6)
			if !f.layout.hasSet(name) {
				continue // Flood Guard is off
			}
			if err := ctx.Err(); err != nil {
				return nil, err // a full set takes about a second
			}
			now := f.now() // before the listing, so Expires is never too late
			el, err := c.GetSetElements(&nftables.Set{Table: ourTable(), Name: name})
			if err != nil {
				return nil, fmt.Errorf("nft: list %s: %w", name, missingPart(c, err))
			}
			for i := range el {
				a, ok := netip.AddrFromSlice(el[i].Key)
				if !ok {
					return nil, fmt.Errorf("nft: list %s: malformed key", name)
				}
				if el[i].Expires <= 0 {
					continue // expired, not collected yet
				}
				out = append(out, Offender{Meter: m.meter, Addr: a.Unmap(), Expires: now.Add(el[i].Expires)})
			}
		}
	}
	return out, nil
}

// ---- expiry ----------------------------------------------------------------

// Close stops the expiry timer. Elements already in the kernel keep their
// backstop timeouts. It is safe to call more than once.
func (f *nftFW) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.stopTimer()
	return nil
}

func (f *nftFW) stopTimer() {
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
}

// arm (re)sets the single expiry timer to fire after d; f.mu is held.
func (f *nftFW) arm(d time.Duration) {
	if f.closed {
		return
	}
	if f.timer == nil {
		f.timer = afterFunc(max(d, 0), f.expire)
		return
	}
	f.timer.Reset(max(d, 0))
}

// schedule points the expiry timer at the earliest live record deadline, but
// not before f.notBefore and at most maxExpiryWait away, or stops it when there
// is no deadline; f.mu is held.
// If the records were dropped it lets the timer read them again, and if the
// clock was set back, write the timed sets again.
// Unless rewrites fail, the timer fires before the kernel ends an element by
// itself, whatever happens to the clock: both count the same time, and the
// kernel's countdown is longer by expiryMargin.
func (f *nftFW) schedule() {
	var next time.Time
	if f.unknown {
		next = f.now().Add(expiryInterval)
	}
	for _, rs := range f.recs {
		for _, dl := range rs {
			if !dl.IsZero() && (next.IsZero() || dl.Before(next)) {
				next = dl
			}
		}
	}
	if next.IsZero() {
		f.stopTimer()
		return
	}
	wait := next.Sub(f.now())
	for i := range recordSets {
		if f.endsEarly(&recordSets[i]) {
			wait = 0
		}
	}
	f.arm(min(max(wait, f.notBefore-f.mono()), maxExpiryWait))
}

// OnExpiry implements Firewall.
func (f *nftFW) OnExpiry(fn func(error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onExpiry = fn
}

// expire is the timer callback: it rewrites every set holding a record whose
// deadline has passed, or one that the kernel would end early, then reschedules.
// It takes f.mu; Close never waits for it, so the two cannot deadlock.
func (f *nftFW) expire() {
	f.mu.Lock()
	err := f.expireDue()
	fn := f.onExpiry
	f.mu.Unlock()
	if err != nil && fn != nil {
		fn(err)
	}
}

func (f *nftFW) expireDue() error {
	if f.closed || (f.recs == nil && !f.unknown) {
		return nil
	}
	defer f.schedule()
	rewritten, err := f.rewriteExpired()
	if err != nil {
		f.notBefore = f.mono() + min(expiryInterval<<min(f.failures, 10), maxExpiryBackoff)
		f.failures++
		return err
	}
	f.failures = 0
	if !rewritten {
		return nil // only a look at the clock
	}
	f.notBefore = f.mono() + expiryInterval
	if n := f.unenforced(); n > 0 {
		return fmt.Errorf("%w: %d bans and rate limits are not enforced", f.leftOutReason(), n)
	}
	return nil
}

// rewriteExpired rewrites the sets that hold expired records or records that the
// kernel would end early, if there are any.
func (f *nftFW) rewriteExpired() (rewritten bool, err error) {
	if f.unknown {
		if err := f.reload(); err != nil {
			return false, err
		}
	}
	now := f.now()
	var due []string
	for i := range recordSets {
		sp := &recordSets[i]
		if f.endsEarly(sp) {
			due = append(due, sp.name)
			continue
		}
		for _, deadline := range f.recs[sp.name] {
			if !live(deadline, now) {
				due = append(due, sp.name)
				break
			}
		}
	}
	if len(due) == 0 {
		return false, nil
	}
	c, err := openConn()
	if err != nil {
		return false, err
	}
	t, err := findTable(c)
	if err != nil {
		return false, err
	}
	if t == nil {
		return false, ErrNoTable
	}
	_, err = f.rewrite(c, t, due...)
	return true, err
}
