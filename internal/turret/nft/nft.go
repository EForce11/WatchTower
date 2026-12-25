package nft

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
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

// expiryInterval is the least time between two expiry rewrites, also after a
// failed one. A rewrite costs up to half a second with 50 000 bans, so expiring
// each ban on its own would keep Turret busy. A ban can last that much longer.
const expiryInterval = time.Second

// maxUntimed is how long an element without a timeout, which Turret never
// writes into a timed set, is kept: as long as the longest automatic ban.
const maxUntimed = 7 * 24 * time.Hour

type nftFW struct {
	layout layout // immutable, like now and log
	now    func() time.Time
	log    *slog.Logger

	mu       sync.Mutex           // serializes read-modify-write sequences; guards the fields below
	recs     map[string]recordSet // set name -> requested entries; nil until loaded
	merged   bool                 // recs came from the kernel, see Overlap
	unknown  bool                 // recs was dropped by a change with an unknown outcome
	imported map[string]recordSet // what Ensure found, for Imported
	timer    *time.Timer          // fires at the earliest record deadline; nil if none
	expired  time.Time            // when the last expiry rewrite was done
	closed   bool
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
	return &nftFW{layout: newLayout(p), now: time.Now, log: log}, nil
}

// sendBuffer is the limit for one transaction, receiveBuffer the one for its
// unread acknowledgements. The kernel allocates only what is used. 50 000 IPv6
// bans take 4 MB. Variables for tests.
var (
	sendBuffer    = 32 << 20
	receiveBuffer = 32 << 20
)

// openConn returns a netlink connection that can carry a large transaction.
// SetWriteBuffer and SetReadBuffer exceed net.core.{w,r}mem_max if Turret is
// root in the initial user namespace, and are cut to them otherwise. A failure
// is not an error: whatever does not fit is reported by commit.
func openConn() (*nftables.Conn, error) {
	return nftables.New(nftables.WithSockOptions(func(c *netlink.Conn) error {
		_ = c.SetWriteBuffer(sendBuffer)
		_ = c.SetReadBuffer(receiveBuffer)
		return nil
	}))
}

// commit applies everything queued on c as one transaction. After an error
// nothing has changed, unless it wraps ErrOutcomeUnknown.
func commit(c *nftables.Conn) error {
	err := c.Flush()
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
	if errors.Is(err, unix.ENOMEM) {
		return fmt.Errorf("%w: %w", ErrTooLarge, err)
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

// ---- Ensure --------------------------------------------------------------

func (f *nftFW) Ensure() error {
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
	f.imported, f.merged = recs, count(recs) > 0
	c.DelTable(t) // same transaction as the re-create
	err = f.install(c, recs, allow)
	if errors.Is(err, ErrTooLarge) {
		lost = errors.Join(lost, fmt.Errorf("%d bans and rate limits: %w", count(recs), err))
		f.merged = false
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
	now := f.now()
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
	f.recs = recs
	f.schedule()
	return nil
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
	if err != nil || t == nil {
		return err
	}
	c.DelTable(t)
	f.recs, f.imported, f.merged, f.unknown = nil, nil, false, false
	f.schedule()
	if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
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
		return nil, fmt.Errorf("nft: set %s: %w (was Ensure called?)", name, err)
	}
	return s, nil
}

// load imports the kernel's current ban/perm/ratelim elements as records.
func (f *nftFW) load(c *nftables.Conn, t *nftables.Table) error {
	recs := make(map[string]recordSet, len(recordSets))
	for i := range recordSets {
		rs, err := f.readSet(c, t, &recordSets[i])
		if err != nil {
			return err
		}
		recs[recordSets[i].name] = rs
	}
	f.recs, f.merged, f.unknown = recs, count(recs) > 0, false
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
		return nil, errors.New("nft: table watchtower missing (was Ensure called?)")
	}
	if f.recs == nil {
		if err := f.load(c, t); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// rewrite replaces the contents of the named sets with the sweep of their
// records in one transaction, and forgets the expired ones. After an error the
// kernel and the records are unchanged, except that ErrOutcomeUnknown drops the
// records: they are read from the kernel before the next change.
func (f *nftFW) rewrite(c *nftables.Conn, t *nftables.Table, names ...string) error {
	now := f.now()
	for _, name := range names {
		s, err := f.set(c, t, name)
		if err != nil {
			return err
		}
		c.FlushSet(s)
		if err := addElements(c, s, f.recs[name].elements(s.Interval, now)); err != nil {
			return err
		}
	}
	if err := commit(c); err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			f.recs, f.unknown = nil, true
		}
		return err
	}
	for _, name := range names {
		f.recs[name].prune(now)
	}
	return nil
}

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
// in one transaction (the table's bans.json-style source of truth wins over
// whatever Ensure imported from the kernel).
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
	t, err := findTable(c)
	if err != nil {
		return err
	}
	if t == nil {
		return errors.New("nft: table watchtower missing (was Ensure called?)")
	}
	old := f.recs
	f.recs = emptyRecords()
	for _, e := range es {
		f.recs[entrySet(e.Kind, e.Prefix)].add(prefixSpan(e.Prefix), e.Deadline)
	}
	names := make([]string, 0, len(recordSets))
	for _, sp := range recordSets {
		names = append(names, sp.name)
	}
	if err := f.rewrite(c, t, names...); err != nil {
		if errors.Is(err, ErrOutcomeUnknown) {
			return err
		}
		f.recs = old
		if errors.Is(err, ErrTooLarge) {
			return fmt.Errorf("%d of %d bans and rate limits are not enforced: %w", f.missing(es), len(es), err)
		}
		return err
	}
	f.imported, f.merged, f.unknown = nil, false, false
	return nil
}

func entrySet(k Kind, p netip.Prefix) string { return setName(baseName(k), p.Addr().Is6()) }

// missing counts the entries that the current records do not enforce, or not
// for as long as wanted.
func (f *nftFW) missing(es []Entry) int {
	now := f.now()
	segs := make(map[string][]segment, len(f.recs))
	for name, rs := range f.recs {
		segs[name] = rs.segments(now)
	}
	n := 0
	for _, e := range es {
		if !covered(segs[entrySet(e.Kind, e.Prefix)], prefixSpan(e.Prefix), e.Deadline) {
			n++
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
	old, had := rs[sp]
	rs.add(sp, deadline)
	if err := f.rewrite(c, t, name); err != nil {
		if had {
			rs[sp] = old
		} else {
			delete(rs, sp)
		}
		return err
	}
	return nil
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
	t, err := findTable(c)
	if err != nil || t == nil {
		return err
	}
	if f.recs == nil {
		if err := f.load(c, t); err != nil {
			return err
		}
	}
	sp, now := prefixSpan(np), f.now()
	type removal struct {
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
			removed = append(removed, removal{rs, deadline})
			names = append(names, name)
		} else if rs.expiredOver(sp, now) {
			names = append(names, name) // still in the kernel until the expiry timer fires
		}
	}
	if len(names) == 0 {
		return nil
	}
	if err := f.rewrite(c, t, names...); err != nil {
		for _, r := range removed {
			r.from[sp] = r.deadline
		}
		return err
	}
	return nil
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
	o := Overlap{Merged: f.merged}
	for _, k := range []Kind{KindBan, KindPerm} {
		f.recs[entrySet(k, np)].overlap(&o, k, prefixSpan(np), f.now())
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
	f.mu.Lock()
	defer f.mu.Unlock()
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
func (f *nftFW) Offenders() ([]Offender, error) {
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
			now := f.now() // before the listing, so Expires is never too late
			el, err := c.GetSetElements(&nftables.Set{Table: ourTable(), Name: name})
			if err != nil {
				return nil, fmt.Errorf("nft: list %s: %w (was Ensure called?)", name, err)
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
		f.timer = time.AfterFunc(max(d, 0), f.expire)
		return
	}
	f.timer.Reset(max(d, 0))
}

// schedule points the expiry timer at the earliest live record deadline, but
// not less than expiryInterval after the last expiry rewrite, or stops it when
// there is no deadline; f.mu is held. If the records were dropped it lets the
// timer read them again.
func (f *nftFW) schedule() {
	if f.unknown {
		f.arm(expiryInterval)
		return
	}
	var next time.Time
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
	if earliest := f.expired.Add(expiryInterval); next.Before(earliest) {
		next = earliest
	}
	f.arm(next.Sub(f.now()))
}

// expire is the timer callback: it rewrites, in one transaction, every set
// holding a record whose deadline has passed, then reschedules. It takes
// f.mu; Close never waits for it, so the two cannot deadlock.
func (f *nftFW) expire() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || (f.recs == nil && !f.unknown) {
		return
	}
	if f.unknown {
		if err := f.reload(); err != nil {
			f.arm(expiryInterval)
			return
		}
	}
	if err := f.rewriteExpired(); err != nil {
		f.arm(expiryInterval)
		return
	}
	f.expired = f.now()
	f.schedule()
}

func (f *nftFW) rewriteExpired() error {
	now := f.now()
	var due []string
	for _, sp := range recordSets {
		for _, deadline := range f.recs[sp.name] {
			if !live(deadline, now) {
				due = append(due, sp.name)
				break
			}
		}
	}
	if len(due) == 0 {
		return nil
	}
	c, err := openConn()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil {
		return err
	}
	if t == nil {
		return errors.New("nft: table watchtower missing")
	}
	return f.rewrite(c, t, due...)
}
