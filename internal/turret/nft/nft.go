package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

// expiryMargin is added to every kernel element timeout. While Turret runs,
// the expiry timer (see schedule) rewrites a set at the earliest record
// deadline, so the kernel never expires an element itself: kernel GC of an
// interval element adjacent to another one is not something to depend on.
// The kernel timeout stays as a backstop when Turret is down, so a ban lasts
// at most expiryMargin longer than requested and never shorter.
const expiryMargin = 5 * time.Second

// expiryRetry is how soon a failed expiry rewrite is retried.
const expiryRetry = time.Second

type nftFW struct {
	layout layout // immutable, like now
	now    func() time.Time

	mu     sync.Mutex            // serializes read-modify-write sequences; guards the fields below
	recs   map[string]*recordSet // set name -> requested entries; nil until loaded
	timer  *time.Timer           // fires at the earliest record deadline; nil if none
	closed bool
}

// NewNFT returns the nftables-backed Firewall whose Ensure installs the layout
// for p. It verifies that the kernel accepts nftables netlink requests.
func NewNFT(p FloodPolicy) (Firewall, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	c, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("nft: open netlink: %w", err)
	}
	if _, err := c.ListTablesOfFamily(nftables.TableFamilyINet); err != nil {
		return nil, fmt.Errorf("nft: nftables unavailable: %w", err)
	}
	return &nftFW{layout: newLayout(p), now: time.Now}, nil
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
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil {
		return err
	}
	if t != nil {
		ok, err := f.layout.matches(c, t)
		if err != nil {
			return err
		}
		if ok {
			// Keep contents, remember them for later rewrites.
			if err := f.load(c, t); err != nil {
				return err
			}
			f.schedule()
			return nil
		}
		c.DelTable(t) // same transaction as the re-create below
	}
	f.layout.build(c)
	if err := c.Flush(); err != nil {
		f.recs = nil
		return f.layout.explain(err)
	}
	f.recs = emptyRecords()
	f.schedule()
	return nil
}

func emptyRecords() map[string]*recordSet {
	recs := make(map[string]*recordSet, len(recordSets))
	for _, sp := range recordSets {
		recs[sp.name] = &recordSet{}
	}
	return recs
}

// ---- Flush ---------------------------------------------------------------

func (f *nftFW) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil || t == nil {
		return err
	}
	c.DelTable(t)
	f.recs = nil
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
	recs := map[string]*recordSet{}
	now := f.now()
	for _, sp := range recordSets {
		s, err := f.set(c, t, sp.name)
		if err != nil {
			return err
		}
		el, err := c.GetSetElements(s)
		if err != nil {
			return err
		}
		rs := &recordSet{}
		// The kernel timeout carries expiryMargin on top of the requested
		// deadline; an element left only with its margin is already due and
		// is pruned by the first rewrite.
		deadline := func(e time.Duration) time.Time {
			if !sp.timeout {
				return time.Time{}
			}
			return now.Add(e - expiryMargin)
		}
		if s.Interval {
			spans, err := parseSpans(el, sp.timeout)
			if err != nil {
				return fmt.Errorf("nft: import %s: %w", sp.name, err)
			}
			for _, e := range spans {
				*rs = append(*rs, record{span: e.span, deadline: deadline(e.expires)})
			}
		} else {
			for i := range el {
				a, ok := netip.AddrFromSlice(el[i].Key)
				if !ok {
					return fmt.Errorf("nft: import %s: malformed key", sp.name)
				}
				*rs = append(*rs, record{span: prefixSpan(netip.PrefixFrom(a, a.BitLen())), deadline: deadline(el[i].Expires)})
			}
		}
		recs[sp.name] = rs
	}
	f.recs = recs
	return nil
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

// rewrite replaces the contents of one set with the sweep of its records in a
// single transaction. Expired records are dropped first.
func (f *nftFW) rewrite(c *nftables.Conn, t *nftables.Table, name string) error {
	if err := f.queueRewrite(c, t, name); err != nil {
		return err
	}
	return c.Flush()
}

// queueRewrite queues the set rewrite on c without committing it.
func (f *nftFW) queueRewrite(c *nftables.Conn, t *nftables.Table, name string) error {
	s, err := f.set(c, t, name)
	if err != nil {
		return err
	}
	now := f.now()
	rs := f.recs[name]
	rs.prune(now)
	var el []nftables.SetElement
	if s.Interval {
		for _, seg := range rs.segments(now) {
			el = append(el, seg.elems(timeoutFor(seg.deadline, now))...)
		}
	} else {
		for i := range *rs {
			r := &(*rs)[i]
			el = append(el, nftables.SetElement{Key: r.lo.AsSlice(), Timeout: timeoutFor(r.deadline, now)})
		}
	}
	c.FlushSet(s)
	if len(el) > 0 {
		if err := c.SetAddElements(s, el); err != nil {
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
	c, err := nftables.New()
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
	recs := emptyRecords()
	for _, e := range es {
		recs[setName(baseName(e.Kind), e.Prefix.Addr().Is6())].add(prefixSpan(e.Prefix), e.Deadline)
	}
	old := f.recs
	f.recs = recs
	for _, sp := range recordSets {
		if err := f.queueRewrite(c, t, sp.name); err != nil {
			f.recs = old
			return err
		}
	}
	if err := c.Flush(); err != nil {
		f.recs = old
		return err
	}
	return nil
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
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t, err := f.ensureLoaded(c)
	if err != nil {
		return err
	}
	name := setName(baseName(k), np.Addr().Is6())
	var deadline time.Time
	if k != KindPerm {
		deadline = f.now().Add(ttl)
	}
	rs := f.recs[name]
	old := slices.Clone(*rs)
	rs.add(prefixSpan(np), deadline)
	if err := f.rewrite(c, t, name); err != nil {
		*rs = old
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
	c, err := nftables.New()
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
	single := np.Bits() == np.Addr().BitLen()
	for _, base := range []string{"ban", "perm", "ratelim"} {
		if base == "ratelim" && !single {
			continue
		}
		name := setName(base, np.Addr().Is6())
		rs := f.recs[name]
		old := slices.Clone(*rs)
		if !rs.remove(prefixSpan(np)) {
			continue
		}
		if err := f.rewrite(c, t, name); err != nil {
			*rs = old
			return err
		}
	}
	return nil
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
	c, err := nftables.New()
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
		if len(el) > 0 {
			if err := c.SetAddElements(s, el); err != nil {
				return err
			}
		}
	}
	return c.Flush()
}

// ---- offenders -----------------------------------------------------------

// Offenders does not take f.mu: it reads only kernel state, and listing large
// sets once a second must not hold up a ban.
func (f *nftFW) Offenders() ([]Offender, error) {
	c, err := nftables.New()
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

// schedule points the expiry timer at the earliest live record deadline (or
// stops it when there is none); f.mu is held.
func (f *nftFW) schedule() {
	var next time.Time
	for _, rs := range f.recs {
		for i := range *rs {
			if dl := (*rs)[i].deadline; !dl.IsZero() && (next.IsZero() || dl.Before(next)) {
				next = dl
			}
		}
	}
	if next.IsZero() {
		f.stopTimer()
		return
	}
	f.arm(next.Sub(f.now()))
}

// expire is the timer callback: it rewrites, in one transaction, every set
// holding a record whose deadline has passed, then reschedules. It takes
// f.mu; Close never waits for it, so the two cannot deadlock.
func (f *nftFW) expire() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.recs == nil {
		return
	}
	if err := f.rewriteExpired(); err != nil {
		f.arm(expiryRetry)
		return
	}
	f.schedule()
}

func (f *nftFW) rewriteExpired() error {
	now := f.now()
	var due []string
	for _, sp := range recordSets {
		rs := f.recs[sp.name]
		if !sp.timeout || rs == nil {
			continue
		}
		if slices.ContainsFunc(*rs, func(r record) bool { return !r.live(now) }) {
			due = append(due, sp.name)
		}
	}
	if len(due) == 0 {
		return nil
	}
	c, err := nftables.New()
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
	old := make(map[string]recordSet, len(due))
	for _, name := range due {
		old[name] = slices.Clone(*f.recs[name])
		if err := f.queueRewrite(c, t, name); err != nil {
			f.restore(old)
			return err
		}
	}
	if err := c.Flush(); err != nil {
		f.restore(old)
		return err
	}
	return nil
}

func (f *nftFW) restore(old map[string]recordSet) {
	for name, rs := range old {
		*f.recs[name] = rs
	}
}
