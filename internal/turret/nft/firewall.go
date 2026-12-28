// Package nft enforces Turret bans through a single self-owned nftables
// table (`inet watchtower`). It never touches any other table.
package nft

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// TableName is the only nftables table (family inet) Turret owns.
const TableName = "watchtower"

// Kind selects the enforcement set an address is added to.
type Kind int

// Enforcement kinds.
const (
	KindBan       Kind = iota + 1 // timed drop (ban4/ban6)
	KindPerm                      // permanent drop (perm4/perm6); ttl ignored
	KindRateLimit                 // timed rate limit of one address (ratelim4/ratelim6)
)

func (k Kind) String() string {
	switch k {
	case KindBan:
		return "ban"
	case KindPerm:
		return "perm"
	case KindRateLimit:
		return "ratelimit"
	default:
		return fmt.Sprintf("kind(%d)", int(k))
	}
}

// Entry is one ban record handed to Firewall.Replace.
type Entry struct {
	Kind     Kind
	Prefix   netip.Prefix
	Deadline time.Time // zero = permanent (KindPerm only)
}

// validateEntries normalizes and checks entries, dropping expired ones.
func validateEntries(entries []Entry, now time.Time) ([]Entry, error) {
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		ttl := time.Hour // placeholder positive ttl: the deadline is explicit
		np, err := validateAdd(e.Kind, e.Prefix, ttl)
		if err != nil {
			return nil, err
		}
		if e.Kind == KindPerm {
			e.Deadline = time.Time{}
		} else {
			if e.Deadline.IsZero() {
				return nil, fmt.Errorf("nft: %s entry %s needs a deadline", e.Kind, np)
			}
			if !e.Deadline.After(now) {
				continue
			}
		}
		e.Prefix = np
		out = append(out, e)
	}
	return out, nil
}

// Overlap says which bans, temporary and permanent, affect a prefix. Rate limits
// do not count.
type Overlap struct {
	Covering []Covering // the ones that block all of it
	Inside   int        // how many block only a part of it
	// Merged means the bans were read back from the kernel, which merges
	// neighbors and cuts overlapping bans. One may then not be found under the
	// prefix it was added with, until the next Replace.
	Merged bool
}

// Covering is one ban that blocks all of a prefix.
type Covering struct {
	Kind     Kind
	Prefixes []netip.Prefix // one, unless Overlap.Merged
	Deadline time.Time      // zero = permanent
}

// Firewall is the enforcement surface the Turret engine drives.
type Firewall interface {
	// Ensure creates the table if missing and keeps the contents of an
	// existing one that has exactly the layout for the current policy. Any
	// other table (tampered with, from another version, or built for another
	// policy) is replaced in one transaction, which carries its bans, rate
	// limits and allow entries over; what cannot be read or does not fit is
	// reported with an error wrapping ErrStateLost, although the new table is in
	// place. An element without a timeout in a timed set gets one. If the
	// kernel rejects a metering rule the error wraps ErrUnsupported and the
	// existing table is left as it was.
	Ensure() error
	// Verify returns nil if the table is the one that Ensure or Reinstall put or
	// found in place and still has its layout. Otherwise the error wraps
	// ErrNoTable or ErrTableChanged, or says why the table could not be read. It
	// does not compare what the sets hold.
	Verify() error
	// Reinstall replaces the table, or creates it if it is missing, holding
	// allow and entries (see Replace), in one transaction. If that does not fit,
	// the first transaction leaves the entries out and they are added as Replace
	// does it. An error wrapping ErrTooLarge then means that the new table and
	// allow are in place with the entries that fit, one wrapping ErrNotFilled that
	// they are without them, for another reason: call Replace again. After one wrapping ErrOutcomeUnknown either table may be there.
	// After any other error nothing has changed. It fails after Close.
	Reinstall(allow []netip.Prefix, entries []Entry) error
	// Imported returns the bans, permanent bans and rate limits Ensure found in
	// the table, including those an ErrStateLost says did not fit into the new
	// one. Neighbors with the same deadline were merged in the kernel, so the
	// prefixes can differ from the ones added. Replace discards the list.
	Imported() []Entry
	// SetAllow atomically replaces the allow4/allow6 contents. After an error
	// nothing but Add brings an entry into the kernel that is not there already,
	// until a SetAllow succeeds.
	SetAllow(p []netip.Prefix) error
	// Add inserts p into the set for k. ttl is ignored for KindPerm and must
	// be positive otherwise. KindRateLimit requires a single address. Adding
	// a prefix that is already present refreshes it. An error wrapping
	// ErrTooLarge means that nothing has changed, because there is no room for
	// another entry, or to enforce one that is already present for longer without
	// ending others early. Entries hidden under a wider one count too, so that
	// removing any entry always fits.
	Add(k Kind, p netip.Prefix, ttl time.Duration) error
	// Replace makes entries the complete content of the ban, perm and
	// ratelimit sets (expired entries are skipped); the allow sets are
	// untouched. The table must exist (Ensure). It takes one transaction, or one
	// per set if that is too large. If a set does not fit by itself, the entries
	// that last longest are enforced and the error wraps ErrTooLarge and says how
	// many entries are not. All entries are kept, and enforced as others end.
	// While the allow list is out of date it leaves out what was left out before
	// and what the kernel does not block yet for as long as wanted. If other
	// entries do not cover all of that, the error wraps ErrAllowStale.
	// After any other error a set has either its old or its new content.
	Replace(entries []Entry) error
	// Remove deletes exactly p from the ban, perm and ratelimit sets. A
	// missing entry is not an error. Other bans can still block p: see Overlap.
	// It never fails for lack of room: what it uncovers and does not fit is left
	// out, see Unenforced. If the table is missing the error wraps ErrNoTable, but
	// the entry is gone from the records like after a success.
	Remove(p netip.Prefix) error
	// Unenforced returns how many entries are left out, because they do not fit
	// or wait for the allow list, and are not in the kernel or not for as long
	// as they should be. reason is ErrTooLarge or ErrAllowStale.
	Unenforced() (n int, reason error)
	// OnExpiry sets the function that is called, without any lock, when an
	// expiry left entries unenforced or could not be carried out.
	OnExpiry(fn func(error))
	// Overlap returns the bans that affect p, one for exactly p included.
	Overlap(p netip.Prefix) (Overlap, error)
	// Offenders lists the sources currently held in the Flood Guard offenders
	// sets, without expired ones. It is empty when the Flood Guard is off.
	// It stops between sets, with ctx.Err(), once ctx is done.
	Offenders(ctx context.Context) ([]Offender, error)
	// Flush deletes table inet watchtower. A missing table is not an error.
	Flush() error
	// Close releases background resources (the expiry timer). The table and
	// its contents are left in place.
	Close() error
}

// normalize returns p masked, without zone, with IPv4-mapped IPv6 prefixes
// (::ffff:a.b.c.d/n, n>=96) converted to plain IPv4.
func normalize(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() {
		return netip.Prefix{}, errors.New("nft: invalid prefix")
	}
	a := p.Addr().WithZone("")
	bits := p.Bits()
	if a.Is4In6() && bits >= 96 {
		a = a.Unmap()
		bits -= 96
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}

// validateAdd is shared by every Firewall implementation so fakes cannot
// accept what the real one rejects.
func validateAdd(k Kind, p netip.Prefix, ttl time.Duration) (netip.Prefix, error) {
	switch k {
	case KindBan, KindRateLimit, KindPerm:
	default:
		return netip.Prefix{}, fmt.Errorf("nft: invalid kind %d", int(k))
	}
	np, err := normalize(p)
	if err != nil {
		return netip.Prefix{}, err
	}
	if k != KindPerm && ttl <= 0 {
		return netip.Prefix{}, fmt.Errorf("nft: %s requires a positive ttl, got %s", k, ttl)
	}
	if k == KindRateLimit && np.Bits() != np.Addr().BitLen() {
		return netip.Prefix{}, fmt.Errorf("nft: ratelimit requires a single address, got %s", np)
	}
	return np, nil
}

func normalizeAll(ps []netip.Prefix) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		np, err := normalize(p)
		if err != nil {
			return nil, err
		}
		out = append(out, np)
	}
	return out, nil
}

// Call is one recorded Fake invocation.
type Call struct {
	Op   string
	Kind Kind
	P    netip.Prefix
	TTL  time.Duration
}

// Fake is an in-memory Firewall for engine tests. It enforces the same
// argument validation and models the same effective coverage as the real
// implementation: bans are never shortened, an address stays blocked until
// the latest deadline of any entry covering it, and Remove deletes exactly
// the given prefix.
type Fake struct {
	mu        sync.Mutex
	now       func() time.Time
	state     map[Kind]recordSet
	merged    bool               // state came from a kernel table
	stale     bool               // the last SetAllow failed
	left      map[Kind]recordSet // entries that are recorded, but not in state
	allow     []netip.Prefix
	offenders []Offender
	calls     []Call
	broken    error // what Verify reports; with ErrNoTable nothing is enforced
	closed    bool
	failNext  error
	hook      func(Call)
}

var _ Firewall = (*Fake)(nil)

// NewFake returns an empty Fake using the wall clock.
func NewFake() *Fake { return NewFakeAt(time.Now) }

// NewFakeFrom returns a Fake whose ban/perm/ratelimit state is what a kernel
// table left behind by prev would be imported as on restart: the effective
// coverage, with adjacent equal-deadline entries merged into one interval.
// It shares prev's clock.
func NewFakeFrom(prev *Fake) *Fake {
	prev.mu.Lock()
	defer prev.mu.Unlock()
	f := NewFakeAt(prev.now)
	now := prev.now()
	for k, rs := range prev.state {
		f.state[k] = recordSet{}
		for _, seg := range rs.segments(now) {
			f.state[k][seg.span] = seg.deadline
		}
	}
	f.merged = true
	f.allow = append([]netip.Prefix(nil), prev.allow...)
	return f
}

// NewFakeAt returns an empty Fake using the given clock.
func NewFakeAt(now func() time.Time) *Fake {
	return &Fake{now: now, state: map[Kind]recordSet{}}
}

// FailNext makes the next Firewall call return err without mutating state.
func (f *Fake) FailNext(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext = err
}

// Break makes the Fake behave as if another program had removed (ErrNoTable) or
// changed (ErrTableChanged) the table, until Ensure or Reinstall.
func (f *Fake) Break(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken = err
}

// OnCall installs fn to run at the start of every Add, SetAllow, Verify and
// Reinstall, before
// the Fake takes its lock, so tests can block a call to force an ordering.
// nil removes it.
func (f *Fake) OnCall(fn func(Call)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook = fn
}

func (f *Fake) runHook(c Call) {
	f.mu.Lock()
	fn := f.hook
	f.mu.Unlock()
	if fn != nil {
		fn(c)
	}
}

// begin records the call and consumes a pending injected failure.
func (f *Fake) begin(c Call) error {
	f.calls = append(f.calls, c)
	if err := f.failNext; err != nil {
		f.failNext = nil
		return err
	}
	return nil
}

// Calls returns a copy of the recorded calls, oldest first.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.calls...)
}

func (f *Fake) records(k Kind) recordSet {
	if f.state[k] == nil {
		f.state[k] = recordSet{}
	}
	return f.state[k]
}

// Has reports whether exactly p is a live entry for k.
func (f *Fake) Has(k Kind, p netip.Prefix) bool {
	np, err := normalize(p)
	if err != nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.records(k).has(prefixSpan(np), f.now())
}

// Blocked reports whether any live entry for k covers a.
func (f *Fake) Blocked(k Kind, a netip.Addr) bool {
	_, ok := f.Expiry(k, a)
	return ok
}

// Expiry returns when a stops being covered for k (zero time: never) and
// whether it is covered at all.
func (f *Fake) Expiry(k Kind, a netip.Addr) (time.Time, bool) {
	a = a.WithZone("").Unmap()
	f.mu.Lock()
	defer f.mu.Unlock()
	if errors.Is(f.broken, ErrNoTable) {
		return time.Time{}, false
	}
	return f.records(k).coverage(a, f.now())
}

// Allow returns a copy of the current allow list.
func (f *Fake) Allow() []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]netip.Prefix(nil), f.allow...)
}

// Ensure records the call.
func (f *Fake) Ensure() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(Call{Op: "Ensure"}); err != nil {
		return err
	}
	f.broken, f.closed = nil, false
	return nil
}

// Verify reports what Break set. Like Imported it is not recorded.
func (f *Fake) Verify() error {
	f.runHook(Call{Op: "Verify"})
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.broken
}

// Reinstall makes allow and entries the whole content.
func (f *Fake) Reinstall(allow []netip.Prefix, entries []Entry) error {
	f.runHook(Call{Op: "Reinstall"})
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(Call{Op: "Reinstall"}); err != nil {
		return err
	}
	if f.closed {
		return errors.New("nft: closed")
	}
	np, err := normalizeAll(allow)
	if err != nil {
		return err
	}
	es, err := validateEntries(entries, f.now())
	if err != nil {
		return err
	}
	f.allow, f.state, f.left = np, map[Kind]recordSet{}, nil
	f.stale, f.merged, f.broken = false, false, nil
	for _, e := range es {
		f.records(e.Kind).add(prefixSpan(e.Prefix), e.Deadline)
	}
	return nil
}

// Imported returns the current state. It reads no kernel state, so it is not
// recorded as a call.
func (f *Fake) Imported() []Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Entry
	for k, rs := range f.state {
		out = append(out, rs.entries(k, f.now())...)
	}
	return out
}

// SetAllow replaces the allow list.
func (f *Fake) SetAllow(p []netip.Prefix) error {
	f.runHook(Call{Op: "SetAllow"})
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stale = true
	if err := f.begin(Call{Op: "SetAllow"}); err != nil {
		return err
	}
	if f.broken != nil {
		return f.broken
	}
	np, err := normalizeAll(p)
	if err != nil {
		return err
	}
	f.allow, f.stale = np, false
	return nil
}

// Add validates and records p.
func (f *Fake) Add(k Kind, p netip.Prefix, ttl time.Duration) error {
	f.runHook(Call{Op: "Add", Kind: k, P: p, TTL: ttl})
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(Call{Op: "Add", Kind: k, P: p, TTL: ttl}); err != nil {
		return err
	}
	if f.broken != nil {
		return f.broken
	}
	np, err := validateAdd(k, p, ttl)
	if err != nil {
		return err
	}
	var deadline time.Time
	if k != KindPerm {
		deadline = f.now().Add(ttl)
	}
	rs := f.records(k)
	rs.prune(f.now())
	sp := prefixSpan(np)
	if old, ok := f.left[k][sp]; ok {
		deadline = later(old, deadline)
		delete(f.left[k], sp)
	}
	rs.add(sp, deadline)
	return nil
}

// Replace swaps the ban/perm/ratelimit state for exactly entries.
func (f *Fake) Replace(entries []Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(Call{Op: "Replace"}); err != nil {
		return err
	}
	if f.broken != nil {
		return f.broken
	}
	es, err := validateEntries(entries, f.now())
	if err != nil {
		return err
	}
	held, wasLeft := map[Kind][]segment{}, f.left
	for k, rs := range f.state {
		held[k] = rs.segments(f.now())
	}
	f.state, f.merged, f.left = map[Kind]recordSet{}, false, nil
	for _, e := range es {
		sp := prefixSpan(e.Prefix)
		if _, was := wasLeft[e.Kind][sp]; f.stale && (was || !covered(held[e.Kind], sp, e.Deadline)) {
			f.leaveOut(e.Kind, sp, e.Deadline)
			continue
		}
		f.records(e.Kind).add(sp, e.Deadline)
	}
	if n := f.unenforced(); n > 0 {
		return fmt.Errorf("%w: %d entries are not enforced", ErrAllowStale, n)
	}
	return nil
}

func (f *Fake) leaveOut(k Kind, sp span, deadline time.Time) {
	if f.left == nil {
		f.left = map[Kind]recordSet{}
	}
	if f.left[k] == nil {
		f.left[k] = recordSet{}
	}
	f.left[k].add(sp, deadline)
}

// LeaveOut makes the Fake hold entries as recorded, but left out for lack of
// room, until the next Replace. It must not enforce them already.
func (f *Fake) LeaveOut(entries []Entry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range entries {
		f.leaveOut(e.Kind, prefixSpan(e.Prefix), e.Deadline)
	}
}

// LoseRecords makes the Fake behave as after a change with an unknown outcome:
// its state is what the kernel holds, see Overlap.Merged, and what was left out
// is unknown.
func (f *Fake) LoseRecords() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.merged, f.left = true, nil
}

// Unenforced returns the number of entries that are left out and not covered by
// others for as long as they should be.
func (f *Fake) Unenforced() (n int, reason error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reason = ErrTooLarge
	if f.stale {
		reason = ErrAllowStale
	}
	return f.unenforced(), reason
}

func (f *Fake) unenforced() (n int) {
	now := f.now()
	for k, left := range f.left {
		segs := f.records(k).segments(now)
		for sp, deadline := range left {
			if live(deadline, now) && !covered(segs, sp, deadline) {
				n++
			}
		}
	}
	return n
}

// OnExpiry does nothing: the Fake needs no expiry timer.
func (f *Fake) OnExpiry(func(error)) {}

// Overlap reports on the current state. Like Imported it is not recorded.
func (f *Fake) Overlap(p netip.Prefix) (Overlap, error) {
	np, err := normalize(p)
	if err != nil {
		return Overlap{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o := Overlap{Merged: f.merged}
	for _, k := range []Kind{KindBan, KindPerm} {
		f.records(k).overlap(&o, k, prefixSpan(np), f.now())
	}
	return o, nil
}

// Remove deletes exactly p from every kind.
func (f *Fake) Remove(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(Call{Op: "Remove", P: p}); err != nil {
		return err
	}
	np, err := normalize(p)
	if err != nil {
		return err
	}
	if f.broken != nil && !errors.Is(f.broken, ErrNoTable) {
		return f.broken
	}
	sp := prefixSpan(np)
	for _, rs := range f.state {
		delete(rs, sp)
	}
	for _, rs := range f.left {
		delete(rs, sp)
	}
	return f.broken
}

// SetOffenders replaces what Offenders reports, until each entry expires.
func (f *Fake) SetOffenders(o []Offender) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offenders = slices.Clone(o)
	for i := range f.offenders {
		f.offenders[i].Addr = f.offenders[i].Addr.Unmap()
	}
}

// Offenders returns the unexpired entries given to SetOffenders.
func (f *Fake) Offenders(ctx context.Context) ([]Offender, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(Call{Op: "Offenders"}); err != nil {
		return nil, err
	}
	if f.broken != nil {
		return nil, f.broken
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := f.now()
	return slices.DeleteFunc(slices.Clone(f.offenders), func(o Offender) bool { return !o.Expires.After(now) }), nil
}

// Flush clears all state, including the allow list and the offenders.
func (f *Fake) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(Call{Op: "Flush"}); err != nil {
		return err
	}
	f.state, f.left = map[Kind]recordSet{}, nil
	f.allow = nil
	f.offenders = nil
	f.broken = ErrNoTable
	return nil
}

// Close only makes Reinstall fail.
func (f *Fake) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}
