//go:build netns

package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// The model test drives the engine and the real firewall with random commands,
// clock steps, failing transactions, damaged tables, panic-flushes, restarts and
// a full disk. After every step it compares bans.json, the engine and the kernel
// with what was promised to the caller. docs/ci.md says how to run more of it.
const (
	modelSeedsEnv = "WT_MODEL_SEEDS" // how many seeds, or first:count
	modelStepsEnv = "WT_MODEL_STEPS" // per seed

	modelSeeds = 6
	modelSteps = 150
	settleEach = 40 // steps, after which everything must be in order again
)

// modelFound are the seeds that once found a defect within modelFoundSteps.
var modelFound = []int64{100031, 100307}

const modelFoundSteps = 300

// Bans that cover, touch and equal each other, up to the end of the address
// space.
var modelTargets = []string{
	"203.0.0.0/16", "203.0.113.0/24", "203.0.112.0/24", "203.0.112.0/23", "203.0.113.0/28", "203.0.113.0/30", "203.0.113.4/30",
	"203.0.113.0", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.9", "203.0.113.200",
	"255.255.0.0/16", "255.255.255.255",
	"2001:db8::/32", "2001:db8::/64", "2001:db8::/126", "2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::ffff",
}

// What the whitelist file has at different times.
var modelProtected = []string{"", "203.0.113.3", "203.0.113.0/28", "203.0.113.4/30", "2001:db8::3", "2001:db8::/64", "203.0.113.200"}

var banSets = []string{"ban4", "ban6", "perm4", "perm6"}

// modelAddrs are the first and the last address of every target, and the ones
// next to them.
var modelAddrs = func() (out []netip.Addr) {
	for _, s := range modelTargets {
		p := target(s)
		for _, a := range []netip.Addr{p.Addr().Prev(), p.Addr(), lastAddr(p), lastAddr(p).Next()} {
			if a.IsValid() && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}()

func target(s string) netip.Prefix {
	p, err := safety.ParseNetTarget(s)
	if err != nil {
		panic(err)
	}
	return p
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// samples are the addresses to look at for p.
func samples(p netip.Prefix) []netip.Addr {
	out := []netip.Addr{p.Addr(), lastAddr(p)}
	for _, a := range modelAddrs {
		if p.Contains(a) {
			out = append(out, a)
		}
	}
	return out
}

// kernelTable is the content of the sets, by name.
type kernelTable map[string][]nft.Interval

// left returns how long a set goes on holding a, 0 if it does not.
func (k kernelTable) left(set string, a netip.Addr) time.Duration {
	for _, i := range k[set] {
		switch {
		case !i.Covers(a):
		case !i.Timed:
			return maxTTL
		default:
			return i.Expires
		}
	}
	return 0
}

func (k kernelTable) blocks(a netip.Addr) bool {
	return slices.ContainsFunc(banSets, func(set string) bool { return k.left(set, a) > 0 })
}

func setOf(k nft.Kind, a netip.Addr) string {
	base := map[nft.Kind]string{nft.KindBan: "ban", nft.KindPerm: "perm", nft.KindRateLimit: "ratelim"}[k]
	if a.Is6() {
		return base + "6"
	}
	return base + "4"
}

// ends is when an accepted ban ends, in Unix seconds: the command was handled at
// some time in between. 0 is never.
type ends struct{ first, last int64 }

type tableState string

const (
	tableOurs    tableState = "ours"
	tableMissing tableState = "missing"
	tableChanged tableState = "changed"
)

type model struct {
	t     *testing.T
	r     *rand.Rand
	seed  int64
	n     int // the step
	steps int // in all
	log   []string

	e         *env
	fw        nft.Firewall
	off       time.Duration // of the wall clock
	setBack   bool          // the clock went back, and the expiry timer has not fired since
	protected []*safety.Protected

	want map[recKey]ends
	// over has the bans whose time had come at some moment. After the clock was
	// set back they may be gone for good, or be there until their end.
	over map[recKey]int64

	faults  []nft.Fault // of the next transactions
	limit   int         // of a transaction, 0 for none
	flushIn int         // connections to the kernel until somebody uses panic-flush
	trouble bool        // in this step: a fault or a panic-flush

	table    tableState
	flushed  bool // by panic-flush, since the last start
	diskFull bool
	state    string // path of bans.json

	// What was blocked when the allow list went out of date; nil while it is
	// current.
	blockedBefore map[netip.Addr]bool
}

func (m *model) now() time.Time { return time.Now().Round(0).Add(m.off) }

func (m *model) logf(format string, args ...any) {
	m.log = append(m.log, fmt.Sprintf("%4d %s", m.n, fmt.Sprintf(format, args...)))
}

// fail names what is needed to repeat the run.
func (m *model) fail(format string, args ...any) {
	m.t.Helper()
	m.t.Fatalf("seed %d, step %d: %s\nrepeat with %s=%d:1 %s=%d; the last steps:\n%s", m.seed, m.n, fmt.Sprintf(format, args...),
		modelSeedsEnv, m.seed, modelStepsEnv, m.steps, strings.Join(m.log[max(0, len(m.log)-45):], "\n"))
}

func (m *model) must(err error) {
	m.t.Helper()
	if err != nil {
		m.fail("%v", err)
	}
}

// ---- the world around the engine --------------------------------------------

func (m *model) hooks() nft.Hooks {
	return nft.Hooks{
		NoTimers: true,
		Limit:    m.limit,
		Fault: func() nft.Fault {
			if len(m.faults) == 0 {
				return nft.FaultNone
			}
			f := m.faults[0]
			m.faults = m.faults[1:]
			m.trouble = m.trouble || f != nft.FaultNone
			return f
		},
		Open: func() {
			if m.flushIn > 0 {
				m.flushIn--
				if m.flushIn == 0 {
					m.panicFlush()
				}
			}
		},
	}
}

func (m *model) setLimit(n int) {
	m.limit = n
	nft.SetHooks(m.hooks())
}

func (m *model) panicFlush() {
	m.logf("panic-flush")
	m.must(panicflag.Set(m.e.deps.PanicMarker))
	m.must(nft.DeleteTable())
	m.flushed, m.trouble, m.flushIn = true, true, 0
}

func modelPolicy() nft.FloodPolicy {
	return nft.PolicyFrom(config.FloodGuard{
		Mode: config.FloodAudit, SynRate: 50, SynBurst: 50, PktRate: 1000, PktBurst: 1000, ConnLimit: 100, BlockFor: time.Minute,
	})
}

func (m *model) newFirewall() nft.Firewall {
	fw, err := nft.NewNFT(modelPolicy(), m.e.deps.Log)
	m.must(err)
	start := time.Now()
	nft.SetClock(fw, m.now, func() time.Duration { return time.Since(start) })
	return fw
}

// boot starts the engine like the daemon does, again if a fault stops it.
func (m *model) boot() {
	m.flushed = false
	m.must(panicflag.Clear(m.e.deps.PanicMarker, panicflag.Now()))
	_, err := os.Stat(m.state)
	noState := errors.Is(err, os.ErrNotExist)
	before := m.kernel()
	for tries := 1; ; tries++ {
		m.fw = m.newFirewall()
		m.e.deps.FW = m.fw
		m.trouble = false
		eng, err := New(m.e.deps)
		if err == nil {
			m.e.eng = eng
			break
		}
		_ = m.fw.Close()
		m.logf("start failed: %v", err)
		if !m.trouble || m.flushed || tries > 20 {
			m.fail("start failed: %v", err)
		}
	}
	if noState {
		m.imported(before)
	}
	m.diskFull, m.table, m.setBack, m.blockedBefore = false, tableOurs, false, nil
	m.expireWanted()
}

// imported notes what a start without a bans.json took over from the kernel,
// which held before: only that, and all of it that is not protected.
func (m *model) imported(before kernelTable) {
	recs := m.e.eng.store.recs
	for k, end := range recs {
		var left time.Duration
		if end != 0 {
			left = time.Unix(end-2, 0).Sub(m.now())
		}
		if !m.holds(before, k, left) {
			m.fail("imported %v until %d, but the kernel held %v", k, end, before)
		}
		m.want[k] = ends{end, end}
		delete(m.over, k)
	}
	if len(recs) > 0 {
		m.logf("imported %d", len(recs))
	}
	if m.trouble || m.flushed {
		return // a set that cannot be read is lost, which is logged
	}
	for _, kind := range kindByName {
		for _, a := range modelAddrs {
			_, protected := m.e.eng.prot.Load().Overlaps(netip.PrefixFrom(a, a.BitLen()))
			if protected || before.left(setOf(kind, a), a) < 10*time.Second {
				continue
			}
			if !m.anyBan(func(k recKey, _ int64) bool { return k.kind == kind && k.prefix.Contains(a) }) {
				m.fail("%s was in %s, but was not imported", a, setOf(kind, a))
			}
		}
	}
}

func (m *model) healDisk() {
	m.e.eng.store.path = m.state
	m.diskFull = false
}

// expireWanted moves the bans that are over, or will be before the step is.
func (m *model) expireWanted() {
	for k, w := range m.want {
		if w.last != 0 && w.first <= m.now().Unix()+2 {
			delete(m.want, k)
			m.over[k] = w.last
		}
	}
}

func (m *model) kernel() kernelTable {
	k := kernelTable{}
	for _, set := range slices.Concat(banSets, []string{"ratelim4", "ratelim6", "allow4", "allow6"}) {
		in, err := nft.ReadSet(set)
		if errors.Is(err, nft.ErrNoTable) {
			return kernelTable{}
		}
		m.must(err)
		k[set] = in
	}
	return k
}

// ---- steps ---------------------------------------------------------------------

type modelOp struct {
	weight int
	do     func(*model) (timerRan bool)
}

var modelOps = []modelOp{
	{34, (*model).ban},
	{17, (*model).unbanSomething},
	{10, (*model).stepClock},
	{8, (*model).fireTimer},
	{8, (*model).protect},
	{5, func(m *model) bool { m.logf("CheckTable: %v", m.e.eng.CheckTable()); return false }},
	{5, (*model).runSync},
	{7, (*model).damageTable},
	{2, (*model).usePanicFlush},
	{2, (*model).restart},
	{2, (*model).toggleDisk},
}

func (m *model) step() {
	m.trouble, m.faults = false, nil
	if m.r.Intn(4) == 0 {
		for range 1 + m.r.Intn(3) {
			m.faults = append(m.faults, nft.Fault(m.r.Intn(int(nft.FaultLostApplied)+1)))
		}
		m.logf("faults %v", m.faults)
	}
	if m.r.Intn(100) == 0 { // in the middle of what comes now
		m.flushIn = 1 + m.r.Intn(8)
	}
	op := modelOp{do: (*model).restart} // or most steps would be after a panic-flush
	if !m.flushed || m.r.Intn(8) != 0 {
		x := m.r.Intn(100)
		for _, op = range modelOps {
			if x -= op.weight; x < 0 {
				break
			}
		}
	}
	timerRan := op.do(m)
	if m.flushIn > 0 {
		m.panicFlush()
	}
	m.faults = nil
	m.noteStale(nil)
	m.check(timerRan && !m.trouble)
}

func (m *model) send(a synapsev1.Action, tgt string, ttl int64) *synapsev1.TurretResponse {
	res := m.e.eng.Handle(m.e.sign(m.e.admKey, m.e.admPub, &synapsev1.CommandPayload{
		CommandId: fmt.Sprintf("c%d", len(m.log)), AgentId: agent, IssuedAt: m.now().Unix(), ExpiresAt: m.now().Unix() + 60,
		Action: a, Target: tgt, TtlSeconds: ttl,
	}))
	m.logf("%s %s %ds: %s %q", a, tgt, ttl, res.GetResult(), res.GetDetail())
	return res
}

func (m *model) ban() bool {
	tgt := modelTargets[m.r.Intn(len(modelTargets))]
	p := target(tgt)
	k := recKey{p, nft.KindBan}
	a, ttl := synapsev1.Action_ACTION_BAN_TEMP, []int64{30, 60, 600, 900, 3600, 86400}[m.r.Intn(6)]
	switch x := m.r.Intn(7); {
	case x == 0:
		a, k.kind = synapsev1.Action_ACTION_BAN_PERM, nft.KindPerm
	case x == 1 && p.IsSingleIP():
		a, k.kind, ttl = synapsev1.Action_ACTION_RATE_LIMIT, nft.KindRateLimit, 600
	}
	before := m.now()
	switch res := m.send(a, tgt, ttl); res.GetResult() {
	case okRes:
		m.accepted(k, before, time.Duration(ttl)*time.Second)
	case failedRes:
		if !m.trouble && !m.flushed && !m.diskFull && m.limit == 0 && m.table != tableChanged {
			m.fail("a ban failed for no reason")
		}
	case safetyRef:
		if _, hit := m.e.eng.prot.Load().Overlaps(p); !hit {
			m.fail("refused, but %s is not protected", p)
		}
	}
	return false
}

// accepted notes a ban that was answered with APPLIED.
func (m *model) accepted(k recKey, before time.Time, ttl time.Duration) {
	if hit, bad := m.e.eng.prot.Load().Overlaps(k.prefix); bad {
		m.fail("banned %s, which overlaps the protected %s", k.prefix, hit)
	}
	w := ends{ceilUnix(before.Add(ttl)), ceilUnix(m.now().Add(ttl))}
	// A longer one counts on. One that was over before is only perhaps there.
	w.last = max(w.last, m.over[k], m.want[k].last)
	w.first = max(w.first, m.want[k].first)
	if k.kind == nft.KindPerm {
		w = ends{}
	}
	m.want[k] = w
	delete(m.over, k)
	if m.table == tableChanged || m.flushed {
		return
	}
	if kern := m.kernel(); !m.holds(kern, k, ttl-time.Second) {
		m.fail("APPLIED, but %v is not in the kernel for %v: %v", k, ttl, kern)
	}
}

// holds reports whether the kernel blocks all of k for at least d.
func (m *model) holds(kern kernelTable, k recKey, d time.Duration) bool {
	return !slices.ContainsFunc(samples(k.prefix), func(a netip.Addr) bool {
		return kern.left(setOf(k.kind, a), a) < max(d, 1)
	})
}

func (m *model) unbanSomething() bool {
	m.unban(modelTargets[m.r.Intn(len(modelTargets))])
	return false
}

func (m *model) unban(tgt string) *synapsev1.TurretResponse {
	p, err := safety.ParseUnbanTarget(tgt)
	m.must(err)
	res := m.send(unbanAction, tgt, 0)
	switch {
	case res.GetResult() == okRes:
		m.lifted(p)
	case strings.Contains(res.GetDetail(), "still blocked by"):
		m.checkBlocker(p, res.GetDetail())
	case strings.Contains(res.GetDetail(), "try again") && !m.trouble && (m.flushed || m.table == tableMissing):
		m.fail("UNBAN waits for a table that is not there")
	case !m.trouble && !m.flushed && !m.diskFull && m.table != tableChanged:
		m.fail("UNBAN failed for no reason")
	}
	return res
}

// checkBlocker: an UNBAN that names the ban to lift instead names one that is
// recorded or in the kernel, and covers p.
func (m *model) checkBlocker(p netip.Prefix, detail string) {
	var kind, prefix string
	_, rest, _ := strings.Cut(detail, "still blocked by ")
	if _, err := fmt.Sscan(rest, &kind, &prefix); err != nil {
		m.fail("cannot read %q: %v", detail, err)
	}
	k, err := parseRecord(BanRecord{Prefix: prefix, Kind: kind})
	m.must(err)
	if k.prefix.Bits() >= p.Bits() || !k.prefix.Contains(p.Addr()) {
		m.fail("%s does not cover %s", k.prefix, p)
	}
	if !strings.HasSuffix(detail, "; unban "+prefix+" instead") {
		m.fail("the answer names two bans: %q", detail)
	}
	_, wanted := m.want[k]
	if _, was := m.over[k]; !wanted && !was && !m.holds(m.kernel(), k, 0) {
		m.fail("%v does not exist", k)
	}
}

// lifted notes an UNBAN that was answered with APPLIED: only narrower bans may
// still block a part of p.
func (m *model) lifted(p netip.Prefix) {
	for _, k := range kindByName {
		delete(m.want, recKey{p, k})
		delete(m.over, recKey{p, k})
	}
	if m.table == tableChanged || m.flushed {
		return
	}
	kern := m.kernel()
	for _, a := range samples(p) {
		if kern.blocks(a) && !m.anyBan(func(k recKey, _ int64) bool { return k.prefix.Bits() > p.Bits() && k.prefix.Contains(a) }) {
			m.fail("UNBAN %s was APPLIED, but the kernel blocks %s", p, a)
		}
	}
}

// anyBan reports whether f holds for a ban or rate limit that is recorded, or was
// over once, and its end.
func (m *model) anyBan(f func(k recKey, end int64) bool) bool {
	for _, recs := range []map[recKey]int64{m.e.eng.store.recs, m.over} {
		for k, end := range recs {
			if f(k, end) {
				return true
			}
		}
	}
	return false
}

func (m *model) stepClock() bool {
	d := []time.Duration{time.Second, 31 * time.Second, 5 * time.Minute, 20 * time.Minute, 2 * time.Hour, -time.Second, -10 * time.Minute}[m.r.Intn(7)]
	m.off += d
	m.setBack = m.setBack || d < 0
	m.expireWanted()
	m.logf("clock %v", d)
	return false
}

func (m *model) fireTimer() bool {
	m.expireWanted()
	nft.Expire(m.fw)
	m.setBack = m.setBack && m.trouble
	m.logf("the expiry timer fired, sync due: %q", m.e.eng.syncErr)
	return true
}

func (m *model) protect() bool {
	p := m.protected[m.r.Intn(len(m.protected))]
	blocked := m.blockedNow() // before the change these were no protected addresses
	err := m.e.eng.SetProtected(p)
	m.blockedBefore = nil
	m.noteStale(blocked)
	ps := p.Prefixes()
	m.logf("SetProtected %v: %v", ps[len(ps)-1], err)
	return false
}

func (m *model) blockedNow() map[netip.Addr]bool {
	kern, out := m.kernel(), map[netip.Addr]bool{}
	for _, a := range modelAddrs {
		if kern.blocks(a) {
			out[a] = true
		}
	}
	return out
}

// noteStale notes what is blocked, as given or now, if the allow list has just
// gone out of date.
func (m *model) noteStale(blocked map[netip.Addr]bool) {
	switch {
	case !m.e.eng.allowStale:
		m.blockedBefore = nil
	case m.blockedBefore == nil && blocked == nil:
		m.blockedBefore = m.blockedNow()
	case m.blockedBefore == nil:
		m.blockedBefore = blocked
	}
}

func (m *model) runSync() bool {
	m.e.eng.syncAgain()
	m.logf("sync: %q, allow list stale: %v", m.e.eng.syncErr, m.e.eng.allowStale)
	return false
}

// damageTable does what other programs do.
func (m *model) damageTable() bool {
	faults := m.faults
	m.faults = nil
	defer func() { m.faults = faults }()
	switch x := m.r.Intn(3); {
	case x == 0:
		m.logf("table deleted")
		m.must(nft.DeleteTable())
		m.table = tableMissing
	case x == 1:
		m.logf("rules deleted")
		m.must(nft.FlushRules())
		if m.table != tableMissing {
			m.table = tableChanged
		}
	case !m.flushed:
		m.logf("a saved table was loaded")
		m.loadSavedTable()
		m.table = tableChanged
	}
	return false
}

// loadSavedTable replaces the table with a copy that has other bans. If the
// allow list was out of date already, the bans that come with the copy are not
// the engine's doing.
func (m *model) loadSavedTable() {
	limit, flushIn := m.limit, m.flushIn
	m.flushIn = 0
	m.setLimit(0)
	m.must(nft.DeleteTable())
	fw := m.newFirewall()
	m.must(errors.Join(fw.Ensure(), fw.Add(nft.KindBan, pfx("203.0.113.0/24"), time.Hour), fw.Add(nft.KindPerm, pfx("2001:db8::2/128"), 0), fw.Close()))
	m.setLimit(limit)
	m.flushIn = flushIn
	if m.blockedBefore != nil {
		for a := range m.blockedNow() {
			m.blockedBefore[a] = true
		}
	}
}

func (m *model) usePanicFlush() bool {
	m.panicFlush()
	return false
}

func (m *model) restart() bool {
	if m.r.Intn(2) == 0 && !m.e.eng.unsaved {
		m.logf("crash")
		m.e.eng.mu.Lock()
		m.e.eng.closed.Store(true)
		m.e.eng.mu.Unlock()
		m.must(m.fw.Close())
	} else {
		m.logf("restart")
		m.healDisk()
		m.must(m.e.eng.Close())
	}
	m.boot()
	return false
}

func (m *model) toggleDisk() bool {
	if m.diskFull {
		m.healDisk()
	} else {
		m.diskFull = true
		m.e.eng.store.path = filepath.Join(m.state, "no", "such")
	}
	m.logf("disk full: %v", m.diskFull)
	return false
}

// ---- promises ------------------------------------------------------------------

// check compares everything with the promises. timerRan says that the expiry
// timer fired in this step, without trouble.
func (m *model) check(timerRan bool) {
	m.checkRecords("the engine", m.e.eng.store.recs)
	if !m.e.eng.unsaved {
		m.checkRecords("bans.json", m.saved())
	}
	if !m.checkTable() {
		return
	}
	kern := m.kernel()
	m.checkProtected(kern)
	if m.e.eng.syncErr != "" {
		return // not everything is enforced, which is known and logged
	}
	if n, reason := m.fw.Unenforced(); n > 0 {
		m.fail("%d bans are not enforced (%v), but no sync is due", n, reason)
	}
	m.checkEnforced(kern)
	if timerRan {
		m.checkNothingElse(kern)
	}
}

func (m *model) saved() map[recKey]int64 {
	out := map[recKey]int64{}
	b, err := os.ReadFile(m.state)
	if errors.Is(err, os.ErrNotExist) {
		return out
	}
	m.must(err)
	var recs []BanRecord
	m.must(json.Unmarshal(b, &recs))
	for _, r := range recs {
		k, err := parseRecord(r)
		m.must(err)
		out[k] = r.ExpiresAt
	}
	return out
}

// checkRecords: every accepted ban is recorded with its end, and no other.
func (m *model) checkRecords(where string, got map[recKey]int64) {
	for k, w := range m.want {
		if end, ok := got[k]; !ok || end < w.first || end > w.last {
			m.fail("%s: accepted %v until %v, recorded: %v, until %d", where, k, w, ok, end)
		}
	}
	for k, end := range got {
		if _, ok := m.want[k]; ok || (end != 0 && end <= m.now().Unix()) {
			continue
		}
		if was, ok := m.over[k]; !ok || end == 0 || end > was {
			m.fail("%s: %v until %d was never accepted, or lifted", where, k, end)
		}
	}
}

// checkTable: there is no table after panic-flush, and otherwise the firewall
// knows whether the table is in order. It reports whether its content counts.
func (m *model) checkTable() bool {
	err := m.fw.Verify()
	switch {
	case m.flushed:
		if !errors.Is(err, nft.ErrNoTable) {
			m.fail("there is a table after panic-flush: %v", err)
		}
		return false
	case err == nil:
		// Restored. Or it is a copy that came before the firewall read its table
		// again after a lost answer: then it is taken for ours, and the sync that
		// is due corrects its content.
		if m.table == tableChanged && m.e.eng.syncErr != "" {
			m.logf("a changed table counts as ours until the sync")
		}
		m.table = tableOurs
	case m.table == tableOurs:
		m.fail("nobody touched the table, but: %v", err)
	}
	return m.table == tableOurs
}

// checkProtected: a protected address is in the allow list. If that is out of
// date, at least nothing blocks the address that did not before.
func (m *model) checkProtected(kern kernelTable) {
	for _, p := range m.e.eng.prot.Load().Prefixes() {
		for _, a := range samples(p) {
			allowed := kern.left("allow4", a) > 0 || kern.left("allow6", a) > 0
			switch {
			case allowed:
			case !m.e.eng.allowStale:
				m.fail("%s is protected, but not in the allow list, which counts as current", a)
			case kern.blocks(a) && !m.blockedBefore[a]:
				m.fail("%s is protected, and blocked since the allow list is out of date", a)
			}
		}
	}
}

// checkEnforced: the kernel blocks every accepted ban, and not only for a shorter
// time. After the clock was set back that takes until the timer fires.
func (m *model) checkEnforced(kern kernelTable) {
	for k, w := range m.want {
		var left time.Duration
		if w.first != 0 && !m.setBack {
			left = time.Unix(w.first, 0).Sub(m.now())
		}
		if !m.holds(kern, k, left) {
			m.fail("%v is not enforced for %v, and no sync is due: %v", k, left, kern)
		}
	}
}

// checkNothingElse: the kernel blocks only what a ban of the same kind covers.
func (m *model) checkNothingElse(kern kernelTable) {
	now := m.now().Unix()
	for _, kind := range kindByName {
		for _, a := range modelAddrs {
			if kern.left(setOf(kind, a), a) > 0 && !m.anyBan(func(k recKey, end int64) bool {
				return k.kind == kind && k.prefix.Contains(a) && (end == 0 || end >= now-1)
			}) {
				m.fail("%s is in %s without a ban", a, setOf(kind, a))
			}
		}
	}
}

// settle lets everything work again. Then nothing may be left undone.
func (m *model) settle() {
	m.logf("settle")
	m.trouble, m.faults = false, nil
	m.healDisk()
	limit := m.limit
	m.setLimit(0)
	if m.flushed {
		m.must(m.e.eng.Close())
		m.boot()
	}
	e := m.e.eng
	if e.allowStale { // like refreshProtected does
		m.must(e.SetProtected(e.prot.Load()))
	}
	m.must(e.CheckTable())
	e.syncAgain()
	nft.Expire(m.fw)
	e.syncAgain()
	if e.syncErr != "" || e.allowStale {
		m.fail("not settled: %q, allow list stale: %v", e.syncErr, e.allowStale)
	}
	m.setBack, m.blockedBefore = false, nil
	m.expireWanted()
	m.check(true)
	if limit > 0 {
		m.setLimit(limit)
		e.mu.Lock()
		_ = e.sync() // what does not fit is noted
		e.mu.Unlock()
	}
}

// liftAll follows the answers to UNBAN until no ban is left.
func (m *model) liftAll() {
	for len(m.e.eng.store.recs) > 0 {
		var tgt string
		for k := range m.e.eng.store.recs {
			tgt = k.prefix.String()
			break
		}
		for tries := 0; ; tries++ {
			m.n++
			res := m.unban(tgt)
			if res.GetResult() == okRes {
				break
			}
			_, instead, ok := strings.Cut(res.GetDetail(), "; unban ")
			if !ok || tries > 60 {
				m.fail("cannot lift %s", tgt)
			}
			tgt = strings.TrimSuffix(instead, " instead")
		}
	}
	m.off += 48 * time.Hour // for bans that were over once and came back
	nft.Expire(m.fw)
	for set, in := range m.kernel() {
		if !strings.HasPrefix(set, "allow") && len(in) > 0 {
			m.fail("everything is lifted, but %s holds %v", set, in)
		}
	}
}

// ---- runs ------------------------------------------------------------------------

func newModel(t *testing.T, seed int64) *model {
	t.Helper()
	m := &model{t: t, r: rand.New(rand.NewSource(seed)), seed: seed, want: map[recKey]ends{}, over: map[recKey]int64{}, e: newEnv(t)}
	t.Cleanup(func() {
		nft.SetHooks(nft.Hooks{})
		_ = nft.DeleteTable()
	})
	m.must(nft.DeleteTable())
	m.must(m.e.eng.Close())
	m.must(os.RemoveAll(m.e.state))
	m.state = filepath.Join(m.e.state, stateFile)
	m.e.deps.Now = m.now
	var err error
	m.e.deps.Replay, err = replay.Open(m.e.replayP, m.now, m.e.deps.Log)
	m.must(err)
	m.e.deps.PanicMarker = filepath.Join(t.TempDir(), "run", "panic-flush")
	for _, w := range modelProtected {
		m.protected = append(m.protected, testProtectedWith(t, &m.e.deps.Cfg, w))
	}
	m.e.deps.Protected = m.protected[0]
	limit := 0
	if seed%3 == 2 { // room for a few bans per set
		limit = 124 + 52*(4+m.r.Intn(6))
	}
	m.setLimit(limit)
	m.boot()
	return m
}

func (m *model) run(steps int) {
	m.steps = steps
	for m.n = 1; m.n <= steps; m.n++ {
		m.step()
		if m.n%settleEach == 0 {
			m.settle()
		}
	}
	m.settle()
	m.liftAll()
	m.must(m.e.eng.Close())
}

func modelRange(t *testing.T) (first, seeds int64, steps int) {
	t.Helper()
	number := func(env, s string) int64 {
		n, err := strconv.ParseInt(s, 10, 32)
		if err != nil || n < 0 {
			t.Fatalf("%s: %q is not a number", env, s)
		}
		return n
	}
	first, seeds, steps = 0, modelSeeds, modelSteps
	if s := os.Getenv(modelSeedsEnv); s != "" {
		if a, b, ok := strings.Cut(s, ":"); ok {
			first, s = number(modelSeedsEnv, a), b
		}
		seeds = number(modelSeedsEnv, s)
	}
	if s := os.Getenv(modelStepsEnv); s != "" {
		steps = int(number(modelStepsEnv, s))
	}
	return first, seeds, steps
}

func TestModel(t *testing.T) {
	old := syncRetry
	t.Cleanup(func() { syncRetry = old })
	syncRetry = time.Hour // the model does what the timers do
	first, count, steps := modelRange(t)
	failed := 0
	run := func(seed int64, steps int) {
		if failed < 5 && !t.Run(strconv.FormatInt(seed, 10), func(t *testing.T) { newModel(t, seed).run(steps) }) {
			failed++
		}
	}
	for seed := first; seed < first+count; seed++ {
		run(seed, steps)
	}
	if os.Getenv(modelSeedsEnv) == "" {
		for _, seed := range modelFound {
			run(seed, modelFoundSteps)
		}
	}
}
