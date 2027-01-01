package source

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// modelSeedsEnv says how many seeds TestJournaldModel tries.
const modelSeedsEnv = "WT_SENTRY_MODEL_SEEDS"

const modelSeeds = 1000

// modelEntry is an entry of an invented journal. n is unique and grows in the
// order in which journald got the entries.
type modelEntry struct {
	n, seq, seqID, boot int
	at                  int64 // µs
	removed             bool
	damaged             int // 1: journalctl prints its start, 2: nothing of it
}

func modelBoot(b int) string { return fmt.Sprintf("%032x", b) }

func (e *modelEntry) cursor() string {
	return fmt.Sprintf("s=%032x;i=%x;b=%s;m=%x;t=%x;x=%x", e.seqID, e.seq, modelBoot(e.boot), int64(e.n)+earlyBoot.Microseconds(), e.at, e.n)
}

// modelJournal behaves like journalctl as far as Sentry depends on it.
type modelJournal struct {
	entries []modelEntry
	later   []modelEntry // logged while journalctl follows
	byTime  bool         // orders all boots by time, even within one sequence
	idle    func()       // called when journalctl follows and nothing is left
	starts  int
	silent  int
}

// ordered merges the boots: inside a boot in order, between boots by number if
// they share the sequence, otherwise by time.
func (m *modelJournal) ordered(boot string) []modelEntry {
	queues := map[int][]modelEntry{}
	var boots []int
	for _, e := range m.entries {
		if e.removed || (boot != "" && modelBoot(e.boot) != boot) {
			continue
		}
		if !slices.Contains(boots, e.boot) {
			boots = append(boots, e.boot)
		}
		queues[e.boot] = append(queues[e.boot], e)
	}
	var out []modelEntry
	for {
		best := -1
		for _, b := range boots {
			if len(queues[b]) > 0 && (best < 0 || m.less(&queues[b][0], &queues[best][0])) {
				best = b
			}
		}
		if best < 0 {
			return out
		}
		out = append(out, queues[best][0])
		queues[best] = queues[best][1:]
	}
}

func (m *modelJournal) less(a, b *modelEntry) bool {
	if a.seqID == b.seqID && !m.byTime {
		return a.seq < b.seq
	}
	return a.at < b.at
}

// reveal logs the later entries.
func (m *modelJournal) reveal() { m.entries, m.later = append(m.entries, m.later...), nil }

var errModelDamage = errors.New("exit status 1")

// notBefore reports whether e is at or after the start that the arguments name.
func (m *modelJournal) notBefore(e *modelEntry, args []string) bool {
	for _, a := range args {
		if s, ok := strings.CutPrefix(a, "--since=@"); ok {
			n, _ := strconv.ParseInt(s, 10, 64)
			return e.at >= n*1e6
		}
		if s, ok := strings.CutPrefix(a, "--cursor="); ok {
			c, _ := parseCursor(s)
			switch {
			case m.byTime:
			case fmt.Sprintf("%032x", e.seqID) == c.seqID:
				return uint64(e.seq) >= c.seq
			case modelBoot(e.boot) == c.boot:
				return int64(e.n)+earlyBoot.Microseconds() >= c.mono
			}
			return e.at >= c.usec
		}
	}
	return true
}

// selected returns the entries that the arguments ask for.
func (m *modelJournal) selected(args []string, boot string) []modelEntry {
	list := m.ordered(boot)
	// The entry of the cursor itself, or the first one that is not before it.
	i := slices.IndexFunc(list, func(e modelEntry) bool { return slices.Contains(args, "--cursor="+e.cursor()) })
	if i < 0 {
		i = slices.IndexFunc(list, func(e modelEntry) bool { return m.notBefore(&e, args) })
	}
	if i < 0 {
		list = nil
	} else {
		list = list[i:]
	}
	if slices.Contains(args, "--lines=0") {
		list = nil
	}
	if slices.Contains(args, "--lines=1") {
		list = list[max(0, len(list)-1):]
	}
	return list
}

func (m *modelJournal) read(ctx context.Context, args []string, quiet time.Duration, handle func(map[string][]byte) error) (ending, error) {
	m.starts++
	boot := ""
	for _, a := range args {
		if b, ok := strings.CutPrefix(a, "_BOOT_ID="); ok {
			boot = b
		}
	}
	follow := slices.Contains(args, "--follow")
	list := m.selected(args, boot)
	printed := false
	show := func(list []modelEntry) (ending, error) {
		printed = printed || (len(list) > 0 && list[0].damaged == 0)
		return showEntries(list, handle)
	}
	if e, err := show(list); err != nil || !follow {
		return e, err
	}
	// New entries. Those before the start never come, if nothing was printed.
	fresh := slices.DeleteFunc(slices.Clone(m.later), func(e modelEntry) bool { return e.removed })
	m.reveal()
	if !printed {
		i := slices.IndexFunc(fresh, func(e modelEntry) bool { return m.notBefore(&e, args) })
		if i < 0 {
			i = len(fresh)
		}
		fresh = fresh[i:]
	}
	if e, err := show(fresh); err != nil {
		return e, err
	}
	if !printed && quiet > 0 {
		m.silent++
		if m.silent < 4 {
			return ending{silent: true}, errors.New("signal: killed")
		}
	}
	m.idle()
	<-ctx.Done()
	return ending{}, ctx.Err()
}

// showEntries prints entries up to a damaged one.
func showEntries(list []modelEntry, handle func(map[string][]byte) error) (ending, error) {
	for i := range list {
		e := &list[i]
		if e.damaged == 1 {
			return ending{partial: e.at, partialBoot: modelBoot(e.boot)}, errModelDamage
		}
		if e.damaged == 2 {
			return ending{}, errModelDamage
		}
		if err := handle(fields("__CURSOR", e.cursor(), "__REALTIME_TIMESTAMP", strconv.FormatInt(e.at, 10), "MESSAGE", "line "+strconv.Itoa(e.n))); err != nil {
			return ending{}, err
		}
	}
	return ending{}, nil
}

// model is one invented history.
type model struct {
	r       *rand.Rand
	all     []modelEntry
	saved   int // index of the saved position
	current int // the last boot
	journal *modelJournal
}

func newModel(seed int64) *model {
	m := &model{r: rand.New(rand.NewSource(seed))}
	r := m.r
	clock, seq, seqID := int64(t0*1e6), 0, 1
	m.current = 1 + r.Intn(3)
	for b := 1; b <= m.current; b++ {
		if b > 1 {
			// The clock jumps at a boot, often back.
			jump := (r.Int63n(40) - 25) * 1e6
			if r.Intn(4) == 0 {
				jump *= 200
			}
			clock += jump
			if jump < 0 && r.Intn(2) == 0 {
				seq, seqID = 0, seqID+1
			}
		}
		for range 3 + r.Intn(8) {
			clock += 1 + r.Int63n(3e6)
			seq++
			m.all = append(m.all, modelEntry{n: len(m.all) + 1, seq: seq, seqID: seqID, boot: b, at: clock})
		}
	}
	// Sentry stopped in the first boot, before its last entry.
	first := m.count(1)
	m.saved = r.Intn(first - 1)
	m.spoil(first)

	// Some entries of the current boot come while Sentry runs, and the last one
	// is always good: damage at the very end is found only after it.
	n := len(m.all)
	live := 1 + r.Intn(m.count(m.current))
	m.journal = &modelJournal{
		entries: slices.Clone(m.all[:n-live]), later: slices.Clone(m.all[n-live:]), byTime: r.Intn(2) == 0,
	}
	return m
}

func (m *model) count(boot int) (n int) {
	for _, e := range m.all {
		if e.boot == boot {
			n++
		}
	}
	return n
}

// spoil removes and damages entries from the saved position on.
func (m *model) spoil(first int) {
	r, n := m.r, len(m.all)
	pick := func() int { return m.saved + r.Intn(n-1-m.saved) }
	switch r.Intn(5) {
	case 0: // nothing is wrong
	case 1:
		i := pick()
		for k := i; k <= min(i+r.Intn(3), n-2); k++ {
			m.all[k].removed = true
		}
	case 2:
		if i := pick(); i > m.saved {
			m.all[i].damaged = 1 + r.Intn(2)
		}
	case 3: // N1: a power loss damaged the last entry of the older boot
		if m.current > 1 {
			m.all[first-1].damaged = 1 + r.Intn(2)
		}
	case 4:
		if i := pick(); i > m.saved {
			m.all[i].damaged = 1 + r.Intn(2)
		}
		if i := pick(); m.all[i].damaged == 0 {
			m.all[i].removed = true
		}
	}
}

// run starts Sentry several times; all but the last stop at a random record.
func (m *model) run(t *testing.T) (got map[int]int, gaps []Gap) {
	t.Helper()
	p := &Positions{}
	p.Set(journaldSource, m.all[m.saved].cursor())
	got = map[int]int{}
	now := time.UnixMicro(m.all[len(m.all)-1].at + 5e6)
	const runs = 3
	for i := range runs {
		ctx, cancel := context.WithCancel(context.Background())
		stopAt := m.r.Intn(6)
		n := 0
		s := &sink{onRecord: func(context.Context, Record) error {
			if i < runs-1 && n == stopAt {
				cancel()
				return ctx.Err()
			}
			n++
			return nil
		}}
		m.journal.idle, m.journal.silent = cancel, 0
		j := &Journald{Positions: p, Log: slog.New(slog.DiscardHandler), read: m.journal.read}
		j.boot = func() string { return modelBoot(m.current) }
		j.now = func() time.Time { return now }
		j.sleep = func(ctx context.Context, _ time.Duration) error {
			// Meanwhile the host goes on logging.
			if m.journal.starts > 8 {
				m.journal.reveal()
			}
			if m.journal.starts > 500 {
				t.Error("starts journalctl for ever")
				cancel()
			}
			return ctx.Err()
		}
		_ = j.Run(ctx, s)
		cancel()
		for _, r := range s.records {
			n, _ := strconv.Atoi(strings.TrimPrefix(r.Text, "line "))
			got[n]++
		}
		gaps = append(gaps, s.gaps...)
	}
	return got, gaps
}

// covered reports whether a gap explains that e is missing.
func (m *model) covered(e *modelEntry, gaps []Gap) bool {
	return slices.ContainsFunc(gaps, func(g Gap) bool {
		if g.From.IsZero() && g.To.IsZero() { // explains no good entry of the current boot
			return e.boot != m.current || e.removed || e.damaged > 0
		}
		return (g.From.IsZero() || g.From.UnixMicro() <= e.at) && (g.To.IsZero() || g.To.UnixMicro() >= e.at)
	})
}

// sumGaps returns how many entries the gaps count.
func sumGaps(gaps []Gap) (counted uint64, bad []string) {
	for _, g := range gaps {
		counted += g.Lost
		if !g.From.IsZero() && !g.To.IsZero() && g.From.After(g.To) {
			bad = append(bad, "a gap ends before it starts")
		}
	}
	return counted, bad
}

// problem says what is wrong if entry i came n times, apart from a loss.
func (m *model) problem(i, n int) string {
	e := &m.all[i]
	switch {
	case i <= m.saved && n > 0:
		return fmt.Sprintf("%d was read before", e.n)
	case n > 1:
		return fmt.Sprintf("%d came %d times", e.n, n)
	case n == 1 && (e.removed || e.damaged > 0):
		return fmt.Sprintf("%d came, but is not there", e.n)
	}
	return ""
}

// check returns what is wrong.
func (m *model) check(got map[int]int, gaps []Gap) []string {
	missing := false
	counted, bad := sumGaps(gaps)
	var uncovered uint64
	for i := range m.all {
		e := &m.all[i]
		missing = missing || (i > m.saved && got[e.n] == 0)
		if p := m.problem(i, got[e.n]); p != "" {
			bad = append(bad, p)
		}
		if i > m.saved && got[e.n] == 0 && !m.covered(e, gaps) && !m.unseen(i, got) {
			uncovered++
		}
	}
	// At the change of boots the time of a gap is that of its neighbors, but the
	// number tells.
	if uncovered > counted {
		bad = append(bad, fmt.Sprintf("%d entries lost without a gap", uncovered-counted))
	}
	// The numbers within one sequence grow with the order of journalctl. Where
	// the journal is ordered by time instead, a stop in between can look like a
	// loss.
	// If the saved entry is gone, the numbers cannot always tell either.
	if !missing && !m.all[m.saved].removed && len(gaps) > 0 && !m.journal.byTime {
		bad = append(bad, "a gap, but nothing is missing")
	}
	return bad
}

// unseen reports whether the loss of entry i cannot be recognized (architecture
// §9): only the numbers of the entries around it could show it, and journald
// counted anew on one side. It can be a boot in the middle with an earlier
// clock, which journalctl does not print, or entries that are not readable.
// Good entries of the first and the current boot are never an exception.
func (m *model) unseen(i int, got map[int]int) bool {
	e := &m.all[i]
	if !e.removed && e.damaged == 0 && (e.boot == 1 || e.boot == m.current) {
		return false
	}
	if (e.removed || e.damaged > 0) && m.twoCounters() {
		return true // the saved position has the number of one counter only
	}
	known := func(list []modelEntry) bool {
		return slices.ContainsFunc(list, func(o modelEntry) bool {
			return (got[o.n] > 0 || o.n == m.all[m.saved].n) && (o.seqID == e.seqID || o.boot == e.boot)
		})
	}
	return !known(m.all[m.saved:i]) || !known(m.all[i+1:])
}

// twoCounters reports whether a boot in the middle has a counter of its own, so
// that Sentry can be stopped while it reads entries of two counters mixed.
func (m *model) twoCounters() bool {
	return slices.ContainsFunc(m.all, func(e modelEntry) bool {
		return e.boot > 1 && e.boot < m.current && e.seqID != m.all[0].seqID
	})
}

// TestJournaldModel runs Sentry on invented journals with random boots, clocks,
// removed and damaged entries and stops. Nothing may come twice, nothing may be
// lost without a gap, and no gap may come if nothing is missing.
func TestJournaldModel(t *testing.T) {
	seeds := modelSeeds
	if v := os.Getenv(modelSeedsEnv); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("%s=%q is not a number of seeds", modelSeedsEnv, v)
		}
		seeds = n
	}
	failed := 0
	for seed := range seeds {
		m := newModel(int64(seed))
		got, gaps := m.run(t)
		if bad := m.check(got, gaps); len(bad) > 0 || t.Failed() && failed == 0 {
			t.Errorf("seed %d: %v\n%s", seed, bad, m.describe(got, gaps))
			failed++
			if failed == 5 {
				t.FailNow()
			}
		}
	}
	t.Logf("%d seeds", seeds)
}

func (m *model) describe(got map[int]int, gaps []Gap) string {
	var b strings.Builder
	sec := func(t time.Time) string {
		if t.IsZero() {
			return "?"
		}
		return fmt.Sprintf("%.1f", float64(t.UnixMicro()-t0*1e6)/1e6)
	}
	for i, e := range m.all {
		note := ""
		if i == m.saved {
			note += " saved"
		}
		if e.removed {
			note += " removed"
		}
		if e.damaged > 0 {
			note += " damaged"
		}
		fmt.Fprintf(&b, "  %d boot %d s%d i%d at %s got %d%s\n", e.n, e.boot, e.seqID, e.seq, sec(time.UnixMicro(e.at)), got[e.n], note)
	}
	for _, g := range gaps {
		fmt.Fprintf(&b, "  gap %s to %s, %d lost: %s\n", sec(g.From), sec(g.To), g.Lost, g.Reason)
	}
	fmt.Fprintf(&b, "  by time %v, %d starts", m.journal.byTime, m.journal.starts)
	return b.String()
}

// runModelOnce starts Sentry once, at entry saved, and reads all there is.
func runModelOnce(t *testing.T, saved int, all []modelEntry) (lines []string, gaps []Gap) {
	t.Helper()
	m := &model{r: rand.New(rand.NewSource(1)), all: all, saved: saved, current: all[len(all)-1].boot, journal: &modelJournal{entries: all}}
	got, gaps := m.run(t)
	for _, e := range all {
		if got[e.n] > 0 {
			lines = append(lines, strconv.Itoa(e.n))
		}
	}
	if bad := m.check(got, gaps); len(bad) > 0 {
		t.Errorf("%v\n%s", bad, m.describe(got, gaps))
	}
	return lines, gaps
}

// Damage of the current boot, which the older boot meets first because of the
// clock, is reported once, when the current boot is read.
func TestDamageOfCurrentBootIsMetOnce(t *testing.T) {
	sec := func(n int64) int64 { return (t0 + n) * 1e6 }
	lines, gaps := runModelOnce(t, 0, []modelEntry{
		{n: 1, seq: 1, seqID: 1, boot: 1, at: sec(10)},
		{n: 2, seq: 2, seqID: 1, boot: 1, at: sec(20)},
		{n: 3, seq: 1, seqID: 2, boot: 2, at: sec(8)},
		{n: 4, seq: 2, seqID: 2, boot: 2, at: sec(15), damaged: 1},
		{n: 5, seq: 3, seqID: 2, boot: 2, at: sec(21)},
	})
	if !slices.Equal(lines, []string{"2", "3", "5"}) {
		t.Errorf("got %v", lines)
	}
	if len(gaps) != 2 || gaps[0].From.Unix() != t0+8 || gaps[1].Lost != 1 { // the time, and the number
		t.Errorf("gaps %+v", gaps)
	}
}

// The newest entry by time is a damaged one of an older boot. It must not hide
// that journalctl works.
func TestDamagedNewestEntryOfOlderBoot(t *testing.T) {
	sec := func(n int64) int64 { return (t0 + n) * 1e6 }
	for _, saved := range []int{0, 2} {
		lines, _ := runModelOnce(t, saved, []modelEntry{
			{n: 1, seq: 1, seqID: 1, boot: 1, at: sec(1200)},
			{n: 2, seq: 2, seqID: 1, boot: 1, at: sec(1210), damaged: 2},
			{n: 3, seq: 1, seqID: 2, boot: 2, at: sec(8)},
			{n: 4, seq: 2, seqID: 2, boot: 2, at: sec(9), damaged: 1},
			{n: 5, seq: 3, seqID: 2, boot: 2, at: sec(12)},
		})
		if !slices.Contains(lines, "5") {
			t.Errorf("from %d: got %v", saved, lines)
		}
	}
}

// An older boot with damage everywhere is left after a limited number of tries.
func TestMuchDamageInOlderBoot(t *testing.T) {
	var all []modelEntry
	for n := 1; n <= 80; n++ {
		e := modelEntry{n: n, seq: n, seqID: 1, boot: 1, at: (t0 + 2*int64(n)) * 1e6, damaged: (n + 1) % 2}
		if n > 75 {
			e.boot, e.damaged = 2, 0
		}
		all = append(all, e)
	}
	lines, gaps := runModelOnce(t, 0, all)
	if !slices.Contains(lines, "76") || slices.Contains(lines, "73") {
		t.Errorf("got %v", lines)
	}
	if len(gaps) == 0 {
		t.Error("no gap")
	}
}
