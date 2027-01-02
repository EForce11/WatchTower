package source

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The model plays containers of conmon that write lines of several pieces on
// both streams, and streams of journald, with gaps, restarts and evictions.
// A client chooses the text at which a later piece begins, and so its priority.
//
// A record that is certain must be the beginning of a line. The rule does not
// promise that in two cases, which the model counts apart:
//
//   - Both streams of a container had a cut line open at the same time.
//   - A cut line began while a priority was still pending, so its own was not
//     noted: that of an earlier line whose last piece claimed another one. An
//     entry of the other stream that ends that priority then leaves the rest
//     of this line certain.
//   - The state began inside a line of stderr (a start, a gap, an eviction),
//     a line of stdout was seen, and the rest claims a priority that is known.
//     The same for a line of stdout is never certain.
//   - A piece of the line came more than 10 s after its first one.
type modelLine struct {
	pieces, next int
	started      int64 // time of the first piece, in µs
	both         bool  // a line of the other stream was open at the same time
	slow         bool
	unnoted      bool // it began while a priority was pending
	forgot       bool // the state lost something since the first piece
}

// advance returns the line after one more of its pieces, nil after the last.
func (l *modelLine) advance() *modelLine {
	l.next++
	if l.next == l.pieces {
		return nil
	}
	return l
}

type modelCount struct {
	entries, certain, uncertain int
	beginnings, sureBeginnings  int
	// Certain although not a beginning, in the cases that are left out.
	both, unnoted, forgot, slow int
	whole, firsts, later        int // without cut lines: entries, uncertain first ones, uncertain later ones
}

// stamp sets the time of an entry.
func stamp(at int64, f map[string][]byte) map[string][]byte {
	f["__REALTIME_TIMESTAMP"] = fmt.Appendf(nil, "%d", at)
	return f
}

const second = int64(1_000_000)

// tick returns how long it takes until the next entry: mostly a moment, and
// now and then a long quiet.
func tick(rng *rand.Rand, quiet int) int64 {
	if rng.IntN(quiet) == 0 {
		return rng.Int64N(30 * second)
	}
	return rng.Int64N(2_000)
}

const containers = 3

type modelRun struct {
	t     *testing.T
	seed  uint64
	rng   *rand.Rand
	p     pieces
	now   int64
	lines [containers][2]*modelLine
	last  map[string][]byte // the entry of the position
	trace []string
	count *modelCount
}

// disturb loses entries, or restarts.
func (m *modelRun) disturb(chance int) {
	switch m.rng.IntN(chance * 4) {
	case 0: // entries are lost, and the gap is reported
		for range m.rng.IntN(5) {
			c, s := m.rng.IntN(containers), m.rng.IntN(2)
			if l := m.lines[c][s]; l != nil {
				m.lines[c][s] = l.advance()
			}
		}
		m.p.forget()
		m.forget()
		m.trace = append(m.trace, "gap")
	case 1: // a restart: the entry of the position is read again
		m.p = pieces{limit: m.p.limit}
		if m.last != nil {
			m.p.observe(m.last)
		}
		m.forget()
		m.trace = append(m.trace, "restart")
	}
}

// forget notes that the state lost what it knew of the open lines.
func (m *modelRun) forget() {
	for c := range m.lines {
		for _, l := range m.lines[c] {
			if l != nil && l.next > 0 {
				l.forgot = true
			}
		}
	}
}

// evicted notes the open lines of containers that are not remembered anymore.
func (m *modelRun) evicted() {
	for c := range m.lines {
		if m.p.containers.byKey["0/"+strconv.Itoa(c)] != nil {
			continue
		}
		for _, l := range m.lines[c] {
			if l != nil && l.next > 0 {
				l.forgot = true
			}
		}
	}
}

// emit writes the next piece of a line and judges what is said about it.
func (m *modelRun) emit(long int) {
	c, s := m.rng.IntN(containers), m.rng.IntN(2)
	if m.lines[c][s] == nil {
		n := 1
		if m.rng.IntN(3) == 0 {
			n = 1 + m.rng.IntN(long)
		}
		m.lines[c][s] = &modelLine{pieces: n}
	}
	l := m.lines[c][s]
	if o := m.lines[c][1-s]; o != nil && o.next > 0 && l.pieces > 1 {
		l.both, o.both = true, true
	}
	// A line begins with text of the server: the priority of its stream.
	priority := []string{"6", "3"}[s]
	if l.next == 0 {
		l.started = m.now
		state := m.p.containers.byKey["0/"+strconv.Itoa(c)]
		l.unnoted = state != nil && state.Value.(*keyed[containerState]).state.pending != 0
	} else {
		l.slow = l.slow || m.now-l.started > settle
		if m.rng.IntN(2) == 0 {
			priority = strconv.Itoa(m.rng.IntN(8))
		}
	}
	partial := l.next < l.pieces-1
	f := stamp(m.now, conmon(strconv.Itoa(c), priority, partial))
	m.evicted()
	drop, _, uncertain := m.p.see(f)
	m.trace = append(m.trace, fmt.Sprintf("%d.%03ds c%d stream%d piece %d/%d prio %s uncertain=%v",
		m.now/second, m.now%second/1000, c, s, l.next+1, l.pieces, priority, uncertain))
	if drop {
		m.t.Fatalf("seed %d: an entry of conmon was dropped", m.seed)
	}
	m.judge(l, s, uncertain)
	m.last = f
	m.lines[c][s] = l.advance()
}

// judge counts what was said about a piece of a line of stream s, and fails if
// a later one is certain outside the cases that are left out.
func (m *modelRun) judge(l *modelLine, s int, uncertain bool) {
	m.count.entries++
	if l.next == 0 {
		m.count.beginnings++
		if !uncertain {
			m.count.sureBeginnings++
		}
	}
	if !uncertain {
		m.count.certain++
		switch {
		case l.next == 0:
		case l.both:
			m.count.both++
		case l.unnoted:
			m.count.unnoted++
		case l.forgot && s == 1:
			m.count.forgot++
		case l.slow:
			m.count.slow++
		default:
			m.t.Fatalf("seed %d: a later piece is certain:\n%s", m.seed, strings.Join(m.trace[max(0, len(m.trace)-60):], "\n"))
		}
	} else {
		m.count.uncertain++
	}
}

// recovers: after whatever was, 10 s of quiet make a container certain again at
// its second line.
func (m *modelRun) recovers() {
	m.now += 11 * second
	for c := range containers {
		id := strconv.Itoa(c)
		m.p.see(stamp(m.now, conmon(id, "6", false)))
		if _, _, uncertain := m.p.see(stamp(m.now+1, conmon(id, "6", false))); uncertain {
			m.t.Fatalf("seed %d: not certain after a quiet:\n%s", m.seed, strings.Join(m.trace[max(0, len(m.trace)-60):], "\n"))
		}
	}
}

func playPieces(t *testing.T, seed uint64, count *modelCount) {
	m := &modelRun{t: t, seed: seed, rng: rand.New(rand.NewPCG(seed, seed)), now: t0 * second, count: count}
	if m.rng.IntN(3) == 0 {
		m.p.limit = 1 + m.rng.IntN(2) // fewer than there are, so that some are evicted
	}
	long := 1 + m.rng.IntN(200)
	chance := 2 + m.rng.IntN(50) // of a gap or a restart
	quiet := 5 + m.rng.IntN(500)
	for range 400 {
		m.disturb(chance)
		m.now += tick(m.rng, quiet)
		m.emit(long)
	}
	m.recovers()
}

// After a line whose later pieces claim what a client likes, the next line of
// its priority makes a container certain again, without a wait.
func playHostile(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed+2))
	var p pieces
	now := t0 * second
	see := func(priority string, partial bool) bool {
		now++
		_, _, uncertain := p.see(stamp(now, conmon("a", priority, partial)))
		return uncertain
	}
	see("6", false)
	for i := range 2 + rng.IntN(20) {
		priority := "6"
		if i > 0 {
			priority = strconv.Itoa(rng.IntN(8))
		}
		see(priority, true)
	}
	see(strconv.Itoa(rng.IntN(8)), false)
	see("6", false)
	if see("6", false) {
		t.Fatalf("seed %d: not certain after the next line", seed)
	}
}

// Without pieces and gaps, only the first entry of each priority is uncertain,
// and entries before a container wrote to stdout or 10 s passed.
func playWhole(t *testing.T, seed uint64, count *modelCount) {
	rng := rand.New(rand.NewPCG(seed, ^seed))
	var p pieces
	now := t0 * second
	seen := map[string]bool{}
	since := map[string]int64{}
	for range 400 {
		now += tick(rng, 20)
		var f map[string][]byte
		var key, container string
		switch id := strconv.Itoa(rng.IntN(3)); rng.IntN(3) {
		case 0:
			priority := strconv.Itoa(rng.IntN(8))
			f, key, container = conmon(id, priority, false), "c"+id+priority, "c"+id
		case 1:
			priority := strconv.Itoa(rng.IntN(8))
			f, key, container = rootless(id, priority, false), "r"+id+priority, "r"+id
		default:
			f, key = stream(id, ""), "s"+id
		}
		if since[container] == 0 {
			since[container] = now
		}
		want := !seen[key]
		if container != "" {
			want = want || !seen[container+"6"] && now-since[container] < settle
		}
		drop, cut, uncertain := p.see(stamp(now, f))
		if drop || cut || uncertain != want {
			t.Fatalf("seed %d: %s: drop %v, cut %v, uncertain %v, want %v", seed, key, drop, cut, uncertain, want)
		}
		count.whole++
		switch {
		case uncertain && seen[key]:
			count.later++ // before a line of stdout and within 10 s
		case uncertain:
			count.firsts++
		}
		seen[key] = true
	}
}

// A stream of journald has one writer after another, never two at once: a
// certain record of it is always the beginning of a line.
//
//nolint:gocyclo // one run of the model
func playStreams(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed+1))
	var lines [3]*modelLine
	var p pieces
	if rng.IntN(3) == 0 {
		p.limit = 1 + rng.IntN(2)
	}
	var last map[string][]byte
	for range 400 {
		switch rng.IntN(40) {
		case 0:
			for i := range lines {
				if lines[i] != nil && rng.IntN(2) == 0 {
					lines[i] = lines[i].advance()
				}
			}
			p.forget()
		case 1:
			p = pieces{limit: p.limit}
			if last != nil {
				p.observe(last)
			}
		}
		i := rng.IntN(len(lines))
		if lines[i] == nil {
			lines[i] = &modelLine{pieces: 1}
			if rng.IntN(3) == 0 {
				lines[i].pieces = 1 + rng.IntN(200)
			}
		}
		l := lines[i]
		lineBreak := ""
		if l.next < l.pieces-1 {
			lineBreak = []string{"line-max", "nul"}[rng.IntN(2)]
		}
		f := stream(strconv.Itoa(i), lineBreak)
		drop, _, uncertain := p.see(f)
		if drop || !uncertain && l.next > 0 {
			t.Fatalf("seed %d: drop %v, piece %d certain", seed, drop, l.next+1)
		}
		last = f
		lines[i] = l.advance()
	}
}

func TestPiecesModel(t *testing.T) {
	seeds := 300
	if s := os.Getenv("WT_MODEL_SEEDS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		seeds = n
	}
	var count modelCount
	for seed := range uint64(seeds) { //nolint:gosec // not negative
		playPieces(t, seed, &count)
		playHostile(t, seed)
		playWhole(t, seed, &count)
		playStreams(t, seed)
	}
	t.Logf("%d seeds. conmon with cut lines: %d entries, %d certain, %d uncertain. "+
		"Certain although not a beginning: %d with cut lines on both streams open, "+
		"%d of a line that began while another priority was pending, "+
		"%d of a line of stderr inside which the state began, %d of a line slower than 10 s, 0 else. "+
		"Of %d beginnings of lines %d were certain. "+
		"Without cut lines: %d entries; uncertain: %d first ones, %d later ones.",
		seeds, count.entries, count.certain, count.uncertain, count.both, count.unnoted, count.forgot, count.slow,
		count.beginnings, count.sureBeginnings, count.whole, count.firsts, count.later)
}
