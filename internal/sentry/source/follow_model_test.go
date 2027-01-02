package source

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestFileModel follows a log through random writes, late writes, rotations,
// restarts and a folder that moves away and back. No line may be passed on
// twice, and none may be missing without a gap. WT_TAIL_SEEDS runs more of
// them.
//
// The names of the rotated files are numbers, dates or numbers that grow, and
// there can be old files in the folder at the start, whose lines were written
// before. In some runs the reader is not waited for after each step.
//
// What the model does not do, because Sentry documents that it does not see
// it: it writes late lines only to the newest rotated file, as the writer that
// has not opened the new one yet does, never to one that was rotated before
// the first start, not with numbers that grow (the writers that give them,
// such as log4j2, close the file themselves, and late lines would mislead
// what the times say about the direction), and only while that file is not
// compressed (a compressed one is gone). With a short keep time the old file
// is given up on purpose, so that there are no late lines at all. Truncation
// is not part of it.
func TestFileModel(t *testing.T) {
	seeds, _ := strconv.Atoi(os.Getenv("WT_TAIL_SEEDS"))
	first, _ := strconv.Atoi(os.Getenv("WT_TAIL_FIRST"))
	if seeds == 0 {
		seeds = 12
	}
	for seed := first; seed < first+seeds; seed++ {
		t.Run(strconv.Itoa(seed), func(t *testing.T) {
			t.Parallel()
			newTailModel(t, uint64(seed)).run(60)
		})
	}
}

const (
	keepPlain = iota // rotated files are not compressed
	keepDelayed
	keepCompressed // at once
)

type tailModel struct {
	t    *testing.T
	rng  *rand.Rand
	dir  string
	path string
	f    *File
	s    *sink
	stop func() // nil: Sentry is stopped

	naming    int
	compress  int
	shortKeep bool
	eager     bool // wait for the reader only now and then

	before map[string]bool // lines that were there before the start

	rotations int
	atStart   int             // rotations before the first start
	clock     time.Time       // the time of change of the next write
	written   []string        // all lines
	pending   map[string]bool // missing and no gap yet
	accounted map[string]bool // missing, and a gap said so
	gaps      int
	trace     []string
}

func newTailModel(t *testing.T, seed uint64) *tailModel {
	rng := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // a test
	dir := filepath.Join(t.TempDir(), "logs")
	must(t, os.Mkdir(dir, 0o700))
	m := &tailModel{
		t: t, rng: rng, dir: dir, path: filepath.Join(dir, "access.log"), s: &sink{},
		naming: rng.IntN(3), compress: rng.IntN(3), shortKeep: rng.IntN(4) == 0, eager: rng.IntN(3) == 0,
		before: map[string]bool{},
		clock:  time.Now().Add(-time.Hour), pending: map[string]bool{}, accounted: map[string]bool{},
	}
	must(t, os.WriteFile(m.path, nil, 0o600))
	m.tick(m.path)
	m.oldFiles()
	m.atStart = m.rotations
	m.f = testFile(t, m.path)
	m.f.interval, m.f.linger, m.f.quiet = time.Millisecond, time.Millisecond, time.Nanosecond
	if m.shortKeep {
		m.f.keep = 5 * time.Millisecond
	}
	m.start()
	started(t, m.f)
	return m
}

func (m *tailModel) note(format string, args ...any) {
	m.trace = append(m.trace, fmt.Sprintf(format, args...))
}

func (m *tailModel) start() { m.stop = followFile(m.t, m.f, m.s) }

// append adds lines to the file at path and gives it the time of the model.
func (m *tailModel) append(path string, n int) {
	var b strings.Builder
	for range n {
		line := "l" + strconv.Itoa(len(m.written))
		m.written = append(m.written, line)
		b.WriteString(line + "\n")
	}
	m.note("write %s: %d lines up to l%d", filepath.Base(path), n, len(m.written)-1)
	write(m.t, path, b.String())
	m.tick(path)
}

const (
	namesNumbered = iota // the newest is 1
	namesDated
	namesAscending // the newest has the highest number
)

// oldFiles fills the folder with what was rotated before the first start.
func (m *tailModel) oldFiles() {
	n := m.rng.IntN(4)
	if m.naming == namesAscending {
		n += 3 // fewer do not show after a restart that the numbers grow
	}
	for range n {
		line := "before" + strconv.Itoa(len(m.before))
		m.before[line] = true
		write(m.t, m.path, line+"\n")
		m.tick(m.path)
		m.rotate()
	}
	if m.rng.IntN(2) == 0 {
		m.before["before"] = true
		write(m.t, m.path, "before\n")
		m.tick(m.path)
	}
}

func (m *tailModel) tick(path string) {
	m.clock = m.clock.Add(time.Second)
	must(m.t, os.Chtimes(path, m.clock, m.clock))
}

// name is that of the rotated file with this age, 1 the newest, or of the
// rotation with this number if the names have dates or grow.
func (m *tailModel) name(n int) string {
	if m.naming == namesDated {
		return m.path + "-" + time.Date(2027, 1, n, 0, 0, 0, 0, time.UTC).Format("20060102")
	}
	return m.path + "." + strconv.Itoa(n)
}

// newest is the newest rotated file if it is not compressed, or "".
func (m *tailModel) newest() string {
	if m.rotations == m.atStart || m.compress == keepCompressed || m.naming == namesAscending {
		return ""
	}
	name := m.name(1)
	if m.naming != namesNumbered {
		name = m.name(m.rotations)
	}
	return name
}

// rotate does what logrotate does with create.
func (m *tailModel) rotate() {
	t := m.t
	m.rotations++
	if m.naming == namesNumbered {
		for n := m.rotations - 1; n >= 1; n-- {
			for _, end := range []string{"", ".gz"} {
				if _, err := os.Lstat(m.name(n) + end); err == nil {
					must(t, os.Rename(m.name(n)+end, m.name(n+1)+end))
				}
			}
		}
	}
	to, before := m.name(1), m.name(2)
	if m.naming != namesNumbered {
		to, before = m.name(m.rotations), m.name(m.rotations-1)
	}
	must(t, os.Rename(m.path, to), os.WriteFile(m.path, nil, 0o600))
	m.tick(m.path)
	m.note("rotate to %s", filepath.Base(to))
	switch m.compress {
	case keepCompressed:
		gzipped(t, to)
	case keepDelayed:
		if _, err := os.Lstat(before); err == nil {
			gzipped(t, before)
		}
	}
}

// settle waits until Sentry has nothing more to do.
func (m *tailModel) settle() {
	if m.stop == nil {
		return
	}
	state := func() string {
		return fmt.Sprint(len(texts(m.s)), len(m.s.allGaps()), m.f.Positions.Get(m.path), m.f.Positions.Get(m.path+oldSuffix))
	}
	for last, same := "", 0; same < 3; {
		looked(m.t, m.f, 3)
		if now := state(); now != last {
			last, same = now, 0
		} else {
			same++
		}
	}
	m.check()
}

// check compares what arrived with what was written.
func (m *tailModel) check() {
	seen := map[string]bool{}
	for _, text := range texts(m.s) {
		if seen[text] {
			m.fail("%s was passed on twice", text)
		}
		// Old files are only read again if the position is lost, with a gap.
		if m.before[text] && len(m.s.allGaps()) == 0 {
			m.fail("%s was written before the start", text)
		}
		seen[text] = true
	}
	for _, line := range m.written {
		switch {
		case seen[line]:
			delete(m.pending, line)
		case !m.accounted[line]:
			m.pending[line] = true
		}
	}
	// A gap accounts for what is missing when it comes.
	if gaps := len(m.s.allGaps()); gaps > m.gaps {
		m.gaps = gaps
		for line := range m.pending {
			m.accounted[line] = true
		}
		clear(m.pending)
	}
}

func (m *tailModel) fail(format string, args ...any) {
	m.t.Helper()
	gaps := make([]string, 0, len(m.s.allGaps()))
	for _, g := range m.s.allGaps() {
		gaps = append(gaps, g.Reason)
	}
	m.t.Fatalf(format+"\nnaming %d, compress %d, short keep %v, eager %v\n%s\ngot %q\ngaps %q",
		append(args, m.naming, m.compress, m.shortKeep, m.eager, strings.Join(m.trace, "\n"), texts(m.s), gaps)...)
}

func (m *tailModel) step() {
	switch k := m.rng.IntN(100); {
	case k < 30:
		m.append(m.path, 1+m.rng.IntN(3))
	case k < 45:
		// A short file is not taken for a copy; a long one must not either.
		m.append(m.path, 20+m.rng.IntN(20))
	case k < 55:
		if name := m.newest(); name != "" && !m.shortKeep {
			m.append(name, 1+m.rng.IntN(2))
		}
	case k < 70:
		m.rotate()
	case k < 78:
		m.rotate()
		if m.rng.IntN(3) > 0 {
			m.append(m.path, 1+m.rng.IntN(3))
		}
		m.rotate()
	case k < 90:
		if m.stop != nil {
			m.note("stop")
			m.stop()
			m.stop = nil
		} else {
			m.note("start")
			m.start()
		}
	default:
		m.note("the folder moves away")
		must(m.t, os.Rename(m.dir, m.dir+".away"))
		if m.stop != nil {
			looked(m.t, m.f, 3)
			if m.shortKeep {
				time.Sleep(2 * m.f.keep)
				looked(m.t, m.f, 3)
			}
		}
		// Something else, such as the machine it is mounted from, may go on
		// with the log meanwhile.
		if m.rng.IntN(3) == 0 {
			path := m.path
			m.path = filepath.Join(m.dir+".away", filepath.Base(path))
			m.append(m.path, 1+m.rng.IntN(3))
			m.rotate()
			m.path = path
		}
		must(m.t, os.Rename(m.dir+".away", m.dir))
		m.note("and comes back")
	}
}

func (m *tailModel) run(steps int) {
	for range steps {
		m.step()
		if !m.eager || m.rng.IntN(8) == 0 {
			m.settle()
		}
	}
	m.settle()
	if m.stop == nil {
		m.start()
		m.settle()
	}
	// So that what waits for the new file is done.
	m.append(m.path, 1)
	m.settle()
	if len(m.pending) > 0 {
		lines := make([]string, 0, len(m.pending))
		for line := range m.pending {
			lines = append(lines, line)
		}
		slices.Sort(lines)
		m.fail("missing without a gap: %v", lines)
	}
}
