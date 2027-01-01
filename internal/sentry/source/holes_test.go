package source

import (
	"context"
	"strings"
	"testing"
	"time"
)

func numbered(seqs ...int) []cursor {
	out := make([]cursor, 0, len(seqs))
	for _, n := range seqs {
		c, _ := parseCursor(fakeCursor(n))
		out = append(out, c)
	}
	return out
}

func TestHoles(t *testing.T) {
	now := time.Unix(t0, 0)
	for _, tc := range []struct {
		name string
		seqs []int
		lost uint64
	}{
		{"none", []int{1, 2, 3}, 0},
		{"one", []int{1, 5, 6}, 3},
		{"two", []int{1, 3, 4, 7}, 3},
		{"late", []int{1, 3, 2, 4}, 0},
		{"late at both ends and inside", []int{1, 10, 2, 9, 5, 11}, 5},
		{"all late, backwards", []int{1, 6, 5, 4, 3, 2, 7}, 0},
		{"twice", []int{1, 2, 2, 1, 3}, 0},
	} {
		h := holes{}
		for _, c := range numbered(tc.seqs...) {
			h.add(c, now)
		}
		if g, ok := h.due(now.Add(settleTime-1), false); ok {
			t.Errorf("%s: reported before the time to settle: %+v", tc.name, g)
		}
		g, ok := h.due(now.Add(settleTime), false)
		if g.Lost != tc.lost || ok != (tc.lost > 0) {
			t.Errorf("%s: got %+v, want %d", tc.name, g, tc.lost)
		}
	}
}

func TestHolesCounter(t *testing.T) {
	now := time.Unix(t0, 0)
	c := numbered(1, 2, 9, 9, 20)
	c[2].seqID = "user"                  // another file, same boot: counts
	c[3].boot = strings.Repeat("3", 32)  // same file, next boot: counts
	c[3].seq = 12                        // 10 and 11 are missing
	c[4].seqID, c[4].boot = "other", "4" // neither: says nothing
	h := holes{}
	for _, c := range c {
		h.add(c, now)
	}
	if g, _ := h.due(now, true); g.Lost != 6+2 {
		t.Errorf("got %+v", g)
	}
	// Seen on a real host: journald started at 1, and went on after the highest
	// number in the file of a user when it opened that.
	c = numbered(3696, 3697, 211963, 211964, 211966)
	c[2].seqID = "user"
	h = holes{}
	before := numbered(212567)[0] // of the same user, in the boot before
	before.seqID, before.boot = "user", strings.Repeat("1", 32)
	h.add(before, now)
	for _, c := range c {
		h.add(c, now)
	}
	if g, _ := h.due(now, true); g.Lost != 1 || strings.Contains(g.Reason, "may be missing") {
		t.Errorf("the counter jumped: %+v", g)
	}
	// journald counts anew in the same boot.
	h = holes{}
	h.add(numbered(1_000_000)[0], now)
	for n := range maxLow {
		h.add(numbered(n + 1)[0], now)
	}
	h.add(numbered(maxLow + 3)[0], now)
	if g, _ := h.due(now, true); g.Lost != 2 {
		t.Errorf("after a new start: %+v", g)
	}
}

func TestHolesJumpLaterInBoot(t *testing.T) {
	now := time.Unix(t0, 0)
	c := numbered(3696, 3697, 211963)
	c[2].seqID = "var"
	// Thousands of entries of another file are gone.
	for i := range c {
		c[i].mono = earlyBoot.Microseconds()
	}
	h := holes{}
	h.add(c[1], now)
	h.add(c[2], now)
	if g, ok := h.due(now, true); !ok || g.Lost != 0 || !strings.Contains(g.Reason, "may be missing") || g.From.IsZero() || g.To.IsZero() {
		t.Errorf("jump later in a boot: %+v, %v", g, ok)
	}
	h = holes{}
	h.add(c[2], now)
	h.add(c[1], now) // lower numbers
	if g, ok := h.due(now, true); !ok || !g.From.IsZero() {
		t.Errorf("jump to lower numbers: %+v, %v", g, ok)
	}
}

func TestHolesAreMergedPerMinute(t *testing.T) {
	now := time.Unix(t0, 0)
	h := holes{}
	var gaps []Gap
	// A file that Sentry may not read: every second number is missing.
	for n := range 600 {
		h.add(numbered(2*n + 1)[0], now)
		if g, ok := h.due(now, false); ok {
			gaps = append(gaps, g)
		}
		now = now.Add(time.Second)
	}
	if g, ok := h.due(now, true); ok {
		gaps = append(gaps, g)
	}
	var sum uint64
	for i, g := range gaps {
		sum += g.Lost
		if i > 0 && !strings.Contains(g.Reason, "may not read") {
			t.Errorf("gap %d has the reason %q", i, g.Reason)
		}
		if !g.From.Before(g.To) || (i > 0 && g.From.Before(gaps[i-1].To)) {
			t.Errorf("gap %d: from %s to %s", i, g.From, g.To)
		}
	}
	if len(gaps) < 10 || len(gaps) > 12 || sum != 599 {
		t.Errorf("%d gaps with %d entries, want about 11 with 599", len(gaps), sum)
	}
}

func TestHolesAreLimited(t *testing.T) {
	now := time.Unix(t0, 0)
	h := holes{}
	for n := range 5 * maxHoles {
		h.add(numbered(2 * n)[0], now)
	}
	if len(h.open) > maxHoles {
		t.Errorf("%d holes kept", len(h.open))
	}
	if g, _ := h.due(now, true); g.Lost != 5*maxHoles-1 {
		t.Errorf("got %+v", g)
	}
}

func TestRemovedEntryGivesGap(t *testing.T) {
	s := &sink{}
	stop := start(t, &Journald{Command: fakeCommand(t.TempDir(), "first=1,last=9,missing=5"), Positions: savedAt(t, fakeCursor(1))}, s)
	waitFor(t, func() bool { return len(s.lines()) == 7 })
	// Reported while no entry comes, without a stop.
	waitFor(t, func() bool { return len(s.allGaps()) == 1 })
	stop()
	checkLost(t, s, 1)
}

// A stop while Record blocks must not report the gap before the record: the
// next start finds it again.
func TestGapIsNotRepeated(t *testing.T) {
	dir := t.TempDir()
	p := savedAt(t, fakeCursor(2))
	blocked := make(chan struct{})
	s := &sink{onRecord: func(ctx context.Context, _ Record) error {
		close(blocked)
		<-ctx.Done()
		return ctx.Err()
	}}
	stop := start(t, &Journald{Command: fakeCommand(dir, "first=5,last=9"), Positions: p}, s)
	<-blocked
	stop()
	checkLost(t, s, 0)
	s = &sink{}
	stop = start(t, &Journald{Command: fakeCommand(dir, "first=5,last=9"), Positions: p}, s)
	waitFor(t, func() bool { return len(s.lines()) == 5 })
	stop()
	checkLost(t, s, 2)
}
