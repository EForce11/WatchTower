package source

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// runs lets Run start journalctl n times, and returns what it did.
func runs(t *testing.T, options, saved string, now int64, n int) (*sink, *Journald) {
	t.Helper()
	s := &sink{}
	j := &Journald{Command: fakeCommand(t.TempDir(), options), Positions: savedAt(t, saved)}
	j.now = func() time.Time { return time.Unix(now, 0) }
	done := make(chan struct{})
	ends := 0
	j.sleep = func(ctx context.Context, _ time.Duration) error {
		ends++
		if ends == n {
			close(done)
			<-ctx.Done()
		}
		return ctx.Err()
	}
	stop := start(t, j, s)
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Error("timed out")
	}
	stop()
	return s, j
}

func TestDamagedEntryIsSkipped(t *testing.T) {
	s := &sink{}
	j := &Journald{Command: fakeCommand(t.TempDir(), "first=1,last=9,broken=5"), Positions: savedAt(t, fakeCursor(1))}
	j.now = func() time.Time { return time.Unix(t0+1000, 0) }
	stop := start(t, j, s)
	waitFor(t, func() bool { return len(s.lines()) == 7 })
	stop()
	if got, want := s.lines(), append(numbers(2, 4), numbers(6, 9)...); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	g := s.allGaps()
	// The second one is from the numbers, and says how many.
	if len(g) != 2 || g[1].Lost != 1 || !strings.Contains(g[0].Reason, "damaged") || g[0].From.Unix() != t0+4 || g[0].To.Unix() != t0+6 {
		t.Errorf("gaps %+v, want one from entry 4 to 6, and one with the number", g)
	}
}

// journalctl of Ubuntu 24.04 does not print the time of a damaged entry. Then
// only as much is lost behind it as the way to it was long.
func TestDamageWithoutTimeLosesLittle(t *testing.T) {
	var all []modelEntry
	for n := 1; n <= 40; n++ {
		at := int64(n) * 1e6
		if n > 2 {
			at += 2e6 // the damaged entry comes some seconds after the last good one
		}
		all = append(all, modelEntry{n: n, seq: n, seqID: 1, boot: 1, at: t0*1e6 + at})
	}
	all[2].damaged = 2
	lines, gaps := runModelOnce(t, 0, all)
	if !slices.Contains(lines, "5") || !slices.Contains(lines, "40") {
		t.Errorf("got %v", lines)
	}
	if len(gaps) == 0 {
		t.Error("no gap")
	}
}

// damage over a longer time: the steps grow.
func TestLongDamageIsSkippedInSteps(t *testing.T) {
	dir := t.TempDir()
	// A journalctl that can print nothing but the newest entry.
	script := filepath.Join(dir, "journalctl")
	text := "#!/bin/sh\necho \"$*\" >>" + dir + "/calls\ncase \"$*\" in *--lines=1*) echo __CURSOR=x; echo; exit 0;; esac\nexit 1\n"
	if err := os.WriteFile(script, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	j := &Journald{Command: []string{script}, Positions: savedAt(t, fakeCursor(1)), now: func() time.Time { return time.Unix(t0+86400, 0) }}
	done := make(chan struct{})
	n := 0
	j.sleep = func(ctx context.Context, _ time.Duration) error {
		n++
		if n == 15 {
			close(done)
			<-ctx.Done()
		}
		return ctx.Err()
	}
	stop := start(t, j, s)
	<-done
	stop()
	var starts []string
	for _, c := range readLines(t, dir, "calls") {
		if strings.Contains(c, "--follow") {
			_, pos, _ := strings.Cut(c, "--quiet ")
			starts = append(starts, strings.TrimSuffix(strings.TrimPrefix(pos, "--no-tail "), " _BOOT_ID="+fakeBoot))
		}
	}
	since := func(d int64) string { return fmt.Sprintf("--since=@%d", t0+1+d) }
	want := []string{"--cursor=" + fakeCursor(1), since(0), since(0), since(1), since(2), since(4), since(8), since(15), since(30), since(60), since(300), since(900), since(3600), "--lines=0", "--lines=0"}
	if !reflect.DeepEqual(starts, want) {
		t.Errorf("starts %q\nwant   %q", starts, want)
	}
	gaps := s.allGaps()
	for i := 1; i < len(gaps); i++ {
		if !gaps[i].From.Equal(gaps[i-1].To) {
			t.Errorf("gap %d starts at %s, the one before ends at %s", i, gaps[i].From, gaps[i-1].To)
		}
	}
	if len(gaps) < 11 || gaps[10].To.Unix() != t0+86400 {
		t.Errorf("gaps %+v, want one per step, up to now", gaps)
	}
}

func TestNoDamage(t *testing.T) {
	for name, options := range map[string]string{
		"idle, and journalctl ends each time": "first=1,last=4,limit=1",
		"journalctl does not work":            "first=1,last=4,die",
		"cannot print anything":               "first=1,last=5,broken=5,nolines",
	} {
		s, j := runs(t, options, fakeCursor(4), t0+1000, 8)
		if g := s.allGaps(); len(g) != 0 {
			t.Errorf("%s: false gaps %+v", name, g)
		}
		if got := j.Positions.Get(journaldSource); got != fakeCursor(4) {
			t.Errorf("%s: position moved to %q", name, got)
		}
	}
}

// Stopped before the first record: what is logged until the next start must
// come then.
func TestFirstStartKeepsItsTime(t *testing.T) {
	dir := t.TempDir()
	p := openPositions(t, filepath.Join(t.TempDir(), "positions.json"))
	now := func() time.Time { return time.Unix(t0+5, 0) }
	s := &sink{}
	stop := start(t, &Journald{Command: fakeCommand(dir, "first=1,last=4"), Positions: p, now: now}, s)
	waitFor(t, func() bool { return readLines(t, dir, "calls")[0] != "" })
	stop()
	stop = start(t, &Journald{Command: fakeCommand(dir, "first=1,last=9"), Positions: p, now: now}, s)
	waitFor(t, func() bool { return len(s.lines()) >= 5 })
	stop()
	if got := s.lines(); !reflect.DeepEqual(got, numbers(5, 9)) {
		t.Errorf("got %v", got)
	}
	checkLost(t, s, 0)
}
