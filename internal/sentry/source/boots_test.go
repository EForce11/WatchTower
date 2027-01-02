package source

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// Damage in an older boot can also make journalctl hang. The current boot must
// still be read.
func TestHangInOlderBoot(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "journalctl")
	current := strings.Repeat("c", 32)
	entry := "__CURSOR=s=9;i=1;b=" + current + ";m=1;t=1;x=1\n__REALTIME_TIMESTAMP=1\nMESSAGE=line new\n"
	text := "#!/bin/sh\ncase \"$*\" in\n*--lines=0*) exit 0;;\n*--follow*) echo '" + entry + "'; exec /bin/sleep 60;;\nesac\necho '" + strings.TrimSuffix(fakeEntry(1, ""), "\n") + "'; exec /bin/sleep 60\n" // the saved entry, and no more
	if err := os.WriteFile(script, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	stop := start(t, &Journald{
		Command: []string{script}, Positions: savedAt(t, fakeCursor(1)),
		boot: func() string { return current }, quiet: 20 * time.Millisecond,
	}, s)
	waitFor(t, func() bool { return slices.Contains(s.lines(), "new") })
	stop()
	if len(s.allGaps()) == 0 {
		t.Error("the rest of the older boot was left without a gap")
	}
}

func TestUnknownBootIsLogged(t *testing.T) {
	log := &testenv.LogBuffer{}
	dir := t.TempDir()
	s := &sink{}
	j := &Journald{Command: fakeCommand(dir, "first=1,last=9"), Positions: savedAt(t, fakeCursor(1)), boot: func() string { return "" }}
	j.setDefaults()
	j.Log = slog.New(slog.NewTextHandler(log, nil))
	j.savedPosition(s)
	if n := strings.Count(log.String(), "level=WARN"); n != 1 || !strings.Contains(log.String(), bootIDPath) {
		t.Errorf("log %q", log.String())
	}
	stop := start(t, j, s)
	waitFor(t, func() bool { return len(s.lines()) == 8 })
	stop()
	if got := readLines(t, dir, "calls")[0]; strings.Contains(got, "_BOOT_ID") {
		t.Errorf("started with %q", got)
	}
}

// A skip in boot 1 was the last position saved. Reading goes on in boot 1 alone
// and then in the current boot, so a boot in between is not read.
func TestSkipMarkOfAnEarlierBoot(t *testing.T) {
	for name, tc := range map[string]struct {
		boots int
		gap   bool
	}{"a boot in between": {3, true}, "none": {2, false}} {
		for _, own := range []bool{false, true} { // each boot with numbers of its own
			var all []modelEntry
			for n := 1; n <= 4*tc.boots; n++ {
				b := 1 + (n-1)/4
				e := modelEntry{n: n, seq: n, seqID: 1, boot: b, at: (t0 + int64(n)*10) * 1e6}
				if own && b > 1 {
					e.seqID, e.seq = b, (n-1)%4+1
				}
				all = append(all, e)
			}
			last, _ := parseCursor(all[3].cursor())
			skip := mark(modelBoot(1), (t0+45)*1e6).after(&last)
			p := &Positions{}
			p.Set(journaldSource, skip.raw)
			ctx, cancel := context.WithCancel(context.Background())
			s := &sink{}
			mj := &modelJournal{entries: all, idle: cancel}
			j := &Journald{
				Positions: p, Log: slog.New(slog.DiscardHandler), read: mj.read,
				boot:  func() string { return modelBoot(tc.boots) },
				now:   func() time.Time { return time.Unix(t0+200, 0) },
				sleep: func(c context.Context, _ time.Duration) error { return c.Err() },
			}
			_ = j.Run(ctx, s)
			var got []string
			for _, g := range s.allGaps() {
				if strings.Contains(g.Reason, "earlier boot") {
					got = append(got, g.Reason)
				}
			}
			if len(got) > 0 != tc.gap || len(got) > 1 {
				t.Errorf("%s, own numbers %v: gaps %q", name, own, got)
			}
		}
	}
}
