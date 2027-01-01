package source

import (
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
