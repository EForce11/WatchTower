package replay

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

func fixed(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestRecordSeenAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.json")
	c, err := Open(path, fixed(now), slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if c.Seen("a") {
		t.Fatal("empty cache saw a")
	}
	if err := c.Record("a", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !c.Seen("a") {
		t.Fatal("not seen after record")
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("stat: %v %v", st, err)
	}
	c2, err := Open(path, fixed(now), slog.Default())
	if err != nil || !c2.Seen("a") {
		t.Fatalf("reopen: %v", err)
	}
}

func TestOpenPrunesExpired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.json")
	c, _ := Open(path, fixed(now), slog.Default())
	if err := c.Record("a", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := c.Record("b", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c2, err := Open(path, fixed(now.Add(2*time.Minute)), slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if c2.Seen("a") || !c2.Seen("b") {
		t.Fatal("prune mismatch")
	}
	b, _ := os.ReadFile(path)
	if string(b) != `{"b":`+strconv.FormatInt(now.Add(time.Hour).Unix(), 10)+`}` {
		t.Fatalf("file not pruned: %s", b)
	}
}

func TestCorruptFileFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, fixed(now), slog.Default()); err == nil {
		t.Fatal("expected error")
	}
}

func TestLeftoverTmpIgnored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.json")
	if err := os.WriteFile(path+".stale.tmp", []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Open(path, fixed(now), slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Record("a", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	c2, err := Open(path, fixed(now), slog.Default())
	if err != nil || !c2.Seen("a") {
		t.Fatal(err)
	}
}

func TestNullFileIsCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.json")
	if err := os.WriteFile(path, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, fixed(now), slog.Default()); err == nil {
		t.Fatal("expected error")
	}
}

func TestRecordRejectsDuplicate(t *testing.T) {
	c, _ := Open(filepath.Join(t.TempDir(), "replay.json"), fixed(now), slog.Default())
	exp := now.Add(time.Hour)
	if err := c.Record("a", exp); err != nil {
		t.Fatal(err)
	}
	if err := c.Record("a", exp); !errors.Is(err, ErrSeen) {
		t.Fatalf("got %v", err)
	}
}

func TestConcurrentRecordExactlyOnce(t *testing.T) {
	c, _ := Open(filepath.Join(t.TempDir(), "replay.json"), fixed(now), slog.Default())
	exp := now.Add(time.Hour)
	const n = 16
	var wg sync.WaitGroup
	var ok, seen atomic.Int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch err := c.Record("same", exp); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrSeen):
				seen.Add(1)
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || seen.Load() != n-1 {
		t.Fatalf("ok=%d seen=%d", ok.Load(), seen.Load())
	}
}

func TestRecordPersistFailureLeavesCacheUnchanged(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "replay.json")
	c, _ := Open(path, fixed(now), slog.Default())
	exp := now.Add(time.Hour)
	if err := c.Record("old", exp); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := c.Record("new", exp); err == nil {
		t.Fatal("expected persist error")
	}
	if c.Seen("new") {
		t.Fatal("failed record must not be seen")
	}
	if !c.Seen("old") {
		t.Fatal("previous id must survive failed record")
	}
}

func TestFileModeAfterSecondWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.json")
	c, _ := Open(path, fixed(now), slog.Default())
	exp := now.Add(time.Hour)
	for _, id := range []string{"a", "b"} {
		if err := c.Record(id, exp); err != nil {
			t.Fatal(err)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("mode: %v %v", st, err)
		}
	}
}

func TestRecordPrunesExpired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.json")
	cur := now.Add(-2 * time.Hour)
	c, _ := Open(path, func() time.Time { return cur }, slog.Default())
	if err := c.Record("stale", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	cur = now
	if err := c.Record("fresh", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "stale") {
		t.Fatalf("not pruned: %s", b)
	}
}

// An id that has expired is forgotten, so it must not be accepted as a new one.
func TestRecordRefusesExpired(t *testing.T) {
	exp := now.Add(time.Minute)
	cur := exp
	path := filepath.Join(t.TempDir(), "replay.json")
	c, _ := Open(path, func() time.Time { return cur }, slog.Default())
	if err := c.Record("a", exp); err != nil { // the last moment, as in verify
		t.Fatal(err)
	}
	for _, late := range []time.Duration{time.Millisecond, time.Second, time.Hour} {
		cur = exp.Add(late)
		for _, id := range []string{"a", "new"} {
			if err := c.Record(id, exp); !errors.Is(err, ErrExpired) && !errors.Is(err, ErrSeen) {
				t.Errorf("%s, %v late: %v", id, late, err)
			}
		}
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "new") {
		t.Fatalf("recorded: %s", b)
	}
}

func TestClockDrivesExpiry(t *testing.T) {
	cur := now
	c, err := Open(filepath.Join(t.TempDir(), "replay.json"), func() time.Time { return cur }, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Record("a", now.Add(60*time.Second)); err != nil {
		t.Fatal(err)
	}
	cur = now.Add(59 * time.Second)
	if !c.Seen("a") {
		t.Fatal("must be seen at T+59s")
	}
	if err := c.Record("a", now.Add(time.Hour)); !errors.Is(err, ErrSeen) {
		t.Fatalf("got %v", err)
	}
	cur = now.Add(61 * time.Second)
	if c.Seen("a") {
		t.Fatal("must not be seen at T+61s")
	}
	if err := c.Record("a", now.Add(time.Hour)); err != nil {
		t.Fatalf("re-record after expiry: %v", err)
	}
}

// A name this long leaves no room for the suffix of the temporary file, so the
// rewrite fails like on a full disk, for root as well.
var unwritableName = strings.Repeat("r", 250)

func TestOpenGoesOnWithoutTheRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), unwritableName)
	body := fmt.Sprintf(`{"old":%d,"live":%d}`, now.Add(-time.Hour).Unix(), now.Add(time.Hour).Unix())
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	c, err := Open(path, fixed(now), slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("a full disk keeps Turret from starting: %v", err)
	}
	if c.Seen("old") || !c.Seen("live") {
		t.Fatal("want only the expired id dropped")
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("log = %q", logs.String())
	}
	if err := c.Record("new", now.Add(time.Hour)); err == nil || c.Seen("new") {
		t.Fatalf("Record: err = %v, seen = %v; want it refused", err, c.Seen("new"))
	}
	if err := c.Record("live", now.Add(time.Hour)); !errors.Is(err, ErrSeen) {
		t.Fatalf("a recorded id: err = %v", err)
	}
}
