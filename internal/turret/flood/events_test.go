package flood

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/nft"
)

func testEvent(i int) Event {
	return Event{Time: t0, Kind: KindStarted, Meter: nft.MeterSYN, Source: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), Mode: config.FloodAudit, FirstSeen: t0, LastSeen: t0}
}

func newSink(t *testing.T, path string, maxBytes int64) *JSONLSink {
	t.Helper()
	s, err := NewJSONLSink(path, maxBytes)
	if err != nil {
		t.Fatalf("NewJSONLSink: %v", err)
	}
	return s
}

func write(t *testing.T, s Sink, i int) {
	t.Helper()
	if err := s.Write(testEvent(i)); err != nil {
		t.Fatalf("Write: %v", err)
	}
}

func readEvents(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func size(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode %v, want 0600", path, fi.Mode().Perm())
	}
	return fi.Size()
}

func lineLen(t *testing.T) int64 {
	t.Helper()
	b, err := json.Marshal(testEvent(0))
	if err != nil {
		t.Fatal(err)
	}
	return int64(len(b)) + 1
}

func TestJSONLSinkWritesParseableLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flood-events.jsonl")
	s := newSink(t, path, DefaultMaxEventFile)
	write(t, s, 1)
	write(t, s, 2)
	got := readEvents(t, path)
	if len(got) != 2 || got[0] != testEvent(1) || got[1] != testEvent(2) {
		t.Fatalf("got %+v", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"time", "kind", "meter", "source", "mode", "first_seen", "last_seen"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing field %q in %s", k, raw)
		}
	}
	size(t, path)
}

func TestJSONLSinkRotates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ev.jsonl")
	// Addresses 10.0.0.0-9 encode to the same length: exactly three per file.
	limit := 3 * lineLen(t)
	s := newSink(t, path, limit)
	for i := range 3 {
		write(t, s, i)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotated before crossing the limit: %v", err)
	}
	for i := 3; i < 8; i++ {
		write(t, s, i)
	}
	if size(t, path) > limit || size(t, path+".1") > limit {
		t.Fatal("limit exceeded")
	}
	cur, old := readEvents(t, path), readEvents(t, path+".1")
	if len(old) != 3 || old[0] != testEvent(3) || len(cur) != 2 || cur[0] != testEvent(6) {
		t.Fatalf("current %+v, previous %+v", cur, old)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("%d files, want 2", len(entries))
	}
}

func TestJSONLSinkReopenContinuesAndTightensMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	limit := 3 * lineLen(t)
	s := newSink(t, path, limit)
	write(t, s, 0)
	write(t, s, 1)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	s = newSink(t, path, limit)
	if size(t, path) != 2*lineLen(t) {
		t.Fatal("reopen must keep the existing content")
	}
	write(t, s, 2)
	write(t, s, 3)
	if n, m := len(readEvents(t, path)), len(readEvents(t, path+".1")); n != 1 || m != 3 {
		t.Fatalf("current %d, previous %d; the existing size must count", n, m)
	}
}

func TestJSONLSinkRefuses(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewJSONLSink(link, 1024); err == nil {
		t.Error("symlink accepted")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep" {
		t.Errorf("symlink target changed: %q %v", b, err)
	}
	if _, err := NewJSONLSink(dir, 1024); err == nil {
		t.Error("directory accepted")
	}
	if _, err := NewJSONLSink(os.DevNull, 1024); err == nil {
		t.Error("device accepted")
	}
	for _, n := range []int64{0, -1} {
		if _, err := NewJSONLSink(filepath.Join(dir, "x"), n); err == nil {
			t.Errorf("maxBytes %d accepted", n)
		}
	}
	s := newSink(t, filepath.Join(dir, "tiny"), 10)
	if err := s.Write(testEvent(0)); err == nil {
		t.Error("event larger than maxBytes written")
	}
}

func TestJSONLSinkRotationFailureStaysBoundedAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	limit := 2 * lineLen(t)
	s := newSink(t, path, limit)
	// A non-empty directory at path.1 makes the rename fail, even for root.
	if err := os.MkdirAll(filepath.Join(path+".1", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, s, 0)
	write(t, s, 1)
	for i := range 5 {
		if err := s.Write(testEvent(i)); err == nil {
			t.Fatal("want rotation error")
		}
	}
	if size(t, path) != limit {
		t.Fatal("file grew past the limit")
	}
	if err := os.RemoveAll(path + ".1"); err != nil {
		t.Fatal(err)
	}
	write(t, s, 7)
	if got := readEvents(t, path); len(got) != 1 || got[0] != testEvent(7) {
		t.Fatalf("after recovery: %+v", got)
	}
}

func TestJSONLSinkSurvivesRemovedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	s := newSink(t, path, lineLen(t))
	write(t, s, 0)
	// An operator deletes the file: the next rotation has nothing to rename.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(t, s, 1)
	if got := readEvents(t, path); len(got) != 1 || got[0] != testEvent(1) {
		t.Fatalf("got %+v", got)
	}
}

func TestFloodOfSources(t *testing.T) {
	const n = 10000
	dir := t.TempDir()
	full := newSink(t, filepath.Join(dir, "full.jsonl"), DefaultMaxEventFile)
	smallPath := filepath.Join(dir, "small.jsonl")
	const limit = 64 << 10
	small := newSink(t, smallPath, limit)
	f := newFixture(full, small)
	list := manyOffenders(n)

	if got := f.poll(t, list...); len(got) != n {
		t.Fatalf("%d events, want %d", len(got), n)
	}
	// Events and tracked state follow sources, not polls (or packets).
	for range 20 {
		if got := f.poll(t, list...); len(got) != 0 {
			t.Fatalf("repeat poll emitted %d events", len(got))
		}
	}
	if len(f.w.seen) != n {
		t.Fatalf("tracking %d sources, want %d", len(f.w.seen), n)
	}
	if got := len(readEvents(t, filepath.Join(dir, "full.jsonl"))); got != n {
		t.Fatalf("file has %d events, want %d", got, n)
	}
	if size(t, smallPath) > limit || size(t, smallPath+".1") > limit {
		t.Fatal("rotation bound exceeded")
	}
	if got := f.poll(t); len(got) != n || len(f.w.seen) != 0 {
		t.Fatalf("%d ended, %d still tracked", len(got), len(f.w.seen))
	}
}
