package flood

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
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

// limitFileSize makes writes past n bytes fail after a partial write, like a
// full disk. The limit is process-wide, so call the returned func right after
// the write under test.
func limitFileSize(t *testing.T, n int64) (restore func()) {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(n), Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	restore = func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
		signal.Reset(syscall.SIGXFSZ)
	}
	return restore
}

func TestJSONLSinkShortWriteLeavesNoFragment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	s := newSink(t, path, DefaultMaxEventFile)
	write(t, s, 0)
	restore := limitFileSize(t, lineLen(t)+10)
	err := s.Write(testEvent(1))
	restore()
	if err == nil {
		t.Fatal("want a write error")
	}
	write(t, s, 2)
	if got := readEvents(t, path); len(got) != 2 || got[0] != testEvent(0) || got[1] != testEvent(2) {
		t.Fatalf("got %+v", got)
	}
	if s.size != size(t, path) {
		t.Fatalf("tracked size %d, file %d", s.size, size(t, path))
	}
}

// A file that someone else shrank is shorter than the tracked size. Removing a
// failed write must not fill the difference with NUL bytes.
func TestJSONLSinkDiscardNeverExtends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	s := newSink(t, path, DefaultMaxEventFile)
	write(t, s, 0)
	write(t, s, 1)
	if err := os.Truncate(path, lineLen(t)); err != nil {
		t.Fatal(err)
	}
	// What Write does after a short write, such as on a full disk.
	n, err := s.f.WriteString(`{"time":"2`)
	if err != nil {
		t.Fatal(err)
	}
	s.discard([]byte(`{"time":"2`)[:n])
	if got := size(t, path); got != lineLen(t) || s.size != got {
		t.Fatalf("file %d bytes, tracked %d, want %d", got, s.size, lineLen(t))
	}
	write(t, s, 2)
	if got := readEvents(t, path); len(got) != 2 || got[0] != testEvent(0) || got[1] != testEvent(2) {
		t.Fatalf("got %+v", got)
	}
}

// Shrinking can also cut a line in half: the next event starts on a new one.
func TestJSONLSinkDiscardAfterCutLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	s := newSink(t, path, DefaultMaxEventFile)
	write(t, s, 0)
	if err := os.Truncate(path, lineLen(t)-5); err != nil {
		t.Fatal(err)
	}
	restore := limitFileSize(t, lineLen(t)+10)
	err := s.Write(testEvent(1))
	restore()
	if err == nil {
		t.Fatal("want a write error")
	}
	write(t, s, 2)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 || int64(len(lines[0])) != lineLen(t)-5 || !json.Valid([]byte(lines[1])) {
		t.Fatalf("lines %q", lines)
	}
	if s.size != int64(len(raw)) {
		t.Fatalf("tracked size %d, file %d", s.size, len(raw))
	}
}

// A sealed memfd cannot be truncated, so the fragment has to stay.
func TestJSONLSinkTerminatesFragmentItCannotRemove(t *testing.T) {
	s := newSink(t, filepath.Join(t.TempDir(), "ev.jsonl"), DefaultMaxEventFile)
	fd, err := unix.MemfdCreate("ev", unix.MFD_ALLOW_SEALING)
	if err != nil {
		testenv.Skip(t, "memfd_create: "+err.Error())
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK); err != nil {
		t.Fatal(err)
	}
	mem := os.NewFile(uintptr(fd), "memfd")
	defer func() { _ = mem.Close() }()
	s.f = mem

	restore := limitFileSize(t, 10)
	err = s.Write(testEvent(0))
	restore()
	if err == nil {
		t.Fatal("want a write error")
	}
	write(t, s, 1)
	write(t, s, 2)

	raw := make([]byte, 4096)
	n, err := mem.ReadAt(raw, 0)
	if !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw[:n]), "\n"), "\n")
	if len(lines) != 3 || len(lines[0]) != 10 || !json.Valid([]byte(lines[1])) || !json.Valid([]byte(lines[2])) {
		t.Fatalf("lines %q", lines)
	}
	if s.size != int64(n) {
		t.Fatalf("tracked size %d, file %d", s.size, n)
	}
}

func TestJSONLSinkReopenUnterminatedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	const fragment = `{"time":"20`
	if err := os.WriteFile(path, []byte(fragment), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSink(t, path, DefaultMaxEventFile)
	write(t, s, 0)
	write(t, s, 1)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 3 || lines[0] != fragment || !json.Valid([]byte(lines[1])) || !json.Valid([]byte(lines[2])) {
		t.Fatalf("lines %q", lines)
	}
	if s.size != int64(len(raw)) {
		t.Fatalf("tracked size %d, file %d", s.size, len(raw))
	}
}

// The newline that terminates a fragment counts toward the limit.
func TestJSONLSinkFragmentNewlineCountsTowardLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	limit := lineLen(t) + 1
	s := newSink(t, path, limit)
	write(t, s, 0)
	if size(t, path) > limit || size(t, path+".1") != 1 {
		t.Fatal("newline not counted")
	}
}

// rotate without the following open leaves the sink where a failed reopen does.
func TestJSONLSinkReopenFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	s := newSink(t, path, DefaultMaxEventFile)
	write(t, s, 0)
	if err := s.rotate(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(testEvent(1)); err == nil {
		t.Fatal("want an open error")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(t, s, 2)
	if got := readEvents(t, path); len(got) != 1 || got[0] != testEvent(2) {
		t.Fatalf("got %+v", got)
	}
}

func TestJSONLSinkChecksLimitAfterReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	limit := 2 * lineLen(t)
	s := newSink(t, path, limit)
	write(t, s, 0)
	if err := s.rotate(); err != nil {
		t.Fatal(err)
	}
	// A full file is waiting at the path when the sink reopens it.
	other := newSink(t, path, limit)
	write(t, other, 1)
	write(t, other, 2)
	write(t, s, 3)
	if size(t, path) > limit {
		t.Fatal("limit exceeded after reopen")
	}
}

func TestJSONLSinkCloseErrorKeepsEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ev.jsonl")
	s := newSink(t, path, lineLen(t))
	write(t, s, 0)
	if err := s.f.Close(); err != nil { // the rotation's own Close now fails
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
	if size(t, smallPath) > limit || size(t, smallPath+".1") > limit {
		t.Fatal("rotation bound exceeded after expiry")
	}
}
