package source

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// testFile is a File with short intervals.
func testFile(t *testing.T, path string) *File {
	t.Helper()
	return &File{
		Path: path, Trust: TrustSystem, Log: slog.New(slog.DiscardHandler),
		Positions: openPositions(t, filepath.Join(t.TempDir(), "positions.json")),
		interval:  10 * time.Millisecond, retry: 10 * time.Millisecond, merge: time.Millisecond,
		linger: 20 * time.Millisecond, maxLinger: time.Minute,
		settle: time.Nanosecond,
	}
}

// followFile runs f until stop is called, which checks that Run returns in time.
func followFile(t *testing.T, f *File, s Sink) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx, s) }()
	stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Run returned %v", err)
			}
		case <-time.After(time.Second):
			t.Error("Run did not return within 1 s")
		}
	})
	t.Cleanup(stop)
	return stop
}

func newLog(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	write(t, path, content)
	return path
}

// write appends text to path, which it creates if needed.
func write(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.WriteString(text)
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		t.Fatal(err)
	}
}

func must(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

func inodeOf(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	must(t, err)
	return info.Sys().(*syscall.Stat_t).Ino
}

func posOf(t *testing.T, path string, off int) string {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	sum := sha256.Sum256(data[max(0, off-64):off])
	f, err := os.Open(path)
	must(t, err)
	defer func() { _ = f.Close() }()
	return fmt.Sprintf("%d:%d:%x:%d", inodeOf(t, path), off, sum[:4], birthOf(f))
}

func texts(s *sink) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.records))
	for i := range s.records {
		out = append(out, s.records[i].Text)
	}
	return out
}

// wantTexts waits for the records and checks that no other one came before.
func wantTexts(t *testing.T, s *sink, want ...string) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); len(texts(s)) < len(want) && time.Now().Before(end); {
		time.Sleep(2 * time.Millisecond)
	}
	if got := texts(s); !slices.Equal(got, want) {
		if len(got) > 20 || len(want) > 20 {
			for i := range min(len(got), len(want)) {
				if got[i] != want[i] {
					t.Fatalf("record %d is %.80q, want %.80q (%d records, want %d)", i, got[i], want[i], len(got), len(want))
				}
			}
			t.Fatalf("%d records, want %d", len(got), len(want))
		}
		t.Fatalf("records %.200q, want %.200q", got, want)
	}
}

// looked waits until f has looked at the file n more times.
func looked(t *testing.T, f *File, n uint64) {
	t.Helper()
	end := f.looks.Load() + n
	waitFor(t, func() bool { return f.looks.Load() >= end })
}

// started waits until f has saved its first position.
func started(t *testing.T, f *File) {
	t.Helper()
	waitFor(t, func() bool { return f.Positions.Get(f.Path) != "" })
}

func wantGap(t *testing.T, s *sink, path, reason string) {
	t.Helper()
	waitFor(t, func() bool { return len(s.allGaps()) > 0 })
	gaps := s.allGaps()
	if len(gaps) != 1 || gaps[0].Source != path || gaps[0].Lost != 0 || !strings.Contains(gaps[0].Reason, reason) || gaps[0].To.IsZero() {
		t.Fatalf("gaps %+v, want one about %q", gaps, reason)
	}
}

func noGap(t *testing.T, s *sink) {
	t.Helper()
	if gaps := s.allGaps(); len(gaps) != 0 {
		t.Fatalf("gaps %+v", gaps)
	}
}

func seq(prefix string, from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, prefix+strconv.Itoa(i))
	}
	return out
}

func joined(lines []string) string { return strings.Join(lines, "\n") + "\n" }

func TestFileNewLinesOnly(t *testing.T) {
	path := newLog(t, "old line\n")
	f, s := testFile(t, path), &sink{}
	f.Container = &synapsev1.Container{Name: "proxy"}
	f.Trust = TrustContainer
	stop := followFile(t, f, s)
	started(t, f)
	if got, want := f.Positions.Get(path), posOf(t, path, 9); got != want {
		t.Fatalf("first position %q, want %q", got, want)
	}
	before := time.Now()
	write(t, path, "line one\nline two\r\n\nbad \x1b[2J\xff\n")
	wantTexts(t, s, "line one", "line two", "bad \ufffd[2J\ufffd")
	stop()
	r := s.records[0]
	if r.Source != path || r.Program != "" || r.PID != 0 || r.Trust != TrustContainer || r.Container != f.Container ||
		r.Pos != posOf(t, path, 18) || r.Time.Before(before) || r.Time.After(time.Now()) {
		t.Errorf("record %+v", r)
	}
	if ok, reason := f.State(); !ok || reason != "" {
		t.Errorf("state %v %q", ok, reason)
	}
	noGap(t, s)
}

func TestFileStoppedBeforeFirstLine(t *testing.T) {
	path := newLog(t, "old\n")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	stop()
	write(t, path, "while stopped\n")
	followFile(t, f, s)
	wantTexts(t, s, "while stopped")
	noGap(t, s)
}

// A half line at the first start is read when it is complete.
func TestFileHalfLine(t *testing.T) {
	path := newLog(t, "old\nhal")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "f\nsecond ha")
	wantTexts(t, s, "half")
	looked(t, f, 3)
	wantTexts(t, s, "half")
	if got, want := f.Positions.Get(path), posOf(t, path, 9); got != want {
		t.Errorf("position %q, want the start of the half line %q", got, want)
	}
	stop()
	write(t, path, "lf\n")
	followFile(t, f, s)
	wantTexts(t, s, "half", "second half")
}

func TestFileLongLine(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	started(t, f)
	whole := strings.Repeat("y", maxText)
	write(t, path, strings.Repeat("x", 1<<20)+"\n"+whole+"\nnext\n")
	wantTexts(t, s, strings.Repeat("x", maxText), whole, "next")
	if cut, skipped := f.Discarded(); cut != 1 || skipped != 0 {
		t.Errorf("cut %d, skipped %d", cut, skipped)
	}
	noGap(t, s)
	wantCut(t, s, true, false, false)
}

func wantCut(t *testing.T, s *sink, want ...bool) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.records {
		if s.records[i].Cut != want[i] {
			t.Errorf("record %d %.20q: Cut %v", i, s.records[i].Text, s.records[i].Cut)
		}
	}
}

// A line that never ends is one cut record, also across a restart.
func TestFileEndlessLine(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, strings.Repeat("x", maxText+100))
	wantTexts(t, s, strings.Repeat("x", maxText))
	stop()
	write(t, path, strings.Repeat("x", 3*maxText))
	followFile(t, f, s)
	looked(t, f, 3)
	write(t, path, "end of it\nnext\n")
	wantTexts(t, s, strings.Repeat("x", maxText), "next")
	noGap(t, s)
}

// The first start in the middle of an endless line does not read it.
func TestFileStartsInEndlessLine(t *testing.T) {
	path := newLog(t, strings.Repeat("x", 2*maxText))
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	started(t, f)
	write(t, path, "xx\nnext\n")
	wantTexts(t, s, "next")
}

func TestFileRenameAndCreate(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	started(t, f)

	writer, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	done := make(chan error, 1)
	go func() {
		var errs error
		line := func(i int) {
			_, err := fmt.Fprintf(writer, "n%d\n", i)
			errs = errors.Join(errs, err)
		}
		for i := 1; i <= 10000; i++ {
			switch i {
			case 3000: // as logrotate does, while the writer goes on with the old file
				errs = errors.Join(errs, os.Rename(path, path+".1"), os.WriteFile(path, nil, 0o600))
			case 6000: // the writer opens the new file
				errs = errors.Join(errs, writer.Close())
				writer, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				errs = errors.Join(errs, err)
			}
			line(i)
		}
		done <- errors.Join(errs, writer.Close())
	}()
	must(t, <-done)
	wantTexts(t, s, seq("n", 1, 10000)...)
	waitFor(t, func() bool {
		return strings.HasPrefix(f.Positions.Get(path), strconv.FormatUint(inodeOf(t, path), 10)+":")
	})
	noGap(t, s)
}

// As long as the new file is empty, the writer may still use the old one.
func TestFileStaysWhileNewFileIsEmpty(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.linger = time.Millisecond
	followFile(t, f, s)
	started(t, f)
	must(t, os.Rename(path, path+".1"), os.WriteFile(path, nil, 0o600))
	looked(t, f, 5)
	write(t, path+".1", "late\nno newline")
	wantTexts(t, s, "late")
	write(t, path, "new\n")
	wantTexts(t, s, "late", "new")
	write(t, path+".1", " done\n")
	wantTexts(t, s, "late", "new", "no newline done")
	noGap(t, s)
}

func TestFileOldFileStillWrittenTo(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.linger, f.maxLinger = time.Hour, time.Nanosecond
	followFile(t, f, s)
	started(t, f)
	write(t, path, "old\n")
	wantTexts(t, s, "old")
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	wantTexts(t, s, "old", "new")
	write(t, path+".1", "later\n")
	wantTexts(t, s, "old", "new", "later")
	noGap(t, s)
}

// A reader that is far behind reads the whole rotated file before the new one,
// and it is no gap if nothing is written to the old one anymore.
func TestFileBacklog(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.linger, f.maxLinger = time.Millisecond, time.Nanosecond
	blocked, release := blockOn(s, strings.Repeat("n", 1000)+"1")
	followFile(t, f, s)
	started(t, f)
	// More than one look reads.
	lines := seq(strings.Repeat("n", 1000), 1, 2*chunksPerLook*chunkSize/1000)
	write(t, path, joined(lines))
	<-blocked
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	time.Sleep(10 * f.linger) // the old file is quiet
	release()
	wantTexts(t, s, append(lines, "new")...)
	noGap(t, s)
}

// Two rotations while the reader is busy: the file in between is read too.
func TestFileRotatedTwiceWhileReading(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	blocked, release := blockOn(s, "one")
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	<-blocked
	old := time.Now().Add(-time.Hour)
	must(t, os.Rename(path, path+".2"), os.Chtimes(path+".2", old, old))
	write(t, path+".1", "lost\n")
	write(t, path, "new\n")
	release()
	wantTexts(t, s, "one", "lost", "new")
	noGap(t, s)
}

// A file that cannot be read is a state, not the end of Run.
func TestFileReadFails(t *testing.T) {
	const path = "/proc/self/mem" // a regular file that fails at offset 0
	if _, err := os.Stat(path); err != nil {
		testenv.Skip(t, "no /proc")
	}
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	waitFor(t, func() bool { ok, reason := f.State(); return !ok && strings.Contains(reason, "read failed") })
	looked(t, f, 3)
	stop()
	noGap(t, s)
}

// While the new file is waited for, no line is lost.
func TestFileLinger(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.linger, f.maxLinger = time.Hour, time.Hour
	followFile(t, f, s)
	started(t, f)
	write(t, path, "old\n")
	wantTexts(t, s, "old")
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	looked(t, f, 5)
	write(t, path+".1", "late\n")
	wantTexts(t, s, "old", "late")
}

// blockOn makes s block in Record for the line text until the returned function
// is called.
func blockOn(s *sink, text string) (blocked <-chan struct{}, release func()) {
	in, out := make(chan struct{}), make(chan struct{})
	once := sync.OnceFunc(func() { close(in) })
	s.onRecord = func(ctx context.Context, r Record) error {
		if r.Text != text {
			return nil
		}
		once()
		select {
		case <-out:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return in, sync.OnceFunc(func() { close(out) })
}

func TestFileTruncated(t *testing.T) {
	long := strings.Repeat("u", 100) // the same end of every line, as with one client
	for name, c := range map[string]struct{ before, after []string }{
		"shorter":                {[]string{"first", "second"}, []string{"x"}},
		"longer":                 {[]string{"aaaaaaaa", "bbbbbbbb"}, []string{"cccccccc", "dddddddd", "eeeeeeee"}},
		"same end of each line":  {[]string{"1 " + long, "2 " + long}, []string{"3 " + long, "4 " + long, "5 " + long}},
		"same begin of the file": {[]string{long + " 1", long + " 2"}, []string{long + " 3", long + " 4", long + " 5"}},
	} {
		t.Run(name, func(t *testing.T) {
			path := newLog(t, "")
			f, s := testFile(t, path), &sink{}
			blocked, release := blockOn(s, c.before[len(c.before)-1])
			followFile(t, f, s)
			started(t, f)
			write(t, path, joined(c.before))
			<-blocked
			must(t, os.Truncate(path, 0))
			write(t, path, joined(c.after))
			release()
			wantTexts(t, s, append(slices.Clone(c.before), c.after...)...)
			wantGap(t, s, path, "truncated")
		})
	}
}

func TestFileCopyTruncateWhileWriting(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.quiet = time.Nanosecond // no gaps are merged
	followFile(t, f, s)
	started(t, f)
	writer, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	defer func() { _ = writer.Close() }()
	const total = 20000
	for i := 1; i <= total; i++ {
		_, err := fmt.Fprintf(writer, "n%d\n", i)
		must(t, err)
		if i%5000 == 0 && i < total {
			waitFor(t, func() bool { return len(texts(s)) > 0 })
			data, err := os.ReadFile(path)
			must(t, err, os.WriteFile(path+".1", data, 0o600), os.Truncate(path, 0))
		}
	}
	waitFor(t, func() bool { got := texts(s); return len(got) > 0 && got[len(got)-1] == "n"+strconv.Itoa(total) })
	last, missing := 0, 0
	for _, text := range texts(s) {
		n, err := strconv.Atoi(strings.TrimPrefix(text, "n"))
		if err != nil || n <= last { // twice, out of order or broken
			t.Fatalf("%q after n%d", text, last)
		}
		if n > last+1 {
			missing++
		}
		last = n
	}
	if gaps := len(s.allGaps()); missing > gaps {
		t.Errorf("%d missing ranges and %d gaps", missing, gaps)
	}
}

func TestFileRestart(t *testing.T) {
	// stopped follows a log, stops after "one" and returns what is needed to
	// go on.
	stopped := func(t *testing.T) (string, *File, *sink) {
		path := newLog(t, "")
		f, s := testFile(t, path), &sink{}
		stop := followFile(t, f, s)
		started(t, f)
		write(t, path, "one\n")
		wantTexts(t, s, "one")
		stop()
		return path, f, s
	}
	t.Run("at the offset", func(t *testing.T) {
		path, f, s := stopped(t)
		write(t, path, "two\n")
		followFile(t, f, s)
		wantTexts(t, s, "one", "two")
		noGap(t, s)
	})
	t.Run("rotated", func(t *testing.T) {
		path, f, s := stopped(t)
		write(t, path, "two\n")
		must(t, os.Rename(path, path+".1"))
		write(t, path, "three\n")
		followFile(t, f, s)
		wantTexts(t, s, "one", "two", "three")
		noGap(t, s)
	})
	t.Run("rotated, new file still empty", func(t *testing.T) {
		path, f, s := stopped(t)
		must(t, os.Rename(path, path+".1"), os.WriteFile(path, nil, 0o600))
		write(t, path+".1", "two\n")
		followFile(t, f, s)
		wantTexts(t, s, "one", "two")
		write(t, path, "three\n")
		wantTexts(t, s, "one", "two", "three")
		noGap(t, s)
	})
	gone := map[string]func(t *testing.T, path string){
		"deleted": func(t *testing.T, path string) { must(t, os.Remove(path)) },
		"compressed": func(t *testing.T, path string) {
			must(t, os.Rename(path, path+".1"))
			gzipped(t, path+".1")
		},
		"renamed to another name": func(t *testing.T, path string) {
			must(t, os.Rename(path, filepath.Join(t.TempDir(), "other")))
		},
	}
	for name, remove := range gone {
		t.Run(name, func(t *testing.T) {
			path, f, s := stopped(t)
			// Keeps the inode in use, so that the new file gets another one.
			keep := filepath.Join(t.TempDir(), "keep")
			must(t, os.Link(path, keep))
			remove(t, path)
			write(t, path, "new\n")
			followFile(t, f, s)
			wantTexts(t, s, "one", "new")
			wantGap(t, s, path, "no longer")
		})
	}
	// Inode and hash show the file, whatever its name is.
	t.Run("renamed within the folder", func(t *testing.T) {
		path, f, s := stopped(t)
		write(t, path, "two\n")
		must(t, os.Rename(path, filepath.Join(filepath.Dir(path), "other")))
		write(t, path, "new\n")
		followFile(t, f, s)
		wantTexts(t, s, "one", "two", "new")
		noGap(t, s)
	})
	t.Run("rotated twice", func(t *testing.T) {
		path, f, s := stopped(t)
		old := time.Now().Add(-time.Hour)
		must(t, os.Rename(path, path+".2"), os.Chtimes(path+".2", old, old))
		write(t, path+".1", "lost\n")
		write(t, path, "new\n")
		followFile(t, f, s)
		wantTexts(t, s, "one", "lost", "new")
		noGap(t, s)
	})
	t.Run("older files are no loss", func(t *testing.T) {
		path, f, s := stopped(t)
		old := time.Now().Add(-time.Hour)
		write(t, path+".2.gz", "older\n")
		must(t, os.Chtimes(path+".2.gz", old, old), os.Rename(path, path+".1"))
		write(t, path, "new\n")
		followFile(t, f, s)
		wantTexts(t, s, "one", "new")
		noGap(t, s)
	})
	t.Run("truncated", func(t *testing.T) {
		path, f, s := stopped(t)
		must(t, os.Truncate(path, 0))
		write(t, path, "2\n")
		followFile(t, f, s)
		wantTexts(t, s, "one", "2")
		wantGap(t, s, path, "truncated")
	})
}

func TestFileUnusablePosition(t *testing.T) {
	path := newLog(t, "old\n")
	damaged := filepath.Join(t.TempDir(), "positions.json")
	write(t, damaged, "{")
	p, err := OpenPositions(damaged)
	if err == nil {
		t.Fatal("no error")
	}
	t.Cleanup(func() { _ = p.Close() })
	bad := openPositions(t, filepath.Join(t.TempDir(), "positions.json"))
	bad.Set(path, "7:-1")
	for reason, positions := range map[string]*Positions{"lost": p, "not a file position": bad} {
		f, s := testFile(t, path), &sink{}
		f.Positions = positions
		stop := followFile(t, f, s)
		waitFor(t, func() bool { return f.Positions.Get(path) == posOf(t, path, 4) })
		wantGap(t, s, path, reason)
		stop()
	}
}

func TestFileMissing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs") // not there either
	path := filepath.Join(dir, "access.log")
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	waitFor(t, func() bool { ok, reason := f.State(); return !ok && strings.Contains(reason, "does not exist") })
	must(t, os.Mkdir(dir, 0o700))
	write(t, path, "first\n")
	wantTexts(t, s, "first")
	noGap(t, s)
	must(t, os.Remove(path))
	waitFor(t, func() bool { ok, _ := f.State(); return !ok })
	write(t, path, "again\n")
	wantTexts(t, s, "first", "again")
}

func TestFileRefused(t *testing.T) {
	target := newLog(t, "secret\n")
	for name, c := range map[string]struct {
		reason string
		make   func(path string) error
	}{
		"fifo":      {"named pipe", func(path string) error { return syscall.Mkfifo(path, 0o600) }},
		"link":      {"symbolic link", func(path string) error { return os.Symlink(target, path) }},
		"directory": {"directory", func(path string) error { return os.Mkdir(path, 0o700) }},
		"device":    {"device", nil},
	} {
		t.Run(name, func(t *testing.T) {
			path := "/dev/null"
			if c.make != nil {
				path = filepath.Join(t.TempDir(), "access.log")
				must(t, c.make(path))
			}
			f, s := testFile(t, path), &sink{}
			log := &testenv.LogBuffer{}
			f.Log = slog.New(slog.NewTextHandler(log, nil))
			stop := followFile(t, f, s)
			waitFor(t, func() bool { ok, reason := f.State(); return !ok && strings.Contains(reason, c.reason) })
			looked(t, f, 5)
			if n := strings.Count(log.String(), "level=WARN"); n != 1 {
				t.Errorf("logged %d times:\n%s", n, log.String())
			}
			if c.make != nil {
				must(t, os.Remove(path))
				write(t, path, "now a file\n")
				waitFor(t, func() bool { ok, _ := f.State(); return ok })
			}
			stop()
			if got := texts(s); slices.Contains(got, "secret") {
				t.Errorf("read %q", got)
			}
		})
	}
}

// A link that replaces the file is refused, and the old file is still read.
func TestFileReplacedByLink(t *testing.T) {
	secret := newLog(t, "secret\n")
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	started(t, f)
	must(t, os.Rename(path, path+".1"), os.Symlink(secret, path))
	waitFor(t, func() bool { ok, reason := f.State(); return !ok && strings.Contains(reason, "symbolic link") })
	write(t, path+".1", "old\n")
	wantTexts(t, s, "old")
	looked(t, f, 3)
	wantTexts(t, s, "old")
}

func TestFileUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root reads every file")
	}
	path := newLog(t, "old\n")
	must(t, os.Chmod(path, 0))
	f, s := testFile(t, path), &sink{}
	log := &testenv.LogBuffer{}
	f.Log = slog.New(slog.NewTextHandler(log, nil))
	followFile(t, f, s)
	waitFor(t, func() bool { ok, _ := f.State(); return !ok })
	looked(t, f, 5)
	_, reason := f.State()
	for _, want := range []string{"permission denied", "file", "owner ", "group ", "mode 0000"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason %q lacks %q", reason, want)
		}
	}
	if n := strings.Count(log.String(), "level=WARN"); n != 1 {
		t.Errorf("logged %d times:\n%s", n, log.String())
	}
	must(t, os.Chmod(path, 0o600))
	waitFor(t, func() bool { ok, _ := f.State(); return ok })
	started(t, f)
	write(t, path, "new\n")
	wantTexts(t, s, "new")
	if !strings.Contains(log.String(), "level=INFO") {
		t.Errorf("the recovery is not logged:\n%s", log.String())
	}
}

func TestFileUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root reads every directory")
	}
	dir := filepath.Join(t.TempDir(), "logs")
	must(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "access.log")
	write(t, path, "old\n")
	must(t, os.Chmod(dir, 0))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // for the removal of the test
	f := testFile(t, path)
	followFile(t, f, &sink{})
	waitFor(t, func() bool {
		ok, reason := f.State()
		return !ok && strings.Contains(reason, "permission denied") && strings.Contains(reason, "directory") && strings.Contains(reason, "mode 0000")
	})
}

func TestFileSinkBlocks(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	blocked, release := blockOn(s, "two")
	defer release()
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "one\ntwo\nthree\n")
	<-blocked
	stop() // checks the time
	if got, want := f.Positions.Get(path), posOf(t, path, 4); got != want {
		t.Errorf("position %q, want %q", got, want)
	}
}

func TestFileSinkError(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	full := errors.New("full")
	s.onRecord = func(context.Context, Record) error { return full }
	done := make(chan error, 1)
	go func() { done <- f.Run(context.Background(), s) }()
	started(t, f)
	write(t, path, "one\n")
	select {
	case err := <-done:
		if !errors.Is(err, full) {
			t.Errorf("Run returned %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return")
	}
	if got, want := f.Positions.Get(path), posOf(t, path, 0); got != want {
		t.Errorf("position %q, want %q", got, want)
	}
}

func TestFileInotify(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.interval = time.Hour
	followFile(t, f, s)
	started(t, f)
	write(t, path, "by event\n")
	wantTexts(t, s, "by event")
}

// Events are merged, and those of other files are ignored.
func TestFileBusyDirectory(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.interval, f.merge = time.Hour, 50*time.Millisecond
	followFile(t, f, s)
	started(t, f)
	began, before := time.Now(), f.looks.Load()
	other := filepath.Join(filepath.Dir(path), "other.log")
	for range 500 {
		write(t, other, "x\n")
	}
	want := seq("n", 1, 500)
	for _, line := range want {
		write(t, path, line+"\n")
	}
	wantTexts(t, s, want...)
	if n, most := f.looks.Load()-before, uint64(time.Since(began)/f.merge)+3; n > most {
		t.Errorf("%d looks, want at most %d", n, most)
	}
}

func TestFileWithoutInotify(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.newWatcher = func() (*fsnotify.Watcher, error) { return nil, syscall.EMFILE }
	log := &testenv.LogBuffer{}
	f.Log = slog.New(slog.NewTextHandler(log, nil))
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	looked(t, f, 3)
	if n := strings.Count(log.String(), "inotify"); n != 1 {
		t.Errorf("logged %d times:\n%s", n, log.String())
	}
}

func TestFileLeaksNothing(t *testing.T) {
	path := newLog(t, "")
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if errors.Is(err, fs.ErrNotExist) {
			testenv.Skip(t, "no /proc")
		}
		must(t, err)
		return len(entries)
	}
	before := open()
	for i := range 20 {
		f, s := testFile(t, path), &sink{}
		stop := followFile(t, f, s)
		started(t, f)
		must(t, os.Rename(path, path+".1"))
		write(t, path, "n\n")
		wantTexts(t, s, "n")
		stop()
		if i == 0 {
			before = open()
		}
	}
	if after := open(); after > before+2 {
		t.Errorf("%d descriptors, before %d", after, before)
	}
}

func TestFileSyslog(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.Syslog, f.Trust = true, TrustForgeable
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.Local)
	f.now = func() time.Time { return now }
	followFile(t, f, s)
	started(t, f)
	write(t, path, joined([]string{
		"2027-01-02T10:11:12.123456+03:00 host sshd[4242]: Failed password for root from 203.0.113.9 port 1 ssh2",
		"Jan  2 03:04:05 host sudo:     ali : TTY=pts/0",
		"2027-01-02T10:11:12Z host CRON[7]: x",
		"no header at all",
		"Jan  2 03:04:05 host last message repeated 3 times",
		"",
		"Feb 30 03:04:05 host su: shaped but no date",
		"2027-13-02T10:11:12Z host su: shaped but no date",
	}))
	wantTexts(t, s, "Failed password for root from 203.0.113.9 port 1 ssh2", "    ali : TTY=pts/0", "x",
		"shaped but no date", "shaped but no date")
	type head struct {
		program string
		pid     int
		at      time.Time
	}
	for i, want := range []head{
		{"sshd", 4242, time.Date(2027, 1, 2, 7, 11, 12, 123456000, time.UTC)},
		{"sudo", 0, time.Date(2027, 1, 2, 3, 4, 5, 0, time.Local)},
		{"CRON", 7, time.Date(2027, 1, 2, 10, 11, 12, 0, time.UTC)},
		{"su", 0, now},
		{"su", 0, now},
	} {
		r := s.records[i]
		if r.Program != want.program || r.PID != want.pid || !r.Time.Equal(want.at) || r.Trust != TrustForgeable {
			t.Errorf("record %d: %q %d %v", i, r.Program, r.PID, r.Time)
		}
	}
	if cut, skipped := f.Discarded(); cut != 0 || skipped != 2 {
		t.Errorf("cut %d, skipped %d, want 0 and 2", cut, skipped)
	}
}

func TestFileSyslogYear(t *testing.T) {
	at := func(y int, m time.Month, d, h int) time.Time { return time.Date(y, m, d, h, 0, 0, 0, time.Local) }
	for _, c := range []struct {
		line      string
		now, want time.Time
	}{
		{"Dec 31 23:00:00", at(2027, 1, 1, 1), at(2026, 12, 31, 23)},
		{"Jan  1 01:00:00", at(2026, 12, 31, 23), at(2027, 1, 1, 1)}, // the clock of the writer is ahead
		{"Jan  3 00:00:00", at(2027, 1, 2, 1), at(2027, 1, 3, 0)},
		{"Jan  4 00:00:00", at(2027, 1, 2, 1), at(2027, 1, 2, 1)}, // more than a day ahead
		{"Mar  1 00:00:00", at(2027, 1, 2, 1), at(2027, 1, 2, 1)},
		{"Aug  1 00:00:00", at(2027, 1, 2, 1), at(2026, 8, 1, 0)},
		{"Feb 29 12:00:00", at(2028, 3, 1, 0), at(2028, 2, 29, 12)},
		{"Feb 29 12:00:00", at(2026, 3, 1, 0), at(2026, 3, 1, 0)}, // no such day nearby
	} {
		_, _, got, _, ok := syslogHeader([]byte(c.line+" host su: x"), c.now)
		if !ok || !got.Equal(c.want) {
			t.Errorf("%s at %v: %v %v, want %v", c.line, c.now, got, ok, c.want)
		}
	}
}

func FuzzSyslogHeader(f *testing.F) {
	f.Add([]byte("Jan  2 03:04:05 host sshd[1]: x"))
	f.Add([]byte("2027-01-02T10:11:12+03:00 host su: "))
	f.Add([]byte("Jan  2 03:04:05 host t[99999999999999999999]:"))
	f.Fuzz(func(t *testing.T, line []byte) {
		program, pid, _, message, ok := syslogHeader(line, time.Unix(t0, 0))
		if ok && (program == "" || pid < 0 || len(message) > len(line)) {
			t.Errorf("%q: %q %d %q", line, program, pid, message)
		}
	})
}
