package source

import (
	"compress/gzip"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// moved follows a log with one line and rotates it. The new file has one line,
// and reading has moved to it.
func moved(t *testing.T, change ...func(*File)) (path string, f *File, s *sink, stop func()) {
	t.Helper()
	path = newLog(t, "")
	f, s = testFile(t, path), &sink{}
	for _, c := range change {
		c(f)
	}
	stop = followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	wantTexts(t, s, "one", "new")
	return path, f, s, stop
}

func lastText(s *sink) string {
	got := texts(s)
	if len(got) == 0 {
		return ""
	}
	return got[len(got)-1]
}

func openDescriptors(t *testing.T, prefix string) (n int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		testenv.Skip(t, "no /proc")
	}
	for _, e := range entries {
		if to, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && strings.HasPrefix(to, prefix) {
			n++
		}
	}
	return n
}

// What is written to the old file after the move is read.
func TestFileLateLines(t *testing.T) {
	path, f, s, _ := moved(t)
	write(t, path+".1", "late\nhalf")
	wantTexts(t, s, "one", "new", "late")
	write(t, path, "newer\n")
	wantTexts(t, s, "one", "new", "late", "newer")
	write(t, path+".1", " of it\n")
	wantTexts(t, s, "one", "new", "late", "newer", "half of it")
	if got, want := f.Positions.Get(path+"#old"), posOf(t, path+".1", 20); got != want {
		t.Errorf("position of the old file %q, want %q", got, want)
	}
	noGap(t, s)
}

// The old file is watched for a time only. Then its half line is passed on.
func TestFileOldEnds(t *testing.T) {
	path, f, s, _ := moved(t, func(f *File) { f.keep = 500 * time.Millisecond })
	write(t, path+".1", "half")
	wantTexts(t, s, "one", "new", "half")
	waitFor(t, func() bool { return openDescriptors(t, path) == 1 })
	if got := f.Positions.Get(path + "#old"); !strings.HasPrefix(got, "done:") {
		t.Errorf("position of the old file %q", got)
	}
	noGap(t, s)
}

func TestFileOldEndsWhileWritten(t *testing.T) {
	path, f, s, _ := moved(t, func(f *File) { f.keep, f.linger = 100*time.Millisecond, 50*time.Millisecond })
	writer, err := os.OpenFile(path+".1", os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	defer func() { _ = writer.Close() }()
	waitFor(t, func() bool {
		_, err := writer.WriteString("x\n")
		must(t, err)
		return strings.HasPrefix(f.Positions.Get(path+"#old"), "done:") && len(s.allGaps()) > 0
	})
	wantGap(t, s, path, "still written")
}

// At the next rotation the old file is given up: one old file at most.
func TestFileOneOldFile(t *testing.T) {
	path, _, s, _ := moved(t)
	write(t, path+".1", "half")
	for i := range 3 {
		time.Sleep(3 * 20 * time.Millisecond) // longer than linger: nothing is written
		must(t, os.Rename(path+".1", fmt.Sprintf("%s.%d", path, 5-i)), os.Rename(path, path+".1"))
		write(t, path, fmt.Sprintf("n%d\n", i))
		waitFor(t, func() bool { return lastText(s) == fmt.Sprintf("n%d", i) })
	}
	wantTexts(t, s, "one", "new", "half", "n0", "n1", "n2")
	waitFor(t, func() bool { return openDescriptors(t, path) == 2 })
	noGap(t, s)
}

func TestFileRestartReadsOld(t *testing.T) {
	path, f, s, stop := moved(t)
	stop()
	write(t, path+".1", "while stopped\n")
	stop = followFile(t, f, s)
	wantTexts(t, s, "one", "new", "while stopped")
	write(t, path+".1", "and later\n")
	wantTexts(t, s, "one", "new", "while stopped", "and later")
	noGap(t, s)
	stop()
	must(t, os.Remove(path+".1"))
	followFile(t, f, s)
	wantGap(t, s, path, "rotated file")
	if got := f.Positions.Get(path + "#old"); got != "" {
		t.Errorf("position of the old file %q", got)
	}
}

// An old file that was given up is not read again after a restart, although it
// was written to after the log.
func TestFileRestartDoesNotReadOldAgain(t *testing.T) {
	path, f, s, stop := moved(t, func(f *File) { f.keep = 300 * time.Millisecond })
	write(t, path+".1", "late\n")
	wantTexts(t, s, "one", "new", "late")
	waitFor(t, func() bool { return strings.HasPrefix(f.Positions.Get(path+"#old"), "done:") })
	stop()
	followFile(t, f, s)
	looked(t, f, 3)
	must(t, os.Rename(path+".1", path+".2"), os.Rename(path, path+".1"))
	write(t, path, "newest\n")
	wantTexts(t, s, "one", "new", "late", "newest")
	noGap(t, s)
}

// gzipped replaces path with a compressed copy that has its time, as
// logrotate does.
func gzipped(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	info, err := os.Stat(path)
	must(t, err)
	out, err := os.Create(path + ".gz")
	must(t, err)
	z := gzip.NewWriter(out)
	_, err = z.Write(data)
	must(t, err, z.Close(), out.Close(), os.Chtimes(path+".gz", info.ModTime(), info.ModTime()), os.Remove(path))
}

func TestFileCompressedBetween(t *testing.T) {
	for name, c := range map[string]struct {
		middle string
		gap    bool
	}{"unread": {"lost\n", true}, "nothing between": {"", false}, "empty between": {"-", false}} {
		t.Run(name, func(t *testing.T) {
			path := newLog(t, "")
			f, s := testFile(t, path), &sink{}
			blocked, release := blockOn(s, "one")
			followFile(t, f, s)
			started(t, f)
			write(t, path, "one\n")
			<-blocked
			time.Sleep(20 * time.Millisecond) // for a later time of change
			must(t, os.Rename(path, path+".2"))
			write(t, path+".1", strings.TrimPrefix(c.middle, "-"))
			gzipped(t, path+".2") // read, so no loss
			if c.middle != "" {
				gzipped(t, path+".1")
			}
			write(t, path, "new\n")
			release()
			wantTexts(t, s, "one", "new")
			if c.gap {
				wantGap(t, s, path, "compressed")
			} else {
				noGap(t, s)
			}
		})
	}
}

// All was read, then the file was compressed while Sentry was stopped.
func TestFileRestartAfterCompression(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	stop()
	must(t, os.Rename(path, path+".1"))
	gzipped(t, path+".1")
	write(t, path, "")
	stop = followFile(t, f, s)
	write(t, path, "new\n")
	wantTexts(t, s, "one", "new")
	noGap(t, s)
	stop()
	write(t, path, "unread\n")
	must(t, os.Rename(path, path+".1"), os.Remove(path+".1.gz"))
	gzipped(t, path+".1")
	write(t, path, "newer\n")
	followFile(t, f, s)
	wantTexts(t, s, "one", "new", "newer")
	wantGap(t, s, path, "no longer")
}

func TestFileTooManyFiles(t *testing.T) {
	path := newLog(t, "")
	for i := range maxDirEntries + 100 {
		write(t, fmt.Sprintf("%s.zz%d", path, i), "")
	}
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	waitFor(t, func() bool { return lastText(s) == "new" })
	wantGap(t, s, path, "too many files")
}

// A file with a huge hole is not read byte by byte.
func TestFileHugeHole(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	must(t, os.Truncate(path, 1<<40), os.Rename(path, path+".1"))
	write(t, path, "ATTACK\n")
	wantTexts(t, s, "one", "ATTACK")
	wantGap(t, s, path, " bytes ")
	stop()
}

func TestFileHole(t *testing.T) {
	// huge would take for ever if the hole were read.
	for name, size := range map[string]int64{"small": 40 << 10, "large": 8 << 20, "huge": 1 << 40} {
		t.Run(name, func(t *testing.T) {
			path := newLog(t, "")
			f, s := testFile(t, path), &sink{}
			f.jumpAt = 1 << 50
			followFile(t, f, s)
			started(t, f)
			write(t, path, "one\n")
			wantTexts(t, s, "one")
			must(t, os.Truncate(path, size))
			write(t, path, "after the hole\nnext\n")
			wantTexts(t, s, "one", "after the hole", "next")
			noGap(t, s)
		})
	}
}

// A writer without O_APPEND goes on at its offset after copytruncate.
func TestFileNoAppendAfterTruncation(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	started(t, f)
	w, err := os.OpenFile(path, os.O_WRONLY, 0)
	must(t, err)
	defer func() { _ = w.Close() }()
	want := seq("line ", 1, 3000)
	_, err = w.WriteString(joined(want))
	must(t, err)
	wantTexts(t, s, want...)
	must(t, os.Truncate(path, 0))
	_, err = w.WriteString("after1\nafter2\n")
	must(t, err)
	wantTexts(t, s, append(want, "after1", "after2")...)
	wantGap(t, s, path, "truncated")
}

// More than jumpAt behind: the middle is not read.
func TestFileFarBehind(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.jumpAt, f.jumpKeep = 1<<20, 100
	blocked, release := blockOn(s, "one")
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	<-blocked
	write(t, path, joined(seq(strings.Repeat("n", 40), 1, 100000))+"last\n")
	release()
	waitFor(t, func() bool { return lastText(s) == "last" })
	wantGap(t, s, path, " bytes ")
	for _, text := range texts(s)[1:] {
		if text != "last" && !strings.HasPrefix(text, strings.Repeat("n", 40)) {
			t.Errorf("a broken line %q", text)
		}
	}
}

// A rotated file that is not finished in time is given up.
func TestFileRotatedBacklogTooLong(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.backlog = -1
	blocked, release := blockOn(s, "one")
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	<-blocked
	write(t, path, joined(seq(strings.Repeat("n", 1000), 1, 3*chunksPerLook*chunkSize/1000)))
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	release()
	waitFor(t, func() bool { return lastText(s) == "new" })
	wantGap(t, s, path, "not read to its end")
	if n := len(texts(s)); n > 2*chunksPerLook*chunkSize/1000+10 {
		t.Errorf("%d records", n)
	}
}

// For a container, no part of the path may be a symbolic link: the container
// could point it at a log of the host.
func TestFileContainerPathLinks(t *testing.T) {
	root := t.TempDir()
	dir, host := filepath.Join(root, "shared", "logs"), filepath.Join(root, "host")
	must(t, os.MkdirAll(dir, 0o700), os.MkdirAll(host, 0o700))
	write(t, filepath.Join(host, "access.log"), "")
	path := filepath.Join(dir, "access.log")
	write(t, path, "")
	f, s := testFile(t, path), &sink{}
	f.Trust, f.Container = TrustContainer, &synapsev1.Container{Name: "web"}
	followFile(t, f, s)
	started(t, f)
	write(t, path, "own\n")
	wantTexts(t, s, "own")
	must(t, os.Rename(dir, dir+".x"), os.Symlink(host, dir))
	write(t, filepath.Join(host, "access.log"), "HOST SECRET\n")
	waitFor(t, func() bool {
		ok, reason := f.State()
		return !ok && strings.Contains(reason, "symbolic link") && strings.Contains(reason, "real path") && strings.Contains(reason, dir)
	})
	looked(t, f, 5)
	wantTexts(t, s, "own")

	// A file of the host may be in a directory behind a link.
	h, hs := testFile(t, filepath.Join(dir, "access.log")), &sink{}
	followFile(t, h, hs)
	started(t, h)
	write(t, filepath.Join(host, "access.log"), "seen\n")
	wantTexts(t, hs, "seen")
}

// The flags of the open and the check after it are what keeps a link, a pipe
// and a device out, even if the look before it was passed.
func TestOpenLog(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "file"), "x")
	must(t, os.Symlink("file", filepath.Join(root, "link")), syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600))
	check := func(dir, name, want string) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			d, err := openDir(dir, false)
			if err != nil {
				done <- err
				return
			}
			defer d.close()
			file, _, err := d.open(name)
			if err == nil {
				_ = file.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(describe(filepath.Join(dir, name), err), want)) {
				t.Errorf("%s: %v, want %q", name, err, want)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the open hangs", name)
			// Lets the open return.
			w, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|unix.O_NONBLOCK, 0)
			if err == nil {
				_ = w.Close()
			}
		}
	}
	check(root, "file", "")
	check(root, "link", "symbolic link")
	check(root, "pipe", "named pipe")
	check("/dev", "null", "device")
}

// A file that was refilled, or a new one with the old inode, is recognized
// after a restart by the bytes before the position.
func TestFileRestartRefilled(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "aaaa\n")
	wantTexts(t, s, "aaaa")
	stop()
	must(t, os.Truncate(path, 0))
	write(t, path, "bbbb\ncccc\n")
	followFile(t, f, s)
	wantTexts(t, s, "aaaa", "bbbb", "cccc")
	wantGap(t, s, path, "truncated")
}

func TestFileRetriesWhenModeChanges(t *testing.T) {
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root reads every file")
	}
	path := newLog(t, "")
	must(t, os.Chmod(path, 0))
	f, s := testFile(t, path), &sink{}
	f.retry = time.Hour
	followFile(t, f, s)
	waitFor(t, func() bool { ok, _ := f.State(); return !ok })
	looked(t, f, 3)
	must(t, os.Chmod(path, 0o600))
	waitFor(t, func() bool { ok, _ := f.State(); return ok })
}

// A deleted log that does not come back is closed after a time.
func TestFileDeletedIsClosed(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.keep = 50 * time.Millisecond
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "one\nhalf")
	wantTexts(t, s, "one")
	must(t, os.Remove(path))
	wantTexts(t, s, "one", "half")
	waitFor(t, func() bool { return openDescriptors(t, path) == 0 })
	stop()
	write(t, path, "back\n")
	followFile(t, f, s)
	wantTexts(t, s, "one", "half", "back")
	noGap(t, s)
}

// Log lines and gaps of one kind come at most once a minute.
func TestFileLimitsLogAndGaps(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	log := &testenv.LogBuffer{}
	f.Log = slog.New(slog.NewTextHandler(log, nil))
	stop := followFile(t, f, s)
	started(t, f)
	for i := range 20 {
		must(t, os.Remove(path), os.Symlink("/nowhere", path))
		waitFor(t, func() bool { ok, _ := f.State(); return !ok })
		must(t, os.Remove(path))
		write(t, path, fmt.Sprintf("%d\n", i))
		waitFor(t, func() bool { ok, _ := f.State(); return ok })
	}
	if n := strings.Count(log.String(), "level="); n > 2 {
		t.Errorf("%d log lines:\n%s", n, log.String())
	}
	for i := range 20 {
		write(t, path, strings.Repeat("x", 100)+"\n")
		waitFor(t, func() bool { return strings.HasPrefix(lastText(s), "x") })
		must(t, os.Truncate(path, 0))
		write(t, path, fmt.Sprintf("t%d\n", i))
		waitFor(t, func() bool { return lastText(s) == fmt.Sprintf("t%d", i) })
	}
	stop()
	var truncated []Gap
	for _, g := range s.allGaps() {
		if strings.Contains(g.Reason, "truncated") {
			truncated = append(truncated, g)
		}
	}
	// One at once, and one for the others when Run ends.
	if len(truncated) != 2 || !strings.Contains(truncated[1].Reason, "19 times") || truncated[1].From.IsZero() {
		t.Errorf("gaps %+v", truncated)
	}
}

// Events of other files in the directory do not wake Run.
func TestFileOtherEvents(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.interval = time.Hour
	followFile(t, f, s)
	started(t, f)
	waitFor(t, func() bool { return f.looks.Load() > 0 })
	before := f.looks.Load()
	for range 100 {
		write(t, filepath.Join(filepath.Dir(path), "error.log"), "x\n")
	}
	time.Sleep(200 * time.Millisecond)
	if n := f.looks.Load(); n != before {
		t.Errorf("%d looks, want %d", n, before)
	}
	write(t, path, "own\n")
	wantTexts(t, s, "own")
}

func TestFileDefaults(t *testing.T) {
	var f File
	f.setDefaults()
	got := []time.Duration{f.interval, f.retry, f.merge, f.linger, f.maxLinger, f.keep, f.backlog, f.quiet}
	want := []time.Duration{2 * time.Second, 30 * time.Second, 100 * time.Millisecond, time.Second, 30 * time.Second, time.Hour, 10 * time.Minute, time.Minute}
	if !slices.Equal(got, want) || f.jumpAt != 1<<30 || f.jumpKeep != 1<<20 {
		t.Errorf("%v %d %d", got, f.jumpAt, f.jumpKeep)
	}
}

func TestFileGivesUpAFailingFile(t *testing.T) {
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		testenv.Skip(t, "no /proc")
	}
	path := newLog(t, "new\n")
	f, s := testFile(t, path), &sink{}
	f.setDefaults()
	tl := f.newTail(s)
	tl.cur = &reader{f: mem, key: path}
	defer tl.close()
	wait, err := tl.look(context.Background())
	if err != nil || wait == 0 {
		t.Fatal(wait, err)
	}
	wantGap(t, s, path, "reading")
	_, err = tl.look(context.Background())
	must(t, err)
	wantTexts(t, s, "new")
}

// Rotations that follow each other within one step of the clock of the file
// system.
func TestFileRotatedWithinATick(t *testing.T) {
	for range 20 {
		path := newLog(t, "")
		f, s := testFile(t, path), &sink{}
		stop := followFile(t, f, s)
		started(t, f)
		stop()
		write(t, path, "one\n")
		must(t, os.Rename(path, path+".2"))
		write(t, path, "lost\n")
		must(t, os.Rename(path, path+".1"))
		write(t, path, "new\n")
		stop = followFile(t, f, s)
		wantTexts(t, s, "one", "lost", "new")
		stop()
	}
}
