package source

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// aged sets the time of change of path to that many seconds after a fixed time
// in the past, so that the order does not depend on the clock of the file
// system.
func aged(t *testing.T, path string, seconds int) {
	t.Helper()
	at := time.Now().Add(-time.Hour).Truncate(time.Hour).Add(time.Duration(seconds) * time.Second)
	must(t, os.Chtimes(path, at, at))
}

// stoppedAfter follows a log, reads "one" and stops.
func stoppedAfter(t *testing.T) (path string, f *File, s *sink) {
	t.Helper()
	path = newLog(t, "")
	f, s = testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	stop()
	return path, f, s
}

// N1: with delaycompress, the file of the position is compressed and the one
// after it is not.
func TestFileRestartReadsAfterCompressed(t *testing.T) {
	for name, last := range map[string]string{"gzip of the same length": "x\n", "other": "longer than it\n"} {
		t.Run(name, func(t *testing.T) {
			path, f, s := stoppedAfter(t)
			must(t, os.Rename(path, path+".1"))
			write(t, path, "DAY TWO ATTACK\n")
			must(t, os.Rename(path+".1", path+".2"))
			gzipped(t, path+".2")
			must(t, os.Rename(path, path+".1"))
			write(t, path, last)
			followFile(t, f, s)
			wantTexts(t, s, "one", "DAY TWO ATTACK", strings.TrimSpace(last))
			wantGap(t, s, path, "no longer")
		})
	}
}

// N1: what is compressed is not known to be read, even if it has its length.
func TestFileRestartCompressedIsAGap(t *testing.T) {
	path, f, s := stoppedAfter(t)
	must(t, os.Rename(path, path+".1"))
	gzipped(t, path+".1")
	write(t, path, "new\n")
	followFile(t, f, s)
	wantTexts(t, s, "one", "new")
	wantGap(t, s, path, "no longer")
}

// N2: a folder that was away for longer than a deleted file is kept open.
func TestFileFolderReturns(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart=", restart), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "logs", "access.log")
			dir := filepath.Dir(path)
			must(t, os.Mkdir(dir, 0o700))
			write(t, path, "")
			f, s := testFile(t, path), &sink{}
			f.keep = 30 * time.Millisecond
			stop := followFile(t, f, s)
			started(t, f)
			write(t, path, "one\n")
			wantTexts(t, s, "one")
			must(t, os.Rename(path, path+".1"))
			write(t, path, "two\n")
			wantTexts(t, s, "one", "two")
			must(t, os.Rename(dir, dir+".away"))
			waitFor(t, func() bool { return openDescriptors(t, dir+".away") == 0 })
			if restart {
				stop()
			}
			must(t, os.Rename(dir+".away", dir))
			if restart {
				followFile(t, f, s)
			}
			write(t, path, "three\n")
			wantTexts(t, s, "one", "two", "three")
			looked(t, f, 5)
			wantTexts(t, s, "one", "two", "three")
			noGap(t, s)
		})
	}
}

// N2: a rotation that is undone.
func TestFileRotationUndone(t *testing.T) {
	path, f, s, _ := moved(t)
	write(t, path+".1", "late\n")
	wantTexts(t, s, "one", "new", "late")
	must(t, os.Rename(path+".1", path))
	write(t, path, "more\n")
	wantTexts(t, s, "one", "new", "late", "more")
	looked(t, f, 5)
	wantTexts(t, s, "one", "new", "late", "more")
	noGap(t, s)
}

// N3: other files with the name of the log in theirs, and copies.
func TestFileForeignFiles(t *testing.T) {
	long := strings.Repeat("a", 100)
	for name, other := range map[string]string{
		"backup":             ".bak",
		"another log":        ".err",
		"copy, fitting name": ".1",
	} {
		t.Run(name, func(t *testing.T) {
			path := newLog(t, "")
			f, s := testFile(t, path), &sink{}
			blocked, release := blockOn(s, long)
			followFile(t, f, s)
			started(t, f)
			write(t, path, long+"\n")
			<-blocked
			aged(t, path, 1)
			if other == ".1" {
				write(t, path+".1", long+"\n") // cp access.log access.log.1
				aged(t, path+".1", 2)
				must(t, os.Rename(path+".1", path+".2"), os.Rename(path, path+".3"))
			} else {
				write(t, path+other, "foreign\n")
				must(t, os.Rename(path, path+".1"))
			}
			write(t, path, "new\n")
			release()
			wantTexts(t, s, long, "new")
			looked(t, f, 5)
			wantTexts(t, s, long, "new")
			noGap(t, s)
		})
	}
}

// A file that only begins like the one before is no copy.
func TestFileSameBeginningIsNoCopy(t *testing.T) {
	header := "#" + strings.Repeat("h", 80)
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	blocked, release := blockOn(s, "a")
	followFile(t, f, s)
	started(t, f)
	write(t, path, header+"\na\n")
	<-blocked
	must(t, os.Rename(path, path+".2"))
	write(t, path+".1", header+"\nbb\n")
	write(t, path, "new\n")
	release()
	wantTexts(t, s, header, "a", header, "bb", "new")
	noGap(t, s)
}

// N3: logrotate can put the number before the extension.
func TestFileNumberBeforeExtension(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	stop()
	dir := filepath.Dir(path)
	write(t, path, "one\n")
	must(t, os.Rename(path, filepath.Join(dir, "access.2.log")))
	write(t, path, "two\n")
	must(t, os.Rename(path, filepath.Join(dir, "access.1.log")))
	write(t, path, "three\n")
	followFile(t, f, s)
	wantTexts(t, s, "one", "two", "three")
	noGap(t, s)
}

// N4: late lines make an older file the newer one by time.
func TestFileOrderByName(t *testing.T) {
	for name, names := range map[string][]string{
		"numbers": {".3", ".2", ".1"},
		"dates":   {"-20261230", "-20261231", "-20270101"},
	} {
		for _, running := range []bool{true, false} {
			t.Run(fmt.Sprint(name, " running=", running), func(t *testing.T) {
				path := newLog(t, "")
				f, s := testFile(t, path), &sink{}
				blocked, release := blockOn(s, "a")
				stop := followFile(t, f, s)
				started(t, f)
				write(t, path, "a\n")
				<-blocked
				if !running {
					release()
					wantTexts(t, s, "a")
					stop()
				}
				for i, line := range []string{"", "b", "c"} {
					if line != "" {
						write(t, path, line+"\n")
					}
					must(t, os.Rename(path, path+names[i]))
				}
				write(t, path, "d\n")
				aged(t, path+names[0], 5)
				aged(t, path+names[1], 9) // later than the newest
				aged(t, path+names[2], 7)
				release()
				if !running {
					followFile(t, f, s)
				}
				wantTexts(t, s, "a", "b", "c", "d")
				noGap(t, s)
			})
		}
	}
}

// N5: the folder is not there at the start.
func TestFileFolderMissingAtStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "access.log")
	must(t, os.Mkdir(dir, 0o700))
	write(t, path, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	must(t, os.Rename(path, path+".1"))
	write(t, path, "two\n")
	wantTexts(t, s, "one", "two")
	stop()
	must(t, os.Rename(dir, dir+".away"))
	followFile(t, f, s)
	waitFor(t, func() bool { ok, _ := f.State(); return !ok })
	write(t, filepath.Join(dir+".away", "access.log.1"), "late\n")
	must(t, os.Rename(dir+".away", dir))
	wantTexts(t, s, "one", "two", "late")
	noGap(t, s)
}

// Late lines of an empty newest rotated file are read.
func TestFileEmptyRotatedIsFollowed(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	blocked, release := blockOn(s, "one")
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	<-blocked
	must(t, os.Rename(path, path+".2"), os.WriteFile(path, nil, 0o600), os.Rename(path, path+".1"))
	write(t, path, "new\n")
	release()
	wantTexts(t, s, "one", "new")
	write(t, path+".1", "late\n")
	wantTexts(t, s, "one", "new", "late")
	noGap(t, s)
}

// logrotate without delaycompress: while the compressed file is written, the
// original is still there, so reading goes on. Later only the copy is left.
func TestFileGzipStillWritten(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	f.settle = time.Hour
	blocked, release := blockOn(s, "one")
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	<-blocked
	aged(t, path, 1)
	must(t, os.Rename(path, path+".1"))
	write(t, path+".1.gz", "half of a gzip file")
	write(t, path, "new\n")
	release()
	wantTexts(t, s, "one", "new")
	aged(t, path+".1.gz", 1) // done: it gets the time of the original
	must(t, os.Remove(path+".1"))
	looked(t, f, 10)
	write(t, path, "more\n")
	wantTexts(t, s, "one", "new", "more")
	noGap(t, s)
}

func TestFileFolderNotListed(t *testing.T) {
	if os.Geteuid() == 0 {
		testenv.Skip(t, "root lists every directory")
	}
	path, f, s, _ := moved(t, func(f *File) { f.quiet = time.Nanosecond })
	dir := filepath.Dir(path)
	noGap(t, s)
	must(t, os.Chmod(dir, 0o300))                  //nolint:gosec // entered, not listed
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // for the removal of the test
	must(t, os.Rename(path+".1", path+".2"), os.Rename(path, path+".1"))
	write(t, path, "newest\n")
	wantTexts(t, s, "one", "new", "newest")
	wantGap(t, s, path, "cannot all be seen")
	looked(t, f, 1)
}

// The time in which records are blocked does not count for the limit of a
// rotated file.
func TestFileBacklogWithSlowSink(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	var mu sync.Mutex
	var skew time.Duration
	f.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return time.Now().Add(skew)
	}
	s.onRecord = func(context.Context, Record) error {
		mu.Lock()
		defer mu.Unlock()
		skew += time.Second
		return nil
	}
	stop := followFile(t, f, s)
	started(t, f)
	stop()
	lines := seq(strings.Repeat("n", 1000), 1, 2*chunksPerLook*chunkSize/1000)
	write(t, path, joined(lines))
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	followFile(t, f, s)
	wantTexts(t, s, append(lines, "new")...)
	noGap(t, s)
}

// The log is rotated while its folder is away for longer than a deleted file
// is kept open.
func TestFileRotatedWhileAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "access.log")
	dir := filepath.Dir(path)
	must(t, os.Mkdir(dir, 0o700))
	write(t, path, "")
	f, s := testFile(t, path), &sink{}
	f.keep = 30 * time.Millisecond
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	must(t, os.Rename(dir, dir+".away"))
	waitFor(t, func() bool { return openDescriptors(t, dir+".away") == 0 })
	away := filepath.Join(dir+".away", "access.log")
	write(t, away, "two\n")
	must(t, os.Rename(away, away+".1"))
	write(t, away, "three\n")
	must(t, os.Rename(dir+".away", dir))
	wantTexts(t, s, "one", "two", "three")
	noGap(t, s)
}

// A file that is given up is older than what comes, also when its entry in
// done is gone.
func TestMoveOnRemembersWhatItGivesUp(t *testing.T) {
	path := newLog(t, "one\n")
	tl := testFile(t, path).newTail(&sink{})
	d, err := openDir(filepath.Dir(path), false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	f, st, err := d.open(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	tl.cur = &reader{f: f, id: idOf(&st), key: path, changed: timeOf(st.Mtim)}
	tl.older = map[fileID]time.Time{}
	defer tl.close()
	must(t, os.Rename(path, path+".1"))
	write(t, path, "new\n")
	at, err := d.stat(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.moveOn(context.Background(), d, &at, false); err != nil {
		t.Fatal(err)
	}
	if got, ok := tl.older[idOf(&st)]; tl.cur.id == idOf(&st) || !ok || !got.Equal(timeOf(st.Mtim)) {
		t.Errorf("older %v, want the file that was left", tl.older)
	}
	if err := f.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the file that was left is still open: %v", err)
	}
}

// On ext4 a new file can get the inode of one that was removed. At offset 0
// there is no content to compare.
func TestFileInodeUsedAgain(t *testing.T) {
	for name, birth := range map[string]int64{"another file": 1, "time unknown": 0} {
		t.Run(name, func(t *testing.T) {
			path := newLog(t, "new\n")
			f, s := testFile(t, path), &sink{}
			f.Positions.Set(path, (&filePosition{ino: inodeOf(t, path), hash: hashOf(nil), birth: birth}).String())
			followFile(t, f, s)
			wantTexts(t, s, "new")
			wantGap(t, s, path, "no longer there")
		})
	}
}

// The same for a file that was finished while it was empty.
func TestDoneInodeUsedAgain(t *testing.T) {
	path := newLog(t, "new\n")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	id := fileID{ino: inodeOf(t, path)}
	tl := testFile(t, path).newTail(&sink{})
	tl.done = []readFile{{id: id, at: filePosition{ino: id.ino, hash: hashOf(nil), birth: 1}}}
	if _, ok := tl.doneAt(id, f); ok {
		t.Error("another file counts as read")
	}
	tl.done[0].at.birth = birthOf(f)
	if _, ok := tl.doneAt(id, f); !ok && birthOf(f) != 0 {
		t.Error("the same file does not count as read")
	}
}
