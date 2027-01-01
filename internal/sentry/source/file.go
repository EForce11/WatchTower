package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fsnotify/fsnotify"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	chunkSize     = 64 << 10 // bytes read at once; more than a line can be long
	chunksPerLook = 64       // then the file at Path is looked at again
	checkLen      = 64       // bytes compared to notice a truncation
	maxDirEntries = 1000     // searched for the rotated file

	checkInterval = 2 * time.Second
	retryInterval = 30 * time.Second
	mergeDelay    = 100 * time.Millisecond
	// After a rotation, reading moves to the new file once it has data and the
	// old one has been quiet for lingerTime, but after maxLingerTime at last.
	lingerTime    = time.Second
	maxLingerTime = 30 * time.Second
)

// compressed are the endings of rotated files that are not the log anymore,
// although one can have got the inode of the log.
var compressed = []string{".gz", ".bz2", ".xz", ".zst"}

// File follows one log file, across rename and create and across truncation.
//
// Its position is "inode:offset". A restart goes on there, also in a rotated
// file in the same directory whose name begins with that of the log.
//
// What cannot be recognized:
//   - A truncation after which the file has grown past the offset again, if the
//     first bytes of the file and the last ones before the offset are as before.
//   - The same after a restart, whatever the bytes are: they are kept in memory
//     only. The same holds for a new file that got the inode of the old one.
//   - A truncation before anything of the file was read.
//   - Lines that were written to a rotated file after reading moved on.
//   - After several rotations between two looks, or while Sentry was stopped,
//     the files in between are not read. A gap says so if one of them is still
//     there with a later time of change.
//
// A File must not be copied, and Run must not be called twice at the same time.
type File struct {
	Path      string
	Trust     Trust
	Container *synapsev1.Container
	Syslog    bool // the lines have a syslog header
	Positions *Positions
	Log       *slog.Logger

	cut, skipped atomic.Uint64

	mu     sync.Mutex // protects the state
	known  bool
	ok     bool
	reason string

	// Replaced in tests. Zero: the defaults.
	interval, retry, merge, linger, maxLinger time.Duration
	now                                       func() time.Time
	newWatcher                                func() (*fsnotify.Watcher, error)
	looks                                     atomic.Uint64
}

// State says whether the file is read, and if not, why.
func (f *File) State() (ok bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.known {
		return false, "not looked at yet"
	}
	return f.ok, f.reason
}

// Discarded returns how many lines were cut to 16 KiB and how many were
// skipped: without a readable header or without text.
func (f *File) Discarded() (cut, skipped uint64) { return f.cut.Load(), f.skipped.Load() }

// setState notes the state and logs a change of it.
func (f *File) setState(ok bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.known && ok == f.ok && reason == f.reason {
		return
	}
	switch {
	case !ok:
		f.Log.Warn("log file is not read", "path", f.Path, "reason", reason)
	case f.known:
		f.Log.Info("log file is read again", "path", f.Path)
	}
	f.known, f.ok, f.reason = true, ok, reason
}

func (f *File) setDefaults() {
	if f.Log == nil {
		f.Log = slog.Default()
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&f.interval, checkInterval}, {&f.retry, retryInterval}, {&f.merge, mergeDelay},
		{&f.linger, lingerTime}, {&f.maxLinger, maxLingerTime},
	} {
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	if f.now == nil {
		f.now = time.Now
	}
	if f.newWatcher == nil {
		f.newWatcher = fsnotify.NewWatcher
	}
}

// Run follows the file until ctx ends and returns its error, or the error of
// out.Record. Without a saved position it starts at the end of the file, or at
// the start of a file that appears later.
func (f *File) Run(ctx context.Context, out Sink) error {
	f.setDefaults()
	t := &tail{File: f, out: out, buf: make([]byte, chunkSize)}
	t.restore()
	defer t.close()
	w := f.watch()
	defer w.stop()

	for {
		w.add()
		wait, err := t.look(ctx)
		f.looks.Add(1)
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if wait == 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		case <-w.wake:
			// Events that come during this time give one look.
			if err := sleep(ctx, f.merge); err != nil {
				return err
			}
		}
	}
}

// watcher wakes Run when the directory of the file changes. Without inotify,
// the check from time to time is all there is.
type watcher struct {
	file   *File
	dir    string
	n      *fsnotify.Watcher
	wake   chan struct{} // holds at most one event
	done   chan struct{}
	logged bool
}

func (f *File) watch() *watcher {
	w := &watcher{file: f, dir: filepath.Dir(f.Path), wake: make(chan struct{}, 1), done: make(chan struct{})}
	n, err := f.newWatcher()
	if err != nil {
		w.unavailable(err)
		close(w.done)
		return w
	}
	w.n = n
	go w.forward(filepath.Base(f.Path))
	return w
}

// forward merges the events of files whose name begins with base. It also
// takes the errors, such as a full queue of the kernel: then look as well.
func (w *watcher) forward(base string) {
	defer close(w.done)
	for {
		select {
		case e, ok := <-w.n.Events:
			if !ok {
				return
			}
			if e.Name != w.dir && !strings.HasPrefix(filepath.Base(e.Name), base) {
				continue
			}
		case _, ok := <-w.n.Errors:
			if !ok {
				return
			}
		}
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// add watches the directory. It is repeated, because the directory may appear
// or be replaced.
func (w *watcher) add() {
	if w.n == nil {
		return
	}
	if err := w.n.Add(w.dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		w.unavailable(err)
	}
}

func (w *watcher) unavailable(err error) {
	if !w.logged {
		w.logged = true
		w.file.Log.Warn("inotify is not available; the log file is only checked from time to time", "path", w.file.Path, "err", err)
	}
}

func (w *watcher) stop() {
	if w.n != nil {
		_ = w.n.Close()
	}
	<-w.done
}

// tail is the reading of one run.
type tail struct {
	*File
	out Sink
	buf []byte

	cur *os.File // nil: nothing open
	ino uint64
	off int64 // of the next line
	// head and last are the first bytes of the file and the last ones before
	// off, to notice that the file was truncated.
	head, last []byte
	discarding bool // in the rest of a line that was cut

	// The saved position, used when the file is first opened.
	saved    bool
	savedIno uint64
	savedOff int64
	appeared bool // the file was not there at first: read it from its start

	// A file that could not be opened is tried again after retry.
	failedIno uint64
	retryAt   time.Time

	// Whether a writer still uses the open file: its size, and when that grew.
	size      int64
	grownAt   time.Time
	rotatedAt time.Time // when another file with data was first seen at Path
}

// restore reads the saved position, and reports a gap if one was saved but is
// of no use.
func (t *tail) restore() {
	s := t.Positions.Get(t.Path)
	ino, off, ok := parsePosition(s)
	switch {
	case ok:
		t.saved, t.savedIno, t.savedOff = true, ino, off
	case s != "":
		t.gap("the saved position is not a file position")
	case t.Positions.Damaged():
		t.gap("the saved positions are lost")
	}
}

func parsePosition(s string) (ino uint64, off int64, ok bool) {
	a, b, _ := strings.Cut(s, ":")
	ino, err := strconv.ParseUint(a, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	off, err = strconv.ParseInt(b, 10, 64)
	return ino, off, err == nil && off >= 0
}

func (t *tail) position(off int64) string { return fmt.Sprintf("%d:%d", t.ino, off) }

// save notes the position without a record: nothing before it is left to read.
func (t *tail) save() { t.Positions.Set(t.Path, t.position(t.off)) }

func (t *tail) gap(reason string) {
	t.out.Gap(Gap{Source: t.Path, Reason: reason + "; an unknown number of lines may be missing", To: t.now()})
}

func (t *tail) close() {
	if t.cur != nil {
		_ = t.cur.Close()
		t.cur = nil
	}
}

// look reads what is new and follows a rotation. It returns how long to wait
// for the next look; 0: there is more to do at once.
func (t *tail) look(ctx context.Context) (time.Duration, error) {
	if t.cur == nil && !t.open() {
		return t.interval, nil
	}
	more, err := t.drain(ctx)
	var re readError
	switch {
	case errors.As(err, &re):
		t.readFailed(re)
		return t.interval, nil
	case err != nil:
		return 0, err
	case more:
		return 0, nil
	}
	return t.rotation(ctx)
}

// readFailed notes that the open file cannot be read. If another file has
// taken its place, it is given up, so that the new one is read.
func (t *tail) readFailed(err error) {
	t.setState(false, err.Error())
	if info, serr := os.Lstat(t.Path); serr == nil && inode(info) != t.ino {
		t.gap("reading the rotated file failed")
		t.close()
		t.reset()
		t.saved, t.appeared = false, true
	}
}

// reset forgets what was read: reading goes on at the start of a file.
func (t *tail) reset() {
	t.off, t.head, t.last, t.discarding = 0, nil, nil, false
	t.size, t.rotatedAt = 0, time.Time{}
}

// open opens the file at Path for the first time.
func (t *tail) open() bool {
	info, err := os.Lstat(t.Path)
	if err != nil {
		t.appeared = t.appeared || errors.Is(err, fs.ErrNotExist)
		t.setState(false, describe(t.Path, err))
		return false
	}
	f, ino, size, ok := t.openRegular(info)
	if !ok {
		return false
	}
	t.setState(true, "")
	t.cur, t.ino = f, ino
	switch {
	case t.saved:
		t.resume()
	case t.appeared:
		t.save()
	default:
		t.off = endOfLines(f, size)
		t.load()
		t.save()
	}
	return true
}

// resume goes on at the saved position, in the file at Path or in the rotated
// one that it was saved for.
func (t *tail) resume() {
	if t.ino != t.savedIno {
		old := t.findRotated()
		if old == nil {
			t.gap("the file of the saved position is no longer there or was compressed")
			t.save()
			return
		}
		_ = t.cur.Close()
		t.cur, t.ino = old, t.savedIno
	}
	t.off = t.savedOff
	t.load()
}

// findRotated looks for the file with the saved inode next to Path.
func (t *tail) findRotated() *os.File {
	dir, base := filepath.Split(t.Path)
	for _, info := range logFiles(filepath.Clean(dir), base) {
		if inode(info) != t.savedIno || isCompressed(info.Name()) {
			continue
		}
		// The name may stand for another file by now, so look at what opened.
		found, got, err := openFile(filepath.Join(dir, info.Name()))
		if err != nil {
			continue
		}
		if inode(got) == t.savedIno {
			return found
		}
		_ = found.Close()
	}
	return nil
}

// skipsFiles reports whether the log was rotated more than once: a file of the
// log other than the open one and the next one was written after the open one.
func (t *tail) skipsFiles(next uint64) bool {
	open, err := t.cur.Stat()
	if err != nil {
		return false
	}
	dir, base := filepath.Split(t.Path)
	return slices.ContainsFunc(logFiles(filepath.Clean(dir), base), func(info os.FileInfo) bool {
		ino := inode(info)
		return ino != t.ino && ino != next && info.ModTime().After(open.ModTime())
	})
}

// logFiles returns the regular files in dir whose names begin with base, but
// are not base. It looks at no more than maxDirEntries entries.
func logFiles(dir, base string) []os.FileInfo {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0) //nolint:gosec // the configured log folder
	if err != nil {
		return nil
	}
	defer func() { _ = d.Close() }()
	entries, _ := d.ReadDir(maxDirEntries) // what could be read is searched
	var files []os.FileInfo
	for _, e := range entries {
		if e.Name() == base || !strings.HasPrefix(e.Name(), base) {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			files = append(files, info)
		}
	}
	return files
}

func isCompressed(name string) bool {
	for _, end := range compressed {
		if strings.HasSuffix(name, end) {
			return true
		}
	}
	return false
}

// endOfLines is where the unfinished line at the end of the file begins. In a
// line that is longer than a record can be, it is the end of the file.
func endOfLines(f *os.File, size int64) int64 {
	b := make([]byte, min(size, maxText+1))
	n, _ := f.ReadAt(b, size-int64(len(b)))
	if i := bytes.LastIndexByte(b[:n], '\n'); i >= 0 {
		return size - int64(len(b)) + int64(i) + 1
	}
	if size <= maxText {
		return 0
	}
	return size
}

// load reads head and last for a start at off. A position that is not behind a
// newline is in a line that was cut.
func (t *tail) load() {
	n := min(t.off, checkLen)
	head, last := make([]byte, n), make([]byte, n)
	_, err1 := t.cur.ReadAt(head, 0)
	_, err2 := t.cur.ReadAt(last, t.off-n)
	if err1 != nil || err2 != nil {
		return // shorter than the position: drain finds it truncated
	}
	t.head, t.last = head, last
	t.discarding = n > 0 && last[n-1] != '\n'
}

type readError struct{ err error }

func (e readError) Error() string { return "read failed: " + e.err.Error() }

// drain reads the open file. more: it stopped before the end.
func (t *tail) drain(ctx context.Context) (more bool, err error) {
	for range chunksPerLook {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		n, err := t.cur.ReadAt(t.buf, t.off)
		if err != nil && !errors.Is(err, io.EOF) {
			return false, readError{err}
		}
		// After the read: then a truncation before it is sure to be seen.
		truncated, err := t.truncated()
		if err != nil {
			return false, readError{err}
		}
		if truncated {
			t.reset()
			t.gap("the file was truncated")
			t.save()
			continue
		}
		used, err := t.lines(ctx, t.buf[:n])
		if err != nil {
			return false, err
		}
		if used == 0 || n < len(t.buf) {
			return false, nil
		}
	}
	return true, nil
}

// truncated reports whether the file no longer is what was read up to off. It
// also notes that the file grew.
func (t *tail) truncated() (bool, error) {
	info, err := t.cur.Stat()
	if err != nil {
		return false, err
	}
	if info.Size() < t.off {
		return true, nil
	}
	if info.Size() > t.size {
		t.size, t.grownAt = info.Size(), t.now()
	}
	var b [checkLen]byte
	for _, c := range []struct {
		want []byte
		at   int64
	}{{t.head, 0}, {t.last, t.off - int64(len(t.last))}} {
		n, err := t.cur.ReadAt(b[:len(c.want)], c.at)
		if err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		if !bytes.Equal(b[:n], c.want) {
			return true, nil
		}
	}
	return false, nil
}

// lines passes on the complete lines of data, which begins at off, and moves
// off behind them.
func (t *tail) lines(ctx context.Context, data []byte) (used int, err error) {
	for used < len(data) {
		rest := data[used:]
		i := bytes.IndexByte(rest, '\n')
		var n int
		switch {
		case t.discarding:
			n = len(rest)
			if i >= 0 {
				n, t.discarding = i+1, false
			}
		case i >= 0 && i <= maxText:
			n = i + 1
			if err := t.emit(ctx, rest[:i], t.off+int64(n)); err != nil {
				return used, err
			}
		case len(rest) > maxText:
			n = maxText
			if err := t.emit(ctx, rest[:n], t.off+int64(n)); err != nil {
				return used, err
			}
			t.cut.Add(1)
			t.discarding = true
		default:
			return used, nil // a half line
		}
		t.advance(rest[:n])
		used += n
	}
	return used, nil
}

func (t *tail) advance(b []byte) {
	t.off += int64(len(b))
	t.head = append(t.head, b[:min(len(b), checkLen-len(t.head))]...)
	t.last = append(t.last, b[max(0, len(b)-checkLen):]...)
	t.last = append(t.last[:0], t.last[max(0, len(t.last)-checkLen):]...)
}

// emit passes on a line; end is the offset behind it.
func (t *tail) emit(ctx context.Context, line []byte, end int64) error {
	r, ok := t.record(bytes.TrimSuffix(line, []byte("\r")))
	if !ok {
		return nil
	}
	r.Pos = t.position(end)
	if err := t.out.Record(ctx, r); err != nil {
		return err
	}
	t.Positions.Set(t.Path, r.Pos)
	return nil
}

// record turns a line into a record. An empty line gives none.
func (t *tail) record(line []byte) (Record, bool) {
	if len(line) == 0 {
		return Record{}, false
	}
	r := Record{Source: t.Path, Trust: t.Trust, Container: t.Container, Time: t.now()}
	ok := true
	if t.Syslog {
		r.Program, r.PID, r.Time, line, ok = syslogHeader(line, r.Time)
	}
	r.Text = cleanText(line, maxText)
	if !ok || strings.Trim(r.Text, string(utf8.RuneError)+" \t") == "" {
		t.skipped.Add(1)
		return Record{}, false
	}
	return r, true
}

// rotation looks whether another file is at Path now, and moves to it.
func (t *tail) rotation(ctx context.Context) (time.Duration, error) {
	info, err := os.Lstat(t.Path)
	if err != nil {
		t.setState(false, describe(t.Path, err))
		return t.interval, nil
	}
	if info.Mode().IsRegular() && inode(info) == t.ino {
		t.rotatedAt = time.Time{}
		t.setState(true, "")
		return t.interval, nil
	}
	next, ino, size, ok := t.openRegular(info)
	if !ok {
		return t.interval, nil
	}
	t.setState(true, "")
	wait, move, err := t.leave(ctx, ino, size)
	if !move {
		_ = next.Close()
		var re readError
		if errors.As(err, &re) {
			t.readFailed(re)
			return t.interval, nil
		}
		return wait, err
	}
	if t.skipsFiles(ino) {
		t.gap("the log was rotated more than once, and the files in between are not read")
	}
	t.close()
	t.reset()
	t.cur, t.ino = next, ino
	t.save()
	return 0, nil
}

// leave decides whether reading moves from the open file to the one with this
// inode and size, and reads the rest of the open one if so. Otherwise it says
// how long to wait.
func (t *tail) leave(ctx context.Context, ino uint64, size int64) (wait time.Duration, move bool, err error) {
	// While the new file is empty, the writer may not have opened it yet.
	if size == 0 || ino == t.ino {
		t.rotatedAt = time.Time{}
		return t.interval, false, nil
	}
	now := t.now()
	if t.rotatedAt.IsZero() {
		t.rotatedAt = now
	}
	written := now.Sub(t.grownAt) < t.linger
	overdue := now.Sub(t.rotatedAt) >= t.maxLinger
	if written && !overdue {
		return min(t.linger, t.interval), false, nil
	}
	// What was written before the new file got its data.
	more, err := t.finish(ctx)
	if err != nil || more {
		return 0, false, err
	}
	if written {
		t.gap("the rotated file was still written to when reading moved to the new one")
	}
	return 0, true, nil
}

// finish reads the rest of a rotated file, also a last line without a newline.
// more: there is more to read first.
func (t *tail) finish(ctx context.Context) (more bool, err error) {
	more, err = t.drain(ctx)
	if err != nil || more || t.discarding {
		return more, err
	}
	n, err := t.cur.ReadAt(t.buf[:maxText], t.off)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, readError{err}
	}
	switch {
	case n == 0:
		return false, nil
	case bytes.IndexByte(t.buf[:n], '\n') >= 0: // written just now
		return true, nil
	}
	if err := t.emit(ctx, t.buf[:n], t.off+int64(n)); err != nil {
		return false, err
	}
	t.advance(t.buf[:n])
	return false, nil
}

// openRegular opens the file at Path, which info describes, if it can be read
// as a log. Otherwise it sets the state, and tries the same file again only
// after retry.
func (t *tail) openRegular(info os.FileInfo) (f *os.File, ino uint64, size int64, ok bool) {
	seen := inode(info)
	if seen == t.failedIno && t.now().Before(t.retryAt) {
		return nil, 0, 0, false
	}
	var err error
	if !info.Mode().IsRegular() { // not even opened
		err = notRegular(info.Mode())
	} else {
		f, info, err = openFile(t.Path)
	}
	if err != nil {
		t.failedIno, t.retryAt = seen, t.now().Add(t.retry)
		t.setState(false, describe(t.Path, err))
		return nil, 0, 0, false
	}
	t.failedIno = 0
	return f, inode(info), info.Size(), true
}

// openFile opens a regular file. It follows no link and does not wait for the
// writer of a pipe.
func openFile(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) //nolint:gosec // the configured log
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = notRegular(info.Mode())
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func notRegular(m os.FileMode) error {
	kind := "special file"
	switch {
	case m&os.ModeSymlink != 0:
		kind = "symbolic link"
	case m&os.ModeNamedPipe != 0:
		kind = "named pipe"
	case m&os.ModeDevice != 0:
		kind = "device"
	case m&os.ModeSocket != 0:
		kind = "socket"
	case m.IsDir():
		kind = "directory"
	}
	return fmt.Errorf("the path is a %s, not a regular file", kind)
}

// describe says why path cannot be read. If the permissions are the reason, it
// names those of the file, or of its directory if the file cannot be seen.
func describe(path string, err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "the file does not exist"
	case errors.Is(err, syscall.ELOOP):
		return notRegular(os.ModeSymlink).Error()
	case !errors.Is(err, fs.ErrPermission):
		return err.Error()
	}
	what := "file"
	info, serr := os.Lstat(path)
	if serr != nil {
		what = "directory"
		info, serr = os.Stat(filepath.Dir(path))
	}
	if serr != nil {
		return "permission denied"
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "permission denied"
	}
	owner, group := strconv.FormatUint(uint64(st.Uid), 10), strconv.FormatUint(uint64(st.Gid), 10)
	if u, err := user.LookupId(owner); err == nil {
		owner = u.Username
	}
	if g, err := user.LookupGroupId(group); err == nil {
		group = g.Name
	}
	return fmt.Sprintf("permission denied (%s: owner %s, group %s, mode %04o)", what, owner, group, info.Mode().Perm())
}

func inode(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}
