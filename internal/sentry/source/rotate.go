package source

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// compressed are the endings of rotated files that are not the log anymore,
// although one can have got the inode of the log.
var compressed = []string{".gz", ".bz2", ".xz", ".zst"}

const maxDone = 16 // files that were read and are remembered

// readFile is a file of the log that was read.
type readFile struct {
	id      fileID
	at      position3
	changed time.Time
}

func isCompressed(name string) bool {
	return slices.ContainsFunc(compressed, func(end string) bool { return strings.HasSuffix(name, end) })
}

// logNames returns the names in d that begin with that of the log, without it.
// cut: the directory has more entries than are looked at.
func (t *tail) logNames(d *dir) (names []string, cut bool) {
	base := filepath.Base(t.Path)
	all, cut, _ := d.names() // what could be read is searched
	for _, name := range all {
		if name != base && strings.HasPrefix(name, base) {
			names = append(names, name)
		}
	}
	return names, cut
}

// rotatedFile is a candidate for the file that is read next.
type rotatedFile struct {
	name string
	st   unix.Stat_t
}

// between returns the rotated files that were changed after the one that is
// read and are not read yet, the oldest first. lost counts the compressed
// ones among them that were changed before limit.
func (t *tail) between(d *dir, at *unix.Stat_t, limit time.Time) (files []rotatedFile, lost int, cut bool) {
	since := t.cur.changed
	names, cut := t.logNames(d)
	for _, name := range names {
		st, err := d.stat(name)
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size == 0 || timeOf(st.Mtim).Before(since) {
			continue
		}
		id := idOf(&st)
		switch {
		case isCompressed(name):
			if !timeOf(st.Mtim).After(limit) && !t.wasRead(d, name, timeOf(st.Mtim)) {
				lost++
			}
		case id == t.cur.id || id == idOf(at) || (t.old != nil && id == t.old.id) || t.isDone(d, name, id):
		default:
			files = append(files, rotatedFile{name, st})
		}
	}
	slices.SortFunc(files, func(a, b rotatedFile) int {
		if c := timeOf(a.st.Mtim).Compare(timeOf(b.st.Mtim)); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	return files, lost, cut
}

// wasRead reports whether a compressed file is a copy of one that was read: it
// has its time of change, or its length.
func (t *tail) wasRead(d *dir, name string, changed time.Time) bool {
	length, isGzip := gzipLength(d, name)
	if isGzip && length == 0 {
		return true // an empty file that was compressed holds no lines
	}
	same := func(at time.Time, off int64) bool {
		// Some tools keep whole seconds only.
		return changed.Equal(at) || (changed.Nanosecond() == 0 && changed.Unix() == at.Unix()) ||
			(isGzip && length == uint32(off)) //nolint:gosec // modulo 2^32
	}
	for _, r := range []*reader{t.cur, t.old} {
		if r == nil {
			continue
		}
		var st unix.Stat_t
		if unix.Fstat(int(r.f.Fd()), &st) == nil && same(timeOf(st.Mtim), r.off) { //nolint:gosec // a descriptor fits
			return true
		}
	}
	return slices.ContainsFunc(t.done, func(f readFile) bool { return same(f.changed, f.at.off) })
}

// isDone reports whether the file was read before. The inode alone does not
// say so: a new file may have got it.
func (t *tail) isDone(d *dir, name string, id fileID) bool {
	i := slices.IndexFunc(t.done, func(f readFile) bool { return f.id == id })
	if i < 0 {
		return false
	}
	f, _, err := d.open(name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return t.done[i].at.matches(f)
}

// rotation looks whether another file is at Path now, and moves on. more: the
// open file is not read to its end.
func (t *tail) rotation(ctx context.Context, more bool) (time.Duration, error) {
	base := filepath.Base(t.Path)
	d, err := openDir(filepath.Dir(t.Path), t.Container != nil)
	var st unix.Stat_t
	if err == nil {
		defer d.close()
		st, err = d.stat(base)
	}
	if err != nil {
		t.setState(false, describe(t.Path, err))
		if !errors.Is(err, fs.ErrNotExist) {
			return t.wait(more), nil
		}
		return t.wait(more), t.missing(ctx, more)
	}
	t.missingAt = time.Time{}
	if st.Mode&unix.S_IFMT == unix.S_IFREG && idOf(&st) == t.cur.id {
		t.rotatedAt, t.cur.changed = time.Time{}, timeOf(st.Mtim)
		t.setState(true, "")
		return t.wait(more), nil
	}
	f, st, ok := t.openLog(d, base, &st)
	if !ok {
		return t.wait(more), nil
	}
	_ = f.Close()
	t.setState(true, "")
	return t.leave(ctx, d, &st, more)
}

// leave decides whether reading moves from the open file to the next one, now
// that the file with at is at Path.
func (t *tail) leave(ctx context.Context, d *dir, at *unix.Stat_t, more bool) (time.Duration, error) {
	files, _, _ := t.between(d, at, time.Time{})
	// While the new file is empty, the writer may not have opened it yet.
	if (at.Size == 0 && len(files) == 0) || idOf(at) == t.cur.id {
		t.rotatedAt = time.Time{}
		return t.wait(more), nil
	}
	now := t.now()
	if t.rotatedAt.IsZero() {
		t.rotatedAt = now
	}
	waited := now.Sub(t.rotatedAt)
	keepOld := true
	switch {
	case more && waited < t.backlog:
		return 0, nil
	case more:
		t.gapRest(t.cur, "the rotated file was not read to its end in time")
		keepOld = false
	case now.Sub(t.cur.grownAt) < t.linger && waited < t.maxLinger:
		return min(t.linger, t.interval), nil
	}
	return t.moveOn(ctx, d, at, keepOld)
}

// moveOn opens the next file: the oldest rotated one that was not read, or the
// one at Path. The one that is read now becomes the old one if keep is true.
func (t *tail) moveOn(ctx context.Context, d *dir, at *unix.Stat_t, keep bool) (time.Duration, error) {
	files, _, _ := t.between(d, at, time.Time{})
	var next *reader
	limit := timeOf(at.Mtim)
	for i := range files {
		c := &files[i]
		f, st, err := d.open(c.name)
		if err != nil {
			t.gap("a rotated file cannot be read", c.st.Size)
			continue
		}
		next = &reader{f: f, id: idOf(&st), key: t.Path, changed: timeOf(st.Mtim)}
		limit = next.changed
		break
	}
	if next == nil {
		f, st, ok := t.openLog(d, filepath.Base(t.Path), at)
		if !ok {
			return t.interval, nil
		}
		next = &reader{f: f, id: idOf(&st), key: t.Path, changed: timeOf(st.Mtim)}
	}
	_, lost, cut := t.between(d, at, limit)
	if lost > 0 {
		t.gap("a rotated file was compressed before it was read", 0)
	}
	if cut {
		t.gap("there are too many files next to the log to find all rotated ones", 0)
	}
	var err error
	if keep {
		err = t.retire(ctx)
	} else {
		t.remember(t.cur)
		_ = t.cur.f.Close()
	}
	if err != nil {
		_ = next.f.Close()
		return 0, err
	}
	t.cur, t.rotatedAt = next, time.Time{}
	t.save(next)
	return 0, nil
}

// retire makes the file that is read the old one, and gives up the one that
// was old.
func (t *tail) retire(ctx context.Context) error {
	if err := t.dropOld(ctx); err != nil {
		return err
	}
	t.old = t.cur
	t.old.key, t.old.until = t.Path+oldSuffix, t.now().Add(t.keep)
	t.save(t.old) // before the position of the next file replaces that of this one
	return nil
}

// readOld reads what was added to the old file, and gives it up when its time
// is over.
func (t *tail) readOld(ctx context.Context) (more bool, err error) {
	if t.old == nil {
		return false, nil
	}
	if !t.now().Before(t.old.until) {
		return false, t.dropOld(ctx)
	}
	more, err = t.drain(ctx, t.old)
	if isReadError(err) {
		t.gap("reading the rotated file failed", 0)
		t.forgetOld()
		return false, nil
	}
	return more, err
}

// dropOld reads the old file a last time and closes it.
func (t *tail) dropOld(ctx context.Context) error {
	r := t.old
	if r == nil {
		return nil
	}
	more, err := t.drain(ctx, r)
	if err == nil && !more {
		err = t.flushLine(ctx, r)
	}
	switch {
	case isReadError(err):
		t.gap("reading the rotated file failed", 0)
	case err != nil:
		return err
	case more:
		t.gapRest(r, "the rotated file was not read to its end in time")
	case t.now().Sub(r.appended) < t.linger:
		t.gap("the rotated file is still written to and is no longer read", 0)
	}
	t.remember(r)
	t.forgetOld()
	return nil
}

// forgetOld closes the old file.
func (t *tail) forgetOld() {
	t.Positions.Set(t.old.key, donePrefix+t.old.position())
	_ = t.old.f.Close()
	t.old = nil
}

func (t *tail) gapRest(r *reader, kind string) {
	var rest int64
	if info, err := r.f.Stat(); err == nil {
		rest = max(0, info.Size()-r.off)
	}
	t.gap(kind, rest)
}

// remember notes that a file was read, so that it is not read again.
func (t *tail) remember(r *reader) {
	var st unix.Stat_t
	if unix.Fstat(int(r.f.Fd()), &st) != nil { //nolint:gosec // a descriptor fits
		return
	}
	f := readFile{id: r.id, at: position3{r.id.ino, r.off, hashOf(r.last)}, changed: timeOf(st.Mtim)}
	t.done = append(t.done, f)
	t.done = t.done[max(0, len(t.done)-maxDone):]
}

// missing closes a file that was removed and has not come back.
func (t *tail) missing(ctx context.Context, more bool) error {
	if t.missingAt.IsZero() {
		t.missingAt = t.now()
	}
	if more || t.now().Sub(t.missingAt) < t.keep {
		return nil
	}
	if err := t.flushLine(ctx, t.cur); err != nil && !isReadError(err) {
		return err
	}
	t.remember(t.cur)
	_ = t.cur.f.Close()
	t.cur, t.appeared, t.missingAt = nil, true, time.Time{}
	// So that a restart reads a new file from its start, without a gap.
	t.Positions.Set(t.Path, (&reader{}).position())
	return nil
}

// readFailed notes that the open file cannot be read. If another file has
// taken its place, it is given up, so that the new one is read.
func (t *tail) readFailed(err error) {
	t.setState(false, err.Error())
	d, derr := openDir(filepath.Dir(t.Path), t.Container != nil)
	if derr != nil {
		return
	}
	defer d.close()
	if st, serr := d.stat(filepath.Base(t.Path)); serr == nil && idOf(&st) != t.cur.id {
		t.gap("reading the rotated file failed", 0)
		_ = t.cur.f.Close()
		t.cur, t.appeared = nil, true
	}
}
