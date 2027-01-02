package source

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

const maxDone = 16 // files that were read and are remembered

// readFile is a file of the log that was read.
type readFile struct {
	id      fileID
	at      filePosition
	changed time.Time
}

// noteOlder remembers the rotated files that lie next to the open file while
// it is at Path. They are older than it, whatever their names say.
func (t *tail) noteOlder(d *dir) {
	var st unix.Stat_t
	if unix.Fstat(d.fd, &st) != nil {
		return
	}
	changed := timeOf(st.Mtim)
	if t.older != nil && changed.Equal(t.olderAsOf) {
		return // the directory is as it was
	}
	files, _ := t.listRotated(d)
	again, _ := t.listRotated(d)
	// While files are renamed, a list can miss one. And if the log itself was
	// rotated meanwhile, it can hold newer files.
	if at, err := d.stat(filepath.Base(t.Path)); err != nil || idOf(&at) != t.cur.id || !sameFiles(files, again) {
		return
	}
	// What was seen before stays older, also if this list misses it.
	if t.older == nil || len(t.older) > maxDirEntries {
		t.older = make(map[fileID]time.Time, len(files))
	}
	for i := range files {
		t.older[idOf(&files[i].st)] = timeOf(files[i].st.Mtim)
	}
	// A change within the same step of the clock would not show.
	t.olderAsOf = time.Time{}
	if t.now().Sub(changed) > time.Second {
		t.olderAsOf = changed
	}
}

// isOlder reports whether f was there beside the open file at Path, or is the
// compressed copy of such a file.
func (t *tail) isOlder(f *rotatedFile) bool {
	changed := timeOf(f.st.Mtim)
	if at, ok := t.older[idOf(&f.st)]; ok && at.Equal(changed) {
		return true // the time tells a new file with an old inode apart
	}
	if !isCompressed(f.name) {
		return false
	}
	for _, at := range t.older {
		if sameTime(changed, at) {
			return true
		}
	}
	return false
}

// sameTime compares the time of a compressed file with that of its original.
// Some tools keep whole seconds only.
func sameTime(copied, original time.Time) bool {
	return copied.Equal(original) || (copied.Nanosecond() == 0 && copied.Unix() == original.Unix())
}

// place returns where the open file is among the rotated ones, or -1. If it is
// gone, its compressed copy stands for it.
func (t *tail) place(files []rotatedFile) int {
	if i := slices.IndexFunc(files, func(f rotatedFile) bool { return idOf(&f.st) == t.cur.id }); i >= 0 {
		return i
	}
	var st unix.Stat_t
	if unix.Fstat(int(t.cur.f.Fd()), &st) != nil { //nolint:gosec // a descriptor fits
		return -1
	}
	return slices.IndexFunc(files, func(f rotatedFile) bool {
		return isCompressed(f.name) && sameTime(timeOf(f.st.Mtim), timeOf(st.Mtim))
	})
}

// newer returns the rotated files that came after the open one and are not
// read, the oldest first. The compressed ones among them are lines that are
// lost, if they are before the next file that can be read.
func (t *tail) newer(d *dir, at *unix.Stat_t) (files []rotatedFile, complete bool) {
	all, complete := t.listRotated(d)
	me := t.place(all)
	if me >= 0 {
		form := all[me].form
		t.cur.form = &form
	}
	for i := range all {
		f := &all[i]
		// A file that was not there beside the open one at Path is newer than
		// it, whatever its name says about its place.
		_, seen := t.older[idOf(&f.st)]
		after := i > me || (i < me && t.older != nil && !seen && !isCompressed(f.name))
		if after && t.cameAfter(d, f, at, me >= 0) {
			files = append(files, all[i])
		}
	}
	return files, complete
}

// cameAfter reports whether f, which may be newer than the open file, is newer
// than it and not read. placed: the open file has a name among them.
func (t *tail) cameAfter(d *dir, f *rotatedFile, at *unix.Stat_t, placed bool) bool {
	changed, id := timeOf(f.st.Mtim), idOf(&f.st)
	switch {
	case t.isOlder(f):
		return false
	// Without a name of its own and without knowing what was there before it,
	// only the time says what came after it.
	case !placed && t.older == nil && changed.Before(t.cur.changed):
		return false
	case t.cur.form != nil && !t.cur.form.sameForm(f.form):
		return false
	case isCompressed(f.name):
		return f.st.Size > 0 && !t.wasRead(changed)
	}
	return id != t.cur.id && id != idOf(at) && (t.old == nil || id != t.old.id) && !t.isDone(d, f.name, id)
}

// wasRead reports whether a compressed file is a copy of one that was seen
// being read: it has its time of change.
func (t *tail) wasRead(changed time.Time) bool {
	same := func(at time.Time) bool { return sameTime(changed, at) }
	for _, r := range []*reader{t.cur, t.old} {
		if r == nil {
			continue
		}
		var st unix.Stat_t
		if unix.Fstat(int(r.f.Fd()), &st) == nil && same(timeOf(st.Mtim)) { //nolint:gosec // a descriptor fits
			return true
		}
	}
	return slices.ContainsFunc(t.done, func(f readFile) bool { return same(f.changed) })
}

// isDone reports whether the file was read before. The inode alone does not
// say so: a new file may have got it.
func (t *tail) isDone(d *dir, name string, id fileID) bool {
	if !slices.ContainsFunc(t.done, func(f readFile) bool { return f.id == id }) {
		return false
	}
	f, _, err := d.open(name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	_, ok := t.doneAt(id, f)
	return ok
}

// doneAt returns how far the file f was read, if it was read before.
func (t *tail) doneAt(id fileID, f *os.File) (int64, bool) {
	for i := len(t.done) - 1; i >= 0; i-- {
		if t.done[i].id == id && t.done[i].at.matches(f) {
			return t.done[i].at.off, true
		}
	}
	return 0, false
}

// goOn moves r to where reading of its file stopped, if it was read before: a
// file can come back to Path.
func (t *tail) goOn(r *reader) {
	if t.old != nil && t.old.id == r.id {
		p := filePosition{t.old.id.ino, t.old.off, hashOf(t.old.last)}
		if p.matches(r.f) {
			r.moveTo(p.off)
			_ = t.old.f.Close()
			t.old = nil
			t.Positions.Set(t.Path+oldSuffix, "")
			return
		}
	}
	if off, ok := t.doneAt(r.id, r.f); ok {
		r.moveTo(off)
	}
}

// isCopy reports whether f, of this size, is a copy of what was read of the
// open file: it begins the same, and is the same where the shorter one ends. A
// short file is read.
func (t *tail) isCopy(f *os.File, size int64) bool {
	end := min(size, t.cur.off)
	if len(t.cur.head) < checkLen || end < checkLen {
		return false
	}
	var head, a, b [checkLen]byte
	_, err1 := f.ReadAt(head[:], 0)
	_, err2 := f.ReadAt(a[:], end-checkLen)
	_, err3 := t.cur.f.ReadAt(b[:], end-checkLen)
	err := errors.Join(err1, err2, err3)
	return (err == nil || errors.Is(err, io.EOF)) && bytes.Equal(head[:], t.cur.head) && a == b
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
		t.noteOlder(d)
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
	files, _ := t.newer(d, at)
	// While the new file is empty, the writer may not have opened it yet.
	if (at.Size == 0 && len(files) == 0) || idOf(at) == t.cur.id {
		t.rotatedAt = time.Time{}
		return t.wait(more), nil
	}
	now := t.now()
	if t.rotatedAt.IsZero() {
		t.rotatedAt, t.spent = now, 0
	}
	keepOld := true
	switch {
	case more && t.spent < t.backlog:
		return 0, nil
	case more:
		t.gapRest(t.cur, "the rotated file was not read to its end in time")
		keepOld = false
	case now.Sub(t.cur.grownAt) < t.linger && now.Sub(t.rotatedAt) < t.maxLinger:
		return min(t.linger, t.interval), nil
	}
	return t.moveOn(ctx, d, at, keepOld)
}

// moveOn opens the next file: the oldest rotated one that is not read, or the
// one at Path. The one that is read now becomes the old one if keep is true.
func (t *tail) moveOn(ctx context.Context, d *dir, at *unix.Stat_t, keep bool) (time.Duration, error) {
	files, complete := t.newer(d, at)
	// A rotation during the look can hide a file, and moving past it would lose
	// it. So look twice, unless the directory never rests.
	if !t.same(d, at, files) {
		if t.now().Sub(t.rotatedAt) < t.maxLinger {
			return min(t.linger, t.interval), nil
		}
		complete = false
	}
	next, lost, again := t.nextRotated(d, files)
	if again {
		return min(t.linger, t.interval), nil
	}
	if next == nil {
		base := filepath.Base(t.Path)
		t.opening(base)
		f, st, ok := t.openLog(d, base, at)
		if !ok {
			return t.interval, nil
		}
		if idOf(&st) != idOf(at) {
			_ = f.Close()
			return min(t.linger, t.interval), nil
		}
		next = &reader{f: f, id: idOf(&st), key: t.Path, changed: timeOf(st.Mtim)}
		t.goOn(next)
	}
	if lost {
		t.gap("a rotated file was compressed before it was read", 0)
	}
	if !complete {
		t.gap("the files next to the log cannot all be seen", 0)
	}
	left := t.cur
	var err error
	if keep {
		err = t.retire(ctx)
	} else {
		t.remember(t.cur)
	}
	if err != nil {
		_ = next.f.Close()
		return 0, err
	}
	// What was left is older than what comes. A new file has no form yet.
	if t.older != nil {
		var st unix.Stat_t
		if unix.Fstat(int(left.f.Fd()), &st) == nil { //nolint:gosec // a descriptor fits
			t.older[left.id] = timeOf(st.Mtim)
		}
		t.olderAsOf = time.Time{}
	}
	if !keep {
		_ = left.f.Close()
	}
	next.form = left.form
	t.cur, t.rotatedAt = next, time.Time{}
	t.save(next)
	return 0, nil
}

func (t *tail) opening(name string) {
	if t.beforeOpen != nil {
		t.beforeOpen(name)
	}
}

// nextRotated opens the first of files that can be read. lost: a compressed
// one before it was not read. again: what was looked at has changed, or is not
// complete yet.
func (t *tail) nextRotated(d *dir, files []rotatedFile) (next *reader, lost, again bool) {
	for i := range files {
		c := &files[i]
		if isCompressed(c.name) {
			// One that is still being written does not have its time yet.
			if t.now().Sub(timeOf(c.st.Mtim)).Abs() < t.settle {
				return nil, false, true
			}
			lost = true
			continue
		}
		t.opening(c.name)
		f, st, err := d.open(c.name)
		switch {
		case errors.Is(err, fs.ErrNotExist) || (err == nil && idOf(&st) != idOf(&c.st)):
			// Rotated since the look.
			if err == nil {
				_ = f.Close()
			}
			return nil, false, true
		case err != nil:
			t.gap("a rotated file cannot be read", c.st.Size)
		case t.isCopy(f, st.Size):
			_ = f.Close()
		default:
			return &reader{f: f, id: idOf(&st), key: t.Path, changed: timeOf(st.Mtim)}, lost, false
		}
	}
	return nil, lost, false
}

// same reports whether the same file is still at Path and the same files are
// still newer than the open one.
func (t *tail) same(d *dir, at *unix.Stat_t, files []rotatedFile) bool {
	again, _ := t.newer(d, at)
	st, err := d.stat(filepath.Base(t.Path))
	return err == nil && idOf(&st) == idOf(at) && sameFiles(files, again)
}

func sameFiles(a, b []rotatedFile) bool {
	return slices.EqualFunc(a, b, func(x, y rotatedFile) bool {
		return x.name == y.name && idOf(&x.st) == idOf(&y.st)
	})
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
	f := readFile{id: r.id, at: filePosition{r.id.ino, r.off, hashOf(r.last)}, changed: timeOf(st.Mtim)}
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
	// What comes back is treated as after a restart: the log may have been
	// rotated meanwhile.
	t.saved = &filePosition{t.cur.id.ino, t.cur.off, hashOf(t.cur.last)}
	_ = t.cur.f.Close()
	t.cur, t.missingAt = nil, time.Time{}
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
