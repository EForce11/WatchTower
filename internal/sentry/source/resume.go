package source

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	oldSuffix  = "#old"  // of the name of the position of the old file
	donePrefix = "done:" // of that position, once the file was given up
)

// filePosition is a saved position.
type filePosition struct {
	ino   uint64
	off   int64
	hash  string // of the last bytes before off
	birth int64  // when the file was made, in ns since 1970; 0: unknown
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum[:4])
}

func parsePosition(s string) *filePosition {
	parts := strings.Split(s, ":")
	if len(parts) != 4 || len(parts[2]) != 8 {
		return nil
	}
	ino, err1 := strconv.ParseUint(parts[0], 10, 64)
	off, err2 := strconv.ParseInt(parts[1], 10, 64)
	birth, err3 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || off < 0 {
		return nil
	}
	return &filePosition{ino, off, parts[2], birth}
}

func (p *filePosition) String() string {
	return fmt.Sprintf("%d:%d:%s:%d", p.ino, p.off, p.hash, p.birth)
}

func (r *reader) position() *filePosition {
	if !r.birthRead {
		r.birth, r.birthRead = birthOf(r.f), true
	}
	return &filePosition{r.id.ino, r.off, hashOf(r.last), r.birth}
}

// birthOf returns when f was made, in ns since 1970, or 0 if the file system
// does not say so.
func birthOf(f *os.File) int64 {
	var st unix.Statx_t
	err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &st) //nolint:gosec // a descriptor fits
	if err != nil || st.Mask&unix.STATX_BTIME == 0 {
		return 0
	}
	return st.Btime.Sec*1e9 + int64(st.Btime.Nsec)
}

// save notes the position: nothing before it is left to read.
func (t *tail) save(r *reader) {
	r.saved = r.off
	t.Positions.Set(r.key, r.position().String())
}

// isFile reports whether f, which has the inode of the position, is its file.
// A new file can have got the inode of one that was removed, as on ext4. Before
// anything was read, only the time at which it was made tells them apart; if
// that is unknown, it is not taken for the same.
func (p *filePosition) isFile(f *os.File) bool {
	birth := birthOf(f)
	if p.birth == 0 || birth == 0 {
		return p.off > 0 && p.matches(f)
	}
	return p.birth == birth && p.matches(f)
}

// matches reports whether f has the same bytes before the offset: it is the
// file of the position, or a copy of it.
func (p *filePosition) matches(f *os.File) bool {
	b := make([]byte, min(p.off, checkLen))
	if info, err := f.Stat(); err != nil || info.Size() < p.off {
		return false
	}
	if _, err := f.ReadAt(b, p.off-int64(len(b))); err != nil {
		return false
	}
	return hashOf(b) == p.hash
}

// restore reads the saved position, and reports a gap if one was saved but is
// of no use.
func (t *tail) restore() {
	s := t.Positions.Get(t.Path)
	t.saved = parsePosition(s)
	switch {
	case t.saved != nil:
		t.oldSaved = true
	case s != "":
		t.gap("the saved position is not a file position", 0)
	case t.Positions.Damaged():
		t.gap("the saved positions are lost", 0)
	}
}

// restoreOld goes on with the rotated file that was still read. One that was
// given up is only remembered, so that it is not read again.
func (t *tail) restoreOld(d *dir) {
	t.oldSaved = false
	s, done := strings.CutPrefix(t.Positions.Get(t.Path+oldSuffix), donePrefix)
	p := parsePosition(s)
	if p == nil || p.ino == t.saved.ino {
		return
	}
	f, st := t.find(d, p)
	switch {
	case f != nil && done:
		t.done = append(t.done, readFile{idOf(&st), *p, timeOf(st.Mtim)})
		_ = f.Close()
	case f != nil:
		t.old = &reader{f: f, id: idOf(&st), key: t.Path + oldSuffix, until: t.now().Add(t.keep)}
		t.old.moveTo(p.off)
		t.old.saved = p.off
	case !done:
		t.gap("the rotated file that was still read is gone or changed", 0)
		t.Positions.Set(t.Path+oldSuffix, "")
	}
}

// find looks for the file of the position in the directory of the log. The
// name does not matter: inode and hash show the file.
func (t *tail) find(d *dir, p *filePosition) (*os.File, unix.Stat_t) {
	names, _, _ := d.names() // what could be listed is searched
	for _, name := range append(names, filepath.Base(t.Path)) {
		st, err := d.stat(name)
		if err != nil || st.Ino != p.ino || st.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		// The name may stand for another file by now, so look at what opened.
		f, got, err := d.open(name)
		if err != nil {
			continue
		}
		if got.Ino == p.ino && p.isFile(f) {
			return f, got
		}
		_ = f.Close()
	}
	return nil, unix.Stat_t{}
}

// open opens the file at Path for the first time.
func (t *tail) open() bool {
	base := filepath.Base(t.Path)
	d, err := openDir(filepath.Dir(t.Path), t.Container != nil)
	var st unix.Stat_t
	if err == nil {
		defer d.close()
		if t.oldSaved {
			t.restoreOld(d)
		}
		st, err = d.stat(base)
	}
	if err != nil {
		t.appeared = t.appeared || errors.Is(err, fs.ErrNotExist)
		t.setState(false, describe(t.Path, err))
		return false
	}
	f, st, ok := t.openLog(d, base, &st)
	if !ok {
		return false
	}
	t.setState(true, "")
	t.older = nil
	t.cur = &reader{f: f, id: idOf(&st), key: t.Path, changed: timeOf(st.Mtim)}
	switch {
	case t.saved != nil:
		t.resume(d)
	case t.appeared: // from its start
	default:
		t.cur.moveTo(endOfLines(f, st.Size))
	}
	t.save(t.cur)
	t.saved = nil
	return true
}

// resume goes on at the saved position, in the file at Path or in the one that
// it was saved for.
func (t *tail) resume(d *dir) {
	p := t.saved
	if t.cur.id.ino == p.ino && p.isFile(t.cur.f) {
		t.cur.moveTo(p.off)
		return
	}
	if f, st := t.find(d, p); f != nil {
		t.use(f, &st, p.off)
		return
	}
	t.gap("the file of the saved position is no longer there as it was: removed, compressed or truncated", 0)
	t.readAfter(d, p)
}

// use makes f the file that is read, from off.
func (t *tail) use(f *os.File, st *unix.Stat_t, off int64) {
	_ = t.cur.f.Close()
	t.cur = &reader{f: f, id: idOf(st), key: t.Path, changed: timeOf(st.Mtim)}
	t.cur.moveTo(off)
}

// readAfter goes on after the file of the position is lost: with the rotated
// files that are not compressed, and then the one at Path. Files up to the old
// one were read. A file that has the same bytes before the offset is a copy,
// as copytruncate makes it: reading goes on in it.
func (t *tail) readAfter(d *dir, p *filePosition) {
	all, _ := t.listRotated(d)
	var files []rotatedFile
	for i := range all {
		f := &all[i]
		id := idOf(&f.st)
		switch {
		case (t.old != nil && id == t.old.id) || t.isDone(d, f.name, id):
			files = files[:0]
		case !isCompressed(f.name) && id != t.cur.id:
			files = append(files, *f)
		}
	}
	first, off := 0, int64(0)
	for i := range files {
		f, _, err := d.open(files[i].name)
		if err != nil {
			continue
		}
		same := p.matches(f)
		_ = f.Close()
		if same {
			first, off = i, p.off
			break
		}
	}
	for i := first; i < len(files); i++ {
		if f, st, err := d.open(files[i].name); err == nil {
			t.use(f, &st, off)
			return
		}
		off = 0
	}
	t.goOn(t.cur)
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

// openLog opens a file of the log that st describes. If it cannot, it sets the
// state, and tries the same file again only after retry or when its
// permissions change.
func (t *tail) openLog(d *dir, name string, st *unix.Stat_t) (*os.File, unix.Stat_t, bool) {
	seen := refusalOf(st)
	if seen == t.refused.refusal && t.now().Before(t.refused.until) {
		return nil, *st, false
	}
	var f *os.File
	var got unix.Stat_t
	var err error
	if st.Mode&unix.S_IFMT != unix.S_IFREG { // not even opened
		err = notRegular(st.Mode)
	} else {
		f, got, err = d.open(name)
	}
	if err != nil {
		t.refused.refusal, t.refused.until = seen, t.now().Add(t.retry)
		t.setState(false, describe(t.Path, err))
		return nil, *st, false
	}
	return f, got, true
}

func timeOf(t unix.Timespec) time.Time { return time.Unix(int64(t.Sec), int64(t.Nsec)) } //nolint:unconvert // 32 bits elsewhere
