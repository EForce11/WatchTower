package source

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	chunkSize     = 64 << 10 // bytes read at once; more than a line can be long
	chunksPerLook = 64       // then the file at Path is looked at again
	checkLen      = 64       // bytes compared to notice a truncation
	nulRun        = 512      // zeros that end a line that was cut
)

// reader is an open log file and how far it was read.
type reader struct {
	f   *os.File
	id  fileID
	key string // the name of its position in Positions

	off   int64 // of the next line
	saved int64 // the offset of the saved position
	// head and last are the first bytes of the file and the last ones before
	// off, to notice that the file was truncated.
	head, last []byte
	discarding bool // in the rest of a line that was cut

	birth     int64 // see birthOf
	birthRead bool

	// Whether a writer still uses the file: its size, and when that grew.
	size     int64
	grownAt  time.Time
	looked   bool      // size is known
	appended time.Time // when it grew after it was first looked at

	changed time.Time // time of change of the file when it was last at Path
	form    *rotation // of the rotated name that it or the one before it had
	until   time.Time // when an old file is given up
}

type readError struct{ err error }

func (e readError) Error() string { return "read failed: " + e.err.Error() }

func isReadError(err error) bool {
	var re readError
	return errors.As(err, &re)
}

// reset forgets what was read: reading goes on at the start of the file.
func (r *reader) reset() {
	r.off, r.head, r.last, r.discarding, r.size = 0, nil, nil, false, 0
}

// moveTo goes on at off. A position that is not behind a newline is in a line
// that was cut.
func (r *reader) moveTo(off int64) {
	r.off = off
	n := min(off, checkLen)
	head, last := make([]byte, n), make([]byte, n)
	_, err1 := r.f.ReadAt(head, 0)
	_, err2 := r.f.ReadAt(last, off-n)
	if err1 != nil || err2 != nil {
		return // shorter than the position: drain finds it truncated
	}
	r.head, r.last = head, last
	r.discarding = n > 0 && last[n-1] != '\n' && last[n-1] != 0
}

// drain reads the file of r. more: it stopped before the end.
func (t *tail) drain(ctx context.Context, r *reader) (more bool, err error) {
	for range chunksPerLook {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := t.skip(r); err != nil {
			return false, err
		}
		n, err := r.f.ReadAt(t.buf, r.off)
		if err != nil && !errors.Is(err, io.EOF) {
			return false, readError{err}
		}
		// After the read: then a truncation before it is sure to be seen.
		truncated, err := t.truncated(r)
		if err != nil {
			return false, readError{err}
		}
		if truncated {
			r.reset()
			t.gap("the file was truncated", 0)
			t.save(r)
			continue
		}
		used, err := t.lines(ctx, r, t.buf[:n])
		if err != nil {
			return false, err
		}
		// Also what gave no record is done with.
		if r.off != r.saved {
			t.save(r)
		}
		// Only a read that gives nothing new shows the end: the file may have
		// grown while a record was blocked.
		if used == 0 {
			return false, nil
		}
	}
	return true, nil
}

// skip passes over holes, which hold no lines, and over most of a backlog
// that is too large to read.
func (t *tail) skip(r *reader) error {
	var st unix.Stat_t
	fd := int(r.f.Fd()) //nolint:gosec // a descriptor fits
	if err := unix.Fstat(fd, &st); err != nil {
		return readError{err}
	}
	if behind := st.Size - r.off; behind > t.jumpAt {
		off := st.Size - t.jumpKeep
		t.gap("the file is too far behind its end", off-r.off)
		r.moveTo(off)
		r.discarding = true // go on at the next line
	}
	if st.Size-r.off < chunkSize {
		return nil
	}
	data, err := unix.Seek(fd, r.off, unix.SEEK_DATA)
	if errors.Is(err, unix.ENXIO) {
		data, err = st.Size, nil
	}
	// A file system that cannot say reads the zeros.
	if err == nil && data-r.off >= chunkSize {
		r.moveTo(min(data, st.Size))
		r.discarding = false
	}
	return nil
}

// truncated reports whether the file no longer is what was read up to off. It
// also notes that the file grew.
func (t *tail) truncated(r *reader) (bool, error) {
	info, err := r.f.Stat()
	if err != nil {
		return false, err
	}
	if info.Size() < r.off {
		return true, nil
	}
	if info.Size() > r.size {
		r.size, r.grownAt = info.Size(), t.now()
		if r.looked {
			r.appended = r.grownAt
		}
	}
	r.looked = true
	var b [checkLen]byte
	for _, c := range []struct {
		want []byte
		at   int64
	}{{r.head, 0}, {r.last, r.off - int64(len(r.last))}} {
		n, err := r.f.ReadAt(b[:len(c.want)], c.at)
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
// off behind them. Zeros before a line are a hole and not part of it.
func (t *tail) lines(ctx context.Context, r *reader, data []byte) (used int, err error) {
	for used < len(data) {
		rest := data[used:]
		i := bytes.IndexByte(rest, '\n')
		zeros := 0
		if rest[0] == 0 {
			zeros = len(rest) - len(bytes.TrimLeft(rest, "\x00"))
		}
		var line []byte
		var n int
		switch {
		case r.discarding && zeros >= nulRun:
			n, r.discarding = zeros, false
		case r.discarding:
			n = len(rest)
			if i >= 0 {
				n, r.discarding = i+1, false
			}
		case zeros > 0:
			n = zeros
		case i >= 0 && i <= maxText:
			n, line = i+1, rest[:i]
		case len(rest) > maxText:
			n, line = maxText, rest[:maxText]
			r.discarding = true
			t.cut.Add(1)
		default:
			return used, nil // a half line
		}
		r.advance(rest[:n])
		used += n
		if line != nil {
			if err := t.emit(ctx, r, line); err != nil {
				return used, err
			}
		}
	}
	return used, nil
}

func (r *reader) advance(b []byte) {
	r.off += int64(len(b))
	r.head = append(r.head, b[:min(len(b), checkLen-len(r.head))]...)
	r.last = append(r.last, b[max(0, len(b)-checkLen):]...)
	r.last = append(r.last[:0], r.last[max(0, len(r.last)-checkLen):]...)
}

// emit passes on the line that ends at the offset of r. After an error Run
// ends, so that it does not matter that the offset is already behind it.
func (t *tail) emit(ctx context.Context, r *reader, line []byte) error {
	rec, ok := t.record(bytes.TrimSuffix(line, []byte("\r")))
	if !ok {
		return nil
	}
	rec.Pos, rec.Cut = r.position().String(), r.discarding
	start := t.now()
	err := t.out.Record(ctx, rec)
	t.blocked += t.now().Sub(start)
	if err != nil {
		return err
	}
	r.saved = r.off
	t.Positions.Set(r.key, rec.Pos)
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

// flushLine passes on a last line without a newline, of a file that is given
// up.
func (t *tail) flushLine(ctx context.Context, r *reader) error {
	if r.discarding {
		return nil
	}
	n, err := r.f.ReadAt(t.buf[:maxText], r.off)
	if err != nil && !errors.Is(err, io.EOF) {
		return readError{err}
	}
	line, _, whole := bytes.Cut(t.buf[:n], []byte("\n"))
	if len(line) == 0 {
		return nil
	}
	r.discarding = !whole // its rest, if it still comes
	r.advance(line)
	return t.emit(ctx, r, line)
}
