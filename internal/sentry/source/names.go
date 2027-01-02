package source

import (
	"cmp"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// compressed are the endings of rotated files that are not read.
var compressed = []string{".gz", ".bz2", ".xz", ".zst"}

// What stands for "rotated" in a name: after the whole name of the log, or
// before its extension.
var (
	afterName       = regexp.MustCompile(`^([-._]*\d[-._0-9]*|\.old|-old)$`)
	beforeExtension = regexp.MustCompile(`^[-._]+\d[-._0-9]*$`)
	numberMark      = regexp.MustCompile(`^[-._](\d{1,7})$`)
	dateMark        = regexp.MustCompile(`^[-._]((?:19|20)\d\d[-._]?\d\d[-._]?\d\d.*)$`)
)

// rotation is what the name of a rotated file says about its age.
type rotation struct {
	infix  bool   // the mark is before the extension
	number int    // 0: none; higher is older
	date   string // "": none
}

func isCompressed(name string) bool {
	return slices.ContainsFunc(compressed, func(end string) bool { return strings.HasSuffix(name, end) })
}

// rotationOf reports whether name is that of a rotated file of the log base.
func rotationOf(base, name string) (rotation, bool) {
	for _, end := range compressed {
		if s, ok := strings.CutSuffix(name, end); ok {
			name = s
			break
		}
	}
	var r rotation
	mark, ok := strings.CutPrefix(name, base)
	if !ok || !afterName.MatchString(mark) {
		ext := filepath.Ext(base)
		mark, ok = strings.CutPrefix(name, strings.TrimSuffix(base, ext))
		if ext == "" || !ok {
			return r, false
		}
		if mark, ok = strings.CutSuffix(mark, ext); !ok || !beforeExtension.MatchString(mark) {
			return r, false
		}
		r.infix = true
	}
	if m := numberMark.FindStringSubmatch(mark); m != nil {
		r.number, _ = strconv.Atoi(m[1]) // at most 7 digits
	} else if m := dateMark.FindStringSubmatch(mark); m != nil {
		r.date = m[1]
	}
	return r, true
}

// rotatedFile is a file of the log next to it.
type rotatedFile struct {
	name string
	st   unix.Stat_t
	form rotation
}

// olderFirst orders rotated files. Names of one form say which is older, as
// the time of change does not: a late line changes it. Else it is the time.
func olderFirst(a, b rotatedFile) int { //nolint:gocritic // the sorting wants values
	x, y := a.form, b.form
	if x.infix == y.infix {
		switch {
		case x.number > 0 && y.number > 0 && x.number != y.number:
			return cmp.Compare(y.number, x.number)
		case x.date != "" && y.date != "" && x.date != y.date:
			return strings.Compare(x.date, y.date)
		}
	}
	return cmp.Or(timeOf(a.st.Mtim).Compare(timeOf(b.st.Mtim)), cmp.Compare(y.number, x.number), strings.Compare(a.name, b.name))
}

// listRotated returns the rotated files of the log, the oldest first. complete
// is false if the directory cannot be listed or has more entries than are
// looked at.
func (t *tail) listRotated(d *dir) (files []rotatedFile, complete bool) {
	names, cut, err := d.names()
	base := filepath.Base(t.Path)
	for _, name := range names {
		form, ok := rotationOf(base, name)
		if !ok {
			continue
		}
		if st, err := d.stat(name); err == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
			files = append(files, rotatedFile{name, st, form})
		}
	}
	slices.SortFunc(files, olderFirst)
	return files, !cut && err == nil
}
