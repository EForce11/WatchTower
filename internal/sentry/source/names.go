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

// What stands for "rotated" in a name, after the whole name of the log or
// before its extension. A date is year, month and day. Caddy's roller,
// github.com/DeRuina/timberjack, writes "name-2006-01-02T15-04-05.000-size.log"
// (backupName; the reason is "size", "time" or "initial", with "_1" and so on
// if the name is taken), and lumberjack before it the same without a reason.
// Before the extension only a date or ".N" counts: "access-8080.log" is
// another log.
var (
	datePattern = `^[-._]((?:19|20)\d\d[-._]?(?:0[1-9]|1[0-2])[-._]?(?:0[1-9]|[12]\d|3[01])(?:[-._T]?\d[-._0-9]*(?:T\d[-._0-9]*)?|T\d[-._0-9]*)?)` +
		`(?:-(?:size|time|initial)(?:_\d+)?)?$`
	dateMark        = regexp.MustCompile(datePattern)
	afterName       = regexp.MustCompile(`^([-._]*\d[-._0-9]*|\.old|-old)$`)
	beforeExtension = regexp.MustCompile(`^\.\d{1,7}$`)
	numberMark      = regexp.MustCompile(`^[-._](\d{1,7})$`)
)

// rotation is what the name of a rotated file says about its age.
type rotation struct {
	infix    bool // the mark is before the extension
	numbered bool
	number   int
	// The numbers grow with time, as log4j2 gives them; else higher is older.
	ascending bool
	date      string // "": none
}

// sameForm reports whether two names are made the same way.
func (r rotation) sameForm(o rotation) bool {
	return r.infix == o.infix && r.numbered == o.numbered && (r.date == "") == (o.date == "")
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
	if !ok || (!afterName.MatchString(mark) && !dateMark.MatchString(mark)) {
		ext := filepath.Ext(base)
		mark, ok = strings.CutPrefix(name, strings.TrimSuffix(base, ext))
		if ext == "" || !ok {
			return r, false
		}
		if mark, ok = strings.CutSuffix(mark, ext); !ok || (!beforeExtension.MatchString(mark) && !dateMark.MatchString(mark)) {
			return r, false
		}
		r.infix = true
	}
	if m := numberMark.FindStringSubmatch(mark); m != nil {
		r.numbered = true
		r.number, _ = strconv.Atoi(m[1]) // at most 7 digits
	} else if m := dateMark.FindStringSubmatch(mark); m != nil {
		r.date = m[1]
	}
	return r, true
}

// setDirections finds out whether the numbers of the files grow with time. The
// names do not say it, so the times of change do. Only if at least three files
// all say so: with two, a late line in the older one of logrotate, by far the
// most common, would turn the order around.
func setDirections(files []rotatedFile) {
	for _, infix := range []bool{false, true} {
		var same []*rotatedFile
		for i := range files {
			if f := &files[i]; f.form.numbered && f.form.infix == infix {
				same = append(same, f)
			}
		}
		slices.SortFunc(same, func(a, b *rotatedFile) int { return cmp.Compare(a.form.number, b.form.number) })
		ascending := len(same) >= 3
		for i := 1; i < len(same); i++ {
			ascending = ascending && timeOf(same[i].st.Mtim).After(timeOf(same[i-1].st.Mtim))
		}
		for i := range files {
			if f := &files[i]; f.form.infix == infix {
				f.form.ascending = ascending
			}
		}
	}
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
		case x.numbered && y.numbered && x.number != y.number:
			if x.ascending {
				return cmp.Compare(x.number, y.number)
			}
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
	files = withoutUnfinished(files)
	sortRotated(files)
	return files, !cut && err == nil
}

// withoutUnfinished leaves out the compressed files whose original is there.
// Such a copy is usually still being written, and until it is finished its time
// of change is now, so that it would seem to be the newest.
func withoutUnfinished(files []rotatedFile) []rotatedFile {
	originals := make(map[string]bool, len(files))
	for i := range files {
		originals[files[i].name] = true
	}
	return slices.DeleteFunc(files, func(f rotatedFile) bool { //nolint:gocritic // the function wants a value
		return isCompressed(f.name) && originals[strings.TrimSuffix(f.name, filepath.Ext(f.name))]
	})
}

// sortRotated orders the files, the oldest first.
func sortRotated(files []rotatedFile) {
	setDirections(files)
	slices.SortFunc(files, olderFirst)
}
