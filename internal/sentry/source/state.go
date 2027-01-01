package source

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

type fileState struct {
	known, ok bool
	reason    string
}

// logLimit lets one line of each kind, that the file is not read and that it is
// read again, be logged per quiet time.
type logLimit struct {
	last  fileState    // what was logged last
	at    [2]time.Time // of the last line, by state.ok
	times int          // changes since that were not logged
}

// State says whether the file is read, and if not, why.
func (f *File) State() (ok bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.state.known {
		return false, "not looked at yet"
	}
	return f.state.ok, f.state.reason
}

// setState notes the state and logs a change of it.
func (f *File) setState(ok bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	next := fileState{true, ok, reason}
	if f.state == next {
		return
	}
	first := !f.state.known
	f.state = next
	if first && ok {
		f.logged.last = next
		return
	}
	f.logged.times++
	f.logState()
}

// flushLog logs a state that was held back.
func (f *File) flushLog() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.logged.times > 0 && f.state != f.logged.last {
		f.logState()
	}
}

// logState logs the state unless a line of its kind was just logged. f.mu is
// held.
func (f *File) logState() {
	kind := 0
	if f.state.ok {
		kind = 1
	}
	now := f.now()
	if at := f.logged.at[kind]; !at.IsZero() && now.Sub(at) < f.quiet {
		return
	}
	args := []any{"path", f.Path}
	if f.logged.times > 1 {
		args = append(args, "changes", f.logged.times)
	}
	if f.state.ok {
		f.Log.Info("log file is read again", args...)
	} else {
		f.Log.Warn("log file is not read", append(args, "reason", f.state.reason)...)
	}
	f.logged.last, f.logged.at[kind], f.logged.times = f.state, now, 0
}

// heldGap merges the gaps of one kind that follow each other closely.
type heldGap struct {
	at       time.Time // of the last report
	from, to time.Time // of the held ones
	times    int
	bytes    int64
}

// gap reports that lines may be missing. bytes is how many are known not to be
// read, 0: unknown. Each kind of gap is reported once per quiet time at most.
func (t *tail) gap(kind string, bytes int64) {
	now := t.now()
	h := t.held[kind]
	if h == nil {
		h = &heldGap{}
		t.held[kind] = h
	}
	if h.times == 0 {
		h.from = now
	}
	h.times, h.to, h.bytes = h.times+1, now, h.bytes+bytes
	if h.at.IsZero() || now.Sub(h.at) >= t.quiet {
		t.report(kind, h)
	}
}

func (t *tail) report(kind string, h *heldGap) {
	g := Gap{Source: t.Path, Reason: kind, To: h.to}
	if h.times > 1 {
		g.From = h.from
		g.Reason += fmt.Sprintf(" (%d times)", h.times)
	}
	if h.bytes > 0 {
		g.Reason += fmt.Sprintf("; %d bytes are not read", h.bytes)
	}
	g.Reason += "; an unknown number of lines may be missing"
	t.out.Gap(g)
	*h = heldGap{at: t.now()}
}

// flushGaps reports the held gaps whose quiet time is over, or all of them.
func (t *tail) flushGaps(all bool) {
	for kind, h := range t.held {
		if h.times > 0 && (all || t.now().Sub(h.at) >= t.quiet) {
			t.report(kind, h)
		}
	}
}

// describe says why path cannot be read. If the permissions are the reason, it
// names those of the file, or of its directory if the file cannot be seen.
func describe(path string, err error) string {
	var link linkError
	switch {
	case errors.As(err, &link):
		return link.Error()
	case errors.Is(err, fs.ErrNotExist):
		return "the file does not exist"
	case errors.Is(err, syscall.ELOOP):
		return notRegular(syscall.S_IFLNK).Error()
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
