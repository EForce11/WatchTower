package source

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// position is where reading goes on, and what is known about the way there.
type position struct {
	boot string // ID of the current boot, or ""
	last cursor // the last entry that was handled, or a mark

	tail   bool // start with new entries only, once
	byTime bool // start at the time of last, not at its entry

	// About the running journalctl:
	from    int64 // the time it was started at, in µs; 0: none
	pending bool  // it was started at a position, and its first entry is to come
	moved   bool  // it printed a new entry

	gone int64 // time of a position whose entry is gone; 0: none

	failed  int   // starts in a row that ended without a new entry
	level   int   // how many steps of damageSteps were skipped
	damage  int64 // where the damage is, in µs
	partial int64 // time of the entry that journalctl could not finish, in µs

	olderEnds int  // how often journalctl failed in older boots
	oneBoot   bool // of the older boots, read only that of last
}

// olderBoot reports whether the position is in a boot before the current one.
func (p *position) olderBoot() bool {
	return p.boot != "" && p.last.boot != "" && p.last.boot != p.boot
}

// enterCurrentBoot is called when the older boots were read to the end.
func (p *position) enterCurrentBoot() {
	if p.pending {
		p.noteGone()
	}
	p.last = mark(p.boot, 0)
	p.byTime, p.failed, p.level, p.partial = false, 0, 0, 0
}

func (p *position) noteGone() {
	if !p.last.isMark() {
		p.gone = p.last.usec
	}
}

// start returns the arguments of journalctl, and sets up the check of the first
// entry. Nothing that was read from outside becomes an argument, except a
// cursor that parseCursor accepted, its time and boot, and the boot ID of the
// kernel.
func (p *position) start(now time.Time, follow bool) []string {
	args := []string{"--output=export"}
	if follow {
		args = append(args, "--follow")
	}
	args = append(args, "--no-pager", "--quiet")
	p.from, p.pending, p.moved = 0, true, false
	switch {
	case p.tail:
		p.tail, p.pending = false, false
		args = append(args, "--lines=0")
	case p.last.usec == 0: // from the start of the current boot
		p.pending = false
		args = append(args, "--no-tail")
	case p.byTime || p.last.isMark():
		p.from = p.last.usec
		if !p.olderBoot() {
			// With a time in the future, journalctl never prints anything.
			p.from = min(p.from, now.UnixMicro())
		}
		args = append(args, "--no-tail", "--since=@"+strconv.FormatInt(p.from/1e6, 10))
	default:
		args = append(args, "--no-tail", "--cursor="+p.last.raw)
	}
	switch {
	case p.boot != "" && !p.olderBoot():
		args = append(args, "_BOOT_ID="+p.boot)
	case p.oneBoot:
		args = append(args, "_BOOT_ID="+p.last.boot)
	}
	return args
}

// before reports whether an entry of the start was there before the position.
// --since= has a resolution of a second, so up to a second of old entries comes
// first.
func (p *position) before(at int64) bool {
	return p.from != 0 && p.from == p.last.usec && at >= p.from/1e6*1e6 && at < p.from
}

// cursor is a journal cursor, such as s=…;i=6622;b=…;m=1df43db7d7;t=664082144a632;x=….
// One without s and i is a mark: a time at which reading goes on, without an
// entry. It can name the entry before it (ps, pi, pb, pt), whose number shows
// what is missing.
type cursor struct {
	raw   string
	seqID string // s: which sequence of numbers
	seq   uint64 // i
	boot  string // b
	usec  int64  // t: when journald received the entry, in µs since 1970
	mono  int64  // m: the same in µs since the boot; 0: unknown
	prev  *cursor
	where string // b, m, t and x, which stay when an entry moves to another file
}

var (
	cursorPattern = regexp.MustCompile(`^[A-Za-z0-9=;]{1,512}$`)
	bootPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// mark returns a position at a time in µs. 0 means the start of the boot.
func mark(boot string, usec int64) cursor {
	raw := fmt.Sprintf("t=%x", usec)
	if boot != "" {
		raw = "b=" + boot + ";" + raw
	}
	return cursor{raw: raw, boot: boot, usec: usec}
}

// after adds the entry before the mark.
func (c cursor) after(e *cursor) cursor { //nolint:gocritic // returns a changed copy
	if !e.isMark() {
		c.raw += fmt.Sprintf(";ps=%s;pi=%x;pb=%s;pt=%x", e.seqID, e.seq, e.boot, e.usec)
		c.prev = e
	}
	return c
}

func (c *cursor) isMark() bool { return c.seqID == "" }

// parseCursor accepts a cursor that is safe as an argument and has a time. s
// may come from a damaged file.
func parseCursor(s string) (cursor, bool) {
	if !cursorPattern.MatchString(s) {
		return cursor{}, false
	}
	parts := make(map[string]string, 6)
	for _, part := range strings.Split(s, ";") {
		k, v, _ := strings.Cut(part, "=")
		if _, twice := parts[k]; twice {
			return cursor{}, false
		}
		parts[k] = v
	}
	t, err := strconv.ParseInt(parts["t"], 16, 64)
	if err != nil || t <= 0 {
		return cursor{}, false
	}
	c := cursor{raw: s, usec: t}
	if bootPattern.MatchString(parts["b"]) {
		c.boot = parts["b"]
	}
	if seq, err := strconv.ParseUint(parts["i"], 16, 64); err == nil {
		c.seqID, c.seq = parts["s"], seq
	}
	if c.isMark() {
		c.prev = entryBefore(parts)
	}
	if m, err := strconv.ParseInt(parts["m"], 16, 64); err == nil {
		c.mono = m
	}
	if c.boot != "" && parts["m"] != "" && parts["x"] != "" {
		c.where = strings.Join([]string{c.boot, parts["m"], parts["t"], parts["x"]}, ";")
	}
	return c, true
}

// entryBefore reads what after wrote.
func entryBefore(parts map[string]string) *cursor {
	seq, err := strconv.ParseUint(parts["pi"], 16, 64)
	if err != nil || parts["ps"] == "" {
		return nil
	}
	c := &cursor{seqID: parts["ps"], seq: seq}
	if bootPattern.MatchString(parts["pb"]) {
		c.boot = parts["pb"]
	}
	if t, err := strconv.ParseInt(parts["pt"], 16, 64); err == nil {
		c.usec = t
	}
	return c
}

// same reports whether both are cursors of one entry. When journald moves its
// files from /run to /var, entries get new numbers.
func (c *cursor) same(d *cursor) bool {
	return !c.isMark() && (c.raw == d.raw || (c.where != "" && c.where == d.where))
}
