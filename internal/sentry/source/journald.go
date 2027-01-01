package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	journalctl     = "/usr/bin/journalctl"
	journaldSource = "journald"          // Record.Source, and the name in Positions
	ownUnit        = "wt-sentry.service" // its entries are ignored: Sentry must not feed itself

	minDelay = time.Second
	maxDelay = time.Minute
	// defaultQuiet is how long journalctl may say nothing after it was started at a
	// position. If the position exists, it prints that entry at once.
	defaultQuiet = 30 * time.Second
	availableFor = 10 * time.Second

	maxStderr = 4 << 10
	// waitDelay is how long the output may stay open after the child ended.
	waitDelay = 200 * time.Millisecond

	maxTimeSkew = time.Hour // between the time of the writer and that of journald
)

// Journald reads the systemd journal through journalctl.
//
// journalctl does not say that a position is gone: it goes on with the nearest
// entry it has, and --after-cursor= even drops that one. Sentry therefore
// starts at the position itself (--cursor=) and looks at the first entry. If it
// is the one of the position, nothing was lost, and it is skipped. Otherwise a
// gap is reported, unless the sequence numbers show that nothing was between.
//
// A position in the future, left by a clock that was wrong, is worse: if its
// entry is gone, journalctl prints nothing, not even new entries. So if the
// first entry does not come in time, or journalctl refuses the position, Sentry
// starts at the time of the position instead, or now if that is earlier. If the
// entry of the position comes up there, nothing was lost.
//
// What cannot be recognized: entries that journald removed after the position
// while the entry of the position itself is still there (the journals of users
// are files of their own), or while Sentry was reading and too far behind;
// entries that journald never stored; and a journal file that someone with the
// rights of root replaced.
type Journald struct {
	// Command is the program and its first arguments, before the fixed ones.
	// Empty: /usr/bin/journalctl. Only tests set it.
	Command   []string
	Positions *Positions
	Log       *slog.Logger

	counts exportCounts

	// Replaced in tests.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
	quiet time.Duration
}

// Available returns nil if the system journal can be read. Entries of the own
// user alone do not count: every user can read those.
func (j *Journald) Available(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, availableFor)
	defer cancel()
	found := false
	_, stderr, err := j.follow(ctx, []string{"--output=export", "--no-pager", "--quiet", "--system", "--lines=1"}, 0,
		func(map[string][]byte) error { found = true; return nil })
	switch {
	case found:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("read the journal: %w", ctx.Err())
	case err != nil:
		return fmt.Errorf("read the journal: %w: %q", err, stderr)
	}
	return errors.New("read the journal: no entry of the system is readable")
}

// Discarded returns how many field values were cut to 16 KiB and how many
// fields were skipped.
func (j *Journald) Discarded() (cut, skipped uint64) {
	return j.counts.cut.Load(), j.counts.skipped.Load()
}

// Run reads the journal until ctx ends and returns its error, or the error of
// out.Record. It starts after the saved position, or with new entries if there
// is none. If journalctl ends, Run starts it again after a growing delay.
func (j *Journald) Run(ctx context.Context, out Sink) error {
	if j.Log == nil {
		j.Log = slog.Default()
	}
	if j.now == nil {
		j.now = time.Now
	}
	if j.sleep == nil {
		j.sleep = sleep
	}
	if j.quiet == 0 {
		j.quiet = defaultQuiet
	}
	p := j.savedPosition(out)
	for delay := minDelay; ; {
		began := j.now()
		args := p.start(began)
		quiet := j.quiet
		if !p.pending { // only new entries are wanted, and they may take any time
			quiet = 0
		}
		var sinkErr error
		silent, stderr, err := j.follow(ctx, append([]string{"--output=export", "--follow", "--no-pager", "--quiet"}, args...), quiet,
			func(f map[string][]byte) error {
				sinkErr = j.entry(ctx, f, p, out)
				return sinkErr
			})
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case sinkErr != nil:
			return sinkErr
		}
		// Without a first entry, the position itself may be the problem.
		p.byTime = p.pending
		if silent {
			continue
		}
		if j.now().Sub(began) >= maxDelay {
			delay = minDelay
		}
		j.Log.Warn("journalctl ended; starting it again", "err", err, "stderr", stderr, "delay", delay)
		if err := j.sleep(ctx, delay); err != nil {
			return err
		}
		delay = min(2*delay, maxDelay)
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// savedPosition returns where to start, and reports a gap if a position was
// saved but is of no use.
func (j *Journald) savedPosition(out Sink) *position {
	saved := j.Positions.Get(journaldSource)
	if c, ok := parseCursor(saved); ok {
		return &position{last: &c}
	}
	reason := ""
	switch {
	case saved != "":
		reason = "the saved position is not a journal cursor"
	case j.Positions.Damaged():
		reason = "the saved positions are lost"
	}
	if reason != "" {
		out.Gap(Gap{Source: journaldSource, Reason: reason, To: j.now()})
	}
	return &position{}
}

// entry handles one entry of the journal.
func (j *Journald) entry(ctx context.Context, f map[string][]byte, p *position, out Sink) error {
	// Only a cursor that could be used later becomes a position.
	c, hasCursor := parseCursor(string(f["__CURSOR"]))
	at := microseconds(f["__REALTIME_TIMESTAMP"])
	if p.pending {
		if p.before(c, at) {
			return nil
		}
		p.pending = false
		if g, lost := p.gap(c, at); lost {
			out.Gap(g)
		}
	}
	pos := ""
	if hasCursor {
		pos = c.raw
	}
	if err := j.deliver(ctx, f, pos, out); err != nil {
		return err
	}
	if hasCursor {
		p.last = &c
	}
	return nil
}

// deliver passes on what an entry says, and saves pos if it was accepted.
func (j *Journald) deliver(ctx context.Context, f map[string][]byte, pos string, out Sink) error {
	if string(f["_SYSTEMD_UNIT"]) == ownUnit {
		return nil
	}
	r, ok := recordOf(f)
	if !ok {
		return nil
	}
	if lost, unit, ok := suppressed(f); ok && unit != ownUnit {
		out.Gap(Gap{
			Source: journaldSource,
			Reason: fmt.Sprintf("journald suppressed messages of %q, which wrote too many", cleanText([]byte(unit), maxName)),
			To:     r.Time, Lost: lost,
		})
	}
	r.Pos = pos
	if err := out.Record(ctx, r); err != nil {
		return err
	}
	if pos != "" {
		j.Positions.Set(journaldSource, pos)
	}
	return nil
}

// position is where reading goes on.
type position struct {
	last  *cursor // the last entry that was handled; nil: none yet
	since int64   // without last: when Sentry started for the first time, in µs

	byTime  bool  // start at the time of last, not at its entry
	from    int64 // the time that journalctl was started at, in µs; 0: none
	pending bool  // journalctl was started at a position, and its first entry is to come
}

// start returns the arguments that start journalctl at the position, and sets
// up the check of the first entry. Nothing that was read from outside becomes
// an argument, except a cursor that parseCursor accepted.
func (p *position) start(now time.Time) []string {
	t := now.UnixMicro()
	p.from = 0
	switch {
	case p.last == nil && p.since == 0:
		p.since = t
		return []string{"--lines=0"}
	case p.last != nil && !p.byTime:
		p.pending = true
		return []string{"--no-tail", "--cursor=" + p.last.raw}
	}
	p.pending = true
	p.from = min(p.wanted(), t)
	return []string{"--no-tail", "--since=@" + strconv.FormatInt(p.from/1e6, 10)}
}

// wanted is the time from which entries are wanted, in µs.
func (p *position) wanted() int64 {
	if p.last != nil {
		return p.last.usec
	}
	return p.since
}

// before reports whether an entry at the start was there before the position,
// or is the one of the position. --since= has a resolution of a second, so up
// to a second of old entries comes first.
func (p *position) before(c cursor, at int64) bool {
	if p.last != nil && p.last.same(&c) {
		p.pending = false
		return true
	}
	return p.from != 0 && p.from == p.wanted() && at >= p.from/1e6*1e6 && at < p.from
}

// gap compares the first entry that is not before the position with it.
func (p *position) gap(c cursor, at int64) (Gap, bool) {
	if p.last == nil {
		return Gap{}, false
	}
	g := Gap{
		Source: journaldSource,
		Reason: "the journal no longer has the entry at which reading stopped",
		From:   time.UnixMicro(p.last.usec),
	}
	if at > 0 {
		g.To = time.UnixMicro(at)
	}
	// journald numbers the entries of all its files in one sequence.
	if c.seqID != "" && c.seqID == p.last.seqID && c.seq > p.last.seq {
		g.Lost = c.seq - p.last.seq - 1
		return g, g.Lost > 0
	}
	return g, true
}

// cursor is a journal cursor, such as s=…;i=6622;b=…;m=1df43db7d7;t=664082144a632;x=….
type cursor struct {
	raw   string
	seqID string // s: which sequence of numbers
	seq   uint64 // i
	usec  int64  // t: when journald received the entry, in µs since 1970
	where string // b, m, t and x, which stay when an entry moves to another file
}

var cursorPattern = regexp.MustCompile(`^[A-Za-z0-9=;]{1,512}$`)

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
	if seq, err := strconv.ParseUint(parts["i"], 16, 64); err == nil {
		c.seqID, c.seq = parts["s"], seq
	}
	if parts["b"] != "" && parts["m"] != "" && parts["x"] != "" {
		c.where = strings.Join([]string{parts["b"], parts["m"], parts["t"], parts["x"]}, ";")
	}
	return c, true
}

// same reports whether both are cursors of one entry. When journald moves its
// files from /run to /var, entries get new numbers.
func (c *cursor) same(d *cursor) bool {
	return c.raw == d.raw || (c.where != "" && c.where == d.where)
}

// wantedFields are all fields of an entry that Sentry looks at.
var wantedFields = map[string]bool{
	"__CURSOR": true, "__REALTIME_TIMESTAMP": true, "_SOURCE_REALTIME_TIMESTAMP": true, "MESSAGE": true,
	"_UID": true, "_COMM": true, "_EXE": true, "_SYSTEMD_UNIT": true, "_PID": true,
	"CONTAINER_NAME": true, "CONTAINER_ID": true, "CONTAINER_ID_FULL": true, "IMAGE_NAME": true,
}

// recordOf turns an entry into a record. An entry without readable text gives
// none.
func recordOf(f map[string][]byte) (Record, bool) {
	text := cleanText(f["MESSAGE"], maxText)
	if strings.Trim(text, "\uFFFD \t") == "" {
		return Record{}, false
	}
	r := Record{Source: journaldSource, Text: text}
	r.Trust, r.Program, r.Container = trustOf(f)
	if pid, err := strconv.ParseInt(string(f["_PID"]), 10, 32); err == nil && pid > 0 {
		r.PID = int(pid)
	}
	// The writer chooses _SOURCE_REALTIME_TIMESTAMP in some cases; journald
	// sets the other.
	at := microseconds(f["__REALTIME_TIMESTAMP"])
	if src := microseconds(f["_SOURCE_REALTIME_TIMESTAMP"]); src > 0 {
		if skew := maxTimeSkew.Microseconds(); src >= at-skew && src <= at+skew {
			at = src
		}
	}
	r.Time = time.UnixMicro(at)
	return r, true
}

// microseconds parses a time of journald. 0: missing or invalid.
func microseconds(b []byte) int64 {
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || n < 0 || n > 1<<60 {
		return 0
	}
	return n
}

// trustOf decides who wrote an entry (design §3.1 and §3.3). journald sets the
// fields that start with an underscore from kernel data; all others are up to
// the writer.
func trustOf(f map[string][]byte) (trust Trust, program string, container *synapsev1.Container) {
	for _, name := range []string{"_UID", "_COMM", "_EXE", "_SYSTEMD_UNIT"} {
		if bytes.IndexByte(f[name], '\n') >= 0 { // repeated, see ReadExport
			return TrustForgeable, "", nil
		}
	}
	program = programOf(f)
	if f["CONTAINER_NAME"] != nil || f["CONTAINER_ID"] != nil || f["CONTAINER_ID_FULL"] != nil {
		trust, container = trustOfContainer(f)
		return trust, program, container
	}
	// sudo and su run for the user who called them, and a user can imitate
	// their path in a namespace.
	comm := string(f["_COMM"])
	if string(f["_UID"]) != "0" || comm == "" || comm == "sudo" || comm == "su" {
		return TrustForgeable, program, nil
	}
	return TrustSystem, program, nil
}

// programOf returns _COMM. Any program can call itself sudo or su, so those
// count only with their path.
func programOf(f map[string][]byte) string {
	exe := string(f["_EXE"])
	switch string(f["_COMM"]) {
	case "sudo":
		if exe != "/usr/bin/sudo" {
			return ""
		}
	case "su":
		if exe != "/usr/bin/su" && exe != "/bin/su" {
			return ""
		}
	}
	return cleanText(f["_COMM"], maxName)
}

// trustOfContainer decides about an entry with CONTAINER_* fields, which any
// program can write. They count only from a container runtime.
func trustOfContainer(f map[string][]byte) (Trust, *synapsev1.Container) {
	uid, err := strconv.ParseUint(string(f["_UID"]), 10, 32)
	root := string(f["_UID"]) == "0"
	switch comm := string(f["_COMM"]); {
	case root && comm == "dockerd" && string(f["_SYSTEMD_UNIT"]) == "docker.service",
		root && comm == "conmon":
		return TrustContainer, containerOf(f)
	case comm == "conmon" && err == nil && uid != 0: // rootless Podman
		return TrustForgeable, containerOf(f)
	}
	return TrustForgeable, nil
}

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func containerOf(f map[string][]byte) *synapsev1.Container {
	c := &synapsev1.Container{
		Name:  cleanText(f["CONTAINER_NAME"], maxName),
		Image: cleanText(f["IMAGE_NAME"], maxName),
	}
	if containerID.Match(f["CONTAINER_ID_FULL"]) {
		c.Id = string(f["CONTAINER_ID_FULL"])
	}
	return c
}

// systemd: src/journal/journald-server.c, server_dispatch_message.
var suppressedPattern = regexp.MustCompile(`^Suppressed (\d{1,20}) messages from (.+)$`)

// suppressed recognizes the message with which journald reports that its rate
// limit dropped messages of a unit. Its other reports are no loss for Sentry:
// kernel messages ("Missed … kernel messages") carry no user and no program, so
// no parser uses them, and what was not forwarded to syslog is in the journal.
func suppressed(f map[string][]byte) (lost uint64, unit string, ok bool) {
	// The kernel cuts _COMM to 15 characters.
	comm := string(f["_COMM"])
	if string(f["_UID"]) != "0" || (comm != "systemd-journal" && comm != "systemd-journald") {
		return 0, "", false
	}
	m := suppressedPattern.FindSubmatch(f["MESSAGE"])
	if m == nil {
		return 0, "", false
	}
	lost, _ = strconv.ParseUint(string(m[1]), 10, 64) // too large: 0, unknown
	return lost, string(m[2]), true
}

// follow runs journalctl with args and calls handle for each entry until
// journalctl ends, handle fails or ctx ends. The child is gone and reaped when
// it returns. silent: it was stopped because the first entry did not come
// within quiet; 0 means no such limit.
func (j *Journald) follow(ctx context.Context, args []string, quiet time.Duration, handle func(map[string][]byte) error) (silent bool, stderr string, err error) {
	command := j.Command
	if len(command) == 0 {
		command = []string{journalctl}
	}
	cmd := exec.Command(command[0], append(command[1:len(command):len(command)], args...)...) //nolint:gosec // fixed program, no shell, checked arguments
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = waitDelay
	errOut := &limitedBuffer{}
	cmd.Stderr = errOut
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false, "", err
	}

	c := child{cmd: cmd, stdout: stdout, started: make(chan error, 1), first: make(chan struct{}), read: make(chan struct{}), ended: make(chan error, 1)}
	go c.run(ctx, quiet)
	if err := <-c.started; err != nil {
		return false, "", err
	}
	first := sync.OnceFunc(func() { close(c.first) })
	x := exportReader{want: func(name string) bool { return wantedFields[name] }, counts: &j.counts}
	readErr := x.read(stdout, func(f map[string][]byte) error {
		first()
		return handle(f)
	})
	close(c.read)
	err = <-c.ended
	if err == nil {
		err = readErr
	}
	return c.silent, errOut.String(), err
}

// child is a running journalctl.
type child struct {
	cmd     *exec.Cmd
	stdout  io.Closer
	started chan error
	first   chan struct{} // closed after the first entry
	read    chan struct{} // closed when nobody reads stdout anymore
	ended   chan error
	silent  bool // valid after ended
}

// run starts the child and stays until it is reaped. Pdeathsig is sent when
// the thread that started the child ends, so the thread is held until then.
func (c *child) run(ctx context.Context, quiet time.Duration) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := c.cmd.Start()
	c.started <- err
	if err != nil {
		return
	}
	var tooQuiet <-chan time.Time
	if quiet > 0 {
		t := time.NewTimer(quiet)
		defer t.Stop()
		tooQuiet = t.C
	}
	select {
	case <-ctx.Done():
	case <-c.read:
	case <-tooQuiet:
		c.silent = true
	case <-c.first:
		select {
		case <-ctx.Done():
		case <-c.read:
		}
	}
	// The child is not reaped yet, so the number still belongs to its group. If
	// it ended by itself, this changes nothing.
	_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
	_ = c.stdout.Close() // a process that left the group may hold the other end
	<-c.read
	c.ended <- c.cmd.Wait()
}

// limitedBuffer keeps the first maxStderr bytes and takes the rest without
// keeping it, so that the writer never waits.
type limitedBuffer struct{ b []byte }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.b = append(l.b, p[:min(len(p), maxStderr-len(l.b))]...)
	return len(p), nil
}

func (l *limitedBuffer) String() string { return string(l.b) }
