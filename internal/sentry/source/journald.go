package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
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

	// triesBeforeSkip is how often journalctl may end without a new entry before
	// Sentry looks for a damaged entry.
	triesBeforeSkip = 3

	maxTimeSkew = time.Hour // between the time of the writer and that of journald
)

// damageSteps are the distances by which Sentry skips damaged entries.
var damageSteps = []time.Duration{time.Second, time.Minute, time.Hour}

// Journald reads the systemd journal through journalctl.
//
// journalctl never says that something is missing, so Sentry checks:
//
//   - A position that is gone. journalctl goes on with the nearest entry, and
//     --after-cursor= even drops that one. Sentry starts at the position itself
//     (--cursor=) and compares the first entry. If none comes in time, or
//     journalctl refuses the position, it starts at the time of the position
//     (--since=).
//   - Another boot. journalctl orders the entries of different boots by time. If
//     the clock is behind the position after a boot, as on a Raspberry Pi, new
//     entries would never come, and old ones would come as new if it is ahead. So
//     the rest of the older boots is read first, without --follow, and then the
//     current boot alone, from its start.
//   - Entries that are not there anymore. Each entry has a number, see holes.
//   - A damaged entry, at which journalctl ends each time, see skipDamage.
//
// What cannot be recognized: entries that journald never stored; a whole boot
// that is missing or ran with an earlier clock, if journald started a new
// sequence of numbers for it, which it does when the clock went back; a loss
// whose gap was not reported yet when Sentry was killed (up to a minute); and
// files that someone with the rights of root replaced.
type Journald struct {
	// Command is the program and its first arguments, before the fixed ones.
	// Empty: /usr/bin/journalctl. Only tests set it.
	Command   []string
	Positions *Positions
	Log       *slog.Logger

	counts exportCounts

	// mu protects gaps, and that saved positions only go forward.
	mu   sync.Mutex
	gaps holes

	// Replaced in tests.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
	quiet time.Duration
	boot  func() string
}

// Available returns nil if the system journal can be read. Entries of the own
// user alone do not count: every user can read those.
func (j *Journald) Available(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, availableFor)
	defer cancel()
	found := false
	e, err := j.read(ctx, []string{"--output=export", "--no-pager", "--quiet", "--system", "--lines=1"}, 0,
		func(map[string][]byte) error { found = true; return nil })
	switch {
	case found:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("read the journal: %w", ctx.Err())
	case err != nil:
		return fmt.Errorf("read the journal: %w: %q", err, e.stderr)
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
// is none. If journalctl ends, Run starts it again after a growing delay. Run
// must not be called twice at the same time.
func (j *Journald) Run(ctx context.Context, out Sink) error {
	j.setDefaults()
	p := j.savedPosition(out)
	j.gaps = holes{prev: p.last, handled: p.last.raw}
	defer j.reportHoles(out)()

	for delay := minDelay; ; {
		began := j.now()
		follow := !p.olderBoot()
		args := p.start(began, follow)
		quiet := j.quiet
		if !follow || !p.pending { // it ends by itself, or may have nothing to say
			quiet = 0
		}
		var sinkErr error
		e, err := j.read(ctx, args, quiet, func(f map[string][]byte) error {
			sinkErr = j.entry(ctx, f, p, out)
			return sinkErr
		})
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case sinkErr != nil:
			return sinkErr
		case err == nil && !follow:
			p.enterCurrentBoot()
			continue
		case e.silent:
			p.byTime = p.pending
			continue
		}
		j.afterEnd(ctx, p, &e, out)
		if j.now().Sub(began) >= maxDelay {
			delay = minDelay
		}
		j.Log.Warn("journalctl ended; starting it again", "err", err, "stderr", e.stderr, "delay", delay)
		if err := j.sleep(ctx, delay); err != nil {
			return err
		}
		delay = min(2*delay, maxDelay)
	}
}

func (j *Journald) setDefaults() {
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
	if j.boot == nil {
		j.boot = bootID
	}
}

// bootID returns the ID of this boot as journald writes it, or "".
func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.ReplaceAll(strings.TrimSpace(string(b)), "-", "")
	if err != nil || !bootPattern.MatchString(id) {
		return ""
	}
	return id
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
// saved but is of no use. At a first start it saves the time, so that entries
// before the first record are not lost if Sentry is stopped early.
func (j *Journald) savedPosition(out Sink) *position {
	boot := j.boot()
	saved := j.Positions.Get(journaldSource)
	if c, ok := parseCursor(saved); ok {
		return &position{boot: boot, last: c}
	}
	now := j.now()
	reason := ""
	switch {
	case saved != "":
		reason = "the saved position is not a journal cursor"
	case j.Positions.Damaged():
		reason = "the saved positions are lost"
	}
	if reason != "" {
		out.Gap(Gap{Source: journaldSource, Reason: reason, To: now})
	}
	m := mark(boot, now.UnixMicro())
	j.Positions.Set(journaldSource, m.raw)
	return &position{boot: boot, last: m, tail: true}
}

// entry handles one entry of the journal.
func (j *Journald) entry(ctx context.Context, f map[string][]byte, p *position, out Sink) error {
	// Only a cursor that could be used later becomes a position.
	c, ok := parseCursor(string(f["__CURSOR"]))
	if !ok {
		c = cursor{}
	}
	at := microseconds(f["__REALTIME_TIMESTAMP"])
	if p.olderBoot() && c.boot != "" && c.boot == p.boot {
		return nil // comes again when the current boot is read
	}
	if p.pending {
		if p.last.same(&c) {
			p.pending = false
			j.mu.Lock()
			j.gaps.prev, j.gaps.seqIDs = c, []string{c.seqID} // its number may have changed
			j.mu.Unlock()
			return nil
		}
		if p.before(at) {
			return nil
		}
		p.pending = false
		p.noteGone()
	}
	if p.gone != 0 {
		j.reportGone(p, &c, at, out)
	}
	recorded, err := j.deliver(ctx, f, c.raw, out)
	if err != nil {
		return err
	}
	p.failed, p.level, p.moved = 0, 0, true
	if c.raw != "" {
		p.last = c
		j.advance(c, recorded)
	}
	return nil
}

// reportGone reports that the entry of the position is gone, unless the
// numbers tell exactly what is missing.
func (j *Journald) reportGone(p *position, c *cursor, at int64, out Sink) {
	from := p.gone
	p.gone = 0
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.gaps.comparable(c) {
		return
	}
	g := Gap{Source: journaldSource, Reason: "the journal no longer has the entry at which reading stopped", From: time.UnixMicro(from)}
	if at > 0 {
		g.To = time.UnixMicro(at)
		// So that a stop before the next record does not repeat the gap.
		j.Positions.Set(journaldSource, mark(c.boot, at).raw)
	}
	out.Gap(g)
}

// advance notes that an entry was handled, and saves its position if it was
// recorded.
func (j *Journald) advance(c cursor, recorded bool) { //nolint:gocritic // a copy is kept
	j.mu.Lock()
	defer j.mu.Unlock()
	j.gaps.add(c, j.now())
	if recorded {
		j.Positions.Set(journaldSource, c.raw)
	}
}

// reportHoles reports missing numbers from time to time, also while no entry
// comes. The function it returns stops that and reports the rest.
func (j *Journald) reportHoles(out Sink) (stop func()) {
	report := func(all bool) {
		j.mu.Lock()
		defer j.mu.Unlock()
		if g, ok := j.gaps.due(j.now(), all); ok {
			out.Gap(g)
			// Entries without a record after the hole do not save a position.
			j.Positions.Set(journaldSource, j.gaps.handled)
		}
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				report(false)
			}
		}
	}()
	return func() {
		close(quit)
		<-done
		report(true)
	}
}

// deliver passes on what an entry says. recorded: out accepted a record.
func (j *Journald) deliver(ctx context.Context, f map[string][]byte, pos string, out Sink) (recorded bool, err error) {
	if string(f["_SYSTEMD_UNIT"]) == ownUnit {
		return false, nil
	}
	r, ok := recordOf(f)
	if !ok {
		return false, nil
	}
	r.Pos = pos
	if err := out.Record(ctx, r); err != nil {
		return false, err
	}
	// After the record, so that a stop in between does not repeat the gap.
	if lost, unit, ok := suppressed(f); ok && unit != ownUnit {
		out.Gap(Gap{
			Source: journaldSource,
			Reason: fmt.Sprintf("journald suppressed messages of %q, which wrote too many", cleanText([]byte(unit), maxName)),
			To:     r.Time, Lost: lost,
		})
	}
	return true, nil
}

// afterEnd decides how to go on after journalctl ended although it should not.
func (j *Journald) afterEnd(ctx context.Context, p *position, e *ending, out Sink) {
	if p.moved {
		p.byTime = false
		return
	}
	// Without a first entry, the position itself may be the problem.
	p.byTime = p.pending
	p.failed++
	if e.partial > p.partial {
		p.partial = e.partial
	}
	if p.failed < triesBeforeSkip && p.level == 0 {
		return
	}
	if j.stuck(ctx, p) {
		j.skipDamage(p, out)
	}
}

// stuck reports whether a damaged entry after the position stops journalctl:
// without --follow it must end with success (then there is merely nothing new)
// or print a new entry (then reading goes on). If it does neither, it must
// still be able to print the newest entry; otherwise it does not work at all,
// and skipping would only lose entries.
func (j *Journald) stuck(ctx context.Context, p *position) bool {
	ctx, cancel := context.WithTimeout(ctx, availableFor)
	defer cancel()
	isNew := errors.New("new entry")
	probe := *p
	_, err := j.read(ctx, probe.start(j.now(), false), 0, func(f map[string][]byte) error {
		c, _ := parseCursor(string(f["__CURSOR"]))
		if p.last.same(&c) || probe.before(microseconds(f["__REALTIME_TIMESTAMP"])) || (p.olderBoot() && c.boot == p.boot) {
			return nil
		}
		return isNew
	})
	if err == nil || errors.Is(err, isNew) || ctx.Err() != nil {
		return false
	}
	works := false
	_, _ = j.read(ctx, []string{"--output=export", "--no-pager", "--quiet", "--lines=1"}, 0,
		func(map[string][]byte) error { works = true; return nil })
	return works
}

// skipDamage moves the position past a damaged entry: to the next second, then
// by a minute and an hour, and at last to the end of the journal, or to the
// current boot if an older one is being read.
func (j *Journald) skipDamage(p *position, out Sink) {
	now := j.now().UnixMicro()
	from, older := p.last.usec, p.olderBoot()
	if p.level == 0 {
		p.damage = max(from, p.partial)
	}
	target := int64(math.MaxInt64)
	if p.level < len(damageSteps) && p.damage > 0 {
		target = p.damage/1e6*1e6 + damageSteps[p.level].Microseconds()
	}
	p.level++
	g := Gap{Source: journaldSource, Reason: "the journal is damaged after this time"}
	if from > 0 {
		g.From = time.UnixMicro(from)
	}
	boot := p.last.boot
	switch {
	case older && target == math.MaxInt64:
		p.last = mark(p.boot, 0)
	case !older && target > now:
		p.last, p.tail = mark(boot, now), true
		g.To = time.UnixMicro(now)
	default:
		p.last = mark(boot, target)
		g.To = time.UnixMicro(target)
	}
	p.byTime, p.gone, p.partial = false, 0, 0
	j.mu.Lock()
	defer j.mu.Unlock()
	j.gaps.prev, j.gaps.seqIDs = cursor{}, nil // this gap covers the numbers up to the next entry
	if p.last.usec > 0 {
		j.gaps.handled = p.last.raw
		j.Positions.Set(journaldSource, p.last.raw)
	}
	out.Gap(g)
}

// wantedFields are all fields of an entry that Sentry looks at.
var wantedFields = map[string]bool{
	"__CURSOR": true, "__REALTIME_TIMESTAMP": true, "_SOURCE_REALTIME_TIMESTAMP": true, "MESSAGE": true,
	"_UID": true, "_COMM": true, "_EXE": true, "_SYSTEMD_UNIT": true, "_PID": true,
	"_SYSTEMD_CGROUP": true, "_TRANSPORT": true,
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

// ending says how a run of journalctl ended.
type ending struct {
	// silent: it was stopped because the first entry did not come in time.
	silent bool
	stderr string
	// partial is the time of an entry that was cut off, in µs; 0: none.
	partial int64
}

// read runs journalctl with args and calls handle for each entry until
// journalctl ends, handle fails or ctx ends. The child is gone and reaped when
// it returns. quiet limits the time until the first entry; 0 means no limit.
func (j *Journald) read(ctx context.Context, args []string, quiet time.Duration, handle func(map[string][]byte) error) (ending, error) {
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
		return ending{}, err
	}

	c := child{cmd: cmd, stdout: stdout, started: make(chan error, 1), first: make(chan struct{}), read: make(chan struct{}), ended: make(chan error, 1)}
	go c.run(ctx, quiet)
	if err := <-c.started; err != nil {
		return ending{}, err
	}
	first := sync.OnceFunc(func() { close(c.first) })
	x := exportReader{want: func(name string) bool { return wantedFields[name] }, counts: &j.counts}
	readErr := x.read(stdout, func(f map[string][]byte) error {
		first()
		return handle(f)
	})
	close(c.read)
	err = <-c.ended
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) || err == nil {
		err = readErr
	}
	e := ending{silent: c.silent, stderr: errOut.String()}
	if readErr != nil {
		e.partial = microseconds(x.fields["__REALTIME_TIMESTAMP"])
	}
	return e, err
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
