package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	journalctl     = "/usr/bin/journalctl"
	bootIDPath     = "/proc/sys/kernel/random/boot_id"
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

	// maxOlderEnds is how often journalctl may fail in older boots, with or
	// without new entries, before Sentry leaves the rest of them for the
	// current boot, which matters more.
	maxOlderEnds = 12
	// olderBootPause times quiet is the longest pause while older boots are read.
	olderBootPause = 4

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
// that is missing or ran with an earlier clock, and entries at the change of
// boots, if journald started a new sequence of numbers, which it does when the
// clock went back (another s and another boot: nothing can be compared), or if
// Sentry was stopped while it read boots with overlapping clocks; a loss
// whose gap was not reported yet when Sentry was killed (up to a minute); and
// files that someone with the rights of root replaced.
type Journald struct {
	// Command is the program and its first arguments, before the fixed ones.
	// Empty: /usr/bin/journalctl. Only tests set it.
	Command   []string
	Positions *Positions
	Log       *slog.Logger

	counts  exportCounts
	pieces  pieces
	dropped atomic.Uint64 // entries that are later pieces of a line

	// mu protects gaps, and that saved positions only go forward.
	mu   sync.Mutex
	gaps holes

	// Replaced in tests.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
	quiet time.Duration
	boot  func() string
	read  func(ctx context.Context, args []string, quiet time.Duration, handle func(map[string][]byte) error) (ending, error)
}

// Available returns nil if the system journal can be read. Entries of the own
// user alone do not count: every user can read those.
func (j *Journald) Available(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, availableFor)
	defer cancel()
	found := false
	e, err := j.runJournalctl(ctx, []string{"--output=export", "--no-pager", "--quiet", "--system", "--lines=1"}, 0,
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
	j.pieces = pieces{}
	out = forgetting{out, &j.pieces}
	p := j.savedPosition(out)
	j.gaps = newHoles(p.last)
	defer j.reportHoles(out)()
	j.checkSkipped(ctx, p, out)

	for delay := minDelay; ; {
		began := j.now()
		follow := !p.olderBoot()
		args := p.start(began, follow)
		quiet := j.longestPause(p, follow)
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
		case !follow && e.partialBoot == p.boot && !p.oneBoot:
			j.readOneBoot(ctx, p, e.partial, out)
			continue
		case e.silent && follow:
			p.byTime = p.pending
			continue
		}
		j.afterEnd(ctx, p, &e, out)
		if j.now().Sub(began) >= maxDelay {
			delay = minDelay
		}
		wait := delay
		if p.olderBoot() && p.olderEnds <= maxOlderEnds {
			wait = minDelay // the current boot waits behind this
		} else {
			delay = min(2*delay, maxDelay)
		}
		j.Log.Warn("journalctl ended; starting it again", "err", err, "stderr", e.stderr, "delay", wait)
		if err := j.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

// Pieces returns how many entries were dropped because they are, or may be,
// the rest of a line that a logger cut.
func (j *Journald) Pieces() uint64 { return j.dropped.Load() }

// forgetting is a Sink that tells the pieces of each gap.
type forgetting struct {
	Sink
	p *pieces
}

func (f forgetting) Gap(g Gap) { //nolint:gocritic // the interface wants a value
	f.p.forget()
	f.Sink.Gap(g)
}

// longestPause returns how long journalctl may print nothing. 0: any time.
func (j *Journald) longestPause(p *position, follow bool) time.Duration {
	switch {
	case !follow: // it prints without a pause until it ends
		return olderBootPause * j.quiet
	case !p.pending: // it may have nothing to say
		return 0
	}
	return j.quiet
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
	if j.read == nil {
		j.read = j.runJournalctl
	}
}

// bootID returns the ID of this boot as journald writes it, or "". Without it
// Sentry cannot tell the boots apart: after a boot with the clock set back, new
// entries do not come until the clock has caught up, and with the clock ahead
// before, old entries come again as new.
func bootID() string {
	b, err := os.ReadFile(bootIDPath)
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
	if boot == "" {
		j.Log.Warn("the ID of this boot is not readable; if the clock was set back at the boot, entries of the journal can be missed or come twice", "path", bootIDPath)
	}
	saved := j.Positions.Get(journaldSource)
	if c, ok := parseCursor(saved); ok {
		// A mark after an entry comes from skipDamage.
		return &position{boot: boot, last: c, oneBoot: c.prev != nil}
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
			j.gaps.restart(&c) // its number may have changed
			j.mu.Unlock()
			j.pieces.observe(f)
			return nil
		}
		if p.before(at) {
			j.pieces.observe(f)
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
	if j.gaps.find(c) >= 0 {
		return
	}
	g := Gap{Source: journaldSource, Reason: "the journal no longer has the entry at which reading stopped"}
	g.From, g.To = span(from, at)
	if last := j.gaps.last(); last.boot == c.boot {
		j.gaps.restart(&cursor{}) // the jump of the numbers is not one more gap
	}
	if at > 0 {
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
	drop, cut := j.pieces.see(f)
	if drop {
		j.dropped.Add(1)
		return false, nil
	}
	r, ok := recordOf(f)
	r.Cut = r.Cut || cut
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
	if p.olderBoot() {
		p.olderEnds++
		if p.olderEnds >= maxOlderEnds && j.works(ctx, p) {
			p.level = len(damageSteps)
			j.skipDamage(p, out)
			return
		}
	}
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
	switch {
	case !j.stuck(ctx, p):
	case p.olderBoot() && !p.oneBoot:
		j.readOneBoot(ctx, p, 0, out)
	default:
		j.skipDamage(p, out)
	}
}

// readOneBoot is called when a damaged entry stopped journalctl while it read
// older boots mixed. If it belongs to the current boot, it is for later. From
// here on the boot of the position is read alone, in which the time does not
// jump, so that damage can be skipped by time without reading anything twice. A
// gap is reported unless it is sure that there is no other older boot.
func (j *Journald) readOneBoot(ctx context.Context, p *position, partial int64, out Sink) {
	p.oneBoot, p.byTime, p.failed = true, false, 0
	from := p.last.usec
	if partial > 0 {
		from = partial + time.Second.Microseconds() // past the damage
	}
	err := j.otherBoot(ctx, p, from)
	if ctx.Err() != nil || (err == nil && partial > 0) {
		return
	}
	out.Gap(Gap{Source: journaldSource, Reason: "the journal is damaged; entries of an earlier boot may be missing"})
}

// checkSkipped is called at the start. A saved mark after an entry of an older
// boot comes from skipDamage, and makes Sentry read that boot alone and then
// the current one. It reports a gap if there is, or may be, a boot in between.
func (j *Journald) checkSkipped(ctx context.Context, p *position, out Sink) {
	if !p.oneBoot || !p.olderBoot() {
		return
	}
	if err := j.otherBoot(ctx, p, p.last.usec); err != nil && ctx.Err() == nil {
		out.Gap(Gap{Source: journaldSource, Reason: "entries of an earlier boot may be missing"})
	}
}

// otherBoot reads all boots from a time on. It returns nil only if every entry
// is of the current boot or of that of the position.
func (j *Journald) otherBoot(ctx context.Context, p *position, from int64) error {
	probe, cancel := context.WithTimeout(ctx, availableFor)
	defer cancel()
	found := errors.New("entry of another boot")
	rest := position{last: mark("", from)}
	_, err := j.read(probe, rest.start(j.now(), false), olderBootPause*j.quiet, func(f map[string][]byte) error {
		if c, ok := parseCursor(string(f["__CURSOR"])); ok && c.boot != p.boot && c.boot != p.last.boot {
			return found
		}
		return nil
	})
	return err
}

// works reports whether journalctl can read the journal at all. Only the
// current boot counts: the newest entry by time can be a damaged one of an older
// boot. While older boots are read, it is enough that journalctl starts, so that
// they can never keep Sentry from the current one.
func (j *Journald) works(ctx context.Context, p *position) bool {
	lines := "--lines=1"
	if p.olderBoot() {
		lines = "--lines=0"
	}
	args := []string{"--output=export", "--no-pager", "--quiet", lines}
	if p.boot != "" {
		args = append(args, "_BOOT_ID="+p.boot)
	}
	printed := false
	_, err := j.read(ctx, args, 0, func(map[string][]byte) error { printed = true; return nil })
	return printed || (err == nil && p.olderBoot())
}

// stuck reports whether a damaged entry after the position stops journalctl. In
// an older boot it was read without --follow, so its failure is enough. In the
// current one it is started again without: it must end with success (then there
// is merely nothing new) or print a new entry (then reading goes on). If it
// does neither, it must still be able to print the newest entry; otherwise it
// does not work at all, and skipping would only lose entries.
func (j *Journald) stuck(ctx context.Context, p *position) bool {
	ctx, cancel := context.WithTimeout(ctx, availableFor)
	defer cancel()
	if p.olderBoot() {
		return j.works(ctx, p)
	}
	isNew := errors.New("new entry")
	probe := *p
	_, err := j.read(ctx, probe.start(j.now(), false), 0, func(f map[string][]byte) error {
		c, _ := parseCursor(string(f["__CURSOR"]))
		if p.last.same(&c) || probe.before(microseconds(f["__REALTIME_TIMESTAMP"])) {
			return nil
		}
		return isNew
	})
	if err == nil || errors.Is(err, isNew) || ctx.Err() != nil {
		return false
	}
	return j.works(ctx, p)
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
	boot := p.last.boot
	switch {
	case older && target == math.MaxInt64:
		p.last = mark(p.boot, 0)
		g.From, _ = span(from, from)
	case !older && target > now:
		p.last, p.tail = mark(boot, now), true
		g.From, g.To = span(from, now)
	default:
		p.last = mark(boot, target)
		g.From, g.To = span(from, target)
	}
	p.byTime, p.gone, p.partial = false, 0, 0
	j.mu.Lock()
	defer j.mu.Unlock()
	p.last = p.last.after(j.gaps.last())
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
	"_SYSTEMD_CGROUP": true, "_TRANSPORT": true, "SYSLOG_IDENTIFIER": true,
	"CONTAINER_NAME": true, "CONTAINER_ID": true, "CONTAINER_ID_FULL": true, "IMAGE_NAME": true,
	"CONTAINER_PARTIAL_MESSAGE": true, "CONTAINER_PARTIAL_ORDINAL": true, "PRIORITY": true,
	"_STREAM_ID": true, "_LINE_BREAK": true,
}

// recordOf turns an entry into a record. An entry without readable text gives
// none.
func recordOf(f map[string][]byte) (Record, bool) {
	message := f["MESSAGE"]
	cut := len(message) >= maxField // see ReadExport
	if string(f["_COMM"]) == "conmon" {
		message = bytes.TrimSuffix(message, []byte("\n"))
	}
	text := cleanText(message, 3*len(message)) // not cut
	if len(text) > maxText {
		text, cut = cleanText(message, maxText), true
	}
	if strings.Trim(text, "\uFFFD \t") == "" {
		return Record{}, false
	}
	r := Record{Source: journaldSource, Text: text, Cut: cut}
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
	// silent: it was stopped because it printed nothing for too long: its
	// first entry did not come in time or, without --follow, the next one or
	// the end did not.
	silent bool
	stderr string
	// partial is the time of an entry that was cut off, in µs, and partialBoot
	// its boot; 0 and "": unknown, or none.
	partial     int64
	partialBoot string
}

// runJournalctl runs journalctl with args and calls handle for each entry until
// journalctl ends, handle fails or ctx ends. The child is gone and reaped when
// it returns. quiet limits the time until the first entry, and without --follow
// also until the next one or the end; 0 means no limit.
func (j *Journald) runJournalctl(ctx context.Context, args []string, quiet time.Duration, handle func(map[string][]byte) error) (ending, error) {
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

	c := child{cmd: cmd, stdout: stdout, started: make(chan error, 1), read: make(chan struct{}), ended: make(chan error, 1)}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go c.run(ctx)
	if err := <-c.started; err != nil {
		return ending{}, err
	}
	var silent atomic.Bool
	pause := time.AfterFunc(max(quiet, 1), func() {
		if quiet > 0 {
			silent.Store(true)
			stop()
		}
	})
	defer pause.Stop()
	follow := slices.Contains(args, "--follow")
	x := exportReader{want: func(name string) bool { return wantedFields[name] }, counts: &j.counts}
	readErr := x.read(stdout, func(f map[string][]byte) error {
		pause.Stop() // handle may take any time
		err := handle(f)
		if quiet > 0 && !follow {
			pause.Reset(quiet)
		}
		return err
	})
	close(c.read)
	err = <-c.ended
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) || err == nil {
		err = readErr
	}
	e := ending{silent: silent.Load(), stderr: errOut.String()}
	if readErr != nil {
		e.partial = microseconds(x.fields["__REALTIME_TIMESTAMP"])
		c, _ := parseCursor(string(x.fields["__CURSOR"]))
		e.partialBoot = c.boot
	}
	return e, err
}

// child is a running journalctl.
type child struct {
	cmd     *exec.Cmd
	stdout  io.Closer
	started chan error
	read    chan struct{} // closed when nobody reads stdout anymore
	ended   chan error
}

// run starts the child and stays until it is reaped. Pdeathsig is sent when
// the thread that started the child ends, so the thread is held until then.
func (c *child) run(ctx context.Context) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := c.cmd.Start()
	c.started <- err
	if err != nil {
		return
	}
	select {
	case <-ctx.Done():
	case <-c.read:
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
