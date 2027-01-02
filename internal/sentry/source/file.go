package source

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	checkInterval = 2 * time.Second
	retryInterval = 30 * time.Second
	mergeDelay    = 100 * time.Millisecond
	// After a rotation, reading moves to the next file once the old one has
	// been quiet for lingerTime, but after maxLingerTime at last.
	lingerTime    = time.Second
	maxLingerTime = 30 * time.Second
	keepTime      = time.Hour        // a rotated or deleted file is read this long
	backlogTime   = 10 * time.Minute // to finish a rotated file
	quietTime     = time.Minute      // between two log lines or gaps of one kind
	gzipTime      = 5 * time.Second  // until a compressed file has its time
	jumpDistance  = 1 << 30          // bytes behind the end at which the middle is not read
	jumpKeep      = 1 << 20          // bytes before the end at which reading then goes on
)

// File follows one log file, across rename and create and across truncation.
//
// After a rename the old file stays open and what is still written to it is
// read, until the next rotation and for an hour at most. Rotated files that
// were not seen at Path are read too, unless they are compressed; a compressed
// file that was not seen being read is a gap, although it may have been.
//
// A rotated file has the name of the log with a number, a date or "old" after
// it; before its extension only a date or ".N". Numbers and dates in the names
// say which is older; else the time of change does. What lay beside the log
// while it was read is older, whatever the numbers say; after a restart the
// times of change tell whether numbers grow or fall with time.
//
// The saved position is "inode:offset:hash:birth", with the first 8 hex
// characters of the SHA-256 of the last up to 64 bytes before the offset, and
// the time at which the file was made. A second one, under Path+"#old", belongs
// to the old file.
//
// More than 1 GiB behind the end, reading goes on 1 MiB before it, and a
// rotated file that is not finished after 10 minutes of reading is given up;
// both are gaps.
//
// What cannot be recognized:
//   - A truncation after which the file has grown past the offset again, if the
//     last 64 bytes before the offset are as before and, while Sentry runs, the
//     first 64 bytes of the file too. The same after a restart holds for a new
//     file that got the inode of the old one.
//   - A truncation before anything of the file was read.
//   - Lines written to a rotated file after it was given up.
//   - A rotated file that was removed, or renamed to another form of name,
//     before it was read.
//   - A file with the name of a rotated one that somebody else made is read as
//     one, unless it is a copy of the file that was read just before. A file
//     that only has that one's beginning and same bytes where the shorter one
//     ends is taken for a copy.
//   - After the file of a position is lost, which rotated files were read
//     before is only known from the position of the old file. Without it they
//     can be read again; there is a gap then.
//   - A position at offset 0 proves no file: another one may have its inode.
//   - Numbers in names that grow with time are only recognized after a restart
//     if at least three files show it. With fewer, files are then read again,
//     or not at all, without a gap.
//
// A File must not be copied, and Run must not be called twice at the same time.
type File struct {
	Path  string
	Trust Trust
	// Container is set for the log of a container, which the container can
	// change. Then no part of Path may be a symbolic link.
	Container *synapsev1.Container
	Syslog    bool // the lines have a syslog header
	Positions *Positions
	Log       *slog.Logger

	cut, skipped atomic.Uint64

	mu     sync.Mutex // protects the state
	state  fileState
	logged logLimit

	// Replaced in tests. Zero: the defaults.
	interval, retry, merge, linger, maxLinger time.Duration
	keep, backlog, quiet, settle              time.Duration
	jumpAt, jumpKeep                          int64
	now                                       func() time.Time
	newWatcher                                func() (*fsnotify.Watcher, error)
	looks                                     atomic.Uint64
	beforeOpen                                func(name string)
}

// Discarded returns how many lines were cut to 16 KiB and how many were
// skipped: without a readable header or without text.
func (f *File) Discarded() (cut, skipped uint64) { return f.cut.Load(), f.skipped.Load() }

func (f *File) setDefaults() {
	if f.Log == nil {
		f.Log = slog.Default()
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&f.interval, checkInterval}, {&f.retry, retryInterval}, {&f.merge, mergeDelay},
		{&f.linger, lingerTime}, {&f.maxLinger, maxLingerTime}, {&f.keep, keepTime},
		{&f.backlog, backlogTime}, {&f.quiet, quietTime}, {&f.settle, gzipTime},
	} {
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	if f.jumpAt == 0 {
		f.jumpAt = jumpDistance
	}
	if f.jumpKeep == 0 {
		f.jumpKeep = jumpKeep
	}
	if f.now == nil {
		f.now = time.Now
	}
	if f.newWatcher == nil {
		f.newWatcher = fsnotify.NewWatcher
	}
}

// tail is the reading of one run.
type tail struct {
	*File
	out Sink
	buf []byte

	cur *reader // the file that was last at Path; nil: none open
	old *reader // the rotated one before it, which may still be written to

	// The saved position, used when the file is first opened.
	saved    *filePosition
	appeared bool // the file was not there at first: read it from its start

	// A file that could not be opened is tried again after retry, or when its
	// permissions change.
	refused struct {
		refusal
		until time.Time
	}

	oldSaved bool // the position of an old file is to be restored

	rotatedAt time.Time // when another file with data was first seen
	// The time of reading the open file since then, and how long a record of
	// that reading was blocked.
	spent, blocked time.Duration
	missingAt      time.Time // when Path was first seen to be missing
	done           []readFile
	// The rotated files that are older than the open one, with their times of
	// change, and that of the directory when they were listed. nil: not known,
	// as after a restart.
	older     map[fileID]time.Time
	olderAsOf time.Time
	held      map[string]*heldGap
}

func (f *File) newTail(out Sink) *tail {
	return &tail{File: f, out: out, buf: make([]byte, chunkSize), held: map[string]*heldGap{}}
}

func (t *tail) close() {
	for _, r := range []*reader{t.cur, t.old} {
		if r != nil {
			_ = r.f.Close()
		}
	}
	t.cur, t.old = nil, nil
}

// Run follows the file until ctx ends and returns its error, or the error of
// out.Record. Without a saved position it starts at the end of the file, or at
// the start of a file that appears later.
func (f *File) Run(ctx context.Context, out Sink) error {
	f.setDefaults()
	t := f.newTail(out)
	t.restore()
	defer t.close()
	defer t.flushGaps(true)
	w := f.watch()
	defer w.stop()

	for {
		w.add()
		wait, err := t.look(ctx)
		f.looks.Add(1)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if wait == 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		case <-w.wake:
			// Events that come during this time give one look.
			if err := sleep(ctx, f.merge); err != nil {
				return err
			}
		}
	}
}

// look reads what is new and follows a rotation. It returns how long to wait
// for the next look; 0: there is more to do at once.
func (t *tail) look(ctx context.Context) (time.Duration, error) {
	t.flushGaps(false)
	t.flushLog()
	opened := t.cur != nil || t.open()
	moreOld, err := t.readOld(ctx)
	if err != nil {
		return 0, err
	}
	if !opened {
		return t.wait(moreOld), nil
	}
	start := t.now()
	t.blocked = 0
	more, err := t.drain(ctx, t.cur)
	t.spent += t.now().Sub(start) - t.blocked
	if err != nil {
		if !isReadError(err) {
			return 0, err
		}
		t.readFailed(err)
		return t.interval, nil
	}
	wait, err := t.rotation(ctx, more)
	if moreOld {
		wait = 0
	}
	return wait, err
}

func (t *tail) wait(more bool) time.Duration {
	if more {
		return 0
	}
	return t.interval
}
