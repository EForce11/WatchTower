// Package logqueue keeps a log that nobody reads from stopping the program that
// writes it: enforcement goes before the log (docs/architecture.md §3.4).
package logqueue

import (
	"bytes"
	"io"
	"log/slog"
	"sync"
	"time"
)

// What a Queue holds at most. All that clients of the socket can cause in a
// minute, less than 1,400 entries of less than 1 KiB, fits several times. More
// lines than journald takes in 30 seconds by default (10,000) would be of no use.
const (
	maxLines = 8192
	maxBytes = 8 << 20
	maxLine  = 256 << 10 // of a longer one the end is cut off
)

const cut = "... (cut)\n"

// Queue is a writer that never waits for the one below it. Each Write is one line.
// What does not fit is dropped and counted, and the next line that is written
// comes with the number.
type Queue struct {
	w io.Writer

	mu     sync.Mutex
	more   sync.Cond // there is something to write, or closed
	lines  []line    // the first one is being written
	bytes  int       // in lines
	lost   int       // after the last of lines
	broken bool      // the last write failed
	busy   bool      // a write goes on
	closed bool
	idle   []chan struct{} // to close when all is written
}

type line struct {
	b    []byte
	lost int // before this one
}

// New returns a Queue that writes to w until Close.
func New(w io.Writer) *Queue {
	q := &Queue{w: w}
	q.more.L = &q.mu
	go q.run()
	return q
}

// Write puts a copy of p into the queue. It never fails.
func (q *Queue) Write(p []byte) (int, error) {
	n := len(p)
	b := bytes.Clone(p[:min(n, maxLine)])
	if n > maxLine {
		b = append(b[:maxLine-len(cut)], cut...)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.closed:
	case len(q.lines) >= maxLines || q.bytes+len(b) > maxBytes:
		q.lost++
	default:
		q.lines = append(q.lines, line{b, q.lost})
		q.bytes += len(b)
		q.lost = 0
		q.more.Signal()
	}
	return n, nil
}

// Flush waits until all is written, but not longer than limit.
func (q *Queue) Flush(limit time.Duration) {
	q.mu.Lock()
	if q.empty() {
		q.mu.Unlock()
		return
	}
	idle := make(chan struct{})
	q.idle = append(q.idle, idle)
	q.mu.Unlock()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-idle:
	case <-timer.C:
	}
}

// Close is Flush, after which nothing more is taken.
func (q *Queue) Close(limit time.Duration) {
	q.Flush(limit)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.more.Signal()
}

// empty reports whether there is nothing to write now; q.mu is held. After a
// failure the number of lost lines waits for the next line, or it would be tried
// all the time.
func (q *Queue) empty() bool {
	return !q.busy && len(q.lines) == 0 && (q.lost == 0 || q.broken)
}

func (q *Queue) run() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		for q.empty() {
			for _, c := range q.idle {
				close(c)
			}
			q.idle = nil
			if q.closed {
				return
			}
			q.more.Wait()
		}
		q.writeOne()
	}
}

// writeOne writes the first line, or only the number of lost ones if there is no
// line. q.mu is held, but not while it writes.
func (q *Queue) writeOne() {
	var l line
	had := len(q.lines) > 0
	if had {
		l = q.lines[0]
	} else {
		l.lost, q.lost = q.lost, 0
	}
	q.busy = true
	q.mu.Unlock()
	b := l.b
	if l.lost > 0 {
		b = append(note(l.lost), b...)
	}
	_, err := q.w.Write(b)
	q.mu.Lock()
	q.busy, q.broken = false, err != nil
	lost := 0
	if err != nil {
		lost = l.lost
	}
	if had {
		q.bytes -= len(l.b)
		q.lines[0] = line{}
		q.lines = q.lines[1:]
		if err != nil {
			lost++
		}
	}
	if len(q.lines) > 0 {
		q.lines[0].lost += lost
	} else {
		q.lost += lost
	}
}

func note(lost int) []byte {
	var b bytes.Buffer
	slog.New(slog.NewTextHandler(&b, nil)).Error("log entries are missing here: they could not be written in time; there can be results of commands among them", "number", lost)
	return b.Bytes()
}
