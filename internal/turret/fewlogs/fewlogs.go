// Package fewlogs limits log entries that others can cause as often as they want,
// so that they cannot fill the disk or hide other entries.
package fewlogs

import (
	"log/slog"
	"sync"
	"time"
)

// In each interval, which begins with an entry, at most burst are written.
const (
	burst    = 20
	interval = time.Minute
)

// Logger writes warnings to a log, but only a few. What it leaves out it counts,
// and it logs the number at the end of the interval.
type Logger struct {
	log  *slog.Logger
	what string

	mu      sync.Mutex
	since   time.Time // start of the interval
	written int
	left    int
}

// New returns a Logger. what says in the plural what its entries are about.
func New(log *slog.Logger, what string) *Logger { return &Logger{log: log, what: what} }

// Warn is like the one of slog.Logger.
func (l *Logger) Warn(msg string, args ...any) {
	if l.take() {
		l.log.Warn(msg, args...)
	}
}

func (l *Logger) take() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	// While some are left out the interval ends with the report.
	if l.left == 0 && time.Since(l.since) >= interval {
		l.since, l.written = time.Now(), 0
	}
	if l.written < burst {
		l.written++
		return true
	}
	if l.left == 0 {
		time.AfterFunc(interval-time.Since(l.since), l.report)
	}
	l.left++
	return false
}

func (l *Logger) report() {
	l.mu.Lock()
	n := l.left
	l.left, l.since = 0, time.Time{}
	l.mu.Unlock()
	l.log.Warn("left out log entries about "+l.what, "number", n)
}
