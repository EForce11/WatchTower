// Package fewlogs limits log entries that others can cause as often as they want,
// so that they cannot fill the disk or hide other entries.
package fewlogs

import (
	"log/slog"
	"sync"
	"time"
)

// In each interval, which begins with an entry, at most Burst or what New was
// given are written.
const (
	Burst    = 20
	interval = time.Minute
)

// Logger writes warnings and errors to a log, but only a few. What it leaves out it counts,
// and it logs the number at the end of the interval.
type Logger struct {
	log  *slog.Logger
	what string
	most int

	mu      sync.Mutex
	since   time.Time // start of the interval
	written int
	keys    map[string]bool // of WarnOnce
	left    int
}

// New returns a Logger that writes at most this many entries per interval. what
// says in the plural what they are about.
func New(log *slog.Logger, what string, most int) *Logger {
	return &Logger{log: log, what: what, most: most}
}

// Warn is like the one of slog.Logger.
func (l *Logger) Warn(msg string, args ...any) { l.WarnOnce("", msg, args...) }

// Error is like the one of slog.Logger.
func (l *Logger) Error(msg string, args ...any) {
	if l.take("") {
		l.log.Error(msg, args...)
	}
}

// WarnOnce is Warn, but leaves out all entries with the same key after the first
// one in an interval, unless the key is empty. So one that is repeated cannot hide
// the others.
func (l *Logger) WarnOnce(key, msg string, args ...any) {
	if l.take(key) {
		l.log.Warn(msg, args...)
	}
}

func (l *Logger) take(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	// While some are left out the interval ends with the report.
	if l.left == 0 && time.Since(l.since) >= interval {
		l.since, l.written, l.keys = time.Now(), 0, map[string]bool{}
	}
	if l.written < l.most && !l.keys[key] {
		l.written++
		if key != "" {
			l.keys[key] = true
		}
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
