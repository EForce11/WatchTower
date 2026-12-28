// Package bounded limits what Turret waits for a system call that never returns.
//
// Whoever can open a directory for reading can keep its lock for as long as they
// want, with memory that never answers. Whoever changes that directory, or looks
// for a name in it that the kernel does not have in its cache, then hangs, and
// nothing ends that call from outside, on many kernels not even SIGKILL. The same
// goes for the lock of the network configuration (docs/architecture.md §3.4).
package bounded

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrNoAnswer means that a call did not return in time, or that an earlier one
// for the same purpose still hangs. It may still have its effect later.
var ErrNoAnswer = errors.New("no answer from the kernel in time; another process may keep a directory or the network configuration locked")

// Call is one purpose of system calls. At most one runs at a time, so those
// that hang do not pile up.
type Call struct {
	name   string
	limit  time.Duration
	shared bool
	place  chan struct{}

	mu      sync.Mutex
	current *attempt
}

type attempt struct{ late bool } // guarded by Call.mu

// New returns a Call whose functions run on a thread without the files of the
// process, see OnThread. They must not return a file.
func New(name string, limit time.Duration) *Call {
	return &Call{name: name, limit: limit, place: make(chan struct{}, 1)}
}

// NewShared returns a Call whose functions can return files, because they run
// with the files of the process. If one hangs and the process ends, these files
// stay open. So it is only for a process that has no lock and no socket yet.
func NewShared(name string, limit time.Duration) *Call {
	c := New(name, limit)
	c.shared = true
	return c
}

// Do runs f and waits for its result, but not longer than the limit. Then, and at
// once while an earlier f still hangs, the error is ErrNoAnswer. f must hand over
// everything in its result: it goes on when nobody waits for it any more.
func Do[T any](c *Call, f func() (T, error)) (T, error) { return do(c, -1, f) }

// DoWith is Do, but f can also use the descriptor fd of the process. Nothing here
// has a copy of it when DoWith returns, except for an f that hangs.
func DoWith[T any](c *Call, fd int, f func() (T, error)) (T, error) { return do(c, fd, f) }

func do[T any](c *Call, fd int, f func() (T, error)) (T, error) {
	var none T
	timer := time.NewTimer(c.limit)
	defer timer.Stop()
	me, err := c.take(timer.C)
	if err != nil {
		return none, err
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	var r result
	work := func() {
		defer func() {
			if p := recover(); p != nil {
				r = result{err: fmt.Errorf("%s: panic: %v", c.name, p)}
			}
		}()
		r.v, r.err = f()
	}
	finish := func() {
		<-c.place
		done <- r
	}
	if c.shared {
		go func() { work(); finish() }()
	} else {
		onThreadWith(fd, work, finish)
	}
	select {
	case r := <-done:
		return r.v, r.err
	case <-timer.C:
		c.mu.Lock()
		me.late = true
		c.mu.Unlock()
		return none, c.noAnswer()
	}
}

// take waits for the place unless the call that has it is late.
func (c *Call) take(timeout <-chan time.Time) (*attempt, error) {
	select {
	case c.place <- struct{}{}:
	default:
		c.mu.Lock()
		late := c.current != nil && c.current.late
		c.mu.Unlock()
		if late {
			return nil, c.noAnswer()
		}
		select {
		case c.place <- struct{}{}:
		case <-timeout:
			return nil, c.noAnswer()
		}
	}
	me := &attempt{}
	c.mu.Lock()
	c.current = me
	c.mu.Unlock()
	return me, nil
}

func (c *Call) noAnswer() error { return fmt.Errorf("%s: %w", c.name, ErrNoAnswer) }
