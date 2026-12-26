package proc

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// maxKillTime is the longest that one kill may take. Nearly all of it is for
// hashing: 512 MiB from an SD card that reads 40 MB/s take about 14 seconds. So
// one kill has twice the time it needs there, but not several at once with files
// of that size.
const maxKillTime = 30 * time.Second

// maxKills is how many kills may run at once, those that were given up and still
// hang included. The server sends at most half as many at a time.
const maxKills = 16

var (
	// ErrTimeout means that the kill took too long and was given up.
	ErrTimeout = errors.New("proc: the kill took too long and was given up")
	// ErrBusy means that too many kills hang.
	ErrBusy = errors.New("proc: too many earlier kills still hang")
)

var (
	killTime = maxKillTime // shorter in tests
	kills    = make(chan struct{}, maxKills)
)

// attempt is one kill. After it was given up it neither kills nor changes
// anything.
type attempt struct {
	mu      sync.Mutex
	givenUp bool
	killed  bool
}

type outcome struct {
	exe, note string
	err       error
}

// limited runs f for at most killTime. It does not rely on f to look at a clock:
// a system call can hang as long as an attacker wants, for example while another
// process keeps the lock of the file. f then goes on in the background until the
// call returns, and gets an error from its next step.
func limited(pid int, f func(*attempt) outcome) outcome {
	select {
	case kills <- struct{}{}:
	default:
		return outcome{err: ErrBusy}
	}
	a := &attempt{}
	done := make(chan outcome, 1)
	go func() {
		defer func() { <-kills }()
		defer func() {
			if r := recover(); r != nil {
				done <- outcome{err: fmt.Errorf("proc: panic: %v", r)}
			}
		}()
		done <- f(a)
	}()
	timer := time.NewTimer(killTime)
	defer timer.Stop()
	select {
	case o := <-done:
		return o
	case <-timer.C:
	}
	killed := a.giveUp()
	select {
	case o := <-done: // just in time
		return o
	default:
	}
	if killed {
		return outcome{err: fmt.Errorf("%w: pid %d was killed, but the mode of its file may be unchanged", ErrTimeout, pid)}
	}
	return outcome{err: ErrTimeout}
}

// giveUp ends the attempt and reports whether it has killed the process.
func (a *attempt) giveUp() (killed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.givenUp = true
	return a.killed
}

// err returns ErrTimeout once the attempt was given up. It is nil for a nil a.
func (a *attempt) err() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.givenUp {
		return ErrTimeout
	}
	return nil
}

// kill sends SIGKILL through a pidfd unless the attempt was given up. It holds
// the lock meanwhile, which is short, so that giveUp cannot miss the signal.
func (a *attempt) kill(pidfd int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.givenUp {
		return ErrTimeout
	}
	if err := unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0); err != nil {
		return err
	}
	a.killed = true
	return nil
}
