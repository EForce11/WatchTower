package proc

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// maxKillTime is the longest that it may take until the process gets its signal.
// Nearly all of it is for hashing: 512 MiB from an SD card that reads 40 MB/s
// take about 14 seconds. So there is time for two such files at once, which is
// also as many as MaxMalwareKills allows.
const maxKillTime = 30 * time.Second

// maxChmodTime is how long the answer to a kill waits for the chmod after it.
const maxChmodTime = 2 * time.Second

// How many of each may run at once, those that hang included. They are apart so
// that nothing that hangs takes the place of a KILL_PROCESS, which neither reads
// nor changes the file. Together they are below the number of connections that
// the server takes, so that commands for the firewall always get one.
const (
	MaxMalwareKills = 2
	MaxProcessKills = 2
	MaxChmods       = 4
)

var (
	// ErrTimeout means that the kill took too long and was given up.
	ErrTimeout = errors.New("proc: the kill took too long and was given up")
	// ErrBusy means that too many kills run or hang. Nothing was done.
	ErrBusy = errors.New("proc: busy: too many earlier kills still run or hang; try again")
)

var (
	killTime  = maxKillTime  // shorter in tests
	chmodTime = maxChmodTime // shorter in tests

	malwareKills = make(chan struct{}, MaxMalwareKills)
	processKills = make(chan struct{}, MaxProcessKills)
	chmods       = make(chan struct{}, MaxChmods)
)

// attempt is one kill. After it was given up it does not kill.
type attempt struct {
	mu       sync.Mutex
	givenUp  bool
	exe      string        // of the process, set before signaled is closed
	signaled chan struct{} // closed once SIGKILL was sent
	free     func()        // frees the place of the kill
}

type outcome struct {
	exe, note string
	err       error
}

// limited runs f, which may take at most killTime until it kills, and chmodTime
// afterwards. Before that it takes one of the places and calls begin; an error of
// begin ends it.
//
// It does not rely on f to look at a clock: a system call can hang as long as an
// attacker wants, for example while another process keeps the lock of the file. f
// then goes on in the background until the call returns, and gets an error from
// its next step.
func limited(places chan struct{}, begin func() error, f func(*attempt) outcome) outcome {
	select {
	case places <- struct{}{}:
	default:
		return outcome{err: ErrBusy}
	}
	a := &attempt{signaled: make(chan struct{}), free: sync.OnceFunc(func() { <-places })}
	started := false
	defer func() {
		if !started {
			a.free()
		}
	}()
	if err := begin(); err != nil {
		return outcome{err: err}
	}
	done := make(chan outcome, 1)
	started = true
	onOwnThread(func() {
		defer a.free()
		defer func() {
			if r := recover(); r != nil {
				done <- outcome{err: fmt.Errorf("proc: panic: %v", r)}
			}
		}()
		if err := leaveFiles(); err != nil {
			done <- outcome{err: err}
			return
		}
		done <- f(a)
	})
	timer := time.NewTimer(killTime)
	defer timer.Stop()
	select {
	case o := <-done:
		return o
	case <-a.signaled:
	case <-timer.C:
		if !a.giveUp() {
			return outcome{err: ErrTimeout}
		}
	}
	timer.Reset(chmodTime)
	select {
	case o := <-done:
		return o
	case <-timer.C:
		return outcome{exe: a.exe, note: "the mode of the file may still change: the chmod hangs, another process may keep the file locked"}
	}
}

// giveUp ends the attempt unless it has killed the process, which it reports.
func (a *attempt) giveUp() (killed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-a.signaled:
		return true
	default:
		a.givenUp = true
		return false
	}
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

// kill sends SIGKILL through a pidfd unless the attempt was given up, and frees
// the place of the kill: from then on the process runs none of its code. It holds
// the lock meanwhile, which is short, so that giveUp cannot miss the signal.
func (a *attempt) kill(pidfd int, exe string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.givenUp {
		return ErrTimeout
	}
	if err := unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0); err != nil {
		return err
	}
	a.exe = exe
	close(a.signaled)
	a.free()
	return nil
}
