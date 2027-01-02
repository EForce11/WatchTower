package source

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"slices"
	"sync/atomic"
	"syscall"
	"time"
)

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
