package proc

import (
	"os/exec"
	"testing"
	"time"
)

// For the tests of package proc_test.

// AtStep is atStep.
func AtStep(t *testing.T, name string, f func() error) { t.Helper(); atStep(t, name, f) }

// LimitTime is limitTime.
func LimitTime(t *testing.T, d time.Duration) { t.Helper(); limitTime(t, d) }

// LimitChmodTime makes d the longest time that a kill waits for the chmod.
func LimitChmodTime(t *testing.T, d time.Duration) {
	t.Helper()
	old := chmodTime
	chmodTime = d
	t.Cleanup(func() { chmodTime = old })
}

// WaitIdle is waitIdle.
func WaitIdle(t *testing.T) { t.Helper(); waitIdle(t) }

// CopyBin puts a program that sleeps into dir and returns its path and hash.
func CopyBin(t *testing.T, dir string) (path string, sum [32]byte) {
	t.Helper()
	path = copyBin(t, dir)
	return path, hashOf(t, path)
}

// Start runs the program from CopyBin.
func Start(t *testing.T, path string) (cmd *exec.Cmd, done chan error) {
	t.Helper()
	return start(t, path)
}

// AssertKilled is assertKilled.
func AssertKilled(t *testing.T, done chan error) { t.Helper(); assertKilled(t, done) }
