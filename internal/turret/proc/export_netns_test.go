//go:build netns

package proc

import "testing"

// Ordinary is the uid that InsideAsUser gives a test.
const Ordinary = asUser

// InsideAsUser is inside for the tests of package proc_test.
func InsideAsUser(t *testing.T) bool { t.Helper(); return inside(t, asUser) }

// Installed is a running program that everybody sees at Path.
type Installed struct {
	PID   int
	Path  string
	Start uint64
	done  chan error
}

// StartInstalled runs a program with this name from a system directory.
func StartInstalled(t *testing.T, name string) Installed {
	t.Helper()
	p := startInstalled(t, name, nil)
	return Installed{p.pid, p.path, p.start, p.done}
}

// AssertKilled fails the test unless the program was killed.
func (p Installed) AssertKilled(t *testing.T) { t.Helper(); assertKilled(t, p.done) }

// AssertAlive fails the test if the program has ended.
func (p Installed) AssertAlive(t *testing.T) { t.Helper(); assertAlive(t, p.done) }
