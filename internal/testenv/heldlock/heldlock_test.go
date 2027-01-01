//go:build netns

package heldlock

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// A lock that is held stops every program that needs the directory, so only what
// the calling test made for itself may be held.
func TestMayHoldOnlyTempDir(t *testing.T) {
	own := t.TempDir()
	file := filepath.Join(own, "file")
	other, err := os.MkdirTemp("", "TestOfAnotherProcess")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(other) })
	if err := errors.Join(os.WriteFile(file, nil, 0o600),
		os.Symlink("/etc", filepath.Join(own, "out")), os.Symlink(own, filepath.Join(other, "in"))); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/", "/etc", "/run", "/proc/self/task", os.TempDir(), other,
		filepath.Dir(own), // it has the directories of this test, but t.TempDir did not give it out
		filepath.Join(own, "out"), filepath.Join(own, "out", "hosts"), own + "/../..",
	} {
		if got, err := mayHold(t, path); err == nil {
			t.Errorf("%s may be held, as %s", path, got)
		}
	}
	resolved, err := filepath.EvalSymlinks(own)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		own: resolved, file: filepath.Join(resolved, "file"),
		// What is held is what was looked at, not where a link leads later.
		filepath.Join(other, "in"): resolved,
	} {
		if got, err := mayHold(t, path); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", path, got, err, want)
		}
	}
	t.Run("of the test above", func(t *testing.T) {
		if got, err := mayHold(t, own); err == nil {
			t.Errorf("%s may be held, as %s", own, got)
		}
	})

	t.Run("failed start", failedStartLeavesNothing)
}

func failedStartLeavesNothing(t *testing.T) {
	old := holderProgram
	holderProgram = filepath.Join(t.TempDir(), "none")
	t.Cleanup(func() { holderProgram = old })
	dir := t.TempDir()
	files := func() int {
		t.Helper()
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(fds)
	}
	goroutines, open := runtime.NumGoroutine(), files()
	_, _, err := tryStart(t, kindDir, dir)
	if errors.Is(err, errNoFUSE) {
		testenv.Skip(t, err.Error())
	}
	if err == nil {
		t.Fatal("started without a program")
	}
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > goroutines || files() > open; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines, before %d; %d open files, before %d", runtime.NumGoroutine(), goroutines, files(), open)
		}
	}
}
