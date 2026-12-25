package panicflag

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mustPresent(t *testing.T, path string, want bool) {
	t.Helper()
	got, err := Present(path)
	if err != nil || got != want {
		t.Fatalf("Present = %v, %v, want %v", got, err, want)
	}
}

func TestSetAndClear(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	path := filepath.Join(dir, "panic-flush")
	mustPresent(t, path, false)
	if err := Clear(path, Now()); err != nil {
		t.Fatalf("Clear without a marker: %v", err)
	}
	for range 2 { // a second panic-flush finds the first one's marker
		if err := Set(path); err != nil {
			t.Fatal(err)
		}
		mustPresent(t, path, true)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode() != 0o600 {
		t.Fatalf("marker: %v %v", fi, err)
	}
	if err := Clear(path, Now()); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, false)
	// serve creates the directory with the group of its socket, but only if
	// there is none: the one made for the marker must not stay.
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("directory: %v, want it gone", err)
	}
}

func TestExistingDirectoryStays(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panic-flush")
	if err := Set(path); err != nil {
		t.Fatal(err)
	}
	if err := Clear(path, Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
}

// Whatever sits at the path is replaced, never followed or written to.
func TestSymlinkIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	path, target := filepath.Join(dir, "panic-flush"), filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{target, filepath.Join(dir, "dangling")} {
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
		if got, err := Present(path); got || err == nil {
			t.Fatalf("Present = %v, %v for a symlink, want false and an error", got, err)
		}
		if err := Set(path); err != nil {
			t.Fatal(err)
		}
		mustPresent(t, path, true)
		if err := Clear(path, Now()); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "precious" {
		t.Fatalf("target = %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "dangling")); !os.IsNotExist(err) {
		t.Fatalf("created the target of a symlink: %v", err)
	}
}

func TestSymlinkedDirectoryIsRefused(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(base, "run")); err != nil {
		t.Fatal(err)
	}
	if err := Set(filepath.Join(base, "run", "panic-flush")); err == nil {
		t.Fatal("wrote through a symlinked directory")
	}
}

func TestUnusablePaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panic-flush")
	if err := os.MkdirAll(filepath.Join(path, "full"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Set(path); err == nil {
		t.Fatal("Set reported success on a directory")
	}
	if got, err := Present(path); got || err == nil {
		t.Fatalf("Present = %v, %v for a directory", got, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Present(fifo); got || err == nil {
		t.Fatalf("Present = %v, %v for a FIFO", got, err)
	}
	if err := Clear(fifo, Now()); err != nil {
		t.Fatal(err)
	}
}

// A daemon that starts must not take away a marker that was written after its
// start began: panic-flush would report success, and the daemon would enforce.
func TestClearKeepsNewerMarker(t *testing.T) {
	for name, older := range map[string]bool{"first panic-flush": false, "there was an older marker": true} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "run")
			path := filepath.Join(dir, "panic-flush")
			if older {
				if err := Set(path); err != nil {
					t.Fatal(err)
				}
			}
			started := Now()
			if err := Set(path); err != nil {
				t.Fatal(err)
			}
			if err := Clear(path, started); err != nil {
				t.Fatal(err)
			}
			mustPresent(t, path, true)
			// The next start removes it, and the directory that Set created.
			if err := Clear(path, Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("directory: %v, want it gone", err)
			}
		})
	}
}

// On a full disk the marker is empty. Its age then counts by the clock.
func TestEmptyMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic-flush")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, true)
	if err := Clear(path, Now()-time.Minute); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, true)
	if err := Clear(path, Now()+time.Second); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, false)
}

// The time of day does not count: it can have been set back since panic-flush.
func TestMarkerAgeIgnoresTheTimeOfDay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic-flush")
	if err := Set(path); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if err := Clear(path, Now()); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, false)
}

// Meant to show gaps: a running daemon that finds no marker in one of them
// restores the table.
func TestRepeatedSetLeavesNoGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic-flush")
	if err := Set(path); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var err error
		for range 500 {
			err = errors.Join(err, Set(path))
		}
		done <- err
	}()
	for {
		mustPresent(t, path, true)
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			if es, err := os.ReadDir(filepath.Dir(path)); err != nil || len(es) != 1 {
				t.Fatalf("left behind: %v %v", es, err)
			}
			return
		default:
		}
	}
}
