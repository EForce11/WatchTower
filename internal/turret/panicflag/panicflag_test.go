package panicflag

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// Clear does what the daemon does with the marker at its start.
func Clear(path string, started time.Duration) error {
	f, err := Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Clear(started), f.Close())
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
	// The next panic-flush finds the file of the daemon. Nobody else may read the
	// directory, or they could make both of them hang.
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o710 {
		t.Fatalf("directory: %v, %v", fi, err)
	}
}

// The daemon sees the marker in the file that it opened, without looking for it.
func TestFlagSeesMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic-flush")
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	raised := func(want bool, wantErr error) {
		t.Helper()
		if got, err := f.Raised(); got != want || !errors.Is(err, wantErr) {
			t.Fatalf("Raised = %v, %v, want %v, %v", got, err, want, wantErr)
		}
	}
	raised(false, nil)
	mustPresent(t, path, false)
	if err := Set(path); err != nil {
		t.Fatal(err)
	}
	raised(true, nil)
	if err := f.Clear(Now()); err != nil {
		t.Fatal(err)
	}
	raised(false, nil)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	raised(false, ErrGone)
	if err := Set(path); err != nil {
		t.Fatal(err)
	}
	raised(false, ErrGone)
	if err := f.Clear(Now()); !errors.Is(err, ErrGone) {
		t.Fatalf("Clear = %v", err)
	}
}

// A file that others can write to is not used: they could remove the marker.
func TestUnsafeFileIsReplaced(t *testing.T) {
	for _, mode := range []os.FileMode{0o602, 0o620} {
		t.Run(mode.String(), func(t *testing.T) { testUnsafeFile(t, mode) })
	}
}

func testUnsafeFile(t *testing.T, mode os.FileMode) {
	path := filepath.Join(t.TempDir(), "panic-flush")
	old, err := os.Create(path) // kept open, or the new file could get its inode number
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := old.Chmod(mode); err != nil {
		t.Fatal(err)
	}
	if _, err := Present(path); !errors.Is(err, errNotOurs) {
		t.Fatalf("Present: %v", err)
	}
	if err := Set(path); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, true)
	before, err := old.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if after, err := os.Stat(path); err != nil || os.SameFile(before, after) || before.Size() != 0 {
		t.Fatalf("not replaced: %v", err)
	}
}

// Without fs.protected_hardlinks others can give the file a second name. The
// daemon must see the marker nevertheless, and lose it at its next start.
func TestLinkedFileIsMarked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panic-flush")
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Link(path, filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second one finds a marker
		if err := Set(path); err != nil {
			t.Fatal(err)
		}
		mustPresent(t, path, true)
		if got, err := f.Raised(); !got || err != nil {
			t.Fatalf("Raised = %v, %v", got, err)
		}
	}
	if err := Clear(path, Now()); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Raised(); got || err != nil {
		t.Fatalf("Raised after the next start = %v, %v", got, err)
	}
}

// A link to a file with something else in it is replaced, and that file stays, also
// if it is as long as a marker.
func TestLinkToOtherFileIsReplaced(t *testing.T) {
	for _, content := range []string{"precious", strings.Repeat("x", len(text+writtenAt)+21)} {
		dir := t.TempDir()
		path, other := filepath.Join(dir, "panic-flush"), filepath.Join(dir, "other")
		if err := errors.Join(os.WriteFile(other, []byte(content), 0o600), os.Link(other, path)); err != nil {
			t.Fatal(err)
		}
		if err := Clear(path, Now()); err != nil {
			t.Fatal(err)
		}
		mustPresent(t, path, false)
		if err := errors.Join(os.Remove(path), os.Link(other, path), Set(path)); err != nil {
			t.Fatal(err)
		}
		mustPresent(t, path, true)
		if b, err := os.ReadFile(other); err != nil || string(b) != content {
			t.Fatalf("other = %q, %v", b, err)
		}
	}
}

// With a second name the file does not count as removed when its path is.
func TestFlagNoticesThatItsPathIsAnotherFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panic-flush")
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := errors.Join(os.Link(path, filepath.Join(dir, "other")), os.Remove(path), Set(path)); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Raised(); got || !errors.Is(err, ErrGone) {
		t.Fatalf("Raised = %v, %v", got, err)
	}
}

// The same if its directory is a file now.
func TestFlagNoticesThatItsDirectoryIsAFile(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	f, err := Open(filepath.Join(run, "panic-flush"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := errors.Join(os.Link(filepath.Join(run, "panic-flush"), filepath.Join(dir, "other")), os.RemoveAll(run), os.WriteFile(run, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Raised(); got || !errors.Is(err, ErrGone) {
		t.Fatalf("Raised = %v, %v", got, err)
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
		_ = os.Remove(path)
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
			if err := Clear(path, Now()); err != nil {
				t.Fatal(err)
			}
			mustPresent(t, path, false)
		})
	}
}

// Where /run survives a reboot, the marker of an earlier boot can have a time that
// this one has not reached yet. It must not keep enforcement off.
func TestClearRemovesMarkerOfEarlierBoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic-flush")
	body := fmt.Sprintf(text+writtenAt+"%020d\n", Now()+time.Hour)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, true)
	if err := Clear(path, Now()); err != nil {
		t.Fatal(err)
	}
	mustPresent(t, path, false)
}

// On a full disk the marker has no text. Its age then counts by the clock.
func TestMarkerWithoutText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panic-flush")
	if err := os.WriteFile(path, make([]byte, 10), 0o600); err != nil {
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
