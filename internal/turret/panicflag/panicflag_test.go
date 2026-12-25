package panicflag

import (
	"os"
	"path/filepath"
	"testing"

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
	if err := Clear(path); err != nil {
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
	if err := Clear(path); err != nil {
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
	if err := Clear(path); err != nil {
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
		if err := Clear(path); err != nil {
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
	if err := Clear(fifo); err != nil {
		t.Fatal(err)
	}
}
