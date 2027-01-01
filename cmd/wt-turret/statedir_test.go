package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// The tests are not root, and their directories belong to them.
func init() { stateOwner = uint32(os.Getuid()) } //nolint:gosec // a uid fits

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// mkdir creates a directory with this mode, whatever the umask is.
func mkdir(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, path, mode)
	return path
}

type stateDirCase struct {
	// prepare returns the state directory and the one that is at fault, or ""
	prepare func(t *testing.T, base string) (state, fault string)
	owner   uint32
	want    []string // in the error, besides the directory at fault
}

// Whoever owns the state directory or the one above it, or can write there, can
// lift bans and make old commands valid again.
func TestStateDirOwner(t *testing.T) {
	uid := uint32(os.Getuid()) //nolint:gosec // a uid fits
	for name, c := range map[string]stateDirCase{
		"good": {func(t *testing.T, base string) (string, string) {
			return mkdir(t, filepath.Join(base, "state"), 0o755), ""
		}, uid, nil},
		"not there yet": {func(_ *testing.T, base string) (string, string) {
			return filepath.Join(base, "a", "b"), ""
		}, uid, nil},
		"of another user": {func(t *testing.T, base string) (string, string) {
			d := mkdir(t, filepath.Join(base, "state"), 0o700)
			return d, d
		}, uid + 1, []string{"chown ", "belongs to uid"}},
		"writable by the group": {func(t *testing.T, base string) (string, string) {
			d := mkdir(t, filepath.Join(base, "state"), 0o770)
			return d, d
		}, uid, []string{"chmod go-w "}},
		"writable by others": {func(t *testing.T, base string) (string, string) {
			d := mkdir(t, filepath.Join(base, "state"), 0o702)
			return d, d
		}, uid, []string{"chmod go-w "}},
		"below a writable one": {func(t *testing.T, base string) (string, string) {
			d := mkdir(t, filepath.Join(base, "state"), 0o700)
			chmod(t, base, 0o775)
			return d, base
		}, uid, []string{"chmod go-w "}},
		"not there below a writable one": {func(t *testing.T, base string) (string, string) {
			chmod(t, base, 0o775)
			return filepath.Join(base, "a", "b"), base
		}, uid, []string{"chmod go-w "}},
		"below a sticky one": {func(t *testing.T, base string) (string, string) {
			d := mkdir(t, filepath.Join(base, "state"), 0o700)
			chmod(t, base, 0o777|os.ModeSticky)
			return d, base
		}, uid, []string{"state_dir"}},
		"link to a writable one": {func(t *testing.T, base string) (string, string) {
			d := mkdir(t, filepath.Join(base, "real"), 0o770)
			if err := os.Symlink(d, filepath.Join(base, "state")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, "state"), d
		}, uid, []string{"chmod go-w "}},
		"link into a writable one": {func(t *testing.T, base string) (string, string) {
			open := mkdir(t, filepath.Join(base, "open"), 0o775)
			d := mkdir(t, filepath.Join(open, "real"), 0o700)
			if err := os.Symlink(d, filepath.Join(base, "state")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, "state"), open
		}, uid, []string{"chmod go-w "}},
	} {
		t.Run(name, func(t *testing.T) { checkStateDirCase(t, c) })
	}
}

// checkStateDirCase takes the lock as serve does.
func checkStateDirCase(t *testing.T, c stateDirCase) {
	old := stateOwner
	stateOwner = c.owner
	t.Cleanup(func() { stateOwner = old })
	base := testenv.KeyDir(t)
	state, fault := c.prepare(t, base)
	before, beforeErr := os.Stat(state)
	f, err := acquireLock(state)
	if err == nil {
		_ = f.Close()
	}
	if fault == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err == nil {
		t.Fatal("not refused")
	}
	for _, want := range append([]string{fault}, c.want...) {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error without %q: %v", want, err)
		}
	}
	// Nothing was created or changed.
	after, afterErr := os.Stat(state)
	switch {
	case errors.Is(beforeErr, fs.ErrNotExist):
		if !errors.Is(afterErr, fs.ErrNotExist) {
			t.Errorf("created: %v", afterErr)
		}
	case afterErr != nil || after.Mode() != before.Mode():
		t.Errorf("changed: %v %v", after, afterErr)
	}
	if _, err := os.Lstat(filepath.Join(state, "turret.lock")); err == nil {
		t.Error("a lock file was created")
	}
}

// panic-flush is the emergency exit: who is locked out must get in again.
func TestPanicFlushIgnoresStateDirOwner(t *testing.T) {
	stubFlush(t, func() error { return nil })
	dir := testenv.KeyDir(t)
	if err := errors.Join(os.Chmod(dir, 0o777), os.WriteFile(filepath.Join(dir, "bans.json"), []byte("[]"), 0o600)); err != nil { //nolint:gosec // on purpose
		t.Fatal(err)
	}
	if code, stdout, stderr := runCmd(t, "panic-flush", "--clear-state", "--state-dir", dir); code != 0 || !strings.Contains(stdout, "ban state moved") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// doctor reports what keeps serve from starting, with the remedy.
func TestDoctorShowsStateDir(t *testing.T) {
	stubProber(t, fullProber())
	isolateDoctor(t)
	doctorStateDir = filepath.Join(testenv.KeyDir(t), "turret")
	if code, stdout, stderr := runCmd(t, "doctor"); code != 0 || stdout != fullChecks || stderr != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if err := os.Mkdir(doctorStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(doctorStateDir, 0o770); err != nil { //nolint:gosec // on purpose
		t.Fatal(err)
	}
	code, stdout, stderr := runCmd(t, "doctor")
	extra, _ := strings.CutPrefix(stdout, fullChecks)
	if code != 1 || stderr != "" || !strings.HasPrefix(extra, "✖ state directory: ") || !strings.Contains(extra, "chmod go-w "+doctorStateDir) {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
