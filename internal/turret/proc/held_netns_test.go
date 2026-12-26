//go:build netns

package proc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv/heldlock"
	"github.com/EForce11/WatchTower/internal/turret/procfs"
)

// Two processes with a path that exists only for them, in a directory that is
// locked here, must not turn KILL_TEMP_MALWARE off for the host.
func TestHeldTempDirDoesNotStopKills(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	limitTime(t, 2*time.Second)
	dir := t.TempDir()
	malware := copyBin(t, dir)
	cmd, done := start(t, malware)
	hidden := filepath.Join(dir, "hidden")
	if err := os.Mkdir(hidden, 0o755); err != nil {
		t.Fatal(err)
	}
	decoys := make([]target, 0, MaxMalwareKills)
	for i := range MaxMalwareKills {
		path := filepath.Join(hidden, fmt.Sprintf("only-%d", i))
		decoys = append(decoys, run(t, "/proc/self/exe", roleHide+":"+path, path, ownMountsOf(0)))
	}
	for _, d := range []string{dir, hidden} {
		heldlock.Dir(t, d)
	}
	set := iocSet(t, hashOf(t, malware))
	for _, p := range decoys {
		if _, _, err := killTempMalware(p.pid, set, []string{dir}); !errors.Is(err, ErrNotTempPath) {
			t.Errorf("err = %v, want %v", err, ErrNotTempPath)
		}
	}
	if _, note, err := killTempMalware(cmd.Process.Pid, set, []string{dir}); err != nil || note != "" {
		t.Fatalf("malware in the locked directory: %q, %v", note, err)
	}
	assertKilled(t, done)
}

// The same with a path of a protected program.
func TestHeldProgramDirDoesNotStopKills(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	limitTime(t, 2*time.Second)
	old, oldTemp := systemPrefixes, DefaultTempDirs
	defer func() { systemPrefixes, DefaultTempDirs = old, oldTemp }()
	DefaultTempDirs = nil // the directory of the test is in one
	dir := t.TempDir()
	systemPrefixes = append([]string{dir + "/"}, old...)
	hidden := filepath.Join(dir, "hidden")
	if err := os.Mkdir(hidden, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(hidden, "wt-sentry")
	p := run(t, "/proc/self/exe", roleHide+":"+path, path, ownMountsOf(0))
	release := heldlock.Dir(t, hidden)
	defer release()
	p.mustDie(t)
}

// Everybody can open the directories of /proc.
func TestHeldProcDoesNotStopKills(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	limitTime(t, 2*time.Second)
	dir := t.TempDir()
	bin := copyBin(t, dir)
	set := iocSet(t, hashOf(t, bin))
	for _, whole := range []bool{true, false} {
		t.Run(map[bool]string{true: "all of it", false: "of the process"}[whole], func(t *testing.T) {
			if err := os.Chmod(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			held, release := "/proc", func() {}
			if whole {
				release = heldlock.Dir(t, held)
			}
			cmd := exec.Command(bin) // nobody has looked at it in /proc yet
			cmd.Env = append(os.Environ(), helperEnv+"="+roleSleep)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			defer func() { _ = cmd.Process.Kill() }()
			waitUntil(t, "the program", func() bool { // Start can return before
				exe, _ := procfs.Readlink(strconv.Itoa(cmd.Process.Pid) + "/exe")
				return exe == bin
			})
			if !whole {
				release = heldlock.Dir(t, procDir(cmd.Process.Pid))
			}
			defer release()
			if _, _, err := killTempMalware(cmd.Process.Pid, set, []string{dir}); err != nil {
				t.Fatal(err)
			}
			release() // its parent cannot take leave of it before
			assertKilled(t, done)
		})
	}
}
