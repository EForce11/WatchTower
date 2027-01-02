package spool

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// writerEnv makes the test binary a process that appends events to the spool in
// this folder until it is killed.
const writerEnv = "WT_SPOOL_WRITER"

func TestMain(m *testing.M) {
	if dir := os.Getenv(writerEnv); dir != "" {
		if err := writeForever(dir); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func writeForever(dir string) error {
	s, err := Open(dir, 64*mib, nil)
	if err != nil {
		return err
	}
	for i := 0; ; i++ {
		if err := s.Append(event(i, synapsev1.Severity(i%5+1), 200)); err != nil {
			return err
		}
		if _, err := fmt.Println(i); err != nil {
			return err
		}
	}
}

// writeAndKill runs a writer on dir for a while and returns the last event that
// it appended.
func writeAndKill(t *testing.T, dir string, after time.Duration) (last int) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), writerEnv+"="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	last = -1
	for lines := bufio.NewScanner(out); lines.Scan(); {
		if last, err = strconv.Atoi(lines.Text()); err != nil {
			t.Fatalf("the writer says %q", lines.Text())
		}
		if last == 0 {
			if _, err := Open(dir, 64*mib, nil); err == nil || !strings.Contains(err.Error(), "in use") {
				t.Errorf("a second process: %v", err)
			}
			time.AfterFunc(after, func() { _ = cmd.Process.Kill() })
		}
	}
	_ = cmd.Wait()
	return last
}

// After SIGKILL every event is there for which Append returned.
func TestKilledProcess(t *testing.T) {
	dir := t.TempDir()
	stored := 0 // in all rounds
	last := uint64(0)
	for round := range 5 {
		appended := writeAndKill(t, dir, time.Duration(round*40)*time.Millisecond)
		s := realSpool(t, dir, 64*mib)
		ids, seq := drain(t, s)
		ids = ids[stored:]
		// The last event may be on disk, although nobody heard of it.
		if n := len(ids); n <= appended || n > appended+2 || !slices.Equal(ids, numbers(0, n-1)) {
			t.Errorf("round %d: %d events were appended, %d are there", round, appended+1, n)
		}
		if seq <= last {
			t.Errorf("round %d: sequence %d after %d", round, seq, last)
		}
		stored, last = stored+len(ids), seq
		for _, g := range gapsOf(t, s) {
			if g.Reason != reasonCut { // killed in the middle of a write
				t.Errorf("round %d: gap %v", round, g)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
