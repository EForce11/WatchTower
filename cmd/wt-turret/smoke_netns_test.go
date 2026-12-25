//go:build netns

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// TestServeSmoke runs the real binary in the (unshared) network namespace:
// a signed ban is APPLIED, then panic-flush removes the table.
func TestServeSmoke(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "wt-turret")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	cfgPath, sock, key := writeServeConfig(t, dir)

	cmd := exec.Command(bin, "serve", "--config", cfgPath)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	c := dialRetry(t, sock)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req := signedBan(t, key)
	if err := synapsev1.WriteFrame(c, req); err != nil {
		t.Fatal(err)
	}
	var resp synapsev1.TurretResponse
	if err := synapsev1.ReadFrame(c, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("result = %v (%s), want APPLIED", resp.GetResult(), resp.GetDetail())
	}

	if !hasTable(t) {
		t.Fatal("table inet watchtower missing after APPLIED")
	}
	doctorBesideDaemon(t)
	if code, _, stderr := runCmd(t, "panic-flush"); code != 0 {
		t.Fatalf("panic-flush code=%d stderr=%q", code, stderr)
	}
	if hasTable(t) {
		t.Fatal("table inet watchtower still present after panic-flush")
	}

	// SIGTERM shuts down cleanly (exit 0).
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve exit: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not exit on SIGTERM")
	}
}

// doctorBesideDaemon runs the real checks while the daemon holds its lock and
// its table, and expects neither to be disturbed.
func doctorBesideDaemon(t *testing.T) {
	t.Helper()
	code, stdout, stderr := runCmd(t, "doctor")
	if code != 0 || strings.Count(stdout, "✔") != 3 {
		t.Fatalf("doctor code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	tabs, err := c.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	if len(tabs) != 1 || tabs[0].Name != "watchtower" {
		t.Fatalf("tables after doctor = %v, want only watchtower", tabs)
	}
	set, err := c.GetSetByName(tabs[0], "ban4")
	if err != nil {
		t.Fatal(err)
	}
	if elems, err := c.GetSetElements(set); err != nil || len(elems) == 0 {
		t.Fatalf("ban lost after doctor: %v %v", elems, err)
	}
}

func hasTable(t *testing.T) bool {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	tabs, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range tabs {
		if tb.Name == "watchtower" {
			return true
		}
	}
	return false
}
