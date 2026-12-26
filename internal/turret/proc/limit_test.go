package proc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/server"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// limitExe makes size the largest executable that is hashed.
func limitExe(t *testing.T, size int64) {
	t.Helper()
	old := exeLimit
	exeLimit = size
	t.Cleanup(func() { exeLimit = old })
}

// limitTime makes d the longest time that a kill may take.
func limitTime(t *testing.T, d time.Duration) {
	t.Helper()
	old := killTime
	killTime = d
	t.Cleanup(func() { killTime = old })
}

// within fails the test if f takes too long: it may never return.
func within(t *testing.T, d time.Duration, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("no answer within %v", d)
		return nil
	}
}

// waitIdle waits until no kill that was given up still runs: then all places are
// free.
func waitIdle(t *testing.T) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for range cap(kills) {
		select {
		case kills <- struct{}{}:
		case <-timeout:
			t.Fatal("a kill still runs")
		}
	}
	for range cap(kills) {
		<-kills
	}
}

func sizeOf(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

func TestKillTempMalwareSizeLimit(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	cmd, done := start(t, bin)
	limitExe(t, sizeOf(t, bin)-1)
	if _, _, err := KillTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want %v", err, ErrTooLarge)
	}
	assertAlive(t, done)
	limitExe(t, sizeOf(t, bin))
	if _, _, err := KillTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir}); err != nil {
		t.Fatalf("exactly at the limit: %v", err)
	}
	assertKilled(t, done)
}

// Malware can end its process, or let it run another program, when it sees that
// its file is opened. Then the file can be written, for example made endless.
func TestKillTempMalwareFileGrowsDuringHash(t *testing.T) {
	for name, more := range map[string]int64{"by a byte": 1, "without end": 1 << 40} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := copyBin(t, dir)
			sum, size := hashOf(t, bin), sizeOf(t, bin)
			limitExe(t, size)
			cmd, done := start(t, bin)
			var once sync.Once
			atStep(t, "hashing", func() (err error) {
				once.Do(func() { err = errors.Join(end(cmd, done), os.Truncate(bin, size+more)) })
				return err
			})
			err := within(t, 10*time.Second, func() error {
				_, _, err := KillTempMalware(cmd.Process.Pid, iocSet(t, sum), []string{dir})
				return err
			})
			if !errors.Is(err, ErrTooLarge) {
				t.Errorf("err = %v, want %v", err, ErrTooLarge)
			}
			if m := modeOf(t, bin); m != 0o755 {
				t.Errorf("mode = %v", m)
			}
		})
	}
}

// end kills a child of the test and waits until it has ended.
func end(cmd *exec.Cmd, done chan error) error {
	if err := cmd.Process.Kill(); err != nil {
		return err
	}
	select {
	case <-done:
		return nil
	case <-time.After(10 * time.Second):
		return errors.New("the process did not end")
	}
}

// An open for reading waits for whoever has a write lease on the file, by
// default 45 seconds (/proc/sys/fs/lease-break-time).
func TestKillTempMalwareDoesNotWaitForLease(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	sum := hashOf(t, bin)
	cmd, done := start(t, bin)
	atStep(t, "inspected", func() error {
		if err := end(cmd, done); err != nil {
			return err
		}
		f, err := os.Open(bin)
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = f.Close() })
		_, err = unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_WRLCK)
		return err
	})
	err := within(t, 10*time.Second, func() error {
		_, _, err := KillTempMalware(cmd.Process.Pid, iocSet(t, sum), []string{dir})
		return err
	})
	if !errors.Is(err, unix.EWOULDBLOCK) || !strings.Contains(err.Error(), "lease") {
		t.Errorf("err = %v", err)
	}
}

// The file is readable, but so slowly that hashing it takes too long.
func TestKillTempMalwareTimeout(t *testing.T) {
	dir := t.TempDir()
	bin := copyBin(t, dir)
	cmd, done := start(t, bin)
	limitTime(t, 200*time.Millisecond)
	chunks := 0
	atStep(t, "hashing", func() error {
		chunks++
		time.Sleep(20 * time.Millisecond)
		return nil
	})
	_, _, err := KillTempMalware(cmd.Process.Pid, iocSet(t, hashOf(t, bin)), []string{dir})
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v, want %v", err, ErrTimeout)
	}
	waitIdle(t)
	if all := sizeOf(t, bin) >> 15; int64(chunks) > all/2 {
		t.Errorf("%d of %d chunks were read", chunks, all)
	}
	assertAlive(t, done)
	if m := modeOf(t, bin); m != 0o755 {
		t.Errorf("mode = %v", m)
	}
}

// A system call can hang whatever the kill does: an attacker can keep the lock
// of the file, for example with a write from memory that never answers. What
// was answered with a failure must not happen later.
func TestStuckKillIsGivenUp(t *testing.T) {
	temp := func(pid int, bin, dir string, _ uint64) error {
		_, _, err := KillTempMalware(pid, iocSet(t, hashOf(t, bin)), []string{dir})
		return err
	}
	byPath := func(pid int, bin, _ string, start uint64) error { return Kill(pid, bin, start, nil) }
	for _, tc := range []struct {
		name, step string
		kill       func(pid int, bin, dir string, start uint64) error
		killed     bool
	}{
		{"temp malware before the open", "inspected", temp, false},
		{"temp malware in the hash", "hashing", temp, false},
		{"temp malware before the signal", "verified", temp, false},
		{"temp malware before the chmod", "signaled", temp, true},
		{"process before the signal", "verified", byPath, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := copyBin(t, dir)
			cmd, done := start(t, bin)
			i, err := Inspect(cmd.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			limitTime(t, 500*time.Millisecond)
			release := make(chan struct{})
			atStep(t, tc.step, func() error { <-release; return nil })
			err = within(t, 10*time.Second, func() error { return tc.kill(i.PID, bin, dir, i.StartTime) })
			close(release)
			waitIdle(t)
			if !errors.Is(err, ErrTimeout) || strings.Contains(err.Error(), "was killed") != tc.killed {
				t.Errorf("err = %v", err)
			}
			if tc.killed {
				assertKilled(t, done)
			} else {
				assertAlive(t, done)
			}
			if m := modeOf(t, bin); m != 0o755 {
				t.Errorf("mode = %v", m)
			}
		})
	}
}

// Kills that hang for good must not pile up.
func TestTooManyStuckKills(t *testing.T) {
	bin := copyBin(t, t.TempDir())
	cmd, done := start(t, bin)
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	for range cap(kills) {
		kills <- struct{}{}
	}
	err = Kill(i.PID, bin, i.StartTime, nil)
	for range cap(kills) {
		<-kills
	}
	if !errors.Is(err, ErrBusy) {
		t.Errorf("err = %v, want %v", err, ErrBusy)
	}
	assertAlive(t, done)
	if err := Kill(i.PID, bin, i.StartTime, nil); err != nil {
		t.Fatal(err)
	}
	assertKilled(t, done)
}

// The recover of the engine does not see a panic in another goroutine.
func TestPanicInKillIsAnError(t *testing.T) {
	bin := copyBin(t, t.TempDir())
	cmd, _ := start(t, bin)
	i, err := Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	atStep(t, "verified", func() error { panic("boom") })
	if err := Kill(i.PID, bin, i.StartTime, nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("err = %v", err)
	}
	waitIdle(t)
}

// serveWith runs a server with this handler. send returns the detail of its
// answer to a request with this payload.
func serveWith(t *testing.T, h server.Handler) (send func(payload string) (string, error)) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	srv, err := server.New(sock, -1, []int{os.Getuid()}, h, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	return func(payload string) (string, error) {
		c, err := net.Dial("unix", sock)
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		req := &synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{Payload: []byte(payload)}}}
		var resp synapsev1.TurretResponse
		err = errors.Join(synapsev1.WriteFrame(c, req), synapsev1.ReadFrame(c, &resp))
		return resp.GetDetail(), err
	}
}

// As many kills as the server takes at once, each for a file that has become
// endless, must not keep it from serving the next client.
func TestServerSurvivesEndlessFiles(t *testing.T) {
	dir := t.TempDir()
	evil := copyBin(t, dir)
	sum := hashOf(t, evil)
	limitExe(t, sizeOf(t, evil))
	bins, procs := map[int]string{}, map[int]func() error{}
	for i := range server.MaxConns {
		bin := filepath.Join(dir, strconv.Itoa(i))
		if err := copyFile(evil, bin); err != nil {
			t.Fatal(err)
		}
		cmd, done := start(t, bin)
		bins[cmd.Process.Pid] = bin
		procs[cmd.Process.Pid] = func() error { return end(cmd, done) }
	}
	set := iocSet(t, sum)
	var attack sync.Once
	var arrived sync.WaitGroup // all commands are in the hash at the same time
	arrived.Add(len(bins))
	var steps atomic.Int32
	atStep(t, "hashing", func() (err error) {
		if steps.Add(1) <= int32(len(bins)) { //nolint:gosec // few
			arrived.Done()
			arrived.Wait()
		}
		attack.Do(func() {
			for pid, bin := range bins {
				err = errors.Join(err, procs[pid](), os.Truncate(bin, 1<<40))
			}
		})
		return err
	})
	answer := func(req *synapsev1.TurretRequest) *synapsev1.TurretResponse {
		pid, err := strconv.Atoi(string(req.GetSigned().GetPayload()))
		if err != nil {
			return &synapsev1.TurretResponse{Detail: "hello"}
		}
		_, _, err = KillTempMalware(pid, set, []string{dir})
		return &synapsev1.TurretResponse{Detail: fmt.Sprint(err)}
	}
	send := serveWith(t, answer)
	answers := make(chan error, len(bins))
	for pid := range bins {
		go func() {
			detail, err := send(strconv.Itoa(pid))
			if err == nil && detail != ErrTooLarge.Error() {
				err = fmt.Errorf("answer = %q", detail)
			}
			answers <- err
		}()
	}
	for range bins {
		if err := <-answers; err != nil {
			t.Error(err)
		}
	}
	// The server frees the place of a client just after it has gone.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		detail, err := send("hello")
		if err == nil && detail == "hello" {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the next client got %q, %v", detail, err)
		}
	}
}
