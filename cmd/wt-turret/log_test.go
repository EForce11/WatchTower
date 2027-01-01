package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/logqueue"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// fullPipe returns the end for writing of a pipe that takes nothing more.
func fullPipe(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	_ = w.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := w.Write(make([]byte, 2<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("filling the pipe: %v", err)
	}
	_ = w.SetWriteDeadline(time.Time{})
	return r, w
}

// Enforcement goes before the log.
func TestServeWhileNobodyReadsItsLog(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	fw := nft.NewFake()
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return fw, nil })
	stubMarker(t)
	stubStart(t, panicflag.Now())
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)
	cfgPath, sock, key := writeServeConfig(t, t.TempDir())
	_, w := fullPipe(t)
	exited := make(chan int, 1)
	go func() { exited <- run([]string{"serve", "--config", cfgPath}, w, w) }()

	within(t, 10*time.Second, func() {
		for i := range 50 {
			resp := send(t, sock, signedBanWithID(t, key, fmt.Sprint("c", i), fmt.Sprintf("203.0.113.%d", i)))
			if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
				t.Errorf("ban %d: %v", i, resp)
			}
		}
	})
	fw.Break(nft.ErrNoTable)
	waitFor(t, 10*time.Second, "the table to come back", func() bool { return fw.Verify() == nil })
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exited:
		if code != 0 {
			t.Fatalf("exit code %d", code)
		}
	case <-time.After(2*time.Second + 5*time.Second):
		t.Fatal("serve did not end")
	}
}

const childEnv = "WT_TURRET_LOG_CHILD"

// Not a test: what TestLastWords runs, with the real standard error.
func TestLogChild(t *testing.T) {
	how := os.Getenv(childEnv)
	if how == "" {
		return
	}
	stubMarker(t)
	cfgPath, _, _ := writeServeConfig(t, t.TempDir())
	switch how {
	case "panic":
		newProber = func() capability.Prober { panic("boom") }
	case "crash": // where nothing can write the queue any more
		newProber = func() capability.Prober {
			go func() { panic("boom") }()
			select {}
		}
	case "listener": // the entry is still in the queue then
		watchNetwork = func(_ context.Context, log *slog.Logger, _ chan<- struct{}) {
			for range 1000 {
				log.Error("listener")
			}
			log.Error("the last entry")
			panic("boom")
		}
	case "config":
		cfgPath = "/nonexistent/boom.yaml"
	case "failure":
		if err := os.WriteFile(cfgPath, bytes.ReplaceAll(readFile(t, cfgPath), []byte("socket_path: "), []byte("socket_path: /proc/boom")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.Exit(run([]string{"serve", "--config", cfgPath}, os.Stdout, os.Stderr))
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Whatever ends serve, the reason gets out if somebody reads it, and the exit code
// is the same if nobody does.
func TestLastWords(t *testing.T) {
	for how, code := range map[string]int{"panic": 2, "crash": 2, "listener": 2, "config": 2, "failure": 1} {
		t.Run(how, func(t *testing.T) {
			start := func(stderr *os.File) *exec.Cmd {
				cmd := exec.Command("/proc/self/exe", "-test.run=^TestLogChild$")
				cmd.Env = append(os.Environ(), childEnv+"="+how)
				cmd.Stderr = stderr
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = cmd.Process.Kill() })
				return cmd
			}
			ends := func(cmd *exec.Cmd) {
				t.Helper()
				done := make(chan struct{})
				go func() { _ = cmd.Wait(); close(done) }()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					t.Fatal("it does not end")
				}
				if got := cmd.ProcessState.ExitCode(); got != code {
					t.Fatalf("exit code %d, want %d", got, code)
				}
			}
			var log bytes.Buffer
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			cmd := start(w)
			_ = w.Close()
			_, _ = log.ReadFrom(r)
			ends(cmd)
			if !strings.Contains(log.String(), "boom") {
				t.Fatalf("log = %q", log.String())
			}
			if how == "listener" && !strings.Contains(log.String(), "the last entry") {
				t.Fatal("the last entry is lost")
			}

			_, full := fullPipe(t)
			if err := unix.SetNonblock(int(full.Fd()), false); err != nil { //nolint:gosec // fd fits int
				t.Fatal(err)
			}
			ends(start(full))
		})
	}
}

// A background job that panics ends the process as well.
func TestPanicOfAJobWritesTheLog(t *testing.T) {
	var out testenv.LogBuffer
	writing, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	logs := logqueue.New(writerFunc(func(p []byte) (int, error) {
		once.Do(func() { close(writing) })
		<-release
		return out.Write(p)
	}))
	defer logs.Close(logTimeout)
	log := textLogger(logs)
	jobs := withLastWords(logs, []func(context.Context){func(context.Context) {
		log.Error("last")
		<-writing // the queue goroutine is blocked in Write now
		panic("boom")
	}})
	panicked := make(chan struct{})
	go func() {
		defer close(panicked)
		defer func() { _ = recover() }()
		jobs[0](context.Background())
	}()
	<-writing
	select {
	case <-panicked:
		close(release)
		t.Fatal("job returned from panic before the log was written")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-panicked
	if !strings.Contains(out.String(), "msg=last") {
		t.Fatalf("log = %q", out.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// blockOnFailure returns a writer that signals writing and blocks on release
// once serve logs its failure line.
func blockOnFailure() (w writerFunc, writing, release chan struct{}) {
	writing, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	w = writerFunc(func(p []byte) (int, error) {
		if strings.Contains(string(p), "wt-turret failed") {
			once.Do(func() { close(writing) })
			<-release
		}
		return len(p), nil
	})
	return w, writing, release
}

// serve must keep turret.lock until it has finished waiting for its log, and
// wait at most logTimeout once.
func TestServeKeepsLockUntilLogIsFlushed(t *testing.T) {
	stubProber(t, capability.Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass})
	stubFirewall(t, func(nft.FloodPolicy, *slog.Logger) (nft.Firewall, error) { return nil, errors.New("stop") })

	t.Run("lock stays held while log flushes", testServeLockOrder)
	t.Run("waits at most logTimeout once", testServeWaitsLogTimeoutOnce)
}

func testServeLockOrder(t *testing.T) {
	stubMarker(t)
	stubStart(t, panicflag.Now())
	dir := t.TempDir()
	cfgPath, _, _ := writeServeConfig(t, dir)
	stateDir := filepath.Join(dir, "state")

	w, writing, release := blockOnFailure()
	exited := make(chan int, 1)
	go func() { exited <- run([]string{"serve", "--config", cfgPath}, w, w) }()

	select {
	case <-writing:
	case <-time.After(5 * time.Second):
		t.Fatal("never logged failure")
	}
	// Give serveLogged time to return and run its defers.
	time.Sleep(100 * time.Millisecond)
	select {
	case code := <-exited:
		close(release)
		t.Fatalf("serve returned (%d) while log write was still blocked", code)
	default:
	}
	if f, err := acquireLock(stateDir); !errors.Is(err, errLocked) {
		if f != nil {
			_ = f.Close()
		}
		close(release)
		<-exited
		t.Fatalf("turret.lock was released before log finished flushing (err=%v)", err)
	}

	close(release)
	select {
	case code := <-exited:
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not exit after log unblocked")
	}
	f, err := acquireLock(stateDir)
	if err != nil {
		t.Fatalf("lock still held after serve returned: %v", err)
	}
	_ = f.Close()
}

func testServeWaitsLogTimeoutOnce(t *testing.T) {
	stubMarker(t)
	stubStart(t, panicflag.Now())
	cfgPath, _, _ := writeServeConfig(t, t.TempDir())

	w, writing, release := blockOnFailure()
	defer close(release)
	exited := make(chan int, 1)
	go func() { exited <- run([]string{"serve", "--config", cfgPath}, w, w) }()

	select {
	case <-writing:
	case <-time.After(5 * time.Second):
		t.Fatal("never logged failure")
	}
	began := time.Now()
	select {
	case code := <-exited:
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
	case <-time.After(3*logTimeout + time.Second):
		t.Fatal("serve hung")
	}
	if d := time.Since(began); d < logTimeout/2 || d >= 2*logTimeout-200*time.Millisecond {
		t.Fatalf("waited %v for blocked log, want once (~%v)", d, logTimeout)
	}
}
