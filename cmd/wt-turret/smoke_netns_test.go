//go:build netns

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/flood"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	hostAddr  = "10.98.0.1" // where the daemon runs
	flooder   = "10.98.0.2" // the other three belong to the peer
	banned    = "10.98.0.3"
	bystander = "10.98.0.4"

	// smokeFlood has a SYN threshold that a burst exceeds and single
	// connections do not. A long block_for keeps the slow steps of the test
	// inside one block.
	smokeFlood = ", syn_rate: 5, syn_burst: 20, block_for: 60s}\n"
	floodSize  = 60
)

// TestServeSmoke runs the real binary against the real kernel: it records a
// flood without dropping it in audit, applies a signed ban, and after a restart
// in enforce drops the flood and still has the ban. It restores a table that
// another program deleted, but not after panic-flush, until the next start.
// SIGTERM ends the daemon cleanly every time.
func TestServeSmoke(t *testing.T) {
	dir := t.TempDir()
	stubMarker(t)
	removeTableAfter(t)
	bin := buildDaemon(t)
	cfgPath, sock, key := writeServeConfig(t, dir)
	base, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	setMode := func(mode config.FloodMode) {
		t.Helper()
		body := string(base) + "flood_guard: {mode: " + string(mode) + smokeFlood
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	events := filepath.Join(dir, "state", "flood-events.jsonl")
	p := newPeer(t)
	addr := listen(t)

	// 1. audit records the flood and drops nothing.
	setMode(config.FloodAudit)
	stop := startDaemon(t, bin, cfgPath, sock)
	p.floodUntilRecorded(t, addr, events, config.FloodAudit)
	p.synBurst(t, addr)
	for _, src := range []string{flooder, banned, bystander} {
		if err := p.dial(src, addr); err != nil {
			t.Fatalf("audit dropped %s: %v", src, err)
		}
	}

	// 2. A signed ban works.
	resp := send(t, sock, signedBan(t, key, banned))
	if resp.GetResult() != synapsev1.TurretResult_TURRET_RESULT_APPLIED {
		t.Fatalf("result = %v (%s), want APPLIED", resp.GetResult(), resp.GetDetail())
	}
	p.mustBeDropped(t, banned, addr)
	doctorBesideDaemon(t)
	stop()

	// 3. enforce drops the flood, and only that, and the ban is still there.
	setMode(config.FloodEnforce)
	stop = startDaemon(t, bin, cfgPath, sock)
	p.mustBeDropped(t, banned, addr)
	if err := p.dial(flooder, addr); err != nil {
		t.Fatalf("dropped before it flooded in enforce: %v", err)
	}
	p.floodUntilRecorded(t, addr, events, config.FloodEnforce)
	p.mustBeDropped(t, flooder, addr)
	if err := p.dial(bystander, addr); err != nil {
		t.Fatalf("bystander: %v", err)
	}

	// 4. The daemon restores a table that another program removed.
	deleteTableAndWait(t)
	p.mustBeDropped(t, banned, addr)
	if err := p.dial(bystander, addr); err != nil {
		t.Fatalf("bystander: %v", err)
	}

	// 5. panic-flush lifts everything while the daemon runs, and for good.
	panicFlushBesideDaemon(t, p, addr)

	// 6. SIGTERM exits 0, and the next start enforces again.
	stop()
	stop = startDaemon(t, bin, cfgPath, sock)
	p.mustBeDropped(t, banned, addr)
	stop()
}

// TestPanicFlushWhileDaemonStarts runs the real panic-flush at different moments
// of the real daemon's start.
func TestPanicFlushWhileDaemonStarts(t *testing.T) {
	dir := t.TempDir()
	stubMarker(t)
	bin := buildDaemon(t)
	cfgPath, sock, _ := writeServeConfig(t, dir)
	removeTableAfter(t)
	for i := range 40 {
		delay := time.Duration(i) * 2 * time.Millisecond
		cmd := exec.Command(bin, "serve", "--config", cfgPath)
		var logs testenv.LogBuffer
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		time.Sleep(delay)
		if out, err := exec.Command(bin, "panic-flush").CombinedOutput(); err != nil {
			t.Fatalf("panic-flush: %v\n%s", err, out)
		}
		_ = dialRetry(t, sock).Close() // it serves all the same
		if hasTable(t) || !markerPresent(t) {
			t.Fatalf("panic-flush %v after the start: table %v, marker %v\n%s", delay, hasTable(t), markerPresent(t), logs.String())
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("panic-flush %v after the start: serve ended with %v\n%s", delay, err, logs.String())
		}
	}
}

// buildDaemon returns the real binary, which uses the panicMarker of the test.
func buildDaemon(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "wt-turret")
	if out, err := exec.Command("go", "build", "-ldflags", "-X main.panicMarker="+panicMarker+" -X main.hostRoot="+hostRoot, "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// removeTableAfter deletes the table at the end of the test. The daemon leaves it
// in place when it stops.
func removeTableAfter(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if c, err := nftables.New(); err == nil {
			c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nft.TableName})
			_ = c.Flush() // there may be none
		}
	})
}

// deleteTableAndWait deletes the table and returns when the daemon has restored it.
func deleteTableAndWait(t *testing.T) {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nft.TableName})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, "the table to come back", func() bool { return hasTable(t) })
}

// panicFlushBesideDaemon runs panic-flush and checks that everybody gets through
// and that the daemon does not restore the table.
func panicFlushBesideDaemon(t *testing.T, p *peer, addr string) {
	t.Helper()
	// Without fs.protected_hardlinks the group of the socket can do this.
	if err := os.Link(panicMarker, panicMarker+"-link"); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCmd(t, "panic-flush"); code != 0 {
		t.Fatalf("panic-flush code=%d stderr=%q", code, stderr)
	}
	if hasTable(t) {
		t.Fatal("table inet watchtower still present after panic-flush")
	}
	for _, src := range []string{flooder, banned} {
		if err := p.dial(src, addr); err != nil {
			t.Fatalf("%s after panic-flush: %v", src, err)
		}
	}
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if hasTable(t) {
			t.Fatal("the daemon restored the table after panic-flush")
		}
	}
}

// startDaemon runs the binary until the returned function stops it with SIGTERM
// and requires exit code 0. It returns once the daemon answers on its socket,
// which it creates after its table.
func startDaemon(t *testing.T, bin, cfgPath, sock string) (stop func()) {
	t.Helper()
	return startDaemonLog(t, bin, cfgPath, sock, os.Stderr)
}

func startDaemonLog(t *testing.T, bin, cfgPath, sock string, log io.Writer) (stop func()) {
	t.Helper()
	cmd := exec.Command(bin, "serve", "--config", cfgPath)
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	_ = dialRetry(t, sock).Close()
	if !hasTable(t) {
		t.Fatal("table inet watchtower missing while serving")
	}
	return func() {
		t.Helper()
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
}

// doctorBesideDaemon runs the real checks while the daemon holds its lock and
// its table, and expects neither to be disturbed.
func doctorBesideDaemon(t *testing.T) {
	t.Helper()
	code, stdout, stderr := runCmd(t, "doctor")
	// An instance of procfs takes a PID namespace of our own.
	if code != 1 || strings.Count(stdout, "✔") != 5 || !strings.Contains(stdout, "✖ private_procfs") {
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
	if len(tabs) != 1 || tabs[0].Name != nft.TableName {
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
		if tb.Name == nft.TableName {
			return true
		}
	}
	return false
}

func listen(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", hostAddr+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.Addr().String()
}

// peer is a second network namespace, joined to this one by a veth pair.
type peer struct{ ns netns.NsHandle }

func newPeer(t *testing.T) *peer {
	t.Helper()
	p := &peer{}
	// The new namespace must not leak into the test.
	if err := onLostThread(func() (err error) {
		p.ns, err = netns.New()
		return err
	}); err != nil {
		t.Fatalf("netns.New: %v", err)
	}
	t.Cleanup(func() { _ = p.ns.Close() })

	la := netlink.NewLinkAttrs()
	la.Name = "wtsmoke0"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: "wtsmoke1"}); err != nil {
		t.Fatalf("veth: %v", err)
	}
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("wtsmoke0"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	far, err := netlink.LinkByName("wtsmoke1")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(far, int(p.ns)); err != nil {
		t.Fatal(err)
	}
	here, err := netlink.NewHandle()
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	there, err := netlink.NewHandleAt(p.ns)
	if err != nil {
		t.Fatal(err)
	}
	defer there.Close()
	setUp(t, here, "wtsmoke0", hostAddr)
	setUp(t, there, "wtsmoke1", flooder, banned, bystander)
	waitFor(t, 10*time.Second, "the link", func() bool {
		return errors.Is(p.dial(flooder, hostAddr+":1"), unix.ECONNREFUSED)
	})
	return p
}

func setUp(t *testing.T, h *netlink.Handle, name string, ips ...string) {
	t.Helper()
	l, err := h.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range ips {
		a := &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(ip).To4(), Mask: net.CIDRMask(24, 32)}}
		if err := h.AddrAdd(l, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
}

// onLostThread runs f on a thread that the runtime then discards. It never is the
// first one, which would live on: its namespace is the one in /proc/self/net.
func onLostThread(f func() error) error {
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked, except for the first thread
		if unix.Gettid() == unix.Getpid() {
			ch <- onLostThread(f) // on another one, because this one is locked
			runtime.UnlockOSThread()
			return
		}
		ch <- f()
	}()
	return <-ch
}

// in runs f inside the peer's namespace.
func (p *peer) in(f func() error) error {
	return onLostThread(func() error {
		if err := netns.Set(p.ns); err != nil {
			return err
		}
		return f()
	})
}

// dial opens and closes one connection from src.
func (p *peer) dial(src, addr string) error {
	return p.in(func() error {
		d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
		c, err := d.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
		}
		return err
	})
}

func (p *peer) mustBeDropped(t *testing.T, src, addr string) {
	t.Helper()
	err := p.dial(src, addr)
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("connection from %s: err = %v, want a timeout", src, err)
	}
}

// synBurst sends floodSize connection attempts from flooder without waiting for
// answers.
func (p *peer) synBurst(t *testing.T, addr string) {
	t.Helper()
	dst := netip.MustParseAddrPort(addr)
	err := p.in(func() error {
		for range floodSize {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			err = unix.Bind(fd, &unix.SockaddrInet4{Addr: netip.MustParseAddr(flooder).As4()})
			if err == nil {
				err = unix.Connect(fd, &unix.SockaddrInet4{Addr: dst.Addr().As4(), Port: int(dst.Port())})
			}
			_ = unix.Close(fd)
			if err != nil && !errors.Is(err, unix.EINPROGRESS) {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// floodUntilRecorded floods until the daemon has written an offender_started
// event for flooder in the given mode.
func (p *peer) floodUntilRecorded(t *testing.T, addr, events string, mode config.FloodMode) {
	t.Helper()
	waitFor(t, 15*time.Second, "an offender_started event in "+string(mode), func() bool {
		p.synBurst(t, addr)
		return recorded(t, events, mode)
	})
}

func recorded(t *testing.T, path string, mode config.FloodMode) bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		t.Fatal(err)
	}
	found := false
	for line := range bytes.Lines(b) {
		if !bytes.HasSuffix(line, []byte("\n")) {
			break // still being written
		}
		var e flood.Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("event %q: %v", line, err)
		}
		if e.Source != netip.MustParseAddr(flooder) {
			t.Fatalf("unexpected source: %+v", e)
		}
		found = found || (e.Kind == flood.KindStarted && e.Meter == nft.MeterSYN && e.Mode == mode)
	}
	return found
}
