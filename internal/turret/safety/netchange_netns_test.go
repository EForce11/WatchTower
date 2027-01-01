//go:build netns

package safety

import (
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// quiet waits until n has not changed for a while and returns it.
func quiet(t *testing.T, n *atomic.Int64) int64 {
	t.Helper()
	last, since := n.Load(), time.Now()
	eventually(t, "the kernel to become quiet", func() bool {
		if now := n.Load(); now != last {
			last, since = now, time.Now()
		}
		return time.Since(since) > 300*time.Millisecond
	})
	return last
}

func TestNetworkChangesAreNoticed(t *testing.T) {
	if !inOwnNet(t) {
		return
	}
	runIP(t, "nexthop", "add", "id", "1", "via", "10.77.0.1", "dev", "wt0")
	runIP(t, "route", "add", "10.99.0.0/24", "nhid", "1")
	// Without this the kernel tells only about the nexthop object.
	if err := os.WriteFile("/proc/sys/net/ipv4/nexthop_compat_mode", []byte("0"), 0); err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	var logs testenv.LogBuffer
	stop := startWatch(t, slog.New(slog.NewTextHandler(&logs, nil)), func() { n.Add(1) })
	eventually(t, "the signal of the new socket", func() bool { return n.Load() > 0 })
	for _, args := range [][]string{
		{"addr", "add", "10.77.0.9/24", "dev", "wt0"},
		{"addr", "del", "10.77.0.9/24", "dev", "wt0"},
		{"-6", "addr", "add", "2001:db8:77::9/64", "dev", "wt0", "nodad"},
		{"route", "add", "default", "via", "10.77.0.1"},
		{"route", "del", "default"},
		{"-6", "route", "add", "default", "via", "2001:db8:77::1"},
		{"nexthop", "replace", "id", "1", "via", "10.77.0.3", "dev", "wt0"},
		{"link", "set", "wt1", "down"}, // takes its IPv4 routes along without a word
	} {
		before := quiet(t, &n)
		runIP(t, args...)
		eventually(t, strings.Join(args, " "), func() bool { return n.Load() > before })
	}
	quiet(t, &n)
	stop()
	if logs.String() != "" {
		t.Errorf("log:\n%s", logs.String())
	}
}

// Only the kernel may cause a refresh, and an overrun counts as a change.
func TestForeignMessagesAndOverrun(t *testing.T) {
	if !inOwnNet(t) {
		return
	}
	f, err := systemNetwork()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var port uint32
	if cerr := conn.Control(func(fd uintptr) {
		var sa unix.Sockaddr
		if sa, err = unix.Getsockname(int(fd)); err == nil {
			port = sa.(*unix.SockaddrNetlink).Pid
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 1)
		}
	}); cerr != nil || err != nil {
		t.Fatal(cerr, err)
	}
	// It overflows before anybody reads.
	for i := range 100 {
		runIP(t, "addr", "add", "10.77.1."+strconv.Itoa(i)+"/32", "dev", "wt0")
	}
	if changed, err := receive(conn); !changed || err != nil {
		t.Fatalf("overrun: %v, %v", changed, err)
	}

	stubWatch(t, time.Second, time.Minute, func() (*os.File, error) { return f, nil })
	var n atomic.Int64
	var logs testenv.LogBuffer
	stop := startWatch(t, slog.New(slog.NewTextHandler(&logs, nil)), func() { n.Add(1) })
	defer stop()
	eventually(t, "the signal of the new socket", func() bool { return n.Load() > 0 })
	before := quiet(t, &n)

	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(s)
	for range 10 {
		if err := unix.Sendto(s, make([]byte, 16), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: port}); err != nil {
			t.Fatal(err)
		}
	}
	if after := quiet(t, &n); after != before {
		t.Errorf("messages of a process caused %d signals", after-before)
	}
	runIP(t, "route", "add", "default", "via", "10.77.0.1")
	eventually(t, "the route", func() bool { return n.Load() > before })
	if logs.String() != "" {
		t.Errorf("log:\n%s", logs.String())
	}
}
