package safety

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv"
)

func TestWhatCountsAsNetworkChange(t *testing.T) {
	kernel, process := &unix.SockaddrNetlink{}, &unix.SockaddrNetlink{Pid: 4711}
	for name, tc := range map[string]struct {
		from    unix.Sockaddr
		err     error
		changed bool
		bad     bool
	}{
		"kernel":        {from: kernel, changed: true},
		"a process":     {from: process},
		"no sender":     {},
		"overrun":       {err: unix.ENOBUFS, changed: true},
		"interrupted":   {err: unix.EINTR},
		"broken":        {err: unix.EBADF, bad: true},
		"out of memory": {err: unix.ENOMEM, bad: true},
	} {
		changed, err := isChange(tc.from, tc.err)
		if changed != tc.changed || (err != nil) != tc.bad {
			t.Errorf("%s: %v, %v", name, changed, err)
		}
	}
}

func stubWatch(t *testing.T, retryMin, retryMax time.Duration, open func() (*os.File, error)) {
	t.Helper()
	oldMin, oldMax, oldOpen := watchRetryMin, watchRetryMax, openNetwork
	watchRetryMin, watchRetryMax, openNetwork = retryMin, retryMax, open
	t.Cleanup(func() { watchRetryMin, watchRetryMax, openNetwork = oldMin, oldMax, oldOpen })
}

// startWatch runs the listener until the returned function has seen it end.
func startWatch(t *testing.T, log *slog.Logger, changed func()) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); watchNetwork(ctx, log, changed) }()
	return func() {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the listener did not end")
		}
	}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// notASocket returns a file on which every attempt to receive fails at once.
func notASocket() (*os.File, error) {
	r, w, err := os.Pipe()
	if err == nil {
		_ = w.Close()
	}
	return r, err
}

// A socket that cannot be opened, or that opens and then fails, is tried again with
// a growing delay, and logged once.
func TestBrokenNetworkSocketNeitherSpinsNorFloodsTheLog(t *testing.T) {
	for name, open := range map[string]func() (*os.File, error){
		"open": func() (*os.File, error) { return nil, errors.New("boom") },
		"read": notASocket,
	} {
		t.Run(name, func(t *testing.T) {
			var opened atomic.Int64
			const first = 10 * time.Millisecond
			stubWatch(t, first, time.Hour, func() (*os.File, error) { opened.Add(1); return open() })
			var logs testenv.LogBuffer
			began := time.Now()
			stop := startWatch(t, slog.New(slog.NewTextHandler(&logs, nil)), func() {})
			eventually(t, "a few attempts", func() bool { return opened.Load() >= 5 })
			// The fifth one comes after 1+2+4+8 times the first delay.
			if d := time.Since(began); d < 15*first {
				t.Errorf("5 attempts in %v", d)
			}
			stop()
			if n := strings.Count(logs.String(), "\n"); n != 1 {
				t.Errorf("%d log lines, want 1:\n%s", n, logs.String())
			}
		})
	}
}

// After trouble, a socket that lasts is good again. That is logged once, and each
// new socket causes a refresh, because changes in between are lost.
func TestNetworkSocketRecovers(t *testing.T) {
	var opened, changes atomic.Int64
	stubWatch(t, time.Millisecond, 200*time.Millisecond, func() (*os.File, error) {
		if opened.Add(1) <= 3 {
			return notASocket()
		}
		return systemNetwork()
	})
	var logs testenv.LogBuffer
	stop := startWatch(t, slog.New(slog.NewTextHandler(&logs, nil)), func() { changes.Add(1) })
	eventually(t, "the recovery", func() bool { return strings.Contains(logs.String(), "level=INFO") })
	stop() // while it waits for a message, without a limit now
	if n := strings.Count(logs.String(), "\n"); n != 2 {
		t.Errorf("%d log lines, want 2:\n%s", n, logs.String())
	}
	if opened.Load() != 4 || changes.Load() < 4 {
		t.Errorf("opened %d times, %d changes", opened.Load(), changes.Load())
	}
}

func TestWatchNetworkMergesSignals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed, ended := make(chan struct{}, 1), make(chan struct{})
	go func() { defer close(ended); WatchNetwork(ctx, slog.New(slog.DiscardHandler), changed) }()
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatal("no signal of the new socket")
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("no end")
	}

	merged := make(chan struct{}, 1)
	for range 3 { // nobody receives, and it goes on
		signal(merged)
	}
	<-merged
	if len(merged) != 0 {
		t.Error("signals are not merged")
	}
	signal(merged)
	<-merged
}

func TestHasGateway(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	answer := func(err error, as ...string) {
		f.src.Gateways = func() (out []netip.Addr, _ error) {
			for _, a := range as {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, err
		}
	}
	expectHas := func(want bool, what string) {
		t.Helper()
		if got := f.next(t, readTimeout).HasGateway(); got != want {
			t.Errorf("%s: %v", what, got)
		}
	}
	answer(errors.New("boom"))
	expectHas(true, "no answer yet")
	answer(nil)
	expectHas(false, "no default route")
	answer(errors.New("boom"))
	expectHas(false, "no answer after none")
	answer(nil, "198.18.0.1")
	expectHas(true, "a gateway")
	answer(errors.New("boom"))
	expectHas(true, "no answer after one")
	answer(nil)
	expectHas(false, "gone, although still protected")
	answer(nil, "fe80::1")
	expectHas(true, "a link-local one")
}

func TestWhitelistRemoved(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	next := func(body string) *Protected {
		t.Helper()
		write(t, f.dir, "whitelist.txt", body)
		return f.next(t, readTimeout)
	}
	check := func(p, old *Protected, want ...string) {
		t.Helper()
		var got []string
		for _, q := range p.WhitelistRemoved(old) {
			got = append(got, q.String())
		}
		if !slices.Equal(got, want) {
			t.Errorf("removed %v, want %v", got, want)
		}
	}
	// 192.168.1.1 is the gateway, 192.168.1.23 the host and 10.8.0.0/24 the tunnel.
	a := next("203.0.113.50\n203.0.113.50\n198.51.100.0/24\n2001:db8:aaaa::/48\n192.168.1.1\n10.8.0.7\n192.168.1.0/24\n")
	check(a, nil)
	check(a, a)
	b := next("198.51.100.0/24\n")
	check(b, a, "203.0.113.50/32", "2001:db8:aaaa::/48", "192.168.1.0/24")
	check(a, b) // added ones are no news
	halves := next("198.51.100.128/25\n198.51.100.0/26\n198.51.100.64/26\n")
	check(halves, b) // another way to write it
	check(next("198.51.100.0/25\n"), b, "198.51.100.0/24")
	wide := next("198.51.0.0/16\n")
	check(wide, b)

	// A file that cannot be read keeps its entries.
	check(next("nonsense\n"), wide)
	if err := os.Remove(f.cfg.WhitelistFile); err != nil {
		t.Fatal(err)
	}
	check(f.next(t, readTimeout), wide, "198.51.0.0/16")
}

func TestWhitelistRemovedWithManyEntries(t *testing.T) {
	var old, now Protected
	for i := range 200000 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{20, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		if i%2 == 0 {
			old.whitelist = append(old.whitelist, p)
		} else {
			now.whitelist = append(now.whitelist, p)
		}
	}
	now.prefixes = now.whitelist
	done := make(chan int, 1)
	go func() { done <- len(now.WhitelistRemoved(&old)) }()
	select {
	case n := <-done:
		if n != len(old.whitelist) {
			t.Error(fmt.Sprint(n, " removed"))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("takes too long")
	}
}
