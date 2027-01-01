//go:build netns

package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/safety"
)

// newLink adds an interface with the address 10.97.0.2/24 and removes it, with its
// routes, at the end of the test.
func newLink(t *testing.T) netlink.Link {
	t.Helper()
	l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wtrefresh"}}
	if err := netlink.LinkAdd(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(l) })
	if err := netlink.AddrAdd(l, addrOf(2)); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	return l
}

func addrOf(i int) *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 97, byte(i>>8), byte(i)), Mask: net.CIDRMask(24, 32)}}
}

// allowed reports whether the allow set of the firewall has this IPv4 address.
func allowed(t *testing.T, a string) bool {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	set, err := c.GetSetByName(&nftables.Table{Family: nftables.TableFamilyINet, Name: nft.TableName}, "allow4")
	if err != nil {
		t.Fatal(err)
	}
	elems, err := c.GetSetElements(set)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddr(a)
	for i := range elems {
		if got, ok := netip.AddrFromSlice(elems[i].Key); ok && got == want && !elems[i].IntervalEnd {
			return true
		}
	}
	return false
}

func TestNewGatewayProtectedSoon(t *testing.T) {
	stubMarker(t)
	removeTableAfter(t)
	bin := buildDaemon(t)
	cfgPath, sock, _ := writeServeConfig(t, t.TempDir())
	l := newLink(t)
	stop := startDaemon(t, bin, cfgPath, sock)
	time.Sleep(1500 * time.Millisecond) // the refresh of the start is over, mostly
	if allowed(t, "10.97.0.1") {
		t.Fatal("protected too early")
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.IPv4(10, 97, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "the gateway in the allow set", func() bool { return allowed(t, "10.97.0.1") })
	stop() // while the listener waits
}

func TestNetworkEventStorm(t *testing.T) {
	l := newLink(t)
	w := newWorld(t, "10.1.0.1") // with a gateway, so that only the events count
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	began := time.Now()
	refreshing(t, time.Hour, safety.WatchNetwork(ctx, discardLogger()), w.first(), w.discover, &recorder{}, discardLogger())
	waitFor(t, 10*time.Second, "the first refresh", func() bool { return len(w.calls()) > 0 })
	goroutines := runtime.NumGoroutine()
	for i := range 500 { // 1000 changes
		if err := netlink.AddrAdd(l, addrOf(256+i)); err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrDel(l, addrOf(256+i)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > goroutines+20 {
		t.Errorf("%d goroutines, before the storm %d", n, goroutines)
	}
	ended := time.Now()
	waitFor(t, 10*time.Second, "a refresh after the last change", func() bool {
		at := w.calls()
		return at[len(at)-1].After(ended)
	})
	at := w.calls()
	if most := int(time.Since(began)/time.Second) + 1; len(at) > most {
		t.Errorf("%d refreshes, want at most %d", len(at), most)
	}
	for i := 1; i < len(at); i++ {
		if d := at[i].Sub(at[i-1]); d < time.Second {
			t.Errorf("two refreshes within %v", d)
		}
	}
}

func TestWhitelistShrinkWarns(t *testing.T) {
	stubMarker(t)
	removeTableAfter(t)
	bin := buildDaemon(t)
	dir := t.TempDir()
	cfgPath, sock, _ := writeServeConfig(t, dir)
	whitelist := filepath.Join(dir, "none")
	if err := os.WriteFile(whitelist, []byte("203.0.113.50\n203.0.113.51\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs testenv.LogBuffer
	stop := startDaemonLog(t, bin, cfgPath, sock, io.MultiWriter(os.Stderr, &logs))
	if !allowed(t, "203.0.113.50") {
		t.Fatal("the whitelist is not protected")
	}
	// Replaced, not written in place: the daemon must not read half a file.
	if err := os.WriteFile(whitelist+".new", []byte("203.0.113.51\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(whitelist+".new", whitelist); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "the warning", func() bool { return strings.Contains(logs.String(), shrinkWarning) })
	waitFor(t, 10*time.Second, "the update", func() bool { return !allowed(t, "203.0.113.50") })
	newLink(t) // causes more refreshes
	waitFor(t, 10*time.Second, "another refresh", func() bool { return allowed(t, "10.97.0.2") })
	stop()
	var warnings []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, shrinkWarning) {
			warnings = append(warnings, line)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "203.0.113.50/32") || strings.Contains(warnings[0], "203.0.113.51") {
		t.Fatalf("warnings: %q", warnings)
	}
}
