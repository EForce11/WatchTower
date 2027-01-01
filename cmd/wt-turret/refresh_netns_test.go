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
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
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
	var logs testenv.LogBuffer
	stop := startDaemonLog(t, bin, cfgPath, sock, io.MultiWriter(os.Stderr, &logs))
	time.Sleep(1500 * time.Millisecond) // the refresh of the start is over, mostly
	if allowed(t, "10.97.0.1") {
		t.Fatal("protected too early")
	}
	added := addGateway(t, l)
	// The daemon has 2 seconds, and its log says when it was done. This test may take
	// longer to notice on a slow machine.
	waitFor(t, 20*time.Second, "the gateway in the allow set", func() bool { return allowed(t, "10.97.0.1") })
	stop() // while the listener waits
	for line := range strings.Lines(logs.String()) {
		if !strings.Contains(line, "protected set updated") || !strings.Contains(line, "10.97.0.1/32") {
			continue
		}
		stamp, _, _ := strings.Cut(strings.TrimPrefix(line, "time="), " ")
		done, err := time.Parse(time.RFC3339, stamp)
		if err != nil {
			t.Fatal(err)
		}
		if d := done.Sub(added); d > 2*time.Second {
			t.Errorf("protected after %v", d)
		}
		return
	}
	t.Error("the update is not in the log")
}

// addGateway makes 10.97.0.1 the default gateway and returns when it was there.
func addGateway(t *testing.T, l netlink.Link) time.Time {
	t.Helper()
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.IPv4(10, 97, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	return time.Now()
}

// While a link is down the kernel has no gateway there, and Turret looks often. A
// ban of the gateway must stay impossible.
func TestLinkOutageKeepsTheGateway(t *testing.T) {
	stubMarker(t)
	removeTableAfter(t)
	bin := buildDaemon(t)
	cfgPath, sock, key := writeServeConfig(t, t.TempDir())
	l := newLink(t)
	addGateway(t, l)
	stop := startDaemon(t, bin, cfgPath, sock)
	if !allowed(t, "10.97.0.1") {
		t.Fatal("not protected at the start")
	}
	if err := netlink.LinkSetDown(l); err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrDel(l, addrOf(2)); err != nil {
		t.Fatal(err)
	}
	for i := range 9 { // each causes a refresh, which sees no gateway
		if err := netlink.AddrAdd(l, addrOf(10+i)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 15*time.Second, "a refresh during the outage", func() bool { return allowed(t, addrOf(10+i).IP.String()) })
		if !allowed(t, "10.97.0.1") || !allowed(t, "10.97.0.2") {
			t.Fatalf("not protected any more after %d refreshes", i+1)
		}
	}
	for _, a := range []string{"10.97.0.1", "10.97.0.2"} {
		if r := send(t, sock, signedBanWithID(t, key, "ban-"+a, a)); r.GetResult() != synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY {
			t.Errorf("a ban of %s: %v", a, r)
		}
	}
	stop()
}

func TestNetworkEventStorm(t *testing.T) {
	l := newLink(t)
	w := newWorld(t, "10.1.0.1") // with a gateway, so that only the events count
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	began := time.Now()
	changed := make(chan struct{}, 1)
	go safety.WatchNetwork(ctx, discardLogger(), changed)
	refreshing(t, time.Hour, changed, w.first(), w.discover, &recorder{}, discardLogger())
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
