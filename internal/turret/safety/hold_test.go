package safety

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// clock makes Discover use a clock that only the returned function moves.
func (f *fixture) clock() (advance func(time.Duration)) {
	now := time.Now()
	f.src.Now = func() time.Time { return now }
	return func(d time.Duration) { now = now.Add(d) }
}

// A link that is down for a while costs no protection, however often Discover runs
// meanwhile, and whenever it ran last before.
func TestShortOutageKeepsTheAddresses(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	advance := f.clock()
	f.reads(gw(1))
	f.next(t, readTimeout)
	for range 3 {
		advance(Hold - time.Second) // a quiet time, so the last answer with it is old
		f.reads(gw(9))
		for range 59 {
			both(t, f.next(t, readTimeout), true, 1, 9)
			advance(time.Second)
		}
		f.reads(gw(1))
		both(t, f.next(t, readTimeout), true, 1)
		advance(time.Second)
	}

	// Gone for good. No answer neither counts nor stops the time.
	f.reads(gw(9))
	f.next(t, readTimeout)
	advance(Hold - 1)
	both(t, f.next(t, readTimeout), true, 1)
	advance(1)
	f.reads(nil)
	both(t, f.next(t, readTimeout), true, 1)
	f.reads(gw(9))
	p := f.next(t, readTimeout)
	both(t, p, false, 1)
	both(t, p, true, 9)
}

// One answer is not enough, however long ago the address was found.
func TestOneAnswerAfterALongTime(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	advance := f.clock()
	f.reads(gw(1))
	f.next(t, readTimeout)
	advance(time.Hour)
	f.reads(gw(9))
	both(t, f.next(t, readTimeout), true, 1, 9)
}

func TestHeldAddressesAreLimited(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	advance := f.clock()
	const perRound, rounds = 100, 14
	name := func(round, i int) string { return fmt.Sprintf("198.18.%d.%d", round, i) }
	own := func(round, i int) string { return fmt.Sprintf("199.18.%d.%d", round, i) }
	var p *Protected
	for round := range rounds {
		var now []string
		for i := range perRound {
			now = append(now, name(round, i))
		}
		f.reads(now)
		p = f.next(t, readTimeout)
		if n := len(p.files[fileGateways].last); n > perRound+maxHeldGateways {
			t.Fatalf("%d gateways", n)
		}
		if n := len(p.files[fileAddrs].last); n > perRound+maxHeldAddrs {
			t.Fatalf("%d own addresses", n)
		}
		if len(p.Missing()) != 0 {
			t.Fatalf("missing = %q: held ones must not turn off new bans", p.Missing())
		}
		advance(time.Second)
	}
	for i := range perRound {
		expect(t, p, true, name(rounds-1, i), name(rounds-2, i), name(rounds-3, i), own(rounds-1, i), own(rounds-11, i))
		expect(t, p, false, name(rounds-4-1, i), own(0, i))
	}
	if n := len(p.files[fileGateways].gone); n != maxHeldGateways {
		t.Errorf("%d held gateways, want %d", n, maxHeldGateways)
	}
}

// Link-local addresses are always protected, so they take nobody's place.
func TestLinkLocalAddressesAreNotHeld(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	f.clock()
	f.src.InterfaceAddrs = func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("fe80::1/64")}, nil }
	f.next(t, readTimeout)
	f.src.InterfaceAddrs = func() ([]netip.Prefix, error) { return nil, nil }
	p := f.next(t, readTimeout)
	if n := len(p.files[fileAddrs].gone); n != 0 {
		t.Errorf("%d held", n)
	}
	expect(t, p, true, "fe80::1")
}

// resolverFiles calls f for each place that resolvers come from.
func resolverFiles(t *testing.T, run func(t *testing.T, f fixture, set func(body string))) {
	t.Helper()
	for _, name := range []string{"resolv.conf", "systemd-resolved", "stub"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.logTo()
			dir := filepath.Join(f.dir, "resolve")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "resolv.conf")
			switch name {
			case "resolv.conf":
				path = f.src.ResolvConf
			case "systemd-resolved":
				f.src.ResolvedConf = path
			case "stub":
				f.src.ResolvedConf = path
				path = filepath.Join(dir, "stub-resolv.conf")
				f.src.ResolvConf = filepath.Join(f.dir, "link")
				if err := os.Symlink(path, f.src.ResolvConf); err != nil {
					t.Fatal(err)
				}
			}
			run(t, f, func(body string) { write(t, filepath.Dir(path), filepath.Base(path), body) })
		})
	}
}

func servers(net, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "nameserver 198.18.%d.%d\n", net, i)
	}
	return b.String()
}

// A resolver manager empties and rewrites its file when a link changes.
func TestResolversAreHeld(t *testing.T) {
	resolverFiles(t, func(t *testing.T, f fixture, set func(string)) {
		advance := f.clock()
		set("nameserver 203.0.113.1\nnameserver 203.0.113.2\n")
		f.next(t, readTimeout)
		advance(time.Hour)
		set("nameserver 203.0.113.2\n")
		for range 30 {
			expect(t, f.next(t, readTimeout), true, "203.0.113.1", "203.0.113.2")
			advance(time.Second)
		}
		set("nameserver") // damaged: no answer, and the time goes on
		expect(t, f.next(t, readTimeout), true, "203.0.113.1", "203.0.113.2")
		advance(time.Hour)
		expect(t, f.next(t, readTimeout), true, "203.0.113.1", "203.0.113.2")
		set("")
		p := f.next(t, readTimeout)
		expect(t, p, false, "203.0.113.1")
		expect(t, p, true, "203.0.113.2") // in this file for the first time not
		advance(Hold)
		expect(t, f.next(t, readTimeout), false, "203.0.113.2")
	})
}

func TestHeldResolversGiveWay(t *testing.T) {
	resolverFiles(t, func(t *testing.T, f fixture, set func(string)) {
		advance := f.clock()
		for net := range 5 {
			set(servers(net, 20))
			p := f.next(t, readTimeout)
			expect(t, p, true, fmt.Sprintf("198.18.%d.0", net), fmt.Sprintf("198.18.%d.19", net))
			if net > 0 { // 12 places are left
				expect(t, p, true, fmt.Sprintf("198.18.%d.0", net-1), fmt.Sprintf("198.18.%d.11", net-1))
				expect(t, p, false, fmt.Sprintf("198.18.%d.12", net-1))
			}
			if net > 1 {
				expect(t, p, false, fmt.Sprintf("198.18.%d.0", net-2))
			}
			advance(time.Second)
		}
		set(servers(9, maxResolved))
		p := f.next(t, readTimeout)
		expect(t, p, true, "198.18.9.0", "198.18.9.31")
		expect(t, p, false, "198.18.4.0")
	})
}

// A damaged file can have had the servers before, so these go first; held ones last.
func TestDamagedFileAndHeldResolvers(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	f.clock()
	f.src.ResolvedConf = write(t, f.dir, "resolved.conf", "nameserver 203.0.113.1\nnameserver 203.0.113.2\n")
	f.next(t, readTimeout)
	write(t, f.dir, "resolved.conf", "nameserver 203.0.113.2\n")
	f.next(t, readTimeout)
	write(t, f.dir, "resolved.conf", servers(1, 30)+"nameserver bad\n")
	expect(t, f.next(t, readTimeout), true, "203.0.113.1", "203.0.113.2", "198.18.1.29")
	write(t, f.dir, "resolved.conf", servers(1, 31)+"nameserver bad\n")
	p := f.next(t, readTimeout)
	expect(t, p, true, "203.0.113.2", "198.18.1.30")
	expect(t, p, false, "203.0.113.1")
}

// Another kind of /etc/resolv.conf does not end the time of the servers before.
func TestResolversAreHeldWhenTheLinkChanges(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	advance := f.clock()
	dir := filepath.Join(f.dir, "resolve")
	f.src.ResolvConf, f.src.ResolvedConf = filepath.Join(f.dir, "link"), filepath.Join(dir, "resolv.conf")
	if err := errors.Join(os.Mkdir(dir, 0o700), os.Symlink("resolve/stub", f.src.ResolvConf)); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "stub", "nameserver 203.0.113.1\n")
	f.next(t, readTimeout)
	if err := os.Remove(f.src.ResolvConf); err != nil {
		t.Fatal(err)
	}
	write(t, f.dir, "link", "nameserver 203.0.113.2\n")
	expect(t, f.next(t, readTimeout), true, "203.0.113.1", "203.0.113.2")
	if err := errors.Join(os.Remove(f.src.ResolvConf), os.Symlink("resolve/stub", f.src.ResolvConf)); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "stub", "")
	advance(Hold)
	p := f.next(t, readTimeout)
	expect(t, p, true, "203.0.113.2")
	expect(t, p, false, "203.0.113.1")
}

// Who removes an entry of the whitelist means it.
func TestWhitelistIsNotHeld(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	f.clock()
	expect(t, f.next(t, readTimeout), true, "203.0.113.50")
	write(t, f.dir, "whitelist.txt", "")
	expect(t, f.next(t, readTimeout), false, "203.0.113.50")
}
