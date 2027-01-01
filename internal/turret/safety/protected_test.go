package safety

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type fixture struct {
	cfg config.Config
	src Sources
	dir string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	d := t.TempDir()
	cfg := config.Config{
		CoreEndpoint:  "192.0.2.10:7443",
		WireGuardCIDR: "10.8.0.0/24",
		WhitelistFile: write(t, d, "whitelist.txt", "# mgmt\n203.0.113.50\n\n198.51.100.0/24 # office\n::ffff:192.0.2.0/120\n2001:db8:aaaa::/48\n"),
	}
	src := Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("192.168.1.23/24")}, nil
		},
		Gateways: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2001:db8:ffff::1")}, nil
		},
		ResolvConf: write(t, d, "resolv.conf", "# c\nsearch example\nnameserver 9.9.9.9\nnameserver 2620:fe::fe\nnameserver 2620:fe::9%eth0\nnameserver fe80::53%eth0\n"),
	}
	src.ResolvedConf = filepath.Join(d, "none")
	return fixture{cfg, src, d}
}

func TestDiscoverProtects(t *testing.T) {
	f := newFixture(t)
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"127.0.0.1/32", "::1/128", "169.254.1.1/32", "fe80::5/128", // hardcoded
		"0.0.0.0/32", "::/128", "0.0.0.0/16", "::/32", // no address yet
		"192.168.1.23/32",                                 // interface address
		"192.168.1.1/32",                                  // v4 default gateway
		"2001:db8:ffff::1/128",                            // v6 default gateway (global, not hardcoded)
		"9.9.9.9/32", "2620:fe::fe/128", "2620:fe::9/128", // resolvers
		"192.0.2.10/32",        // core endpoint
		"10.8.0.77/32",         // wireguard
		"203.0.113.50/32",      // whitelist IP
		"198.51.100.9/32",      // whitelist CIDR
		"2001:db8:aaaa::1/128", // whitelist v6 CIDR
	} {
		if _, hit := p.Overlaps(netip.MustParsePrefix(s)); !hit {
			t.Errorf("%s should be protected", s)
		}
	}
	// A mapped whitelist CIDR is stored as its IPv4 form and protects it.
	if !slices.Contains(p.Prefixes(), netip.MustParsePrefix("192.0.2.0/24")) {
		t.Error("mapped whitelist CIDR not normalised to 192.0.2.0/24")
	}
	if _, hit := p.Overlaps(netip.MustParsePrefix("192.0.2.77/32")); !hit {
		t.Error("192.0.2.77 must be protected by the mapped whitelist CIDR")
	}
}

func TestDiscoverOverlap(t *testing.T) {
	f := newFixture(t)
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	if got, hit := p.Overlaps(netip.MustParsePrefix("10.8.0.0/16")); !hit || got != netip.MustParsePrefix("10.8.0.0/24") {
		t.Errorf("10.8.0.0/16: %v %v", got, hit)
	}
	if _, hit := p.Overlaps(netip.MustParsePrefix("0.0.0.0/0")); !hit {
		t.Error("0.0.0.0/0 must hit")
	}
	if got, hit := p.Overlaps(netip.MustParsePrefix("203.0.113.7/32")); hit {
		t.Errorf("203.0.113.7 must not hit, got %v", got)
	}
}

func TestDiscoverMissingFiles(t *testing.T) {
	f := newFixture(t)
	f.cfg.WhitelistFile = filepath.Join(f.dir, "absent")
	f.src.ResolvConf = filepath.Join(f.dir, "noresolv")
	if _, err := Discover(f.cfg, f.src); err != nil {
		t.Fatalf("missing files must not be an error: %v", err)
	}
}

func TestDiscoverWhitelistErrors(t *testing.T) {
	f := newFixture(t)
	f.cfg.WhitelistFile = write(t, f.dir, "bad.txt", "203.0.113.1\n# ok\nnot-an-ip\n")
	_, err := Discover(f.cfg, f.src)
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("want error naming line 3, got %v", err)
	}
	// An existing but unreadable path (a directory) is an error.
	f.cfg.WhitelistFile = f.dir
	if _, err := Discover(f.cfg, f.src); err == nil {
		t.Fatal("unreadable whitelist must error")
	}
}

func TestDiscoverIsImmutable(t *testing.T) {
	f := newFixture(t)
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	ps := p.Prefixes()
	ps[0] = netip.MustParsePrefix("1.2.3.4/32")
	if p.Prefixes()[0] == ps[0] {
		t.Fatal("Prefixes must return a copy")
	}
}

func TestOverlapsFailsClosed(t *testing.T) {
	f := newFixture(t)
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"::ffff:10.8.0.5/128", "::ffff:10.8.0.0/120", "::ffff:0:0/64"} {
		if _, hit := p.Overlaps(netip.MustParsePrefix(s)); !hit {
			t.Errorf("%s must hit", s)
		}
	}
	if _, hit := p.Overlaps(netip.Prefix{}); !hit {
		t.Error("invalid prefix must hit")
	}
	if _, hit := p.Overlaps(netip.MustParsePrefix("::ffff:203.0.113.7/128")); hit {
		t.Error("mapped unprotected address must not hit")
	}
}

func TestDiscoverStripsZonesAndRejectsBadInputs(t *testing.T) {
	f := newFixture(t)
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range p.Prefixes() {
		if q.Addr().Zone() != "" {
			t.Errorf("zone kept in %v", q)
		}
	}
	f.src.ResolvConf = write(t, f.dir, "badresolv", "nameserver not-an-ip\n")
	if _, err := Discover(f.cfg, f.src); err == nil {
		t.Error("bad nameserver must error")
	}
	f = newFixture(t)
	f.cfg.WhitelistFile = write(t, f.dir, "wide.txt", "::ffff:0:0/64\n")
	if _, err := Discover(f.cfg, f.src); err == nil {
		t.Error("unusable mapped whitelist prefix must error")
	}
}

const stubResolv = "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"

// systemd-resolved lists itself in /etc/resolv.conf and the resolvers it asks
// only in a file of its own.
func TestDiscoverResolversBehindSystemdResolved(t *testing.T) {
	f := newFixture(t)
	f.src.ResolvConf = write(t, f.dir, "stub.conf", stubResolv)
	var logs bytes.Buffer
	f.src.Log = slog.New(slog.NewTextHandler(&logs, nil))
	upstream := []string{"9.9.9.9/32", "2620:fe::fe/128", "2620:fe::9/128"}
	discover := func() *Protected {
		t.Helper()
		p, err := Discover(f.cfg, f.src)
		if err != nil {
			t.Fatal(err)
		}
		f.src.Previous = p
		return p
	}
	protects := func(p *Protected, want bool, addrs ...string) {
		t.Helper()
		for _, a := range addrs {
			if _, hit := p.Overlaps(netip.MustParsePrefix(a)); hit != want {
				t.Errorf("%s protected = %v, want %v", a, hit, want)
			}
		}
	}

	began := time.Now()
	protects(discover(), false, upstream...) // the file does not exist
	if logs.Len() != 0 {
		t.Fatalf("a missing file was logged: %s", logs.String())
	}

	f.src.ResolvedConf = write(t, f.dir, "resolved.conf", "nameserver 9.9.9.9\nnameserver 2620:fe::fe\nnameserver 2620:fe::9%eth0\n")
	protects(discover(), true, upstream...)

	// A bad line costs nothing that is readable now or was before.
	write(t, f.dir, "resolved.conf", "nameserver 1.1.1.1\nnameserver nonsense\n")
	protects(discover(), true, append(upstream, "1.1.1.1/32")...)
	protects(discover(), true, append(upstream, "1.1.1.1/32")...)
	if n := strings.Count(logs.String(), "level=ERROR"); n != 1 {
		t.Fatalf("logged %d times, want once: %s", n, logs.String())
	}

	// Neither does a file that cannot be read, nor one that would block.
	f.src.ResolvedConf = filepath.Join(f.dir, "fifo")
	if err := unix.Mkfifo(f.src.ResolvedConf, 0o600); err != nil {
		t.Fatal(err)
	}
	protects(discover(), true, append(upstream, "1.1.1.1/32")...)
	f.src.ResolvedConf = f.dir
	protects(discover(), true, append(upstream, "1.1.1.1/32", "10.8.0.1/32")...)
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), f.dir) {
		t.Fatalf("log = %s", logs.String())
	}

	// A good file replaces everything before it, after a while.
	f.src.ResolvedConf = write(t, f.dir, "resolved.conf", "nameserver 8.8.8.8\n")
	f.src.Now = func() time.Time { return began }
	protects(discover(), true, append(upstream, "1.1.1.1/32", "8.8.8.8/32")...)
	f.src.Now = func() time.Time { return began.Add(Hold) }
	p := discover()
	protects(p, true, "8.8.8.8/32")
	protects(p, false, append(upstream, "1.1.1.1/32")...)
}

func TestDiscoverReadsResolvedFileWithoutPrevious(t *testing.T) {
	f := newFixture(t)
	f.src.ResolvedConf = f.dir // cannot be read
	f.src.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	if _, hit := p.Overlaps(netip.MustParsePrefix("9.9.9.9/32")); !hit {
		t.Fatal("the resolvers of /etc/resolv.conf are not protected")
	}
}

// The directory of that file belongs to systemd-resolved, not to root. Whatever
// is there, Turret starts, and spends little on it.
func TestResolvedFileIsBounded(t *testing.T) {
	many := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "nameserver 203.0.%d.%d\n", 100+i/200, 1+i%200)
		}
		return b.String()
	}
	const first = "203.0.100.1/32"
	for name, tc := range map[string]struct {
		body   string
		link   bool
		want   int // servers
		logged string
	}{
		"32 servers":          {many(32), false, 32, ""},
		"the same 100 times":  {strings.Repeat("nameserver 203.0.100.1\n", 100), false, 1, ""},
		"33 servers":          {many(33), false, 32, "more than 32"},
		"64 KiB":              {many(3) + strings.Repeat("#", 64<<10-len(many(3))), false, 3, ""},
		"larger":              {many(3) + "#" + strings.Repeat("\n", 64<<10) + "nameserver 203.0.113.9\n", false, 3, "larger than"},
		"cut within a server": {many(3) + strings.Repeat("\n", 64<<10-len(many(3))-len("nameserver 203.0.113.9")) + "nameserver 203.0.113.99\n", false, 3, "larger than"},
		"one long line":       {many(3) + "nameserver " + strings.Repeat("x", 100<<10), false, 3, "larger than"},
		"many bad lines":      {many(3) + strings.Repeat("nameserver "+strings.Repeat("x", 1000)+"\n", 60), false, 3, "nameserver"},
		"symlink":             {many(3), true, 0, "resolved.conf"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			base, err := Discover(f.cfg, f.src)
			if err != nil {
				t.Fatal(err)
			}
			f.src.ResolvedConf = write(t, f.dir, "resolved.conf", tc.body)
			if tc.link {
				f.src.ResolvedConf = filepath.Join(t.TempDir(), "resolved.conf")
				if err := os.Symlink(filepath.Join(f.dir, "resolved.conf"), f.src.ResolvedConf); err != nil {
					t.Fatal(err)
				}
			}
			var logs bytes.Buffer
			f.src.Log = slog.New(slog.NewTextHandler(&logs, nil))
			for range 2 {
				p, err := Discover(f.cfg, f.src)
				if err != nil {
					t.Fatal(err)
				}
				if n := len(p.Prefixes()) - len(base.Prefixes()); n != tc.want {
					t.Fatalf("%d servers, want %d", n, tc.want)
				}
				if _, hit := p.Overlaps(netip.MustParsePrefix(first)); hit != (tc.want > 0) {
					t.Fatalf("the first server is protected: %v", hit)
				}
				f.src.Previous = p
			}
			if l := logs.String(); (l == "") != (tc.logged == "") || !strings.Contains(l, tc.logged) || strings.Count(l, "\n") > 1 || len(l) > 1500 {
				t.Fatalf("log of %d bytes = %.2000s", len(l), l)
			}
		})
	}
}

// A damaged file that changes all the time must not make the list grow.
func TestKnownResolversAreBounded(t *testing.T) {
	f := newFixture(t)
	f.src.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	base, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		f.src.ResolvedConf = write(t, f.dir, "resolved.conf", fmt.Sprintf("nameserver 203.0.113.%d\nnameserver nonsense\n", i))
		p, err := Discover(f.cfg, f.src)
		if err != nil {
			t.Fatal(err)
		}
		if n, want := len(p.Prefixes())-len(base.Prefixes()), min(i+1, 32); n != want {
			t.Fatalf("%d servers after %d files, want %d", n, i+1, want)
		}
		for _, n := range []int{0, min(i, 31)} {
			if _, hit := p.Overlaps(netip.MustParsePrefix(fmt.Sprintf("203.0.113.%d/32", n))); !hit {
				t.Fatalf("after %d files, server %d is not protected", i+1, n)
			}
		}
		f.src.Previous = p
	}
}

// Whoever can write that file must not push out the servers known before.
func TestKnownResolversKeepTheirPlace(t *testing.T) {
	f := newFixture(t)
	f.src.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	f.src.ResolvedConf = write(t, f.dir, "resolved.conf", "nameserver 203.0.113.1\nnameserver 203.0.113.2\n")
	for range 3 {
		p, err := Discover(f.cfg, f.src)
		if err != nil {
			t.Fatal(err)
		}
		for a, want := range map[string]bool{"203.0.113.1/32": true, "203.0.113.2/32": false} {
			if _, hit := p.Overlaps(netip.MustParsePrefix(a)); hit != want && f.src.Previous != nil {
				t.Fatalf("%s protected = %v, want %v", a, hit, want)
			}
		}
		if n := len(p.files[fileResolved].servers); n > 32 {
			t.Fatalf("%d servers", n)
		}
		f.src.Previous = p
		var b strings.Builder
		for i := range 40 {
			fmt.Fprintf(&b, "nameserver 198.18.0.%d\n", i)
		}
		write(t, f.dir, "resolved.conf", b.String()+"nameserver 203.0.113.1\n") // .2 is gone
	}
}

// The log says that the known servers stay protected when the file is damaged.
func TestDamagedFileKeepsKnownResolvers(t *testing.T) {
	var others strings.Builder
	for i := range 32 {
		fmt.Fprintf(&others, "nameserver 198.18.0.%d\n", i)
	}
	for name, damaged := range map[string]string{
		"a bad line": others.String() + "nameserver nonsense\n",
		"too large":  others.String() + strings.Repeat("#\n", 32<<10) + "nameserver 9.9.9.1\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.logTo()
			f.src.ResolvedConf = write(t, f.dir, "resolved.conf", "nameserver 9.9.9.1\nnameserver 9.9.9.2\n")
			f.next(t, readTimeout)
			write(t, f.dir, "resolved.conf", damaged)
			for range 3 {
				p := f.next(t, readTimeout)
				expect(t, p, true, "9.9.9.1", "9.9.9.2", "198.18.0.0", "198.18.0.29")
				expect(t, p, false, "198.18.0.30")
			}
		})
	}
}

// A damaged whitelist or resolv.conf after start keeps what it gave last,
// logs once per reason and once when it is good again, and does not stop the
// gateway, own address or the other file from refreshing.
// A power failure can leave a file of the right length full of zeros. That is not
// a file without servers.
func TestZeroedResolverFiles(t *testing.T) {
	f := newFixture(t)
	f.logTo()
	advance := f.clock()
	zeros := strings.Repeat("\x00", 64)
	resolved := filepath.Join(f.dir, "resolved.conf")
	f.src.ResolvedConf = resolved
	write(t, f.dir, "resolv.conf", "nameserver 9.9.9.9\n")
	write(t, f.dir, "resolved.conf", "nameserver 9.9.9.10\n")
	expect(t, f.next(t, readTimeout), true, "9.9.9.9", "9.9.9.10")
	write(t, f.dir, "resolv.conf", zeros)
	write(t, f.dir, "resolved.conf", zeros)
	for range 3 {
		expect(t, f.next(t, readTimeout), true, "9.9.9.9", "9.9.9.10")
	}
	write(t, f.dir, "resolv.conf", "")
	write(t, f.dir, "resolved.conf", "search example.org\n")
	f.next(t, readTimeout)
	advance(Hold)
	expect(t, f.next(t, readTimeout), false, "9.9.9.9", "9.9.9.10")
}

func TestDamagedFileAfterStart(t *testing.T) {
	for _, which := range []string{"whitelist", "resolv.conf"} {
		t.Run(which, func(t *testing.T) {
			f := newFixture(t)
			logs := f.logTo()
			advance := f.clock()
			f.next(t, readTimeout)

			// Network and the other file change while this file is damaged.
			f.src.InterfaceAddrs = func() ([]netip.Prefix, error) {
				return []netip.Prefix{netip.MustParsePrefix("192.168.2.23/24")}, nil
			}
			f.src.Gateways = func() ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("192.168.2.1")}, nil
			}
			var oldOwn, newOwn, newOther string
			if which == "whitelist" {
				oldOwn, newOwn, newOther = "203.0.113.50", "203.0.113.99", "8.8.8.8"
				write(t, f.dir, "whitelist.txt", "not-an-ip\n")
				write(t, f.dir, "resolv.conf", "nameserver 8.8.8.8\n")
			} else {
				oldOwn, newOwn, newOther = "9.9.9.9", "1.1.1.1", "203.0.113.60"
				write(t, f.dir, "resolv.conf", "nameserver not-an-ip\n")
				write(t, f.dir, "whitelist.txt", "203.0.113.60\n")
			}

			for range 2 {
				p := f.next(t, readTimeout)
				if len(p.Missing()) != 0 {
					t.Fatalf("missing = %q, want none (file was known before)", p.Missing())
				}
				expect(t, p, true, oldOwn, "192.168.2.23", "192.168.2.1", newOther)
			}
			if n := strings.Count(logs.String(), "level=ERROR"); n != 1 {
				t.Fatalf("logged %d errors, want 1:\n%s", n, logs.String())
			}

			// A different error (unreadable) is logged once too.
			savedPath := f.cfg.WhitelistFile
			if which == "whitelist" {
				f.cfg.WhitelistFile = f.dir
			} else {
				savedPath = f.src.ResolvConf
				f.src.ResolvConf = f.dir
			}
			for range 2 {
				p := f.next(t, readTimeout)
				expect(t, p, true, oldOwn, "192.168.2.23", "192.168.2.1", newOther)
			}
			if n := strings.Count(logs.String(), "level=ERROR"); n != 2 {
				t.Fatalf("logged %d errors after new reason, want 2:\n%s", n, logs.String())
			}

			// Repaired: replaces what was kept and logs recovery once.
			if which == "whitelist" {
				f.cfg.WhitelistFile = savedPath
				write(t, f.dir, "whitelist.txt", newOwn+"\n")
			} else {
				f.src.ResolvConf = savedPath
				write(t, f.dir, "resolv.conf", "nameserver "+newOwn+"\n")
			}
			f.next(t, readTimeout)
			advance(Hold) // for a resolver
			for range 2 {
				p := f.next(t, readTimeout)
				if len(p.Missing()) != 0 {
					t.Fatalf("missing = %q", p.Missing())
				}
				expect(t, p, true, newOwn, "192.168.2.23", "192.168.2.1", newOther)
				expect(t, p, false, oldOwn)
			}
			if n := strings.Count(logs.String(), "level=INFO"); n != 1 {
				t.Fatalf("logged %d recovery entries, want 1:\n%s", n, logs.String())
			}
		})
	}
}

// If a file did not answer at start and is damaged once it answers, it stays
// in Missing() so new bans stay refused, while everything else still refreshes.
func TestDamagedFileAfterStartWithoutAnswer(t *testing.T) {
	for _, which := range []string{"whitelist", "resolv.conf"} {
		t.Run(which, func(t *testing.T) {
			testDamagedAfterNoAnswer(t, which)
		})
	}
}

func blockFirstRead(t *testing.T, target string) (release func()) {
	t.Helper()
	oldTimeout, oldRead := readTimeout, readLines
	readTimeout = 500 * time.Millisecond // the other sources must answer in time under load
	started, gate, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once, closed sync.Once
	release = func() {
		closed.Do(func() { close(gate) })
		select {
		case <-started:
			<-done
		case <-time.After(10 * time.Second): // Discover did not come so far
		}
	}
	readLines = func(path string, limit int64) ([]string, error) {
		if path == target {
			blocked := false
			once.Do(func() {
				blocked = true
				close(started)
				<-gate
				close(done)
			})
			if blocked {
				return nil, errors.New("too late")
			}
		}
		return readFileLines(path, limit)
	}
	t.Cleanup(func() {
		release()
		readTimeout, readLines = oldTimeout, oldRead
	})
	return release
}

func testDamagedAfterNoAnswer(t *testing.T, which string) {
	t.Helper()
	f := newFixture(t)
	logs := f.logTo()
	target, newOwn, newOther := f.cfg.WhitelistFile, "203.0.113.99", "8.8.8.8"
	if which == "resolv.conf" {
		target, newOwn, newOther = f.src.ResolvConf, "1.1.1.1", "203.0.113.60"
	}
	release := blockFirstRead(t, target)

	p := f.next(t, 5*time.Second)
	if !slices.Equal(p.Missing(), []string{target}) {
		t.Fatalf("missing at start = %q, want [%s]", p.Missing(), target)
	}

	release()
	f.src.InterfaceAddrs = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.168.2.23/24")}, nil
	}
	f.src.Gateways = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.2.1")}, nil
	}
	if which == "whitelist" {
		write(t, f.dir, "whitelist.txt", "not-an-ip\n")
		write(t, f.dir, "resolv.conf", "nameserver 8.8.8.8\n")
	} else {
		write(t, f.dir, "resolv.conf", "nameserver not-an-ip\n")
		write(t, f.dir, "whitelist.txt", "203.0.113.60\n")
	}

	// Wait for the timed-out start call to free its slot so the damaged file is parsed.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		p = f.next(t, 5*time.Second)
		if strings.Contains(logs.String(), "not-an-ip") {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("damaged file error never logged:\n%s", logs.String())
		}
	}
	if !slices.Equal(p.Missing(), []string{target}) {
		t.Fatalf("missing while damaged = %q, want [%s]", p.Missing(), target)
	}
	expect(t, p, true, "192.168.2.23", "192.168.2.1", newOther)
	f.next(t, 5*time.Second)
	if n := strings.Count(logs.String(), "level=ERROR"); n != 2 {
		t.Fatalf("logged %d errors, want 2 (no answer + parse error):\n%s", n, logs.String())
	}

	if which == "whitelist" {
		write(t, f.dir, "whitelist.txt", newOwn+"\n")
	} else {
		write(t, f.dir, "resolv.conf", "nameserver "+newOwn+"\n")
	}
	for range 2 {
		p = f.next(t, 5*time.Second)
		if len(p.Missing()) != 0 {
			t.Fatalf("missing after repair = %q", p.Missing())
		}
		expect(t, p, true, newOwn, "192.168.2.23", "192.168.2.1", newOther)
	}
	if n := strings.Count(logs.String(), "level=INFO"); n != 1 {
		t.Fatalf("logged %d recovery entries, want 1:\n%s", n, logs.String())
	}
}

func TestNoTunnel(t *testing.T) {
	f := newFixture(t)
	f.cfg.WireGuardCIDR = ""
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	if hit, ok := p.Overlaps(netip.MustParsePrefix("10.8.0.77/32")); ok {
		t.Fatalf("protected by %s", hit)
	}
}

// A file that was cut off after the keyword can have had a server.
func TestNameserverWithoutAddress(t *testing.T) {
	for line, damaged := range map[string]bool{
		"nameserver": true, "  nameserver \t": true, "": false, "# nameserver": false, "search lan": false,
	} {
		if _, isServer, err := parseNameserver(line); isServer != damaged || (err != nil) != damaged {
			t.Errorf("%q: %v, %v", line, isServer, err)
		}
	}
}

// /etc/resolv.conf is usually a link to a file of systemd-resolved. That account
// must not be able to keep Turret from starting, or to turn off new bans.
func TestDamagedResolvConfOfResolved(t *testing.T) {
	many := func(n int) (s string) {
		for i := range n {
			s += fmt.Sprintf("nameserver 203.0.113.%d\n", 1+i)
		}
		return s
	}
	for name, body := range map[string]string{
		"bad line": "nameserver bad\n", "cut": "nameserver", "zeros": "\x00\x00", "long line": strings.Repeat("x", 100<<10),
		"large": strings.Repeat("#\n", 40<<10), "33 servers": many(33), "directory": "",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			logs := f.logTo()
			dir := filepath.Join(f.dir, "resolve")
			stub := filepath.Join(dir, "stub-resolv.conf")
			f.src.ResolvedConf = filepath.Join(dir, "resolv.conf")
			f.src.ResolvConf = filepath.Join(f.dir, "etc-resolv.conf")
			mk := dir
			if name == "directory" {
				mk = stub
			}
			if err := errors.Join(os.MkdirAll(mk, 0o700), os.Symlink("resolve/stub-resolv.conf", f.src.ResolvConf)); err != nil {
				t.Fatal(err)
			}
			write(t, dir, "resolv.conf", "nameserver 8.8.8.8\n")
			if name != "directory" {
				write(t, dir, "stub-resolv.conf", body)
			}
			for range 2 {
				p := f.next(t, 5*time.Second)
				if m := p.Missing(); len(m) != 0 {
					t.Fatalf("missing %q", m)
				}
				expect(t, p, true, "8.8.8.8")
			}
			if n := strings.Count(logs.String(), "level=ERROR"); n != 1 || logs.Len() > 1000 {
				t.Fatalf("logged %d errors, want 1:\n%.2000s", n, logs.String())
			}

			// The same file is an error if it is not one of systemd-resolved.
			f.src.Previous, f.src.ResolvedConf = nil, filepath.Join(f.dir, "other", "resolv.conf")
			if _, err := Discover(f.cfg, f.src); err == nil {
				t.Fatal("started with a damaged file of root")
			}
		})
	}
}

func TestResolvConfWith32Servers(t *testing.T) {
	f := newFixture(t)
	var b strings.Builder
	for i := range maxResolved {
		fmt.Fprintf(&b, "nameserver 203.0.113.%d\nnameserver 203.0.113.1\n", 1+i)
	}
	f.src.ResolvConf = write(t, f.dir, "resolv.conf", b.String())
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, p, true, "203.0.113.1", "203.0.113.32")
}

// The limit is on the size alone, not on the length of a line.
func TestResolvConfOfMaximalSize(t *testing.T) {
	f := newFixture(t)
	const server = "nameserver 203.0.113.9\n"
	for size, ok := range map[int]bool{maxResolvedSize: true, maxResolvedSize + 1: false} {
		f.src.ResolvConf = write(t, f.dir, "resolv.conf", server+strings.Repeat("#", size-len(server)))
		p, err := Discover(f.cfg, f.src)
		if (err == nil) != ok {
			t.Fatalf("%d bytes: %v", size, err)
		}
		if ok {
			expect(t, p, true, "203.0.113.9")
		}
	}
	f.src.ResolvConf = write(t, f.dir, "resolv.conf", strings.Repeat("#", maxResolvedSize))
	if _, err := Discover(f.cfg, f.src); err != nil {
		t.Fatal(err)
	}
}

// Only what leads into the directory of systemd-resolved is left out.
func TestLinkedResolvConf(t *testing.T) {
	for name, c := range map[string]struct {
		links map[string]string // name: target, below the test's directory
		read  bool
		fails bool
	}{
		"relative":           {links: map[string]string{"etc/resolv.conf": "../run/nm/resolv.conf"}, read: true},
		"linked directory":   {links: map[string]string{"etc/resolv.conf": "nm/resolv.conf", "etc/nm": "../run/nm"}, read: true},
		"three links":        {links: map[string]string{"etc/resolv.conf": "a", "etc/a": "./b", "etc/b": "../run//nm/resolv.conf"}, read: true},
		"dots after a link":  {links: map[string]string{"etc/resolv.conf": "x/../nm/resolv.conf", "etc/x": "../run/resolve"}, read: true},
		"to resolved":        {links: map[string]string{"etc/resolv.conf": "../run/resolve/stub"}},
		"two to resolved":    {links: map[string]string{"etc/resolv.conf": "a", "etc/a": "../run/resolve/stub"}},
		"directory resolved": {links: map[string]string{"etc/resolv.conf": "r/stub", "etc/r": "../run/resolve"}},
		"nowhere":            {links: map[string]string{"etc/resolv.conf": "../run/none/resolv.conf"}},
		"loop":               {links: map[string]string{"etc/resolv.conf": "a", "etc/a": "resolv.conf"}, fails: true},
		"below a file":       {links: map[string]string{"etc/resolv.conf": "../run/nm/resolv.conf/x"}, fails: true},
		"root":               {links: map[string]string{"etc/resolv.conf": "/"}, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			var err error
			for _, d := range []string{"etc", "run/nm", "run/resolve"} {
				err = errors.Join(err, os.MkdirAll(filepath.Join(f.dir, d), 0o700))
			}
			for link, target := range c.links {
				err = errors.Join(err, os.Symlink(target, filepath.Join(f.dir, link)))
			}
			if err != nil {
				t.Fatal(err)
			}
			write(t, f.dir, "run/nm/resolv.conf", "nameserver 203.0.113.9\n")
			write(t, f.dir, "run/resolve/stub", "nameserver bad\n")
			f.src.ResolvConf = filepath.Join(f.dir, "etc", "resolv.conf")
			f.src.ResolvedConf = write(t, f.dir, "run/resolve/resolv.conf", "nameserver 8.8.8.8\n")
			p, err := Discover(f.cfg, f.src)
			if (err != nil) != c.fails {
				t.Fatalf("err = %v", err)
			}
			if err != nil {
				return
			}
			expect(t, p, true, "8.8.8.8")
			expect(t, p, c.read, "203.0.113.9")
		})
	}
}

// Where systemd-resolved is turned off its files can stay, and an administrator who
// edits /etc/resolv.conf writes through the link.
func TestStubWithRealServers(t *testing.T) {
	f := newFixture(t)
	logs := f.logTo()
	advance := f.clock()
	dir := filepath.Join(f.dir, "resolve")
	f.src.ResolvConf = filepath.Join(f.dir, "etc-resolv.conf")
	f.src.ResolvedConf = filepath.Join(dir, "resolv.conf")
	stub := filepath.Join(dir, "stub-resolv.conf")
	if err := errors.Join(os.Mkdir(dir, 0o700), os.Symlink(stub, f.src.ResolvConf)); err != nil {
		t.Fatal(err)
	}
	next := func(wantErrors int, server bool) {
		t.Helper()
		p := f.next(t, 5*time.Second)
		if len(p.Missing()) != 0 {
			t.Fatalf("missing %q", p.Missing())
		}
		expect(t, p, server, "203.0.113.9")
		if n := strings.Count(logs.String(), "level=ERROR"); n != wantErrors {
			t.Fatalf("logged %d errors, want %d:\n%s", n, wantErrors, logs.String())
		}
	}
	write(t, dir, "stub-resolv.conf", "nameserver 203.0.113.9\n")
	next(0, true)
	write(t, dir, "stub-resolv.conf", "nameserver")
	next(1, true) // keeps what it said last
	next(1, true)
	write(t, dir, "stub-resolv.conf", "nameserver 127.0.0.53\n")
	next(1, true)
	advance(Hold)
	next(1, false)

	// Without the stub listener it is a link to the other file, which is no trouble.
	write(t, dir, "resolv.conf", "nameserver 203.0.113.9\n")
	for _, target := range []string{"resolv.conf", f.src.ResolvedConf} {
		if err := errors.Join(os.Remove(stub), os.Symlink(target, stub)); err != nil {
			t.Fatal(err)
		}
		next(1, true)
	}
	// Any other link is not followed.
	other := write(t, f.dir, "other", "nameserver 203.0.113.77\n")
	if err := errors.Join(os.Remove(stub), os.Symlink(other, stub)); err != nil {
		t.Fatal(err)
	}
	p := f.next(t, 5*time.Second)
	expect(t, p, false, "203.0.113.77")

	// A file of its own again: nothing of the old one stays for long.
	write(t, dir, "resolv.conf", "")
	if err := errors.Join(os.Remove(f.src.ResolvConf), os.WriteFile(f.src.ResolvConf, []byte("nameserver 8.8.8.8\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	f.next(t, 5*time.Second)
	advance(Hold)
	p = f.next(t, 5*time.Second)
	expect(t, p, true, "8.8.8.8")
	expect(t, p, false, "203.0.113.9")
}

// Trouble with the file that /etc/resolv.conf leads to is logged again after
// resolv.conf led elsewhere meanwhile.
func TestStubTroubleLoggedAgain(t *testing.T) {
	f := newFixture(t)
	logs := f.logTo()
	dir := filepath.Join(f.dir, "resolve")
	stub := filepath.Join(dir, "stub-resolv.conf")
	f.src.ResolvConf = filepath.Join(f.dir, "etc-resolv.conf")
	f.src.ResolvedConf = filepath.Join(dir, "resolv.conf")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "stub-resolv.conf", "nameserver") // cut off
	link := func() {
		t.Helper()
		_ = os.Remove(f.src.ResolvConf)
		if err := os.Symlink(stub, f.src.ResolvConf); err != nil {
			t.Fatal(err)
		}
	}
	next := func(want int) {
		t.Helper()
		f.next(t, 5*time.Second)
		if n := strings.Count(logs.String(), "level=ERROR"); n != want {
			t.Fatalf("logged %d errors, want %d:\n%s", n, want, logs.String())
		}
	}
	link()
	next(1)
	next(1)
	if err := os.Remove(f.src.ResolvConf); err != nil {
		t.Fatal(err)
	}
	write(t, f.dir, "etc-resolv.conf", "nameserver 9.9.9.9\n")
	next(1)
	link()
	next(2)
}
