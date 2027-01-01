package safety

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// These tests stand in for the kernel. The real lock behind its answers is one
// for the whole machine, so no test may ever hold it.

const (
	fromAddrs  = "the interface addresses of the kernel"
	fromRoutes = "the routes of the kernel"
)

func (f *fixture) logTo() *bytes.Buffer {
	var logs bytes.Buffer
	f.src.Log = slog.New(slog.NewTextHandler(&logs, nil))
	return &logs
}

// next is the Discover after the one before.
func (f *fixture) next(t *testing.T, most time.Duration) *Protected {
	t.Helper()
	began := time.Now()
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(began); d > most {
		t.Fatalf("took %v, want at most %v", d, most)
	}
	f.src.Previous = p
	return p
}

func expect(t *testing.T, p *Protected, want bool, addrs ...string) {
	t.Helper()
	for _, a := range addrs {
		if _, hit := p.Overlaps(netip.PrefixFrom(netip.MustParseAddr(a), netip.MustParseAddr(a).BitLen())); hit != want {
			t.Errorf("%s protected = %v, want %v", a, hit, want)
		}
	}
}

func TestKernelDoesNotAnswer(t *testing.T) {
	f := newFixture(t)
	logs := f.logTo()
	addrs, gws := f.src.InterfaceAddrs, f.src.Gateways
	release := make(chan struct{})
	hang := func() {
		f.src.InterfaceAddrs = func() ([]netip.Prefix, error) { <-release; return nil, errors.New("too late") }
		f.src.Gateways = func() ([]netip.Addr, error) { <-release; return nil, errors.New("too late") }
	}

	// From the start: the files are read all the same.
	hang()
	p := f.next(t, 3*readTimeout)
	if want := []string{fromAddrs, fromRoutes}; !slices.Equal(p.Missing(), want) {
		t.Fatalf("missing = %q, want %q", p.Missing(), want)
	}
	unanswered := func(want bool) {
		t.Helper()
		if got := p.Unanswered(); got != want {
			t.Fatalf("unanswered = %v, want %v", got, want)
		}
	}
	unanswered(true)
	expect(t, p, true, "9.9.9.9", "203.0.113.50")
	write(t, f.dir, "whitelist.txt", "203.0.113.60\n")
	write(t, f.dir, "resolv.conf", "nameserver 8.8.8.8\n")
	p = f.next(t, readTimeout/2) // no new call while one hangs
	unanswered(true)
	expect(t, p, true, "203.0.113.60", "8.8.8.8", "9.9.9.9") // the last one is held
	expect(t, p, false, "203.0.113.50")
	if n := strings.Count(logs.String(), "level=ERROR"); n != 2 {
		t.Fatalf("logged %d times, want once for each:\n%s", n, logs.String())
	}

	// It answers again.
	close(release)
	f.src.InterfaceAddrs, f.src.Gateways = addrs, gws
	for end := time.Now().Add(10 * time.Second); len(p.Missing()) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still missing: %q", p.Missing())
		}
		p = f.next(t, 3*readTimeout)
	}
	expect(t, p, true, "192.168.1.23", "192.168.1.1", "2001:db8:ffff::1")
	unanswered(false)
	// A damaged file is an answer.
	write(t, f.dir, "whitelist.txt", "not-an-address\n")
	p = f.next(t, 3*readTimeout)
	unanswered(false)

	// Later: what it said last stays protected, and files still count.
	release = make(chan struct{})
	defer func() { close(release) }()
	hang()
	write(t, f.dir, "whitelist.txt", "203.0.113.70\n")
	p = f.next(t, 3*readTimeout)
	if len(p.Missing()) != 0 {
		t.Fatalf("missing = %q", p.Missing())
	}
	unanswered(true) // although nothing is missing
	expect(t, p, true, "192.168.1.23", "192.168.1.1", "2001:db8:ffff::1", "203.0.113.70")
}

// An error is no answer, and never an empty list.
func TestKernelAnswersWithAnError(t *testing.T) {
	f := newFixture(t)
	logs := f.logTo()
	addrs, gws := f.src.InterfaceAddrs, f.src.Gateways
	fail := func() {
		f.src.InterfaceAddrs = func() ([]netip.Prefix, error) { return nil, errors.New("boom") }
		f.src.Gateways = func() ([]netip.Addr, error) { return nil, errors.New("boom") }
	}
	fail()
	for range 3 {
		if p := f.next(t, readTimeout); len(p.Missing()) != 2 {
			t.Fatalf("missing = %q", p.Missing())
		}
	}
	if n := strings.Count(logs.String(), "level=ERROR"); n != 2 {
		t.Fatalf("logged %d times, want once for each:\n%s", n, logs.String())
	}
	f.src.InterfaceAddrs, f.src.Gateways = addrs, gws
	f.next(t, readTimeout)
	fail()
	p := f.next(t, readTimeout)
	if len(p.Missing()) != 0 {
		t.Fatalf("missing = %q", p.Missing())
	}
	expect(t, p, true, "192.168.1.23", "192.168.1.1", "2001:db8:ffff::1")
}

// A new failure reason is logged even while an earlier one was active; the same
// reason is not repeated.
func TestTroubleLogsNewReason(t *testing.T) {
	f := newFixture(t)
	logs := f.logTo()
	good := f.src.Gateways
	f.next(t, readTimeout)

	var gwErr error
	f.src.Gateways = func() ([]netip.Addr, error) {
		if gwErr != nil {
			return nil, gwErr
		}
		return good()
	}

	gwErr = errors.New("first reason")
	f.next(t, readTimeout)
	f.next(t, readTimeout)
	if n := strings.Count(logs.String(), "level=ERROR"); n != 1 || !strings.Contains(logs.String(), "first reason") {
		t.Fatalf("after first reason twice: %d errors\n%s", n, logs.String())
	}

	gwErr = errors.New("second reason")
	f.next(t, readTimeout)
	f.next(t, readTimeout)
	if n := strings.Count(logs.String(), "level=ERROR"); n != 2 || !strings.Contains(logs.String(), "second reason") {
		t.Fatalf("after second reason twice: %d errors\n%s", n, logs.String())
	}

	gwErr = errors.New("first reason")
	f.next(t, readTimeout)
	if n := strings.Count(logs.String(), "level=ERROR"); n != 3 {
		t.Fatalf("after returning to first reason: %d errors\n%s", n, logs.String())
	}

	gwErr = nil
	f.next(t, readTimeout)
	gwErr = errors.New("first reason")
	f.next(t, readTimeout)
	if n := strings.Count(logs.String(), "level=ERROR"); n != 4 {
		t.Fatalf("after recovery and same reason again: %d errors\n%s", n, logs.String())
	}
}

func TestManyGateways(t *testing.T) {
	f := newFixture(t)
	logs := f.logTo()
	advance := f.clock()
	var list []netip.Addr
	f.src.Gateways = func() ([]netip.Addr, error) { return slices.Clone(list), nil }
	add := func(n int, format string) {
		for i := range n {
			list = append(list, netip.MustParseAddr(fmt.Sprintf(format, i/250, i%250)))
		}
	}
	// Every machine on the link can announce itself as a router.
	add(1000, "fe80::%d:%d")
	list = append(list, netip.MustParseAddr("198.18.99.99"), netip.MustParseAddr("198.18.99.98"))
	if p := f.next(t, readTimeout); len(p.Missing()) != 0 {
		t.Fatalf("missing = %q", p.Missing())
	}

	known := list[len(list)-2]
	list = nil
	add(maxGateways, "198.18.%d.%d")
	list = append(list, known) // the last one, and .98 is gone
	f.next(t, readTimeout)     // which counts only the second time, and after a while
	advance(Hold)
	for range 3 {
		p := f.next(t, readTimeout)
		if !slices.Equal(p.Missing(), []string{fromRoutes}) {
			t.Fatalf("missing = %q: bans on the other gateways would be accepted", p.Missing())
		}
		expect(t, p, true, known.String(), "198.18.0.0")
		expect(t, p, false, "198.18.99.98", list[maxGateways-1].String())
	}
	if n := strings.Count(logs.String(), "level=ERROR"); n != 1 || !strings.Contains(logs.String(), "too many addresses: 257") {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}

	list = list[1:]
	p := f.next(t, readTimeout)
	if len(p.Missing()) != 0 {
		t.Fatalf("missing = %q", p.Missing())
	}
	expect(t, p, true, known.String(), list[maxGateways-2].String())
}
