package safety

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/config"
)

// Sources are the system inputs of Discover; injectable for tests.
//
// Asking each of them has a limit of readTimeout, because others can make it hang.
// If there is no answer, what it said last stays protected. On a refresh (with
// Previous), a damaged or unreadable file keeps what it said last too; at the
// start it is an error. If a source has not given a usable answer yet,
// Protected.Missing names it. For the first two, which ask the kernel, an error
// is the same as no answer, and one list that lacks an address proves nothing,
// see file.readKernel.
type Sources struct {
	InterfaceAddrs func() ([]netip.Prefix, error) // default systemInterfaceAddrs
	Gateways       func() ([]netip.Addr, error)   // default systemGateways; see maxGateways
	// ResolvConf is by default /etc/resolv.conf. If links lead from it into the
	// directory of ResolvedConf, the file there is treated like ResolvedConf.
	ResolvConf string
	// ResolvedConf is where systemd-resolved lists the resolvers it asks; its
	// /etc/resolv.conf names only itself. Default /run/systemd/resolve/resolv.conf.
	// Its directory does not belong to root, so a symbolic link is not followed,
	// and only maxResolvedSize bytes and maxResolved servers are used. Trouble with
	// this file is no error: it is logged to Log, and the resolvers it gave
	// Previous stay protected.
	ResolvedConf string
	Previous     *Protected // result of the last Discover, if any
	// Now is the clock for Hold, by default time.Now. It must be monotonic.
	Now func() time.Time
	Log *slog.Logger // default slog.Default()
}

func (src *Sources) fillDefaults() {
	if src.InterfaceAddrs == nil {
		src.InterfaceAddrs = systemInterfaceAddrs
	}
	if src.Gateways == nil {
		src.Gateways = systemGateways
	}
	if src.ResolvConf == "" {
		src.ResolvConf = "/etc/resolv.conf"
	}
	if src.ResolvedConf == "" {
		src.ResolvedConf = "/run/systemd/resolve/resolv.conf"
	}
	if src.Log == nil {
		src.Log = slog.Default()
	}
	if src.Now == nil {
		src.Now = time.Now
	}
}

// Protected is an immutable set of self-preservation prefixes. Discover
// returns a new value each time, so readers may share one concurrently.
type Protected struct {
	prefixes []netip.Prefix
	missing  []string // see Missing

	whitelist  []netip.Prefix // what the whitelist file said last
	noGateway  bool           // see HasGateway
	unanswered bool           // see Unanswered

	files *[numFiles]file // shared with the next Discover, which nobody reads meanwhile
}

// Missing returns the sources that have not answered yet since the first Discover,
// or have more than Turret takes. Then the set may lack addresses.
func (p *Protected) Missing() []string { return p.missing }

// Unanswered reports whether a source did not answer in time, so that the set
// has what it said before, or lacks it, see Missing. Then the time that Discover
// took says nothing about how much there is to read.
func (p *Protected) Unanswered() bool { return p.unanswered }

// HasGateway reports whether the kernel knew a default gateway, link-local ones
// included, when it last answered. It is false only if the kernel said that there is
// none, not if it has not answered yet, for which there is Missing. One that is gone
// can stay protected for longer, see file.readKernel.
func (p *Protected) HasGateway() bool { return !p.noGateway }

// WhitelistRemoved returns the entries of the whitelist file that old has and that
// are not protected in p any more. An entry that is still protected as a whole for
// another reason, for example as the gateway or by a wider entry, is not among them.
func (p *Protected) WhitelistRemoved(old *Protected) []netip.Prefix {
	if old == nil || slices.Equal(p.whitelist, old.whitelist) {
		return nil
	}
	covered := withUnions(p.prefixes)
	return slices.DeleteFunc(dedupe(slices.Clone(old.whitelist)), func(q netip.Prefix) bool {
		for bits := q.Bits(); bits >= 0; bits-- {
			if covered[netip.PrefixFrom(q.Addr(), bits).Masked()] {
				return true
			}
		}
		return false
	})
}

// withUnions returns ps, which are masked, and every prefix whose two halves are
// there.
func withUnions(ps []netip.Prefix) map[netip.Prefix]bool {
	all := make(map[netip.Prefix]bool, len(ps))
	var byBits [129][]netip.Prefix
	add := func(p netip.Prefix) {
		if !all[p] {
			all[p] = true
			byBits[p.Bits()] = append(byBits[p.Bits()], p)
		}
	}
	for _, p := range ps {
		add(p)
	}
	for bits := len(byBits) - 1; bits > 0; bits-- {
		half := make(map[netip.Prefix]bool, len(byBits[bits]))
		for _, p := range byBits[bits] {
			whole := netip.PrefixFrom(p.Addr(), bits-1).Masked()
			if half[whole] {
				add(whole)
			}
			half[whole] = true
		}
	}
	return all
}

// Incomplete returns p as if these files had not answered yet, for tests of what
// uses it.
func Incomplete(p *Protected, files ...string) *Protected {
	q := *p
	q.missing = files
	return &q
}

// Hold is how long an address of this host, a default gateway or a resolver at least
// stays protected after the first answer without it. Links go down and come back,
// and a resolver manager empties its file meanwhile; in that time nobody may ban
// them. It is also the interval of the regular refresh.
const Hold = time.Minute

// How many addresses of the kernel that are gone are held at most, the newest ones
// first. Those that the kernel has now come on top, so these never make room for
// held ones. Held resolvers only get what the others leave of maxResolved.
const (
	maxHeldGateways = 256
	maxHeldAddrs    = 1024 // a link that goes down can take very many along
)

// What Discover asks.
const (
	fileAddrs = iota // not a file, like the next one
	fileGateways
	fileResolv
	fileResolved
	fileStub // where fileResolv leads to, if that is in the directory of fileResolved
	fileWhitelist
	numFiles
)

// readTimeout is how long Discover waits for each of them. A variable for tests.
var readTimeout = 2 * time.Second

// maxGateways is how many of the default gateways that the kernel has now are
// protected; those that are gone and held come on top. If there are more, the
// ones known for longest are, and Protected.Missing says that others may be
// unknown. Link-local ones do not count: they are always protected, and
// every machine on the link can announce itself as such a router.
const maxGateways = 256

// file is one of the sources, over all calls of Discover.
type file struct {
	call  *bounded.Call
	known bool           // it has answered once, and the last answer was complete
	last  []netip.Prefix // what it said then; for the kernel see readKernel
	none  bool           // the same: that answer was empty, also without what skip leaves out
	// gone has those of last that the last usable answer did not have, with the time
	// of the first answer without them, see held.
	gone map[netip.Prefix]time.Time
	err  string // the last trouble that was logged; "" once good again
	// silent says that there was no answer in time in this Discover.
	silent bool

	servers     []netip.Addr             // only for resolvedServers: what it returned last
	goneServers map[netip.Addr]time.Time // the same as gone, for servers
	look        *bounded.Call            // the same: for the proof that the file is missing, while call hangs
	stub        string                   // only for fileResolv: the path for fileStub, or ""
}

func newFiles() *[numFiles]file {
	var fs [numFiles]file
	for i := range fs {
		fs[i].call = bounded.New("read protected addresses", readTimeout)
		fs[i].look = bounded.New("look for the file of systemd-resolved", readTimeout)
	}
	return &fs
}

// read returns what parse makes of the file, or what it was the last time if it
// does not answer in time, or on a refresh if it cannot be read or parsed. At
// the start a damaged or unreadable file is an error. Entries that are gone are held
// as long as there are at most this many in all; 0 holds none.
func (f *file) read(name string, refresh bool, most int, src *Sources, parse func() ([]netip.Prefix, error)) ([]netip.Prefix, error) {
	ps, err := bounded.Do(f.call, parse)
	f.silent = errors.Is(err, bounded.ErrNoAnswer)
	var stub *stubError
	isStub := errors.As(err, &stub)
	log := src.Log
	switch {
	case err == nil || isStub:
		kept, gone := held(f.last, ps, f.gone, src.Now(), most-len(ps))
		ps = slices.Concat(ps, kept)
		f.known, f.last, f.gone, f.stub = true, ps, gone, ""
		if isStub {
			f.stub = stub.path
		}
		f.good(name, log)
		return ps, nil
	case !refresh && !errors.Is(err, bounded.ErrNoAnswer):
		f.err = ""
		return nil, err
	}
	f.trouble(name, log, err)
	return f.last, nil
}

// good logs once when a source that had trouble gives a usable answer again.
func (f *file) good(name string, log *slog.Logger) {
	if f.err != "" {
		log.Info("reading protected addresses works again", "from", name, "count", len(f.last))
		f.err = ""
	}
}

// trouble logs err, once per reason until there is a usable answer again.
func (f *file) trouble(name string, log *slog.Logger, err error) {
	if s := err.Error(); s != f.err {
		log.Error("reading protected addresses failed; trying again", "from", name, "err", err, "known", f.known, "last", len(f.last))
		f.err = s
	}
}

// readKernel returns the addresses that ask gets from the kernel, or the ones of
// the last time if there is no usable answer in time.
//
// If a list changes while the kernel writes it, addresses that were there all the
// time can be missing, and the kernel does not always say so: for routes it never
// does. So this asks at least twice and takes all it gets, and an address that was
// there is held, see held: at most this many.
//
// At most this many of what the kernel has now are taken, those known for longest
// first. If there are more the answer does not count as complete. What skip, if any,
// returns true for is left out.
func (f *file) readKernel(name string, src *Sources, most, hold int, skip func(netip.Prefix) bool, ask func() ([]netip.Prefix, error)) []netip.Prefix {
	log := src.Log
	now, err := f.askTwice(ask)
	f.silent = errors.Is(err, bounded.ErrNoAnswer)
	if err != nil {
		f.trouble(name, log, err)
		return f.last
	}
	f.none = len(now) == 0
	if skip != nil {
		now = slices.DeleteFunc(now, skip)
	}
	f.stay(now, most, hold, src.Now())
	if len(now) > most {
		f.known = false
		f.trouble(name, log, fmt.Errorf("too many addresses: %d, only %d are protected", len(now), most))
		return f.last
	}
	f.known = true
	f.good(name, log)
	return f.last
}

// askTwice returns what any of two lists has. Without an earlier answer to compare
// with it goes on until a list has nothing new, but not for ever.
func (f *file) askTwice(ask func() ([]netip.Prefix, error)) (all []netip.Prefix, err error) {
	times := 2
	if !f.known {
		times = maxDumps
	}
	for i := range times {
		ps, err := bounded.Do(f.call, ask)
		if err != nil {
			return nil, err
		}
		before := len(all)
		all = dedupe(append(all, ps...))
		if i > 0 && len(all) == before {
			break
		}
	}
	return all, nil
}

// stay sets what is protected after the usable answer now: at most this many of now,
// those known for longest first, and at most hold that are gone. The order is the one
// in which they became known.
func (f *file) stay(now []netip.Prefix, most, hold int, at time.Time) {
	last := slices.DeleteFunc(slices.Clone(f.last), isLinkLocal) // always protected: never held
	_, f.gone = held(last, now, f.gone, at, hold)
	isNow := map[netip.Prefix]bool{}
	for _, p := range now {
		isNow[p] = true
	}
	var next []netip.Prefix
	n := 0
	for _, p := range slices.Concat(f.last, now) {
		if _, gone := f.gone[p]; gone {
			next = append(next, p)
		} else if isNow[p] && n < most {
			n++
			next = append(next, p)
		}
		delete(isNow, p) // now has those of last again
	}
	f.last = next
}

// held returns those of last that now lacks and that stay protected all the same,
// with the time of the first usable answer without them, which is at if gone has
// none. An entry is forgotten when that is Hold ago, so at least two answers in a row
// lacked it. The time does not begin when it was last found: that can be a whole
// interval before, and then a short outage would be enough. If there are more than
// most, the ones that were there last stay.
func held[T comparable](last, now []T, gone map[T]time.Time, at time.Time, most int) (kept []T, since map[T]time.Time) {
	isNow := map[T]bool{}
	for _, v := range now {
		isNow[v] = true
	}
	since = map[T]time.Time{}
	for _, v := range last {
		if isNow[v] {
			continue
		}
		t, ok := gone[v]
		if !ok {
			t = at
		}
		if at.Sub(t) < Hold {
			kept = append(kept, v)
			since[v] = t
		}
	}
	if most = max(most, 0); len(kept) > most {
		slices.SortStableFunc(kept, func(a, b T) int { return since[b].Compare(since[a]) })
		for _, v := range kept[most:] {
			delete(since, v)
		}
		kept = kept[:most]
	}
	return kept, since
}

// Discover collects every self-preservation range for cfg.
//
//nolint:gocritic // passed by value on purpose; called rarely
func Discover(cfg config.Config, src Sources) (*Protected, error) {
	src.fillDefaults()
	files := newFiles()
	if src.Previous != nil && src.Previous.files != nil {
		files = src.Previous.files
	}
	for i := range files {
		files[i].silent = false // not every file is asked every time
	}

	ps := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		linkLocal4,
		linkLocal6,
		// Hosts without an address yet use these: DHCP, and the kernel when it looks
		// whether an IPv6 address is taken.
		netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("::/128"),
	}

	var missing []string
	kernel := func(i int, name string, most, hold int, skip func(netip.Prefix) bool, ask func() ([]netip.Prefix, error)) {
		ps = append(ps, files[i].readKernel(name, &src, most, hold, skip, ask)...)
		if !files[i].known {
			missing = append(missing, name)
		}
	}
	kernel(fileAddrs, "the interface addresses of the kernel", math.MaxInt, maxHeldAddrs, nil, func() ([]netip.Prefix, error) { return hostAddrs(src.InterfaceAddrs) })
	kernel(fileGateways, "the routes of the kernel", maxGateways, maxHeldGateways, isLinkLocal, func() ([]netip.Prefix, error) { return gateways(src.Gateways) })
	refresh := src.Previous != nil
	read := func(i int, name string, most int, parse func(string) ([]netip.Prefix, error)) error {
		more, err := files[i].read(name, refresh, most, &src, func() ([]netip.Prefix, error) { return parse(name) })
		if err == nil && !files[i].known {
			missing = append(missing, name)
		}
		ps = append(ps, more...)
		return err
	}
	if err := errors.Join(
		read(fileResolv, src.ResolvConf, maxResolved, singles(func(path string) ([]netip.Addr, error) { return resolvers(path, filepath.Dir(src.ResolvedConf)) })),
		read(fileWhitelist, cfg.WhitelistFile, 0, parseWhitelist),
	); err != nil {
		return nil, err
	}
	ps = appendAddrs(ps, resolvedServers(src.ResolvedConf, &src, &files[fileResolved], readResolved))
	if !files[fileResolved].known {
		missing = append(missing, src.ResolvedConf)
	}
	if stub := files[fileResolv].stub; stub != "" { // never missing: that would turn off new bans
		ps = appendAddrs(ps, resolvedServers(stub, &src, &files[fileStub], func(path string) ([]netip.Addr, error) {
			return readStub(path, src.ResolvedConf)
		}))
	} else { // if it leads there again, trouble with that file is news
		files[fileStub].err = ""
		ps = appendAddrs(ps, files[fileStub].keepServers(nil, true, src.Now()))
	}

	host, _, err := net.SplitHostPort(cfg.CoreEndpoint)
	if err != nil {
		return nil, fmt.Errorf("core endpoint %q: %w", cfg.CoreEndpoint, err)
	}
	core, err := netip.ParseAddr(host)
	if err != nil {
		return nil, fmt.Errorf("core endpoint host %q: %w", host, err)
	}
	ps = appendAddrs(ps, []netip.Addr{core})

	if cfg.WireGuardCIDR != "" { // "": no tunnel
		wg, err := netip.ParsePrefix(cfg.WireGuardCIDR)
		if err != nil {
			return nil, fmt.Errorf("wireguard cidr %q: %w", cfg.WireGuardCIDR, err)
		}
		wgn, ok := normalize(wg)
		if !ok {
			return nil, fmt.Errorf("wireguard cidr %q: unusable prefix", cfg.WireGuardCIDR)
		}
		ps = append(ps, wgn)
	}

	unanswered := slices.ContainsFunc(files[:], func(f file) bool { return f.silent })
	return &Protected{
		prefixes: dedupe(ps), missing: missing, unanswered: unanswered,
		whitelist: files[fileWhitelist].last, noGateway: files[fileGateways].none,
		files: files,
	}, nil
}

var linkLocal4, linkLocal6 = netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10")

// hostAddrs returns the addresses of the interfaces, without their networks.
func hostAddrs(ask func() ([]netip.Prefix, error)) ([]netip.Prefix, error) {
	ps, err := ask()
	if err != nil {
		return nil, err
	}
	as := make([]netip.Addr, 0, len(ps))
	for _, p := range ps {
		as = append(as, p.Addr())
	}
	return appendAddrs(nil, as), nil
}

func isLinkLocal(p netip.Prefix) bool { return linkLocal4.Overlaps(p) || linkLocal6.Overlaps(p) }

// gateways returns the default gateways.
func gateways(ask func() ([]netip.Addr, error)) ([]netip.Prefix, error) {
	as, err := ask()
	if err != nil {
		return nil, err
	}
	return appendAddrs(nil, as), nil
}

// atMost returns n of all, which has more. The ones in before come first.
func atMost[T comparable](n int, all, before []T) []T {
	known := map[T]bool{}
	for _, v := range before {
		known[v] = true
	}
	slices.SortStableFunc(all, func(a, b T) int {
		switch {
		case known[a] == known[b]:
			return 0
		case known[a]:
			return -1
		}
		return 1
	})
	return all[:n:n]
}

// singles makes a parser of addresses one of prefixes.
func singles(parse func(string) ([]netip.Addr, error)) func(string) ([]netip.Prefix, error) {
	return func(path string) ([]netip.Prefix, error) {
		as, err := parse(path)
		return appendAddrs(nil, as), err
	}
}

// Limits for Sources.ResolvedConf and ResolvConf. A real file has a few lines.
const (
	maxResolvedSize = 64 << 10
	maxResolved     = 32 // servers, with the ones known before
)

// resolvedServers returns the servers in a file of systemd-resolved. If it is
// damaged or cut they are the ones known before and then the readable ones, and
// that is logged once per reason. Servers that are gone come last, if there is room.
// f.known stays false until the file has answered.
func resolvedServers(path string, src *Sources, f *file, read func(string) ([]netip.Addr, error)) []netip.Addr {
	type answer struct {
		servers []netip.Addr
		trouble error
	}
	a, err := bounded.Do(f.call, func() (a answer, _ error) {
		a.servers, a.trouble = read(path)
		return a, nil
	})
	// Also if the look below proves the file absent: the time was spent waiting.
	f.silent = errors.Is(err, bounded.ErrNoAnswer)
	if err == nil {
		err = a.trouble
		f.known = true
	} else if absent, _ := bounded.Do(f.look, func() (bool, error) { return bounded.AbsentFromTmpfs(path), nil }); absent {
		// Without systemd-resolved there is no such file. Another process can make
		// the look for it hang, but not hide that.
		err = nil
		f.known = true
	}
	servers, usable := a.servers, err == nil
	if !usable { // a server that is not in it may have been
		servers = slices.DeleteFunc(slices.Clone(f.servers), func(a netip.Addr) bool {
			_, gone := f.goneServers[a]
			return gone
		})
		for _, a := range a.servers {
			if !slices.Contains(servers, a) {
				servers = append(servers, a)
			}
		}
	}
	if len(servers) > maxResolved {
		err = errors.Join(err, fmt.Errorf("more than %d servers in %s and from before: ignoring the rest", maxResolved, path))
		servers = atMost(maxResolved, servers, f.servers)
	}
	servers = f.keepServers(servers, usable, src.Now())
	trouble := ""
	if err != nil {
		trouble = err.Error()
	}
	if trouble != "" && trouble != f.err {
		src.Log.Error("reading the resolvers of systemd-resolved failed; the known ones stay protected", "from", path, "err", err, "known", len(servers))
	}
	f.err = trouble
	return servers
}

// keepServers returns servers and then those from before that are held, at most
// maxResolved, and remembers them. If the answer was not usable, no time is over.
func (f *file) keepServers(servers []netip.Addr, usable bool, at time.Time) []netip.Addr {
	if !usable {
		at = time.Time{} // before all times in goneServers, so none of them expires
	}
	kept, gone := held(f.servers, servers, f.goneServers, at, maxResolved-len(servers))
	f.servers, f.goneServers = slices.Concat(servers, kept), gone
	return f.servers
}

// readStub is readResolved for the file that /etc/resolv.conf leads to. Usually it
// names only systemd-resolved itself. Without its stub listener it is a link to
// resolved, which is read anyway. But where systemd-resolved is turned off, an
// administrator may have written the real servers into it.
func readStub(path, resolved string) ([]netip.Addr, error) {
	if path == resolved {
		return nil, nil
	}
	if target, err := os.Readlink(path); err == nil {
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		if filepath.Clean(target) == resolved {
			return nil, nil
		}
	}
	return readResolved(path)
}

// readResolved returns the servers in the first maxResolvedSize bytes of the file.
// The error, a short one, says what was wrong or left out. A missing file yields
// none.
func readResolved(path string) ([]netip.Addr, error) {
	f, err := openRegular(path, unix.O_NOFOLLOW)
	if f == nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxResolvedSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var trouble []error
	if len(b) > maxResolvedSize {
		trouble = append(trouble, fmt.Errorf("%s is larger than %d bytes: ignoring the rest", path, maxResolvedSize))
		b = b[:bytes.LastIndexByte(b[:maxResolvedSize], '\n')+1] // only whole lines
	}
	var servers []netip.Addr
	bad := 0
	for line := range strings.Lines(string(b)) {
		a, isServer, err := parseNameserver(line)
		switch {
		case !isServer || slices.Contains(servers, a):
		case err != nil:
			bad++
			if bad == 1 {
				trouble = append(trouble, fmt.Errorf("%s: a nameserver line has no usable address: %.60q", path, strings.TrimSpace(line)))
			}
		default:
			servers = append(servers, a)
		}
	}
	return servers, errors.Join(trouble...)
}

// normalize returns the canonical form of p: zone stripped, IPv4-mapped IPv6
// prefixes converted to IPv4 (bits-96) and the host bits masked. ok is false
// for an invalid prefix or a mapped prefix broader than /96, which has no
// IPv4 equivalent.
func normalize(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	a := p.Addr().WithZone("")
	bits := p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, false
		}
		a, bits = a.Unmap(), bits-96
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

// Overlaps reports the first protected prefix that overlaps target. It fails
// closed: an invalid target, or a mapped one with no IPv4 equivalent, is
// reported as a hit (with the zero prefix).
func (p *Protected) Overlaps(target netip.Prefix) (netip.Prefix, bool) {
	target, ok := normalize(target)
	if !ok {
		return netip.Prefix{}, true
	}
	for _, q := range p.prefixes {
		if q.Overlaps(target) {
			return q, true
		}
	}
	return netip.Prefix{}, false
}

// Prefixes returns a copy of the protected prefixes.
func (p *Protected) Prefixes() []netip.Prefix { return slices.Clone(p.prefixes) }

func appendAddrs(ps []netip.Prefix, as []netip.Addr) []netip.Prefix {
	for _, a := range as {
		a = a.Unmap().WithZone("")
		ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
	}
	return ps
}

func dedupe(ps []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(ps))
	out := ps[:0]
	for _, p := range ps {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// openRegular opens a file for reading; a missing one yields nil. Anything but a
// regular file is refused, and opening it does not block: a FIFO would hang the
// caller, and not every directory read here belongs to root.
func openRegular(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|flags, 0) //nolint:gosec // paths come from daemon config / fixed system files
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return f, nil
}

// readLines returns the file's lines; a missing file yields none. Replaced in tests.
// With a limit, a file of more bytes is an error.
var readLines = readFileLines

func readFileLines(path string, limit int64) ([]string, error) {
	f, err := openRegular(path, 0)
	if f == nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	var r io.Reader = f
	if limit > 0 {
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if int64(len(b)) > limit {
			return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
		}
		r = bytes.NewReader(b)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, max(int(limit)+1, bufio.MaxScanTokenSize)) // the limit is not one for a line
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Name(), err)
	}
	return lines, nil
}

// stubError says that /etc/resolv.conf leads to this path in the directory of
// systemd-resolved. Whoever has that account could make a look at it hang, so it is
// not read like a file of root, see readStub.
type stubError struct{ path string }

func (e *stubError) Error() string { return e.path + " belongs to systemd-resolved" }

// resolvers is parseResolv for a path that can lead into the directory dir of
// systemd-resolved, as /etc/resolv.conf usually does where that runs. Then the
// error is a stubError.
func resolvers(path, dir string) ([]netip.Addr, error) {
	stub, absent, err := follow(path, filepath.Clean(dir))
	switch {
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", path, err)
	case stub != "":
		return nil, &stubError{stub}
	case absent:
		return nil, nil
	}
	return parseResolv(path)
}

// maxLinks is how many symbolic links the kernel follows in a path.
const maxLinks = 40

// follow follows the absolute path as the kernel does, one name after the other.
// If a link leads it into the directory dir, it returns the path there, which it
// does not touch. absent reports whether it comes to a name that is surely missing.
// In a directory of /run that is no answer of the file system but a proof, because
// every user can make the look for such a name hang.
func follow(path, dir string) (inDir string, absent bool, err error) {
	at, links := "/", 0 // at has no symbolic links
	for rest := strings.Split(path, "/"); len(rest) > 0; {
		name := rest[0]
		rest = rest[1:]
		next := filepath.Join(at, name) // also for "", "." and ".."
		if name == "" || name == "." || name == ".." {
			at = next
			continue
		}
		if links > 0 && at == dir {
			return filepath.Join(append([]string{next}, rest...)...), false, nil
		}
		if bounded.AbsentFromTmpfs(next) {
			return "", true, nil
		}
		target, err := os.Readlink(next)
		if err != nil { // no link, or something that reading the file tells better
			at = next
			continue
		}
		links++
		if links > maxLinks {
			return "", false, unix.ELOOP
		}
		if filepath.IsAbs(target) {
			at = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return "", false, nil
}

// parseResolv extracts nameserver addresses, at most maxResolved.
func parseResolv(path string) ([]netip.Addr, error) {
	lines, err := readLines(path, maxResolvedSize)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, l := range lines {
		a, isServer, err := parseNameserver(l)
		if err != nil {
			return nil, fmt.Errorf("resolv.conf %s: %w", path, err)
		}
		if isServer && !slices.Contains(out, a) {
			out = append(out, a)
		}
		if len(out) > maxResolved {
			return nil, fmt.Errorf("resolv.conf %s: more than %d servers", path, maxResolved)
		}
	}
	return out, nil
}

// parseNameserver returns the address of a nameserver line of a resolv.conf.
func parseNameserver(line string) (a netip.Addr, isServer bool, err error) {
	if strings.IndexByte(line, 0) >= 0 { // like a file after a power failure: it can have had servers
		return netip.Addr{}, true, errors.New("not text")
	}
	f := strings.Fields(line)
	if len(f) == 0 || f[0] != "nameserver" {
		return netip.Addr{}, false, nil
	}
	if len(f) == 1 { // cut off
		return netip.Addr{}, true, errors.New("nameserver without an address")
	}
	if a, err = netip.ParseAddr(f[1]); err != nil {
		return netip.Addr{}, true, fmt.Errorf("nameserver %.60q: no IP address", f[1])
	}
	return a.WithZone(""), true, nil
}

// parseWhitelist reads IPs and CIDRs, one per line, with # comments.
func parseWhitelist(path string) ([]netip.Prefix, error) {
	lines, err := readLines(path, 0)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(lines))
	for i, l := range lines {
		if j := strings.IndexByte(l, '#'); j >= 0 {
			l = l[:j]
		}
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.Contains(l, "/") {
			p, err := netip.ParsePrefix(l)
			if err != nil {
				return nil, fmt.Errorf("whitelist %s line %d: %w", path, i+1, err)
			}
			pn, ok := normalize(p)
			if !ok {
				return nil, fmt.Errorf("whitelist %s line %d: unusable prefix %q", path, i+1, l)
			}
			out = append(out, pn)
			continue
		}
		a, err := netip.ParseAddr(l)
		if err != nil {
			return nil, fmt.Errorf("whitelist %s line %d: %w", path, i+1, err)
		}
		a = a.Unmap().WithZone("")
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
