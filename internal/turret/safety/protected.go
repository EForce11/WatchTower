package safety

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

// Sources are the system inputs of Discover; injectable for tests.
type Sources struct {
	InterfaceAddrs func() ([]netip.Prefix, error)
	RouteFiles     [2]string // default /proc/net/route, /proc/net/ipv6_route
	ResolvConf     string    // default /etc/resolv.conf
	// ResolvedConf is where systemd-resolved lists the resolvers it asks; its
	// /etc/resolv.conf names only itself. Default /run/systemd/resolve/resolv.conf.
	// Its directory does not belong to root, so a symbolic link is not followed,
	// and only maxResolvedSize bytes and maxResolved servers are used. Trouble with
	// this file is no error: it is logged to Log, and the resolvers it gave
	// Previous stay protected.
	ResolvedConf string
	Previous     *Protected   // result of the last Discover, if any
	Log          *slog.Logger // default slog.Default()
}

func (src *Sources) fillDefaults() {
	if src.InterfaceAddrs == nil {
		src.InterfaceAddrs = systemInterfaceAddrs
	}
	if src.RouteFiles[0] == "" {
		src.RouteFiles[0] = "/proc/net/route"
	}
	if src.RouteFiles[1] == "" {
		src.RouteFiles[1] = "/proc/net/ipv6_route"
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
}

// Protected is an immutable set of self-preservation prefixes. Discover
// returns a new value each time, so readers may share one concurrently.
type Protected struct {
	prefixes    []netip.Prefix
	resolved    []netip.Addr // the part from Sources.ResolvedConf
	resolvedErr string       // what was wrong with that file
}

// Discover collects every self-preservation range for cfg.
//
//nolint:gocritic // passed by value on purpose; called rarely
func Discover(cfg config.Config, src Sources) (*Protected, error) {
	src.fillDefaults()

	ps := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
	}

	addrs, err := src.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("interface addresses: %w", err)
	}
	for _, p := range addrs {
		a := p.Addr().Unmap().WithZone("")
		ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
	}

	for i, parse := range [2]func(string) ([]netip.Addr, error){parseRoute4, parseRoute6} {
		gws, err := parse(src.RouteFiles[i])
		if err != nil {
			return nil, err
		}
		ps = appendAddrs(ps, gws)
	}

	dns, err := parseResolv(src.ResolvConf)
	if err != nil {
		return nil, err
	}
	ps = appendAddrs(ps, dns)
	resolved, resolvedErr := resolvedServers(&src)
	ps = appendAddrs(ps, resolved)

	host, _, err := net.SplitHostPort(cfg.CoreEndpoint)
	if err != nil {
		return nil, fmt.Errorf("core endpoint %q: %w", cfg.CoreEndpoint, err)
	}
	core, err := netip.ParseAddr(host)
	if err != nil {
		return nil, fmt.Errorf("core endpoint host %q: %w", host, err)
	}
	ps = appendAddrs(ps, []netip.Addr{core})

	wg, err := netip.ParsePrefix(cfg.WireGuardCIDR)
	if err != nil {
		return nil, fmt.Errorf("wireguard cidr %q: %w", cfg.WireGuardCIDR, err)
	}
	wgn, ok := normalize(wg)
	if !ok {
		return nil, fmt.Errorf("wireguard cidr %q: unusable prefix", cfg.WireGuardCIDR)
	}
	ps = append(ps, wgn)

	wl, err := parseWhitelist(cfg.WhitelistFile)
	if err != nil {
		return nil, err
	}
	ps = append(ps, wl...)

	return &Protected{prefixes: dedupe(ps), resolved: resolved, resolvedErr: resolvedErr}, nil
}

// Limits for Sources.ResolvedConf. A real file has a few lines.
const (
	maxResolvedSize = 64 << 10
	maxResolved     = 32 // servers, with the ones known before
)

// resolvedServers returns the resolvers systemd-resolved asks. If its file is
// damaged they are the readable ones and the ones known before, and what is
// wrong is returned, and logged once.
func resolvedServers(src *Sources) (servers []netip.Addr, trouble string) {
	servers, err := readResolved(src.ResolvedConf)
	if err == nil {
		return servers, ""
	}
	trouble = err.Error()
	var before Protected
	if src.Previous != nil {
		before = *src.Previous
	}
	for _, a := range before.resolved {
		if len(servers) < maxResolved && !slices.Contains(servers, a) {
			servers = append(servers, a)
		}
	}
	if trouble != before.resolvedErr {
		src.Log.Error("reading the resolvers of systemd-resolved failed; the known ones stay protected", "err", err, "known", len(servers))
	}
	return servers, trouble
}

// readResolved returns the first maxResolved servers in the first
// maxResolvedSize bytes of the file. The error, a short one, says what was wrong
// or left out. A missing file yields none.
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
		case len(servers) == maxResolved:
			trouble = append(trouble, fmt.Errorf("%s has more than %d servers: ignoring the rest", path, maxResolved))
			return servers, errors.Join(trouble...)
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

func systemInterfaceAddrs() ([]netip.Prefix, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(as))
	for _, a := range as {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, fmt.Errorf("interface address %q: %w", a.String(), err)
		}
		out = append(out, p)
	}
	return out, nil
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

// readLines returns the file's lines; a missing file yields none.
func readLines(path string) ([]string, error) {
	f, err := openRegular(path, 0)
	if f == nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return lines, nil
}

// parseRoute4 extracts default gateways from /proc/net/route. The gateway is
// a host-order hex word, decoded as little-endian (amd64/arm64 hosts only);
// only the main routing table is visible there.
func parseRoute4(path string) ([]netip.Addr, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	gws := make([]netip.Addr, 0, 2)
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		g, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || g == 0 {
			continue
		}
		gws = append(gws, netip.AddrFrom4([4]byte{byte(g), byte(g >> 8), byte(g >> 16), byte(g >> 24)}))
	}
	return gws, nil
}

// parseRoute6 extracts default next hops from /proc/net/ipv6_route.
func parseRoute6(path string) ([]netip.Addr, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	const zero32 = "00000000000000000000000000000000"
	gws := make([]netip.Addr, 0, 2)
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 5 || f[0] != zero32 || f[1] != "00" || f[4] == zero32 || len(f[4]) != 32 {
			continue
		}
		var b [16]byte
		ok := true
		for i := range b {
			v, err := strconv.ParseUint(f[4][2*i:2*i+2], 16, 8)
			if err != nil {
				ok = false
				break
			}
			b[i] = byte(v)
		}
		if ok {
			gws = append(gws, netip.AddrFrom16(b))
		}
	}
	return gws, nil
}

// parseResolv extracts nameserver addresses.
func parseResolv(path string) ([]netip.Addr, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(lines))
	for _, l := range lines {
		a, isServer, err := parseNameserver(l)
		if err != nil {
			return nil, fmt.Errorf("resolv.conf %s: %w", path, err)
		}
		if isServer {
			out = append(out, a)
		}
	}
	return out, nil
}

// parseNameserver returns the address of a nameserver line of a resolv.conf.
func parseNameserver(line string) (a netip.Addr, isServer bool, err error) {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "nameserver" {
		return netip.Addr{}, false, nil
	}
	if a, err = netip.ParseAddr(f[1]); err != nil {
		return netip.Addr{}, true, fmt.Errorf("nameserver %q: %w", f[1], err)
	}
	return a.WithZone(""), true, nil
}

// parseWhitelist reads IPs and CIDRs, one per line, with # comments.
func parseWhitelist(path string) ([]netip.Prefix, error) {
	lines, err := readLines(path)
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
