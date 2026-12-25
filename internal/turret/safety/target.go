// Package safety is the wt-turret safety layer: self-preservation ranges,
// target parsing and the origin x action policy.
package safety

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/EForce11/WatchTower/internal/turret/verify"
)

// Origin is where a request came from.
type Origin int

// Request origins.
const (
	OriginAutomation Origin = iota + 1
	OriginAdmin
)

// OriginFor maps a signing key class to its origin.
func OriginFor(c verify.KeyClass) Origin {
	if c == verify.KeyAdmin {
		return OriginAdmin
	}
	return OriginAutomation
}

const (
	minPrefixV4 = 16
	minPrefixV6 = 32
)

// ParseNetTarget parses a single IP (to /32 or /128; IPv4-mapped IPv6 is
// unmapped) or a CIDR no broader than /16 (IPv4) or /32 (IPv6).
func ParseNetTarget(s string) (netip.Prefix, error) {
	p, err := ParseUnbanTarget(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	limit := minPrefixV6
	if p.Addr().Is4() {
		limit = minPrefixV4
	}
	if p.Bits() < limit {
		return netip.Prefix{}, fmt.Errorf("target %q: prefix broader than /%d", s, limit)
	}
	return p, nil
}

// ParseUnbanTarget is ParseNetTarget without the limit on the width: a ban
// imported from the kernel can be wider, and must not be impossible to lift.
func ParseUnbanTarget(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid target %q", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid target %q: %w", s, err)
	}
	if p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid target %q", s)
	}
	return p.Masked(), nil
}

// ParsePIDTarget parses "pid:<n>" with n > 1.
func ParsePIDTarget(s string) (int, error) {
	rest, ok := strings.CutPrefix(s, "pid:")
	if !ok {
		return 0, fmt.Errorf("invalid pid target %q", s)
	}
	if rest == "" || strings.Trim(rest, "0123456789") != "" {
		return 0, fmt.Errorf("invalid pid target %q", s)
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n <= 1 {
		return 0, fmt.Errorf("invalid pid target %q", s)
	}
	return n, nil
}
