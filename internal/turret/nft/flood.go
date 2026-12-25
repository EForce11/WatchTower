package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

// Meter names the Flood Guard rate meter a source exceeded
// (docs/architecture.md §3.4.3).
type Meter string

// Flood Guard meters.
const (
	MeterSYN  Meter = "syn"  // new TCP connections per second
	MeterPkt  Meter = "pkt"  // packets per second outside established connections
	MeterConn Meter = "conn" // concurrent connections
)

// Offender is one source currently in a meter's offenders set.
type Offender struct {
	Meter   Meter
	Addr    netip.Addr
	Expires time.Time // when the kernel drops the entry unless it is refreshed
}

// ErrUnsupported is wrapped by the error Ensure returns when the kernel
// rejects a dynamic set, limit or ct count rule. The error names the feature.
var ErrUnsupported = errors.New("nft: not supported by this kernel")

// FloodPolicy is the Flood Guard part of the table layout. Thresholds are per
// source address and are ignored when Mode is off.
type FloodPolicy struct {
	Mode              config.FloodMode
	SynRate, SynBurst uint32
	PktRate, PktBurst uint32
	ConnLimit         uint32
	BlockFor          time.Duration
}

// PolicyFrom converts the daemon configuration.
func PolicyFrom(g config.FloodGuard) FloodPolicy {
	return FloodPolicy(g)
}

// minBlockFor keeps block_for well above the kernel's timer resolution: a
// timeout that rounds down to zero would mean "never expires".
const minBlockFor = time.Second

func (p FloodPolicy) validate() error {
	switch p.Mode {
	case config.FloodOff:
		return nil
	case config.FloodAudit, config.FloodEnforce:
	default:
		return fmt.Errorf("nft: flood policy: invalid mode %q", p.Mode)
	}
	if p.SynRate == 0 || p.SynBurst == 0 || p.PktRate == 0 || p.PktBurst == 0 || p.ConnLimit == 0 {
		return fmt.Errorf("nft: flood policy: every rate, burst and limit must be greater than 0: %+v", p)
	}
	if p.BlockFor < minBlockFor {
		return fmt.Errorf("nft: flood policy: block_for %s must be at least %s", p.BlockFor, minBlockFor)
	}
	return nil
}
