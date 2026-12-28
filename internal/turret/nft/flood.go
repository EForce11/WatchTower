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

// ErrStateLost is wrapped by the error Ensure returns when it had to replace
// the table and could not keep all of the bans or allow entries in it, because
// they could not be read or do not fit into one transaction. The new table is
// installed and in use nevertheless. The error says what was lost.
var ErrStateLost = errors.New("nft: table replaced, but not all of its entries could be kept")

// ErrTooLarge is wrapped by an error that means the bans need a bigger
// transaction than the kernel accepts from this process. After Add or SetAllow
// nothing has changed. After Replace and Reinstall what fits is enforced.
// Unenforced returns it as the reason for what is left out.
var ErrTooLarge = errors.New("nft: too many entries for one transaction")

// ErrNotFilled is wrapped by an error of Reinstall that means the new table and
// its allow list are in place, but not the entries, although not for lack of room.
var ErrNotFilled = errors.New("nft: the table was replaced, but its entries could not be added")

// ErrAllowStale is wrapped by an error that means recorded entries are kept out
// of the kernel because its allow list may be out of date: the last SetAllow
// failed, or the answer to a Reinstall was lost. They may cover an address that is
// protected by now. Unenforced returns it as a reason too.
var ErrAllowStale = errors.New("nft: the allow list is out of date")

// ErrOutcomeUnknown is wrapped by an error that means the kernel got a change,
// but its answer was lost: the change may or may not be in effect.
var ErrOutcomeUnknown = errors.New("nft: the kernel's answer was lost, the change may be in effect")

// ErrNoTable is wrapped by an error that means the table is gone, so nothing is
// enforced: another program removed it, or panic-flush did.
var ErrNoTable = errors.New("nft: the firewall table is missing")

// ErrTableChanged is wrapped by an error that means another program changed the
// table, or replaced it by one of its own. Some of it may still be enforced.
var ErrTableChanged = errors.New("nft: another program changed the firewall table")

// FloodPolicy is the metering part of the table layout. Thresholds are per
// source address and are ignored when Mode is off.
type FloodPolicy struct {
	// NoRateLimit leaves out the RATE_LIMIT meters, for a kernel without
	// dynamic set and limit expressions. It requires Mode off, which alone
	// keeps rate limiting. Rate limit entries are still stored, but have no
	// effect.
	NoRateLimit bool

	Mode              config.FloodMode
	SynRate, SynBurst uint32
	PktRate, PktBurst uint32
	ConnLimit         uint32
	BlockFor          time.Duration
}

// PolicyFrom converts the daemon configuration.
func PolicyFrom(g config.FloodGuard) FloodPolicy {
	return FloodPolicy{
		Mode: g.Mode, SynRate: g.SynRate, SynBurst: g.SynBurst, PktRate: g.PktRate, PktBurst: g.PktBurst,
		ConnLimit: g.ConnLimit, BlockFor: g.BlockFor,
	}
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
	if p.NoRateLimit {
		return errors.New("nft: flood policy: the meters need what rate limiting needs: mode must be off")
	}
	if p.SynRate == 0 || p.SynBurst == 0 || p.PktRate == 0 || p.PktBurst == 0 || p.ConnLimit == 0 {
		return fmt.Errorf("nft: flood policy: every rate, burst and limit must be greater than 0: %+v", p)
	}
	if p.BlockFor < minBlockFor {
		return fmt.Errorf("nft: flood policy: block_for %s must be at least %s", p.BlockFor, minBlockFor)
	}
	return nil
}
