package nft

import (
	"net/netip"
	"time"
)

// Meter names the Flood Guard rate meter a source exceeded
// (docs/architecture.md §3.4.3).
type Meter string

// Flood Guard meters.
const (
	MeterSYN  Meter = "syn"  // new TCP connections per second
	MeterPkt  Meter = "pkt"  // packets per second
	MeterConn Meter = "conn" // concurrent connections
)

// Offender is one source currently in a meter's offenders set.
type Offender struct {
	Meter   Meter
	Addr    netip.Addr
	Expires time.Time // when the kernel drops the entry unless it is refreshed
}
