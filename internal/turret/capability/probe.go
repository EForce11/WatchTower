// Package capability checks what the running kernel, with the privileges this
// process has, allows Turret to do (docs/architecture.md §3.4.6).
package capability

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/procfs"
)

// Status is the outcome of one check, or of a whole report.
type Status string

// Check outcomes. The zero value means "never checked" and is not ok.
const (
	StatusOK          Status = "ok"
	StatusDegraded    Status = "degraded"    // one feature is off, bans still work
	StatusUnavailable Status = "unavailable" // nothing can be enforced on the network
)

// Check is the result of one capability check. Reason is a single line and is
// empty only when Status is StatusOK.
type Check struct {
	Name   string
	Status Status
	Reason string
}

// OK reports whether the capability can be used.
func (c Check) OK() bool { return c.Status == StatusOK }

// Report holds the result of every check. The zero value is not a result: it
// is not Complete, and its Level is StatusUnavailable.
type Report struct {
	NFTables, FloodExprs, Pidfd Check
	Isolation                   Check // of the threads that can hang, see package bounded
	Procfs                      Check // an instance of its own, see package procfs
	KillRights                  Check // the privileges for processes of other users
}

// Checks returns the checks in display order.
func (r Report) Checks() []Check { //nolint:gocritic // value receiver is the specified API
	return []Check{r.NFTables, r.FloodExprs, r.Pidfd, r.Isolation, r.Procfs, r.KillRights}
}

// Complete reports whether every check has a result.
func (r Report) Complete() bool { //nolint:gocritic // value receiver is the specified API
	for _, c := range r.Checks() {
		if c.Status == "" {
			return false
		}
	}
	return true
}

// Level summarizes the report: unavailable without nf_tables, degraded when
// any other check failed, else ok.
func (r Report) Level() Status { //nolint:gocritic // value receiver is the specified API
	switch {
	case !r.NFTables.OK():
		return StatusUnavailable
	case slices.ContainsFunc(r.Checks(), func(c Check) bool { return !c.OK() }):
		return StatusDegraded
	default:
		return StatusOK
	}
}

// Prober holds the individual checks; a nil error means the capability works.
type Prober struct {
	NFT   func() error
	Flood func() error // only run when NFT succeeded
	Pidfd func() error
	// Isolation runs on a thread of its own, so nothing of the process changes.
	Isolation  func() error
	Procfs     func() error
	KillRights func() error
}

// DefaultProber returns the checks against the running kernel.
func DefaultProber() Prober {
	return Prober{
		NFT:   func() error { return probeNFT(nil) },
		Flood: func() error { return probeFlood(nil) },
		Pidfd: probePidfd,

		Isolation:  probeIsolation,
		Procfs:     probeProcfs,
		KillRights: probeKillRights,
	}
}

// Run executes the checks.
func (p Prober) Run() Report {
	r := Report{
		NFTables: result("nf_tables", StatusUnavailable, p.NFT()),
		Pidfd:    result("pidfd", StatusDegraded, p.Pidfd()),

		Isolation:  result("thread_isolation", StatusDegraded, p.Isolation()),
		Procfs:     result("private_procfs", StatusDegraded, p.Procfs()),
		KillRights: result("kill_rights", StatusDegraded, p.KillRights()),
	}
	var floodErr error
	if r.NFTables.OK() {
		floodErr = p.Flood()
	} else {
		floodErr = fmt.Errorf("not checked: nf_tables unavailable: %s", r.NFTables.Reason)
	}
	r.FloodExprs = result("flood_exprs", StatusDegraded, floodErr)
	return r
}

func result(name string, onFailure Status, err error) Check {
	if err == nil {
		return Check{Name: name, Status: StatusOK}
	}
	// Joined netlink errors span several lines.
	return Check{Name: name, Status: onFailure, Reason: strings.ReplaceAll(err.Error(), "\n", "; ")}
}

func probePidfd() error {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return fmt.Errorf("pidfd_open: %w", err)
	}
	_ = unix.Close(fd)
	return nil
}

func probeIsolation() error {
	if err := bounded.Probe(); err != nil {
		return fmt.Errorf("kills work, but if one hangs in the kernel when Turret ends, no new Turret can start until it returns: %w", err)
	}
	return nil
}

func probeProcfs() error {
	if err := procfs.Private(); err != nil {
		return fmt.Errorf("kills work, but every user can make them hang until their time is over, and keep new default gateways from being noticed, by locking directories of /proc: %w", err)
	}
	return nil
}

func probeKillRights() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData // the second one is for capabilities from 32 on
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	return killRights(data[0].Effective)
}

// killRights names what is missing in the effective capabilities to kill processes
// of other users.
func killRights(effective uint32) error {
	has := func(c int) bool { return effective&(1<<c) != 0 }
	var missing []error
	if !has(unix.CAP_KILL) {
		missing = append(missing, errors.New("without CAP_KILL only processes of the own user can be killed"))
	}
	if !has(unix.CAP_SYS_PTRACE) {
		missing = append(missing, errors.New("without CAP_SYS_PTRACE the program of a process of another user cannot be read, so the kill fails"))
	}
	if !has(unix.CAP_DAC_READ_SEARCH) && !has(unix.CAP_DAC_OVERRIDE) {
		missing = append(missing, errors.New("without CAP_DAC_READ_SEARCH malware that others cannot read is not killed"))
	}
	if !has(unix.CAP_FOWNER) {
		missing = append(missing, errors.New("without CAP_FOWNER the file of killed malware stays executable"))
	}
	return errors.Join(missing...)
}

func probeNFT(installed func()) error { return withProbeTable(nil, installed) }

func probeFlood(installed func()) error {
	if err := withProbeTable(addFloodRules, installed); err != nil {
		return fmt.Errorf("probing dynamic set, limit, ct state, ct status, ct direction and ct count rules: %w", err)
	}
	return nil
}

func probeTable() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: fmt.Sprintf("wt_probe_%d", os.Getpid())}
}

// withProbeTable creates the probe table with whatever build adds to it, and
// deletes it again in a second transaction. installed, if set, runs in between
// (tests look at the kernel there).
func withProbeTable(build func(*nftables.Conn, *nftables.Table), installed func()) error {
	// An earlier process with this pid may have died before its delete.
	if err := deleteProbeTable(); err != nil {
		return explain(err)
	}
	c, err := nftables.New()
	if err != nil {
		return explain(err)
	}
	t := c.CreateTable(probeTable())
	if build != nil {
		build(c, t)
	}
	if err := c.Flush(); err != nil {
		// Normally there is nothing to delete: the transaction is atomic.
		return errors.Join(explain(err), cleanUp())
	}
	if installed != nil {
		installed()
	}
	return cleanUp()
}

func cleanUp() error {
	if err := deleteProbeTable(); err != nil {
		return fmt.Errorf("delete probe table: %w", explain(err))
	}
	return nil
}

// deleteProbeTable removes the probe table. A missing one is not an error.
func deleteProbeTable() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	c.DelTable(probeTable())
	if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func explain(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("needs CAP_NET_ADMIN: %w", err)
	}
	return fmt.Errorf("nf_tables: %w", err)
}

// probeSetSize bounds the probe sets; no packet ever adds an element.
const probeSetSize = 16

// addFloodRules adds one rule of each kind Flood Guard needs (§3.4.2). The
// chain has no hook, so no packet can ever reach the rules.
func addFloodRules(c *nftables.Conn, t *nftables.Table) {
	rate := &nftables.Set{
		Table: t, Name: "rate", KeyType: nftables.TypeIPAddr, Size: probeSetSize,
		Dynamic: true, HasTimeout: true, Timeout: time.Minute,
	}
	// Connection counters are garbage-collected by the kernel, which rejects
	// them in a set with a timeout.
	conn := &nftables.Set{
		Table: t, Name: "conn", KeyType: nftables.TypeIPAddr, Size: probeSetSize,
		Dynamic: true,
	}
	// AddSet only fails on anonymous sets.
	_ = c.AddSet(rate, nil)
	_ = c.AddSet(conn, nil)
	ch := c.AddChain(&nftables.Chain{Name: "probe", Table: t})
	ct := func(key expr.CtKey, bit uint32) []expr.Any {
		return []expr.Any{
			&expr.Ct{Key: key, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(bit), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
		}
	}
	const ipsDstNAT = 1 << 5 // IPS_DST_NAT, linux/netfilter/nf_conntrack_common.h
	meter := func(set *nftables.Set, op uint32, e expr.Any) {
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: append(slices.Concat(
			ct(expr.CtKeySTATE, expr.CtStateBitNEW), // ct state new
			ct(expr.CtKeySTATUS, ipsDstNAT)),        // ct status dnat
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1}, // ct direction original
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4}, // ip saddr
			&expr.Dynset{SrcRegKey: 1, SetName: set.Name, SetID: set.ID, Operation: op, Exprs: []expr.Any{e}},
		)})
	}
	meter(rate, unix.NFT_DYNSET_OP_UPDATE,
		&expr.Limit{Type: expr.LimitTypePkts, Rate: 1, Unit: expr.LimitTimeSecond, Burst: 1, Over: true})
	meter(conn, unix.NFT_DYNSET_OP_ADD,
		&expr.Connlimit{Count: 1, Flags: expr.NFT_CONNLIMIT_F_INV})
}
