//go:build netns

package nft

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// This file is the test build of kernel.go. It is not a _test.go file because
// the model test in package engine uses it too.

// Fault is what happens to a transaction instead of its normal course.
type Fault int

// Faults of a transaction.
const (
	FaultNone        Fault = iota
	FaultRefused           // the kernel refuses it
	FaultTooLarge          // it does not fit into the send buffer
	FaultLostUnsent        // the answer is lost, and nothing has changed
	FaultLostApplied       // the answer is lost, and the change is in effect
)

// Hooks change what the kernel does for this package. The zero value changes
// nothing.
type Hooks struct {
	Open     func()       // before every connection
	Fault    func() Fault // for the next transaction, except the one of Flush
	Handle   func() error // the answer to a look at the table's handle, if not nil
	Limit    int          // bytes of bans and rate limits per transaction; 0: what the socket accepts
	NoTimers bool         // the expiry timer never fires, see Expire
}

var hooks atomic.Pointer[Hooks]

// SetHooks installs h for all firewalls of this process.
func SetHooks(h Hooks) { hooks.Store(&h) }

func currentHooks() Hooks {
	if h := hooks.Load(); h != nil {
		return *h
	}
	return Hooks{}
}

func openConn() (*nftables.Conn, error) {
	if h := currentHooks(); h.Open != nil {
		h.Open()
	}
	return dialKernel()
}

func currentHandle() (uint64, error) {
	if h := currentHooks(); h.Handle != nil {
		if err := h.Handle(); err != nil {
			return 0, err
		}
	}
	return tableHandle()
}

func sendLimit() (int, error) {
	if h := currentHooks(); h.Limit > 0 {
		return h.Limit, nil
	}
	return socketLimit()
}

func flush(c *nftables.Conn) error {
	h := currentHooks()
	fault := FaultNone
	if h.Fault != nil {
		fault = h.Fault()
	}
	if fault == FaultNone && h.Limit > 0 && recordBytes(c) > h.Limit {
		fault = FaultTooLarge
	}
	lost := &netlink.OpError{Op: "receive", Err: os.NewSyscallError("recvmsg", unix.ENOBUFS)}
	switch fault {
	case FaultRefused:
		discard(c)
		return errors.New("test: refused")
	case FaultTooLarge:
		discard(c)
		return &netlink.OpError{Op: "send", Err: os.NewSyscallError("sendmsg", unix.EMSGSIZE)}
	case FaultLostUnsent:
		discard(c)
		return lost
	case FaultLostApplied:
		if err := c.Flush(); err != nil {
			return err
		}
		return lost
	}
	return c.Flush()
}

func afterFunc(d time.Duration, f func()) *time.Timer {
	if currentHooks().NoTimers {
		f = func() {}
	}
	return time.AfterFunc(d, f)
}

// recordBytes returns the size of the queued messages that add bans and rate
// limits.
func recordBytes(c *nftables.Conn) (n int) {
	queue := reflect.ValueOf(c).Elem().FieldByName("messages")
	for i := range queue.Len() {
		data := queue.Index(i).FieldByName("Data").Bytes()
		typ := queue.Index(i).FieldByName("Header").FieldByName("Type").Uint()
		if typ != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWSETELEM {
			continue
		}
		for _, sp := range recordSets {
			if bytes.Contains(data, []byte(sp.name+"\x00")) {
				n += len(data)
				break
			}
		}
	}
	return n
}

// discard empties the queue of c without an effect, like a refused transaction.
func discard(c *nftables.Conn) {
	c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "wt_no_such_table"})
	if c.Flush() == nil {
		panic("test: a transaction that must fail was accepted")
	}
}

// ---- for the model test -----------------------------------------------------

// SetClock replaces the wall clock of f and the clock that never steps.
func SetClock(f Firewall, now func() time.Time, mono func() time.Duration) {
	fw := f.(*nftFW)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.now, fw.mono = now, mono
}

// Expire does what the expiry timer does when it fires.
func Expire(f Firewall) { f.(*nftFW).expire() }

// Interval is one range of a set in the kernel.
type Interval struct {
	span
	Timed   bool
	Expires time.Duration // what is left, if Timed
}

// Covers reports whether a is in the range.
func (i Interval) Covers(a netip.Addr) bool { return a.BitLen() == i.lo.BitLen() && i.covers(a) }

// ReadSet lists a set of the kernel's table.
func ReadSet(name string) ([]Interval, error) {
	c, err := dialKernel()
	if err != nil {
		return nil, err
	}
	t, err := findTable(c)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrNoTable
	}
	s, err := c.GetSetByName(t, name)
	if err != nil {
		return nil, err
	}
	el, err := c.GetSetElements(s)
	if err != nil {
		return nil, err
	}
	if !s.Interval {
		out := make([]Interval, 0, len(el))
		for i := range el {
			a, _ := netip.AddrFromSlice(el[i].Key)
			out = append(out, Interval{prefixSpan(netip.PrefixFrom(a, a.BitLen())), el[i].Timeout != 0, el[i].Expires})
		}
		return out, nil
	}
	spans, err := parseSpans(el, s.HasTimeout)
	if err != nil {
		return nil, err
	}
	out := make([]Interval, 0, len(spans))
	for _, sp := range spans {
		out = append(out, Interval{sp.span, !sp.noTimeout, sp.expires})
	}
	return out, nil
}

// DeleteTable removes our table, and FlushRules only its rules, like another
// program would. A missing table is not an error.
func DeleteTable() error { return tamper((*nftables.Conn).DelTable) }

// FlushRules is described at DeleteTable.
func FlushRules() error { return tamper((*nftables.Conn).FlushTable) }

func tamper(do func(*nftables.Conn, *nftables.Table)) error {
	c, err := dialKernel()
	if err != nil {
		return err
	}
	t, err := findTable(c)
	if err != nil || t == nil {
		return err
	}
	do(c, t)
	return c.Flush()
}
