//go:build netns

package nft

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

var discardLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// deleteTable removes the table like "nft flush ruleset" does.
func deleteTable(t *testing.T) {
	t.Helper()
	c := newConn(t)
	c.DelTable(inetTable(TableName))
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}

// damages are the ways another program can break the table of an auditPolicy
// firewall.
var damages = map[string]struct {
	do   func(t *testing.T)
	want error
}{
	"deleted": {deleteTable, ErrNoTable},
	"rules flushed": {func(t *testing.T) {
		t.Helper()
		c := newConn(t)
		c.FlushTable(inetTable(TableName))
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
	}, ErrTableChanged},
	"dormant": {func(t *testing.T) { t.Helper(); setTableFlags(t, 1) }, ErrTableChanged},
	// A reload of a saved ruleset brings back the layout with old content.
	"restored from a file": {func(t *testing.T) {
		t.Helper()
		deleteTable(t)
		other, err := NewNFT(auditPolicy(), discardLog)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = other.Close() }()
		if err := other.Ensure(); err != nil {
			t.Fatal(err)
		}
	}, ErrTableChanged},
}

func TestVerify(t *testing.T) {
	for name, d := range damages {
		t.Run(name, func(t *testing.T) {
			fw := ensured(t)
			if err := fw.Add(KindBan, mp("203.0.113.9/32"), time.Hour); err != nil {
				t.Fatal(err)
			}
			for range 20 {
				if err := fw.Verify(); err != nil {
					t.Fatalf("intact table: %v", err)
				}
			}
			d.do(t)
			if err := fw.Verify(); !errors.Is(err, d.want) {
				t.Fatalf("err = %v, want %v", err, d.want)
			}
			if err := fw.Reinstall(nil, nil); err != nil {
				t.Fatal(err)
			}
			if err := fw.Verify(); err != nil {
				t.Fatalf("after the reinstall: %v", err)
			}
		})
	}
	t.Run("kept by a restart", func(t *testing.T) {
		_ = ensured(t).Close()
		if err := restarted(t).Verify(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestReinstall(t *testing.T) {
	p := newPeer(t)
	addr, addr6 := echoIn(t, nil, "10.99.0.1"), echoIn(t, nil, "fd99::1")
	for name, d := range damages {
		t.Run(name, func(t *testing.T) {
			fw := ensured(t)
			if err := fw.Add(KindBan, mp("203.0.113.77/32"), time.Hour); err != nil { // not wanted any more
				t.Fatal(err)
			}
			d.do(t)
			hour := time.Now().Add(time.Hour)
			short := Entry{Kind: KindBan, Prefix: mp("203.0.113.9/32"), Deadline: time.Now().Add(3 * time.Second)}
			bans := []Entry{
				{Kind: KindBan, Prefix: mp("10.99.0.0/24"), Deadline: hour}, // both peers, one is allowed
				{Kind: KindBan, Prefix: mp("10.99.0.3/32"), Deadline: hour.Add(time.Hour)},
				short,
			}
			perm := Entry{Kind: KindPerm, Prefix: mp("fd99::2/128")}
			before := rulesetGen(t)
			if err := fw.Reinstall([]netip.Prefix{mp("10.99.0.2/32")}, append(bans, perm)); err != nil {
				t.Fatal(err)
			}
			// One transaction: at no time was there a ban without the allow list.
			if n := rulesetGen(t) - before; n != 1 {
				t.Fatalf("%d transactions, want 1", n)
			}
			assertLayout(t, auditPolicy())
			mustReachFrom(t, p, "10.99.0.2", addr)
			mustBeBlockedFrom(t, p, "10.99.0.3", addr)
			mustBeBlockedFrom(t, p, "fd99::2", addr6)
			mustReachFrom(t, p, "fd99::3", addr6)
			if hasStart(t, "ban4", netip.MustParseAddr("203.0.113.77")) {
				t.Fatal("kept a ban that is not wanted")
			}
			// The records are the given ones, not merged intervals.
			if o, err := fw.Overlap(mp("10.99.0.3/32")); err != nil || o.Merged || len(o.Covering) != 2 {
				t.Fatalf("overlap = %+v, %v", o, err)
			}
			eventually(t, 10*time.Second, "the short ban to end", func() bool { return !hasStart(t, "ban4", short.Prefix.Addr()) })
			if err := fw.Remove(mp("10.99.0.3/32")); err != nil {
				t.Fatal(err)
			}
			if err := fw.Remove(mp("10.99.0.0/24")); err != nil {
				t.Fatal(err)
			}
			mustReachFrom(t, p, "10.99.0.3", addr)
		})
	}
}

func TestReinstallThatDoesNotFit(t *testing.T) {
	const limit = 64 << 10
	fw := ensured(t)
	deleteTable(t)
	LimitTransactions(t, limit)
	bans := separateBans("20.0.0.0", 2000)
	if err := fw.Reinstall([]netip.Prefix{mp("192.0.2.1/32")}, bans); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	mustHoldWhatFits(t, fw, "ban4", bans, limit)
	if !hasStart(t, "allow4", netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("no allow list")
	}
	if err := fw.Verify(); err != nil {
		t.Fatal(err)
	}
}

// After a failed one the records are still known, and nothing has changed.
func TestFailedReinstallKeepsRecords(t *testing.T) {
	fw := ensured(t)
	ban := mp("203.0.113.9/32")
	if err := fw.Add(KindBan, ban, time.Hour); err != nil {
		t.Fatal(err)
	}
	deleteTable(t)
	for name, err := range map[string]error{
		"allow list": fw.Reinstall([]netip.Prefix{{}}, nil),
		"entries":    fw.Reinstall(nil, []Entry{{Kind: KindBan, Prefix: ban}}),
	} {
		if err == nil {
			t.Fatalf("invalid %s accepted", name)
		}
	}
	if o, err := fw.Overlap(ban); err != nil || len(o.Covering) != 1 {
		t.Fatalf("overlap = %+v, %v", o, err)
	}
	if err := fw.Verify(); !errors.Is(err, ErrNoTable) {
		t.Fatalf("err = %v", err)
	}
}

func TestLostAnswerDuringReinstall(t *testing.T) {
	fw := ensured(t)
	deleteTable(t)
	bans := separateBans("20.0.0.0", 5000)
	undo := loseAnswers(t)
	if err := fw.Reinstall(nil, bans); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
	}
	undo()
	if err := fw.SetAllow(nil); err != nil {
		t.Fatal(err)
	}
	if err := fw.Replace(bans[1:]); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", bans[1:])
	if err := fw.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestNoReinstallAfterClose(t *testing.T) {
	fw := ensured(t)
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	deleteTable(t)
	if err := fw.Reinstall(nil, nil); err == nil || tableExists(t, TableName) {
		t.Fatalf("err = %v, table exists: %v", err, tableExists(t, TableName))
	}
}

func TestMissingTableIsNamed(t *testing.T) {
	fw := newFWWith(t, lowPolicy(config.FloodAudit))
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	ban, other := mp("203.0.113.9/32"), mp("203.0.113.8/32")
	for _, p := range []netip.Prefix{ban, other} {
		if err := fw.Add(KindBan, p, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	deleteTable(t)
	_, listErr := fw.Offenders(context.Background())
	for name, err := range map[string]error{
		"Add":       fw.Add(KindBan, mp("203.0.113.7/32"), time.Hour),
		"SetAllow":  fw.SetAllow(nil),
		"Replace":   fw.Replace(nil),
		"Offenders": listErr,
	} {
		if !errors.Is(err, ErrNoTable) {
			t.Errorf("%s: err = %v, want ErrNoTable", name, err)
		}
	}
	// Nothing is blocked, so removing a record is all there is to do.
	if err := fw.Remove(ban); !errors.Is(err, ErrNoTable) {
		t.Fatalf("Remove: err = %v, want ErrNoTable", err)
	}
	if o, err := fw.Overlap(ban); err != nil || len(o.Covering) != 0 {
		t.Fatalf("overlap after Remove = %+v, %v", o, err)
	}
	if o, err := fw.Overlap(other); err != nil || len(o.Covering) != 1 {
		t.Fatalf("overlap of the other ban = %+v, %v", o, err)
	}
}

// If only a set is gone, others can still block the prefix.
func TestRemoveWithMissingSet(t *testing.T) {
	fw := newFWWith(t, FloodPolicy{Mode: config.FloodOff, NoRateLimit: true}) // no rule uses ratelim4
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	p := mp("203.0.113.9/32")
	for _, k := range []Kind{KindBan, KindRateLimit} {
		if err := fw.Add(k, p, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	c := newConn(t)
	c.DelSet(&nftables.Set{Table: inetTable(TableName), Name: "ratelim4"})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := fw.Remove(p); !errors.Is(err, ErrTableChanged) || errors.Is(err, ErrNoTable) {
		t.Fatalf("err = %v, want ErrTableChanged", err)
	}
	if o, err := fw.Overlap(p); err != nil || len(o.Covering) != 1 || !hasStart(t, "ban4", p.Addr()) {
		t.Fatalf("overlap = %+v, %v: the ban is still in the kernel", o, err)
	}
}

func TestTableExists(t *testing.T) {
	for _, want := range []bool{false, true} {
		if want {
			ensured(t)
		}
		if got, err := TableExists(); err != nil || got != want {
			t.Fatalf("TableExists = %v, %v, want %v", got, err, want)
		}
	}
}
