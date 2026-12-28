//go:build netns

package nft

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

func withHooks(t *testing.T, h Hooks) {
	t.Helper()
	SetHooks(h)
	t.Cleanup(func() { SetHooks(Hooks{}) })
}

// failing makes the next transactions end like the given faults, and later ones
// normally.
func failing(t *testing.T, faults ...Fault) {
	t.Helper()
	withHooks(t, Hooks{Fault: func() Fault {
		if len(faults) == 0 {
			return FaultNone
		}
		f := faults[0]
		faults = faults[1:]
		return f
	}})
}

func hourBan(p string) Entry {
	return Entry{Kind: KindBan, Prefix: mp(p), Deadline: time.Now().Add(time.Hour)}
}

// The table goes in without the bans if it does not fit with them. If adding them
// then fails for another reason, the caller must learn that the table is there
// and the bans are not.
func TestReinstallThatFailsHalfway(t *testing.T) {
	fw := ensured(t)
	deleteTable(t)
	ban := hourBan("203.0.113.9/32")
	failing(t, FaultTooLarge, FaultNone, FaultRefused)
	err := fw.Reinstall([]netip.Prefix{mp("192.0.2.1/32")}, []Entry{ban})
	if !errors.Is(err, ErrNotFilled) || errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrNotFilled, because there is room", err)
	}
	if err := fw.Verify(); err != nil {
		t.Fatal(err)
	}
	if !hasStart(t, "allow4", netip.MustParseAddr("192.0.2.1")) || hasStart(t, "ban4", ban.Prefix.Addr()) {
		t.Fatal("want the allow list and no ban")
	}
	if err := fw.Replace([]Entry{ban}); err != nil {
		t.Fatal(err)
	}
	mustHoldExactly(t, "ban4", []Entry{ban})
}

// If it fails because another program put its own table there meanwhile, what that
// one blocks counts, and can be lifted.
func TestReinstallThatFindsAnotherTable(t *testing.T) {
	fw, other := ensured(t), newFWWith(t, auditPolicy())
	deleteTable(t)
	ban := hourBan("203.0.113.9/32")
	step := 0
	withHooks(t, Hooks{Fault: func() Fault {
		step++
		switch step {
		case 1:
			return FaultTooLarge
		case 3: // the entries
			SetHooks(Hooks{})
			deleteTable(t)
			if err := errors.Join(other.Ensure(), other.Add(KindBan, ban.Prefix, time.Hour)); err != nil {
				t.Error(err)
			}
			return FaultRefused
		}
		return FaultNone
	}})
	if err := fw.Reinstall(nil, []Entry{ban}); !errors.Is(err, ErrNotFilled) {
		t.Fatalf("err = %v, want ErrNotFilled", err)
	}
	if o, err := fw.Overlap(ban.Prefix); err != nil || len(o.Covering) != 1 {
		t.Fatalf("overlap = %+v, %v", o, err)
	}
	if err := fw.Remove(ban.Prefix); err != nil {
		t.Fatal(err)
	}
	if hasStart(t, "ban4", ban.Prefix.Addr()) {
		t.Fatal("Remove reported success, but the kernel still blocks the address")
	}
}

// Whether the table is ours or a copy of it cannot be told without its handle.
func TestVerifyWithoutHandle(t *testing.T) {
	fw := ensured(t)
	boom := errors.New("boom")
	withHooks(t, Hooks{Handle: func() error { return boom }})
	if err := fw.Verify(); !errors.Is(err, boom) || errors.Is(err, ErrTableChanged) || errors.Is(err, ErrNoTable) {
		t.Fatalf("err = %v, want what went wrong", err)
	}
	// What can be told is still told, so that the table is restored.
	damages["rules flushed"].do(t)
	if err := fw.Verify(); !errors.Is(err, ErrTableChanged) {
		t.Fatalf("err = %v, want ErrTableChanged", err)
	}
}

// A refused reinstall changes nothing, and that includes what is known.
func TestRefusedReinstallKeepsRecords(t *testing.T) {
	for name, faults := range map[string][]Fault{
		"at once":           {FaultRefused},
		"after a large one": {FaultTooLarge, FaultRefused},
	} {
		t.Run(name, func(t *testing.T) {
			fw := ensured(t)
			// One that is left out must stay known as such, and be counted.
			in, out := hourBan("203.0.113.9/32"), hourBan("203.0.113.77/32")
			if err := fw.Add(KindBan, in.Prefix, time.Hour); err != nil {
				t.Fatal(err)
			}
			if err := fw.SetAllow([]netip.Prefix{{}}); err == nil {
				t.Fatal("SetAllow accepted an invalid prefix")
			}
			if err := fw.Replace([]Entry{in, out}); !errors.Is(err, ErrAllowStale) {
				t.Fatalf("err = %v, want ErrAllowStale", err)
			}
			failing(t, faults...)
			if err := fw.Reinstall(nil, []Entry{hourBan("203.0.113.8/32")}); err == nil || errors.Is(err, ErrTooLarge) {
				t.Fatalf("err = %v", err)
			}
			deleteTable(t) // so the records cannot come from the kernel
			for _, e := range []Entry{in, out} {
				if o, err := fw.Overlap(e.Prefix); err != nil || len(o.Covering) != 1 || o.Merged {
					t.Fatalf("overlap of %s = %+v, %v", e.Prefix, o, err)
				}
			}
			if n, why := fw.Unenforced(); n != 1 || !errors.Is(why, ErrAllowStale) {
				t.Fatalf("Unenforced = %d, %v", n, why)
			}
		})
	}
}

// A reinstall brings the current allow list, so nothing has to wait for it.
func TestReinstallEndsStaleAllowList(t *testing.T) {
	fw := ensured(t)
	if err := fw.SetAllow([]netip.Prefix{{}}); err == nil {
		t.Fatal("SetAllow accepted an invalid prefix")
	}
	if err := fw.Reinstall([]netip.Prefix{mp("192.0.2.1/32")}, nil); err != nil {
		t.Fatal(err)
	}
	ban := hourBan("203.0.113.9/32")
	if err := fw.Replace([]Entry{ban}); err != nil {
		t.Fatalf("the allow list counts as out of date: %v", err)
	}
	mustHoldExactly(t, "ban4", []Entry{ban})
}

// After a lost answer the old allow list may still be there.
func TestLostReinstallMakesAllowListStale(t *testing.T) {
	fw := ensured(t)
	ban := hourBan("203.0.113.9/32")
	failing(t, FaultLostUnsent)
	if err := fw.Reinstall([]netip.Prefix{ban.Prefix}, nil); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
	}
	if err := fw.Replace([]Entry{ban}); !errors.Is(err, ErrAllowStale) {
		t.Fatalf("err = %v, want ErrAllowStale", err)
	}
	mustHoldExactly(t, "ban4", nil)
}

// Once something in the table is known to be right, it is known which table that
// is. Otherwise a copy of it could stay in place with an old allow list.
func TestCopyIsNoticedAfterLostReinstall(t *testing.T) {
	for name, next := range map[string]func(Firewall) error{
		"allow list": func(fw Firewall) error { return fw.SetAllow([]netip.Prefix{mp("192.0.2.1/32")}) },
		"records":    func(fw Firewall) error { return fw.Add(KindBan, mp("203.0.113.9/32"), time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			fw := ensured(t)
			failing(t, FaultLostApplied)
			if err := fw.Reinstall(nil, nil); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
			}
			if err := errors.Join(next(fw), fw.Verify()); err != nil {
				t.Fatal(err)
			}
			damages["restored from a file"].do(t)
			if err := fw.Verify(); !errors.Is(err, ErrTableChanged) {
				t.Fatalf("err = %v, want ErrTableChanged for a copy of the table", err)
			}
		})
	}
}

// A change by another program while the ruleset is listed can make our table look
// wrong once.
func TestVerifyLooksTwice(t *testing.T) {
	fw := ensured(t)
	c := newConn(t)
	other := c.AddChain(&nftables.Chain{Name: "other", Table: inetTable(TableName)})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	opened := 0
	withHooks(t, Hooks{Open: func() {
		opened++
		if opened == 2 {
			c.DelChain(other)
			if err := c.Flush(); err != nil {
				t.Error(err)
			}
		}
	}})
	if err := fw.Verify(); err != nil || opened != 2 {
		t.Fatalf("after %d looks: %v", opened, err)
	}
}

// The unspecified addresses are protected, and they are where an address space
// begins, which interval sets treat in a special way.
func TestAllowUnspecifiedAddresses(t *testing.T) {
	allow := []netip.Prefix{mp("0.0.0.0/32"), mp("::/128"), mp("192.0.2.1/32"), mp("2001:db8::1/128")}
	check := func() {
		t.Helper()
		for name, want := range map[string][]string{"allow4": {"0.0.0.0", "192.0.2.1"}, "allow6": {"::", "2001:db8::1"}} {
			got, err := ReadSet(name)
			if err != nil || len(got) != len(want) {
				t.Fatalf("%s = %v, %v, want %v", name, got, err, want)
			}
			for i, a := range want {
				if got[i].lo != netip.MustParseAddr(a) || got[i].hi != got[i].lo.Next() {
					t.Fatalf("%s = %v, want %v", name, got, want)
				}
			}
		}
	}
	fw := ensured(t)
	if err := fw.SetAllow(allow); err != nil {
		t.Fatal(err)
	}
	check()
	if err := newFWWith(t, lowPolicy(config.FloodEnforce)).Ensure(); err != nil { // carries them over
		t.Fatal(err)
	}
	check()
	if err := fw.Reinstall(allow, nil); err != nil {
		t.Fatal(err)
	}
	check()
}
