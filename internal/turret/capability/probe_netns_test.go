//go:build netns

package capability

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func newConn(t *testing.T) *nftables.Conn {
	t.Helper()
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func flush(t *testing.T, c *nftables.Conn) {
	t.Helper()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}

func tableNames(t *testing.T) []string {
	t.Helper()
	tabs, err := newConn(t).ListTables()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(tabs))
	for _, tb := range tabs {
		names = append(names, tb.Name)
	}
	slices.Sort(names)
	return names
}

func TestRealProbesSucceedAndLeaveNothing(t *testing.T) {
	// Turret's own table, as if the daemon were running.
	c := newConn(t)
	own := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "watchtower"})
	c.AddChain(&nftables.Chain{Name: "input", Table: own})
	flush(t, c)
	t.Cleanup(func() { c.DelTable(own); _ = c.Flush() })
	before := tableNames(t)

	r := DefaultProber().Run()
	if r.Level() != StatusOK {
		t.Fatalf("report = %+v", r)
	}
	if after := tableNames(t); !slices.Equal(before, after) {
		t.Fatalf("tables before %v, after %v", before, after)
	}
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil || len(chains) != 1 || chains[0].Name != "input" {
		t.Fatalf("watchtower table changed: chains=%v err=%v", chains, err)
	}
}

func TestNFTProbeReallyCreatesTable(t *testing.T) {
	seen := false
	if err := probeNFT(func() { seen = slices.Contains(tableNames(t), probeTable().Name) }); err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Fatal("probe table never existed in the kernel")
	}
}

func TestFloodProbeReallyInstallsRules(t *testing.T) {
	called := false
	err := probeFlood(func() {
		called = true
		assertFloodSets(t)
		assertFloodRules(t)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("flood probe returned without installing anything")
	}
}

func assertFloodSets(t *testing.T) {
	t.Helper()
	sets, err := newConn(t).GetSets(probeTable())
	if err != nil {
		t.Fatal(err)
	}
	timeouts := map[string]bool{}
	for _, s := range sets {
		if !s.Dynamic || s.Size == 0 {
			t.Errorf("set %s: dynamic=%v size=%d", s.Name, s.Dynamic, s.Size)
		}
		timeouts[s.Name] = s.HasTimeout
	}
	if len(sets) != 2 || !timeouts["rate"] || timeouts["conn"] {
		t.Errorf("sets with timeout flags = %v, want rate:true conn:false", timeouts)
	}
}

// probeRules returns the rules of the probe table, whose chains must have no
// hook.
func probeRules(t *testing.T) []*nftables.Rule {
	t.Helper()
	c := newConn(t)
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatal(err)
	}
	var rules []*nftables.Rule
	for _, ch := range chains {
		if ch.Table.Name != probeTable().Name {
			continue
		}
		if ch.Hooknum != nil {
			t.Errorf("chain %s is a base chain: it could see packets", ch.Name)
		}
		rs, err := c.GetRules(ch.Table, ch)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, rs...)
	}
	return rules
}

func assertFloodRules(t *testing.T) {
	t.Helper()
	rules := probeRules(t)
	var limit, conn bool
	for _, r := range rules {
		d, ok := r.Exprs[len(r.Exprs)-1].(*expr.Dynset)
		if !ok || len(d.Exprs) != 1 {
			t.Fatalf("rule does not end in a dynset with one expression: %+v", r.Exprs)
		}
		switch x := d.Exprs[0].(type) {
		case *expr.Limit:
			limit = d.SetName == "rate" && d.Operation == unix.NFT_DYNSET_OP_UPDATE && x.Over
		case *expr.Connlimit:
			conn = d.SetName == "conn" && d.Operation == unix.NFT_DYNSET_OP_ADD && x.Flags == expr.NFT_CONNLIMIT_F_INV
		}
	}
	if len(rules) != 2 || !limit || !conn {
		t.Errorf("rules=%d limit=%v connlimit=%v, want 2 true true", len(rules), limit, conn)
	}
}

// A process that died mid-probe leaves its table; a later process with the
// same pid must not trip over it.
func TestProbesReplaceStaleTable(t *testing.T) {
	for name, probe := range map[string]func() error{"nft": DefaultProber().NFT, "flood": DefaultProber().Flood} {
		t.Run(name, func(t *testing.T) {
			c := newConn(t)
			addFloodRules(c, c.AddTable(probeTable()))
			flush(t, c)
			if err := probe(); err != nil {
				t.Fatalf("probe with stale table: %v", err)
			}
			if slices.Contains(tableNames(t), probeTable().Name) {
				t.Fatal("probe table left behind")
			}
		})
	}
}

func TestProbeReportsRejectedRulesAndCleansUp(t *testing.T) {
	err := withProbeTable(func(c *nftables.Conn, tab *nftables.Table) {
		ch := c.AddChain(&nftables.Chain{Name: "probe", Table: tab})
		c.AddRule(&nftables.Rule{Table: tab, Chain: ch, Exprs: []expr.Any{
			&expr.Lookup{SourceRegister: 1, SetName: "missing"},
		}})
	}, nil)
	if err == nil {
		t.Fatal("rejected rule reported as success")
	}
	if slices.Contains(tableNames(t), probeTable().Name) {
		t.Fatal("probe table left behind")
	}
}

const childEnv = "WT_CAPABILITY_PROBE_CHILD"

// TestNFTProbeWithoutPrivilege re-runs the test binary in a user namespace of
// its own, where it has no CAP_NET_ADMIN over this network namespace.
func TestNFTProbeWithoutPrivilege(t *testing.T) {
	if os.Getenv(childEnv) == "1" {
		r := DefaultProber().Run()
		_, _ = os.Stdout.WriteString("status=" + string(r.NFTables.Status) + " reason=" + r.NFTables.Reason + "\n")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNFTProbeWithoutPrivilege$", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "status=unavailable reason=needs CAP_NET_ADMIN: ") {
		t.Fatalf("child output:\n%s", out)
	}
}
