//go:build netns

package safety

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/config"
)

const netEnv = "WT_SAFETY_NET"

// inOwnNet runs the calling test again in a network namespace of its own with two
// interfaces and reports whether this is that run. All routes are only there.
func inOwnNet(t *testing.T) bool {
	t.Helper()
	if os.Getenv(netEnv) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), netEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return false
	}
	for name, addrs := range map[string][]string{
		"wt0": {"10.77.0.2/24", "2001:db8:77::2/64"},
		"wt1": {"10.78.0.2/24", "2001:db8:78::2/64"},
	} {
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(link); err != nil {
			t.Fatal(err)
		}
		for _, a := range addrs {
			addr, err := netlink.ParseAddr(a)
			if err != nil {
				t.Fatal(err)
			}
			addr.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(link, addr); err != nil {
				t.Fatal(err)
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	return true
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %q: %v\n%s", args, err, out)
	}
}

// fromKernel is Discover with the real addresses and routes, but no files.
func fromKernel(t *testing.T) *Protected {
	t.Helper()
	none := filepath.Join(t.TempDir(), "none")
	p, err := Discover(config.Config{CoreEndpoint: "192.0.2.10:7443", WireGuardCIDR: "10.8.0.0/24", WhitelistFile: none},
		Sources{ResolvConf: none, ResolvedConf: none})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Missing()) != 0 {
		t.Fatalf("missing = %q", p.Missing())
	}
	return p
}

func missesOf(p *Protected, addrs ...string) (out []string) {
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		if _, hit := p.Overlaps(netip.PrefixFrom(a, a.BitLen())); !hit {
			out = append(out, s)
		}
	}
	return out
}

func TestEveryDefaultGatewayIsProtected(t *testing.T) {
	if !inOwnNet(t) {
		return
	}
	own := []string{"10.77.0.2", "10.78.0.2", "2001:db8:77::2", "2001:db8:78::2"}
	if m := missesOf(fromKernel(t), own...); m != nil {
		t.Errorf("addresses of the host not protected: %v", m)
	}
	compat := func(on int) {
		if err := os.WriteFile("/proc/sys/net/ipv4/nexthop_compat_mode", []byte(strconv.Itoa(on)), 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		setup [][]string
		undo  [][]string
		old   bool // the nexthop objects also show their gateways in the route
		want  []string
		not   []string
	}{
		{name: "single", want: []string{"10.77.0.1", "2001:db8:77::1"}, not: []string{"10.77.0.9"}, setup: [][]string{
			{"route", "add", "default", "via", "10.77.0.1"},
			{"-6", "route", "add", "default", "via", "2001:db8:77::1"},
			{"route", "add", "10.99.0.0/24", "via", "10.77.0.9"},
		}},
		{name: "multipath", want: []string{"10.77.0.1", "10.78.0.1", "2001:db8:77::1", "2001:db8:78::1"}, setup: [][]string{
			{"route", "add", "default", "nexthop", "via", "10.77.0.1", "nexthop", "via", "10.78.0.1"},
			{"-6", "route", "add", "default", "nexthop", "via", "2001:db8:77::1", "nexthop", "via", "2001:db8:78::1"},
		}},
		{name: "via inet6", want: []string{"2001:db8:77::1"}, setup: [][]string{
			{"-4", "route", "add", "default", "via", "inet6", "2001:db8:77::1", "dev", "wt0"},
		}},
		{name: "metrics and tables", want: []string{"10.77.0.1", "10.78.0.1", "10.77.0.3", "2001:db8:77::3"}, setup: [][]string{
			{"route", "add", "default", "via", "10.77.0.1", "metric", "10"},
			{"route", "add", "default", "via", "10.78.0.1", "metric", "20"},
			{"route", "add", "default", "via", "10.77.0.3", "table", "1234"},
			{"-6", "route", "add", "default", "via", "2001:db8:77::3", "table", "1234"},
		}, undo: [][]string{{"route", "flush", "table", "1234"}, {"-6", "route", "flush", "table", "1234"}}},
		{name: "nexthop objects", want: []string{"10.77.0.1", "10.78.0.1", "2001:db8:77::1", "2001:db8:78::1", "2001:db8:78::5"}, setup: objects},
		{name: "nexthop objects in the old form", old: true, want: []string{"10.77.0.1", "10.78.0.1", "2001:db8:77::1", "2001:db8:78::1", "2001:db8:78::5"}, setup: objects},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compat(map[bool]int{false: 0, true: 1}[tc.old])
			for _, args := range tc.setup {
				runIP(t, args...)
			}
			p := fromKernel(t)
			for _, args := range append(slices.Clone(tc.undo), []string{"nexthop", "flush"}, []string{"route", "flush", "default"}, []string{"-6", "route", "flush", "default"}) {
				runIP(t, args...)
			}
			if m := missesOf(p, append(tc.want, own...)...); m != nil {
				t.Errorf("not protected: %v", m)
			}
			if m := missesOf(p, tc.not...); !slices.Equal(m, tc.not) {
				t.Errorf("of %v only %v are not protected", tc.not, m)
			}
			if m := missesOf(fromKernel(t), tc.want...); !slices.Equal(m, tc.want) {
				t.Errorf("after the routes are gone, only %v of %v are not protected", m, tc.want)
			}
		})
	}
}

var objects = [][]string{
	{"nexthop", "add", "id", "1", "via", "10.77.0.1", "dev", "wt0"},
	{"nexthop", "add", "id", "2", "via", "10.78.0.1", "dev", "wt1"},
	{"nexthop", "add", "id", "3", "via", "2001:db8:77::1", "dev", "wt0"},
	{"nexthop", "add", "id", "4", "via", "2001:db8:78::1", "dev", "wt1"},
	{"nexthop", "add", "id", "5", "via", "2001:db8:78::5", "dev", "wt1"},
	{"nexthop", "add", "id", "10", "group", "1/2"},
	{"nexthop", "add", "id", "11", "group", "3/4"},
	{"route", "add", "default", "nhid", "10"},
	{"route", "add", "default", "nhid", "5", "metric", "50"},
	{"-6", "route", "add", "default", "nhid", "11"},
}

// Without IPv6 nothing is missing.
func TestGatewaysWithoutIPv6(t *testing.T) {
	if !inOwnNet(t) {
		return
	}
	for _, conf := range []string{"all", "default", "lo", "wt0", "wt1"} {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+conf+"/disable_ipv6", []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
	}
	runIP(t, "route", "add", "default", "via", "10.77.0.1")
	if m := missesOf(fromKernel(t), "10.77.0.1", "10.77.0.2"); m != nil {
		t.Errorf("not protected: %v", m)
	}
}

// Many routes that are not default ones neither hide the gateway nor take long.
func TestGatewayAmongManyRoutes(t *testing.T) {
	if !inOwnNet(t) {
		return
	}
	runIP(t, "route", "add", "default", "via", "10.77.0.1")
	batch := filepath.Join(t.TempDir(), "routes")
	var b []byte
	const n = 50000
	for i := range n {
		b = append(b, "route add 20."+strconv.Itoa(i>>16)+"."+strconv.Itoa(i>>8&255)+"."+strconv.Itoa(i&255)+"/32 via 10.77.0.9\n"...)
	}
	if err := os.WriteFile(batch, b, 0o600); err != nil {
		t.Fatal(err)
	}
	runIP(t, "-batch", batch)
	p := fromKernel(t)
	if m := missesOf(p, "10.77.0.1", "10.77.0.9"); !slices.Equal(m, []string{"10.77.0.9"}) {
		t.Errorf("not protected: %v", m)
	}
}
