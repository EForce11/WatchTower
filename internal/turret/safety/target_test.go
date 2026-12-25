package safety

import (
	"net/netip"
	"testing"

	"github.com/EForce11/WatchTower/internal/turret/verify"
)

func TestOriginFor(t *testing.T) {
	if OriginFor(verify.KeyAutomation) != OriginAutomation || OriginFor(verify.KeyAdmin) != OriginAdmin {
		t.Fatal("OriginFor mapping wrong")
	}
}

func TestParseNetTarget(t *testing.T) {
	tests := []struct {
		in   string
		want string // empty means error
	}{
		{"203.0.113.7", "203.0.113.7/32"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"203.0.113.0/24", "203.0.113.0/24"},
		{"203.0.113.7/32", "203.0.113.7/32"},
		{"10.0.0.0/16", "10.0.0.0/16"},
		{"10.0.0.0/15", ""},
		{"2001:db8::/32", "2001:db8::/32"},
		{"2001:db8::/31", ""},
		{"203.0.113.7/24", "203.0.113.0/24"},
		{"::ffff:203.0.113.7", "203.0.113.7/32"},
		{"::ffff:203.0.113.0/120", ""},
		{"garbage", ""},
		{"", ""},
		{"fe80::1%eth0", ""},
	}
	for _, tc := range tests {
		got, err := ParseNetTarget(tc.in)
		if tc.want == "" {
			if err == nil {
				t.Errorf("%q: want error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil || got != netip.MustParsePrefix(tc.want) {
			t.Errorf("%q: got %v, %v; want %s", tc.in, got, err, tc.want)
		}
	}
}

func TestParsePIDTarget(t *testing.T) {
	for _, in := range []string{"pid:1", "pid:0", "pid:-5", "pid:x", "4412", "pid:", "pid:+4412", "pid: 44", "pid:4 4"} {
		if n, err := ParsePIDTarget(in); err == nil {
			t.Errorf("%q: want error, got %d", in, n)
		}
	}
	if n, err := ParsePIDTarget("pid:004412"); err != nil || n != 4412 {
		t.Errorf("leading zeros: %d, %v", n, err)
	}
	if n, err := ParsePIDTarget("pid:4412"); err != nil || n != 4412 {
		t.Errorf("got %d, %v", n, err)
	}
}

func TestParseUnbanTargetHasNoWidthLimit(t *testing.T) {
	for in, want := range map[string]string{"10.1.2.3/8": "10.0.0.0/8", "2001:db8::/16": "2001::/16", "192.0.2.1": "192.0.2.1/32"} {
		if got, err := ParseUnbanTarget(in); err != nil || got.String() != want {
			t.Errorf("%s: %v, %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "x", "10.0.0.0/33", "fe80::1%eth0", "::ffff:10.0.0.0/104"} {
		if got, err := ParseUnbanTarget(in); err == nil {
			t.Errorf("%q accepted as %v", in, got)
		}
	}
}
