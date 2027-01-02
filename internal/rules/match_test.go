package rules

import (
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	f := Fields{
		"auth.service": "http_activity", "src.ip": "203.0.113.7", "http.status": "404",
		"http.path": `/Admin/a*b?c\d`, "http.query": "q=Union\nSELECT",
	}
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"equality without case", `{ auth.service: HTTP_Activity }`, true},
		{"equality is of the whole value", `{ auth.service: http }`, false},
		{"number", `{ http.status: 404 }`, true},
		{"other number", `{ http.status: 400 }`, false},
		{"list is or", `{ http.status: [403, 404] }`, true},
		{"list without the value", `{ http.status: [403, 405] }`, false},
		{"map is and", `{ http.status: 404, auth.service: authentication }`, false},
		{"list of maps is or", `[ { auth.service: authentication }, { http.status: 404 } ]`, true},
		{"list of maps, none", `[ { auth.service: authentication }, { http.status: 403 } ]`, false},

		{"star", `{ http.path: '/admin/*' }`, true},
		{"star matches nothing too", `{ auth.service: 'http_activity*' }`, true},
		{"star inside", `{ auth.service: 'h*_*y' }`, true},
		{"stars need their order", `{ auth.service: '*activity*http*' }`, false},
		{"start and end do not overlap", `{ auth.service: 'http_act*activity' }`, false},
		{"star alone: the field is there", `{ auth.service: '*' }`, true},
		{"star alone, no field", `{ user.name: '*' }`, false},
		{"question mark", `{ http.status: '4?4' }`, true},
		{"question mark is one character", `{ auth.service: 'http_activity?' }`, false},
		{"both", `{ auth.service: 'h??p*' }`, true},
		{"escaped star", `{ http.path: '*a\*b*' }`, true},
		{"escaped star is no wildcard", `{ auth.service: 'http\*' }`, false},
		{"escaped question mark", `{ http.path: '*b\?c*' }`, true},
		{"escaped question mark is no wildcard", `{ auth.service: 'http\?activity' }`, false},
		{"escaped backslash", `{ http.path: '*c\\d' }`, true},
		{"backslash before another character", `{ http.path: '*c\d' }`, true},
		{"dot is no wildcard", `{ src.ip: '203.0.113?7' }`, true},
		{"dot is literal beside a question mark", `{ src.ip: '203?0?11.?7' }`, false},
		{"wildcards match line breaks", `{ http.query: '*union?select*' }`, true},

		{"contains", `{ http.path|contains: dmin }`, true},
		{"contains, not there", `{ http.path|contains: root }`, false},
		{"contains with a wildcard", `{ http.query|contains: 'uni*sel' }`, true},
		{"startswith", `{ http.path|startswith: /ADMIN }`, true},
		{"startswith, elsewhere", `{ http.path|startswith: admin }`, false},
		{"endswith", `{ src.ip|endswith: '.7' }`, true},
		{"endswith, elsewhere", `{ src.ip|endswith: '.113' }`, false},
		{"contains is or", `{ http.query|contains: [drop, select] }`, true},
		{"contains all", `{ http.query|contains|all: [union, select] }`, true},
		{"contains all, one missing", `{ http.query|contains|all: [union, drop] }`, false},
		{"re", `{ http.query|re: 'Union\s+SELECT' }`, true},
		{"re has case", `{ http.query|re: 'union\s+select' }`, false},
		{"re without case", `{ http.query|re: '(?i)union\s+select' }`, true},
		{"re all", `{ http.query|re|all: ['^q=', 'SELECT$'] }`, true},
		{"re all, one missing", `{ http.query|re|all: ['^q=', '^SELECT'] }`, false},
		{"cidr", `{ src.ip|cidr: 203.0.113.0/24 }`, true},
		{"cidr, outside", `{ src.ip|cidr: [10.0.0.0/8, 2001:db8::/32] }`, false},
		{"cidr of something else", `{ auth.service|cidr: 0.0.0.0/0 }`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := feed{e: mustCompile(t, det(1, "  sel: "+tc.body+"\n  condition: sel"))}
			if got := s.at(0, f) != ""; got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// A zone or the form of IPv4 in IPv6 must not hide an address from a network.
func TestCIDRForms(t *testing.T) {
	s := feed{e: mustCompile(t, det(1, "  sel: { src.ip|cidr: [203.0.113.0/24, fe80::/10] }\n  condition: sel"))}
	for _, ip := range []string{"203.0.113.9", "::ffff:203.0.113.9", "fe80::1", "fe80::1%eth0"} {
		if s.at(0, Fields{"src.ip": ip}) == "" {
			t.Errorf("%s does not match", ip)
		}
	}
}

func TestCondition(t *testing.T) {
	// a and b match, c and d do not. e needs a field that is missing.
	const sels = "  a: { auth.service: x }\n  b1: { http.path: i }\n  c: { auth.service: y }\n  d1: { http.path: j }\n  e: { user.name: u }\n  condition: "
	f := Fields{"auth.service": "x", "http.path": "i"}
	// Every selection must be used, so the tail uses all without an effect.
	const tail = " and (a or b1 or c or d1 or e)"
	for cond, want := range map[string]bool{
		"a":                      true,
		"c":                      false,
		"a and b1":               true,
		"a and c":                false,
		"c or a":                 true,
		"c or d1":                false,
		"not c":                  true,
		"not a":                  false,
		"not not a":              true,
		"not e":                  true, // missing field
		"a and not e":            true,
		"a or b1 and c":          true, // and binds more than or
		"(a or b1) and c":        false,
		"not c and a":            true, // not binds more than and
		"not (c or a)":           false,
		"((a))":                  true,
		"1 of b*":                true,
		"1 of d*":                false,
		"all of b*":              true,
		"1 of them":              true,
		"all of them":            false,
		"not 1 of d* and 1 of a": true,
	} {
		s := feed{e: mustCompile(t, det(1, sels+"("+cond+")"+tail))}
		if got := s.at(0, f) != ""; got != want {
			t.Errorf("%s: got %v, want %v", cond, got, want)
		}
	}
}

// In Sigma, "them" leaves out the names that begin with an underscore.
func TestThemLeavesOutUnderscore(t *testing.T) {
	s := feed{e: mustCompile(t, det(1, "  a: { auth.service: x }\n  _b: { http.path: i }\n  condition: all of them and not _b"))}
	if s.at(0, Fields{"auth.service": "x"}) == "" {
		t.Error("_b counts for them")
	}
}

func TestMissingFieldNeverMatches(t *testing.T) {
	for _, body := range []string{"user.name: '*'", "user.name|contains: a", "user.name|re: '.*'", "user.name|re: '^$'", "user.name|cidr: 0.0.0.0/0"} {
		s := feed{e: mustCompile(t, det(1, "  sel: { "+body+" }\n  condition: sel"))}
		for _, f := range []Fields{{"auth.service": "x"}, {"user.name": ""}, nil} {
			if s.at(0, f) != "" {
				t.Errorf("%s matches %v", body, f)
			}
		}
	}
}

func TestDetectionFinding(t *testing.T) {
	rule := service(1, "failure") + "custom: { response: { action: BAN_TEMP, ttl: 15m } }\n"
	s := feed{e: mustCompile(t, rule)}
	got := s.full(0, 0, Fields{"auth.service": "failure", "attrs.source_trust": "forgeable"})
	if len(got) != 1 {
		t.Fatalf("got %d findings", len(got))
	}
	f := got[0]
	if f.RuleID != uid(1) || f.Title != "D1" || f.Level.String() != "SEVERITY_LOW" || f.Count != 1 ||
		f.Trust != "forgeable" || !f.First.Equal(t0) || !f.Last.Equal(t0) ||
		strings.Join(f.EventIDs, " ") != uid(1) || f.Response == nil ||
		f.Response.Action.String() != "ACTION_BAN_TEMP" || f.Response.TTL.Minutes() != 15 {
		t.Fatalf("%+v %+v", f, f.Response)
	}
	f.Response.TTL = 0
	if again := s.full(1, 1, Fields{"auth.service": "failure"}); len(again) != 1 || again[0].Response.TTL.Minutes() != 15 {
		t.Errorf("a changed finding changed the rule: %+v", again)
	}
}
