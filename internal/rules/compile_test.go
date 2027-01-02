package rules

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
	rulepack "github.com/EForce11/WatchTower/rules"
)

func TestCompileErrors(t *testing.T) {
	const sel = "  sel: { class: x }\n"
	count := func(s string) string { return corr(2, s, 1) }
	const ok = "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 5 }"
	for _, tc := range []struct{ name, rule, want string }{
		{"unknown modifier", det(1, "  sel: { class|base64: x }\n  condition: sel"), "base64"},
		{"unknown combination", det(1, "  sel: { src.ip|cidr|all: [10.0.0.0/8] }\n  condition: sel"), "cidr|all"},
		{"modifiers in another order", det(1, "  sel: { class|all|contains: [x] }\n  condition: sel"), "all|contains"},
		{"all alone", det(1, "  sel: { class|all: [x] }\n  condition: sel"), "modifier"},
		{"all after nothing", det(1, "  sel: { 'class||all': [x] }\n  condition: sel"), "modifier"},
		{"modifier of nothing", det(1, "  sel: { 'class|': x }\n  condition: sel"), "modifier"},
		{"all without a list", det(1, "  sel: { class|contains|all: x }\n  condition: sel"), "list"},
		{"unknown field", det(1, "  sel: { bogus: x }\n  condition: sel"), "bogus"},
		{"no field", det(1, "  sel: { '|contains': x }\n  condition: sel"), "field"},
		{"keywords", det(1, "  sel: [x, y]\n  condition: sel"), "keyword"},
		{"keyword", det(1, "  sel: x\n  condition: sel"), "keyword"},
		{"empty selection", det(1, "  sel: {}\n  condition: sel"), "empty"},
		{"empty list of maps", det(1, "  sel: []\n  condition: sel"), "empty"},
		{"empty list", det(1, "  sel: { class: [] }\n  condition: sel"), "empty"},
		{"empty text", det(1, "  sel: { class: '' }\n  condition: sel"), "empty"},
		{"null", det(1, "  sel: { class: null }\n  condition: sel"), "string or a number"},
		{"bool", det(1, "  sel: { class: true }\n  condition: sel"), "string or a number"},
		{"date", det(1, "  sel: { class: 2027-01-01 }\n  condition: sel"), "string or a number"},
		{"octal number", det(1, "  sel: { http.status: 0404 }\n  condition: sel"), "quote"},
		{"map as a value", det(1, "  sel: { class: { a: b } }\n  condition: sel"), "string or a number"},
		{"bad re", det(1, "  sel: { class|re: '(' }\n  condition: sel"), "parsing regexp"},
		{"lookahead", det(1, "  sel: { class|re: '(?=a)' }\n  condition: sel"), "parsing regexp"},
		{"bad cidr", det(1, "  sel: { src.ip|cidr: 10.0.0.0 }\n  condition: sel"), "10.0.0.0"},
		{"cidr with host bits", det(1, "  sel: { src.ip|cidr: 10.0.0.1/8 }\n  condition: sel"), "10.0.0.0/8"},
		{"yaml anchor", det(1, "  sel: &a { class: x }\n  b: *a\n  condition: sel and b"), "D1"},
		{"yaml merge", det(1, "  sel: { <<: { class: x } }\n  condition: sel"), "D1"},
		{"duplicate key", det(1, "  sel: { class: x, class: y }\n  condition: sel"), "class"},

		{"no condition", det(1, sel), "condition"},
		{"condition as a list", det(1, sel+"  condition: [sel]"), "condition"},
		{"empty condition", det(1, sel+"  condition: ''"), "empty"},
		{"unknown selection", det(1, sel+"  condition: sel or other"), "other"},
		{"unused selection", det(1, sel+"  b: { class: y }\n  condition: sel"), `"b"`},
		{"timeframe", det(1, sel+"  timeframe: 5m\n  condition: sel"), "timeframe"},
		{"open bracket", det(1, sel+"  condition: (sel"), "condition"},
		{"close bracket", det(1, sel+"  condition: sel)"), "condition"},
		{"two selections", det(1, sel+"  condition: sel sel"), "condition"},
		{"ends with and", det(1, sel+"  condition: sel and"), "condition"},
		{"aggregation", det(1, sel+"  condition: sel | count() > 5"), "condition"},
		{"2 of", det(1, sel+"  condition: 2 of sel*"), "condition"},
		{"of nothing", det(1, sel+"  condition: 1 of"), "condition"},
		{"of brackets", det(1, sel+"  condition: all of (sel)"), "condition"},
		{"pattern without a match", det(1, sel+"  condition: sel or 1 of x*"), "x*"},
		{"star inside a pattern", det(1, sel+"  condition: 1 of s*l"), "s*l"},
		{"reserved name", det(1, "  them: { class: x }\n  condition: them"), "them"},

		{"unknown key", outcome(1, "x") + "severity: high\n", "severity"},
		{"no title", strings.Replace(outcome(1, "x"), "title: D1", "title: ''", 1), "title"},
		{"unknown custom key", outcome(1, "x") + "custom: { foo: 1 }\n", "foo"},
		{"unknown requirement", outcome(1, "x") + "custom: { requires: [ebpf] }\n", "ebpf"},
		{"expensive re", det(1, "  sel: { http.path|re: 'a.{0,100}b' }\n  condition: sel"), "http.path|re: the expression is too expensive"},
		{"expensive re in another form", det(1, "  sel: { http.path|re: '(?i)(\\w{1,10}x){1,10}' }\n  condition: sel"), "expensive"},
		{"expensive wildcards", det(1, "  sel: { http.path: 'a"+strings.Repeat("?", 200)+"' }\n  condition: sel"), "expensive"},
		{"generate is text", outcome(1, "x") + "custom: { generate: 'true' }\n", "generate"},
		{"generate false, but nobody references it", outcome(1, "x") + "custom: { generate: false }\n", "generate"},
		{"unknown action", outcome(1, "x") + "custom: { response: { action: BAN_PERM, ttl: 1h } }\n", "BAN_PERM"},
		{"response without ttl", outcome(1, "x") + "custom: { response: { action: BAN_TEMP } }\n", "ttl"},
		{"response for too long", outcome(1, "x") + "custom: { response: { action: BAN_TEMP, ttl: 8d } }\n", "ttl"},
		{"unknown response key", outcome(1, "x") + "custom: { response: { action: BAN_TEMP, ttl: 1h, x: y } }\n", "x: unknown"},
		{"not a map", "- a\n", "map"},

		{"unknown correlation key", count(ok + ", aliases: {}"), "aliases"},
		{"unknown type", count("type: event_sum, group-by: [src.ip], timespan: 60s, condition: { gte: 5 }"), "event_sum"},
		{"no group-by", count("type: event_count, timespan: 60s, condition: { gte: 5 }"), "group-by"},
		{"empty group-by", count("type: event_count, group-by: [], timespan: 60s, condition: { gte: 5 }"), "group-by"},
		{"field twice in group-by", count("type: event_count, group-by: [src.ip, src.ip], timespan: 60s, condition: { gte: 5 }"), "src.ip"},
		{"unknown group-by", count("type: event_count, group-by: [bogus], timespan: 60s, condition: { gte: 5 }"), "bogus"},
		{"no timespan", count("type: event_count, group-by: [src.ip], condition: { gte: 5 }"), "timespan"},
		{"timespan of 0", count("type: event_count, group-by: [src.ip], timespan: 0s, condition: { gte: 5 }"), "timespan"},
		{"timespan too long", count("type: event_count, group-by: [src.ip], timespan: 25h, condition: { gte: 5 }"), "timespan"},
		{"timespan that overflows", count("type: event_count, group-by: [src.ip], timespan: 99999999999999999d, condition: { gte: 5 }"), "timespan"},
		{"timespan in months", count("type: event_count, group-by: [src.ip], timespan: 1M, condition: { gte: 5 }"), "timespan"},
		{"no threshold", count("type: event_count, group-by: [src.ip], timespan: 60s"), "condition"},
		{"lte", count("type: event_count, group-by: [src.ip], timespan: 60s, condition: { lte: 5 }"), "lte"},
		{"two thresholds", count("type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 5, gt: 5 }"), "gt"},
		{"threshold 0", count("type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 0 }"), "1000"},
		{"threshold 1001", count("type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 1001 }"), "1000"},
		{"more than 1000", count("type: event_count, group-by: [src.ip], timespan: 60s, condition: { gt: 1000 }"), "1000"},
		{"event_count with a field", count("type: event_count, group-by: [src.ip], timespan: 60s, condition: { field: user.name, gte: 5 }"), "field"},
		{"value_count without a field", count("type: value_count, group-by: [src.ip], timespan: 60s, condition: { gte: 5 }"), "field"},
		{"value_count of an unknown field", count("type: value_count, group-by: [src.ip], timespan: 60s, condition: { field: bogus, gte: 5 }"), "bogus"},
		{"temporal with a condition", corr(2, "type: temporal, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }", 1, 3), "condition"},
		{"temporal of one rule", corr(2, "type: temporal, group-by: [src.ip], timespan: 60s", 1), "two rules"},
		{"no rules", corr(2, ok), "rules"},
		{"rule twice", corr(2, ok, 1, 1), uid(1)},
		{"unknown rule", corr(2, ok, 9), uid(9)},
		{"rule that references itself", corr(2, ok, 2) + "custom: { generate: true }\n", "cycle"},
		{"agent rule that references a core rule", corr(2, ok, 4), "core"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := rulesFS(tc.rule)
			if strings.Contains(tc.rule, "correlation:") {
				fsys["base.yml"] = &fstest.MapFile{Data: []byte(outcome(1, "failure"))}
				fsys["base3.yml"] = &fstest.MapFile{Data: []byte(outcome(3, "success"))}
				fsys["core.yml"] = &fstest.MapFile{Data: []byte(outcome(4, "success") + "custom: { scope: core }\n")}
			}
			e, _, err := Compile(fsys, tierA)
			if err == nil || e != nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), "0.yml") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not have the file and %q", err, tc.want)
			}
			if strings.Contains(tc.rule, "title: D1") && !strings.Contains(err.Error(), "D1") {
				t.Fatalf("error %q does not name the rule", err)
			}
		})
	}
}

func TestCycle(t *testing.T) {
	const body = "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 5 }"
	const silent = "custom: { generate: false }\n"
	_, _, err := Compile(rulesFS(outcome(1, "x"), corr(2, body, 1, 4)+silent, corr(3, body, 2)+silent, corr(4, body, 3)+silent), tierA)
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("got %v", err)
	}
}

// Whether a correlation goes silent must never be a surprise.
func TestReferencedCorrelationMustSayGenerate(t *testing.T) {
	const body = "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 1 }"
	for custom, want := range map[string]string{
		"":                              "error",
		"custom: { scope: agent }\n":    "error",
		"custom: { generate: false }\n": "C3",
		"custom: { generate: true }\n":  "C2 C3",
	} {
		e, _, err := Compile(rulesFS(outcome(1, "failure"), corr(2, body, 1)+custom, corr(3, body, 2)), tierA)
		if want == "error" {
			if err == nil || !strings.Contains(err.Error(), "C2") || !strings.Contains(err.Error(), "generate") {
				t.Errorf("%q: %v", custom, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := (&feed{e: e}).at(0, failure("i")); got != want {
			t.Errorf("%q: got %q, want %q", custom, got, want)
		}
	}
}

// What a rule pack needs must stay below the limit.
func TestOrdinaryExpressionsAreAccepted(t *testing.T) {
	for _, re := range []string{
		`(?i)\bunion\b.*\bselect\b`, `(?i)union\s+(all\s+)?select`, `^\d{1,3}(\.\d{1,3}){3}$`, `[0-9a-f]{64}`,
		`(?i)\b(or|and)\b\s*["]?\w+["]?\s*=\s*["]?\w+`, `(?i)\b(sleep|benchmark|pg_sleep|waitfor)\s*\(`,
		"(?i)(;|\\||&&|\\$\\(|`)\\s*(cat|id|wget|curl|bash|sh|nc|python3?|perl|whoami|uname|ls|ping)\\b",
	} {
		mustCompile(t, det(1, "  sel: { http.query|re: '"+re+"' }\n  condition: sel"))
	}
}

func TestMetadataIsAccepted(t *testing.T) {
	rule := outcome(1, "failure") + `status: experimental
description: text
references: [a]
author: me
date: 2027-01-01
modified: 2027-01-02
tags: [attack.t1110]
falsepositives: [typo]
logsource: { product: linux }
related: [{ id: x, type: derived }]
license: MIT
`
	if got := (&feed{e: mustCompile(t, rule)}).at(0, failure("i")); got != "D1" {
		t.Fatalf("got %q", got)
	}
}

func TestMappingToAnUnknownPath(t *testing.T) {
	fsys := rulesFS(outcome(1, "x"))
	fsys[mappingFile] = &fstest.MapFile{Data: []byte("auth.outcome: auth.outcomes\n")}
	if _, _, err := Compile(fsys, tierA); err == nil || !strings.Contains(err.Error(), "auth.outcomes") {
		t.Fatalf("got %v", err)
	}
}

func TestInactive(t *testing.T) {
	const body = "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 1 }"
	texts := []string{
		outcome(1, "failure") + "custom: { requires: [process_exec] }\n",
		corr(2, body, 1, 4) + "custom: { generate: false }\n",
		corr(3, body, 2),
		outcome(4, "failure"),
		outcome(5, "failure"),
	}
	for _, tier := range []synapsev1.CollectorTier{tierC, synapsev1.CollectorTier_COLLECTOR_TIER_UNSPECIFIED} {
		e, inactive, err := Compile(rulesFS(texts...), tier)
		if err != nil {
			t.Fatal(err)
		}
		if len(inactive) != 3 {
			t.Fatalf("inactive: %v", inactive)
		}
		for i, title := range []string{"D1", "C2", "C3"} {
			if inactive[i].Title != title || !strings.Contains(inactive[i].Reason, "process_exec") {
				t.Errorf("%+v", inactive[i])
			}
		}
		// D4 stays a building block, also if what uses it is inactive.
		if got := (&feed{e: e}).at(0, failure("i")); got != "D5" {
			t.Errorf("got %q", got)
		}
	}
	if got := (&feed{e: mustCompile(t, texts...)}).at(0, failure("i")); got != "D5 C3" {
		t.Errorf("got %q", got)
	}
}

func TestCoreRulesAreCheckedButNotLoaded(t *testing.T) {
	core := outcome(1, "failure") + "custom: { scope: core }\n"
	e, inactive, err := Compile(rulesFS(core), tierA)
	if err != nil || len(inactive) != 0 {
		t.Fatal(err, inactive)
	}
	if got := (&feed{e: e}).at(0, failure("i")); got != "" {
		t.Errorf("got %q", got)
	}
	if _, _, err := Compile(rulesFS(strings.Replace(core, "auth.outcome", "bogus", 1)), tierA); err == nil {
		t.Error("a broken core rule is accepted")
	}
}

func TestReferencedRuleIsSilent(t *testing.T) {
	const body = "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }"
	for custom, want := range map[string]string{"": "", "custom: { generate: true }\n": "D1"} {
		s := feed{e: mustCompile(t, outcome(1, "failure")+custom, corr(2, body, 1))}
		if got := s.at(0, failure("i")); got != want {
			t.Errorf("%q: got %q, want %q", custom, got, want)
		}
	}
}

func TestFieldsOf(t *testing.T) {
	ev := &synapsev1.Event{
		EventId: uid(1), Time: timestamppb.New(t0),
		Class:     synapsev1.EventClass_EVENT_CLASS_HTTP_ACTIVITY,
		Src:       &synapsev1.Endpoint{Ip: "203.0.113.7", Port: 1},
		Via:       &synapsev1.Endpoint{Ip: "192.0.2.1"},
		User:      &synapsev1.User{Name: "alice"},
		Process:   &synapsev1.Process{Exe: "/bin/x", Cmdline: "x -y"},
		File:      &synapsev1.File{Path: "/etc/passwd"},
		Http:      &synapsev1.Http{Method: "GET", Path: "/sent", Status: 404, UserAgent: "curl"},
		Auth:      &synapsev1.Auth{Outcome: synapsev1.AuthOutcome_AUTH_OUTCOME_FAILURE, Service: "sshd", Method: "none"},
		Container: &synapsev1.Container{Id: "4f2a", Name: "web", Image: "nginx"},
		Attrs:     map[string]string{"source_trust": "container", "attempts": "3", "empty": ""},
	}
	got := FieldsOf(ev, "/whole", "a=b")
	want := Fields{
		"class": "http_activity", "src.ip": "203.0.113.7", "via.ip": "192.0.2.1", "user.name": "alice",
		"process.exe": "/bin/x", "process.cmdline": "x -y", "file.path": "/etc/passwd",
		"http.method": "GET", "http.path": "/whole", "http.query": "a=b", "http.status": "404",
		"http.user_agent": "curl", "auth.outcome": "failure", "auth.service": "sshd", "auth.method": "none",
		"container.id": "4f2a", "container.name": "web", "container.image": "nginx",
		"attrs.source_trust": "container", "attrs.attempts": "3",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	mapping, err := LoadMapping(os.DirFS("../../rules"))
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range mapping {
		if got[path] == "" {
			t.Errorf("%s: FieldsOf does not give %s", name, path)
		}
	}
	if p := FieldsOf(ev, "", "")["http.path"]; p != "/sent" {
		t.Errorf("without a path: %q", p)
	}
	if f := FieldsOf(&synapsev1.Event{}, "", ""); len(f) != 0 {
		t.Errorf("an empty event has %v", f)
	}
}

func TestEmbeddedRulesCompile(t *testing.T) {
	for _, tier := range []synapsev1.CollectorTier{tierA, tierC} {
		e, _, err := Compile(rulepack.FS, tier)
		if err != nil {
			t.Fatal(err)
		}
		ev := Fields{"class": "authentication", "auth.service": "sshd", "auth.outcome": "failure", "src.ip": "203.0.113.7"}
		var got string
		for i := range 5 {
			got = (&feed{e: e, n: i}).at(time.Duration(i)*time.Second, ev)
		}
		if got != "SSH brute force" {
			t.Errorf("got %q", got)
		}
	}
}

// Whatever a rule file says, Compile returns, and what it accepts can be used.
func FuzzCompile(f *testing.F) {
	f.Add(outcome(1, "failure"), "a", "b")
	f.Add(det(1, "  a: { class|contains|all: ['x*', 'y?'] }\n  b: [{ src.ip|cidr: 10.0.0.0/8 }]\n  condition: 1 of a* and not (b or all of them)"), "x", "10.0.0.1")
	f.Add(outcome(1, "a")+"---\n"+corr(2, "type: value_count, group-by: [src.ip], timespan: 60s, condition: { field: class, gt: 1 }", 1), "a", "b")
	f.Add(outcome(1, "a")+"---\n"+outcome(3, "b")+"---\n"+corr(2, "type: temporal_ordered, group-by: [src.ip], timespan: 1h", 1, 3), "a", "b")
	f.Fuzz(func(t *testing.T, rule, a, b string) {
		e, _, err := Compile(rulesFS(rule), tierA)
		if (e == nil) == (err == nil) {
			t.Fatalf("engine %v, error %v", e, err)
		}
		if err != nil {
			return
		}
		s := feed{e: e}
		for i, v := range []string{a, b, a, b} {
			s.at(time.Duration(i)*time.Second, Fields{"auth.outcome": v, "class": v, "src.ip": b, "http.path": a})
		}
		checkState(t, e)
	})
}
