package rules

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// The samples of every rule of the pack do what they say.
func TestRepositorySamples(t *testing.T) {
	fsys := os.DirFS("../../rules")
	rules, err := LoadDir(fsys)
	if err != nil {
		t.Fatal(err)
	}
	done := map[string]bool{}
	for i := range rules {
		if p := rules[i].Path; !done[p] {
			done[p] = true
			t.Run(p, func(t *testing.T) {
				if err := RunSamples(fsys, p); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

func TestRunSamples(t *testing.T) {
	const (
		fail = "{ auth.service: failure, src.ip: i }"
		ok   = "{ auth.service: success, src.ip: i }"
		body = "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 5 }"
	)
	base, count := service(1, "failure"), corr(2, body, 1)
	for _, tc := range []struct{ name, rule, samples, want string }{
		{"base rule matches", "base", "match: [" + fail + "]\nno_match: [" + ok + "]", ""},
		{"base rule does not match", "base", "match: [" + ok + "]\nno_match: []", "no finding"},
		{"base rule matches what it must not", "base", "match: [" + fail + "]\nno_match: [" + fail + "]", "a finding of"},
		{"sequence", "count", "match: [{ repeat: 5, every: 15s, event: " + fail + " }]\nno_match: [{ repeat: 5, every: 16s, event: " + fail + " }]", ""},
		{"too few", "count", "match: [{ repeat: 4, every: 1s, event: " + fail + " }]\nno_match: []", "no finding"},
		{"each entry has its own engine", "count", "match: [{ repeat: 5, event: " + fail + " }]\nno_match: [" + strings.Repeat(fail+", ", 9) + fail + "]", ""},
		{"list with a pause", "count", "match: [[{ repeat: 3, event: " + fail + " }, { after: 60s, repeat: 2, event: " + fail + " }]]\nno_match: [[{ repeat: 3, event: " + fail + " }, { after: 61s, repeat: 2, event: " + fail + " }]]", ""},
		{"list of plain events", "count", "match: [[" + strings.Repeat(fail+", ", 4) + fail + "]]\nno_match: []", ""},
		{"core rule", "core", "match: [" + fail + "]\nno_match: [" + ok + "]", ""},
		{"no positive sample", "base", "match: []\nno_match: [" + ok + "]", `"D1": no entry of "match"`},
		{"no positive sample for a core rule", "core", "match: []\nno_match: []", `"D3": no entry of "match"`},
		{"two rules, each with a sample", "two", "match: [" + fail + ", " + ok + "]\nno_match: []", ""},
		{"two rules, one without a sample", "two", "match: [" + fail + "]\nno_match: []", `"D5": no entry of "match"`},
		{"one sample for both", "both", "match: [{ repeat: 5, event: " + fail + " }]\nno_match: []", ""},

		{"unknown field", "count", "match: [{ auth.service: failure, count: 5 }]\nno_match: []", "count"},
		{"unknown key", "count", "match: [{ event: " + fail + ", times: 5 }]\nno_match: []", "times"},
		{"bad repeat", "count", "match: [{ event: " + fail + ", repeat: 0 }]\nno_match: []", "repeat"},
		{"too many", "count", "match: [{ event: " + fail + ", repeat: 1000000 }]\nno_match: []", "repeat"},
		{"bad pause", "count", "match: [{ event: " + fail + ", repeat: 2, every: soon }]\nno_match: []", "every"},
		{"empty event", "count", "match: [{}]\nno_match: []", "empty"},
		{"empty list", "count", "match: [[]]\nno_match: []", "empty"},
		{"text", "count", "match: [x]\nno_match: []", "map"},
		{"unknown section", "count", "match: []\nno_match: []\nmaybe: []", "maybe"},
		{"list expected", "count", "match: {}\nno_match: []", "must be a list"},
		{"section missing", "count", "no_match: []", `"match"`},
		{"second document", "count", "match: []\nno_match: []\n---\nmatch: []", "document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := rulesFS()
			for name, text := range map[string]string{"base.yml": base, "count.yml": count, "core.yml": service(3, "failure") + "custom: { scope: core }\n",
				"two.yml": service(4, "failure") + "---\n" + service(5, "success"), "both.yml": service(6, "failure") + "---\n" + corr(7, body, 6)} {
				fsys[name] = &fstest.MapFile{Data: []byte(text)}
			}
			fsys[tc.rule+".samples.yml"] = &fstest.MapFile{Data: []byte(tc.samples)}
			err := RunSamples(fsys, tc.rule+".yml")
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), tc.rule+".samples.yml") {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	if err := RunSamples(rulesFS(base), "other.yml"); err == nil {
		t.Error("no error for a file that is not there")
	}
}
