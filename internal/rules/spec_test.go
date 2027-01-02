package rules

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

func TestRepositoryRulesAreValid(t *testing.T) {
	fsys := os.DirFS("../../rules")
	rules, err := LoadDir(fsys)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(rules) < 2 {
		t.Fatalf("got %d rules, want >= 2", len(rules))
	}
	mapping, err := LoadMapping(fsys)
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	if err := ValidateRules(rules, mapping, fsys); err != nil {
		t.Fatal(err)
	}
}

// An expression costs about a millisecond for a long request, so the pack must
// do with few. BenchmarkPack shows what they cost together.
func TestPackHasFewExpressions(t *testing.T) {
	rules, err := LoadDir(os.DirFS("../../rules"))
	if err != nil {
		t.Fatal(err)
	}
	var withExpression []string
	expressions := 0
	for i := range rules {
		n := 0
		if d := rules[i].detection; d != nil {
			for _, f := range d.fields {
				if f.slow {
					n += len(f.tests)
				}
			}
		}
		if expressions += n; n > 0 {
			withExpression = append(withExpression, rules[i].Path)
		}
	}
	if len(withExpression) > 4 || expressions > 4 {
		t.Errorf("%d expressions in %q, at most 4 are allowed", expressions, withExpression)
	}
}

const (
	idA = "8f0c6c1e-1f6b-4c3e-9a3e-0b5f8e6b2a11"
	idB = "3a2d7e5b-8a8b-4b0e-9a77-6d4f5e1c9b02"
)

const noSamples = "match: []\nno_match: []\n"

func detRule(id, level, scope, field string) string {
	s := "title: T\nid: " + id + "\nlevel: " + level + "\ndetection:\n  sel:\n    " + field + ": x\n  condition: sel\n"
	if scope != "" {
		s += "custom:\n  scope: " + scope + "\n"
	}
	return s
}

func corrRule(id, target string) string {
	return "title: C\nid: " + id + "\nlevel: low\ncorrelation:\n  type: event_count\n  rules: [" + target + "]\n  group-by: [src.ip]\n  timespan: 60s\n  condition: { gte: 5 }\n"
}

var testMapping = map[string]string{"user.name": "user.name", "src.ip": "src.ip"}

func TestValidateRules(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		wantErr string // empty: no error
	}{
		{"valid", map[string]string{
			"a.yml": detRule(idA, "low", "agent", "user.name"), "a.samples.yml": noSamples,
			"b.yml": corrRule(idB, idA), "b.samples.yml": noSamples,
		}, ""},
		{"duplicate id", map[string]string{
			"a.yml": detRule(idA, "low", "", "user.name"), "a.samples.yml": noSamples,
			"b.yml": detRule(idA, "low", "", "user.name"), "b.samples.yml": noSamples,
		}, "a.yml"},
		{"bad uuid", map[string]string{
			"a.yml": detRule("not-a-uuid", "low", "", "user.name"), "a.samples.yml": noSamples,
		}, "uuid"},
		{"bad level", map[string]string{
			"a.yml": detRule(idA, "severe", "", "user.name"), "a.samples.yml": noSamples,
		}, "level"},
		{"bad scope", map[string]string{
			"a.yml": detRule(idA, "low", "cloud", "user.name"), "a.samples.yml": noSamples,
		}, "scope"},
		{"unmapped field", map[string]string{
			"a.yml": detRule(idA, "low", "", "bogus.field|contains"), "a.samples.yml": noSamples,
		}, "bogus.field"},
		{"unknown correlation target", map[string]string{
			"b.yml": corrRule(idB, idA), "b.samples.yml": noSamples,
		}, idA},
		{"missing samples", map[string]string{
			"a.yml": detRule(idA, "low", "", "user.name"),
		}, "samples"},
		{"samples missing no_match", map[string]string{
			"a.yml": detRule(idA, "low", "", "user.name"), "a.samples.yml": "match: []\n",
		}, "no_match"},
		{"samples null match", map[string]string{
			"a.yml": detRule(idA, "low", "", "user.name"), "a.samples.yml": "match:\nno_match: []\n",
		}, `"match" must be a list`},
		{"samples null no_match", map[string]string{
			"a.yml": detRule(idA, "low", "", "user.name"), "a.samples.yml": "match: []\nno_match: null\n",
		}, `"no_match" must be a list`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for k, v := range tc.files {
				fsys[k] = &fstest.MapFile{Data: []byte(v)}
			}
			rs, err := LoadDir(fsys)
			if err == nil {
				err = ValidateRules(rs, testMapping, fsys)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
			if tc.name == "duplicate id" && !strings.Contains(err.Error(), "b.yml") {
				t.Fatalf("duplicate error must name both paths: %v", err)
			}
		})
	}
}

func TestLoadDirMultiDocAndDefaults(t *testing.T) {
	fsys := fstest.MapFS{"x.yml": &fstest.MapFile{Data: []byte(
		detRule(idA, "low", "", "user.name") + "---\n" + corrRule(idB, idA))}}
	rs, err := LoadDir(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || rs[0].Scope != "agent" || len(rs[1].Correlates) != 1 || rs[0].Fields[0] != "user.name" {
		t.Fatalf("unexpected rules: %+v", rs)
	}
}

// A rule that was commented out must not disappear in silence.
func TestLoadDirFileWithoutARule(t *testing.T) {
	for _, text := range []string{"", "# title: x\n", "---\n", "---\n# title: x\n"} {
		_, err := LoadDir(fstest.MapFS{"a.yml": &fstest.MapFile{Data: []byte(text)}})
		if err == nil || !strings.Contains(err.Error(), "a.yml") {
			t.Errorf("%q: got %v", text, err)
		}
	}
}

func TestLoadDirRejectsYamlExtension(t *testing.T) {
	fsys := fstest.MapFS{
		"a.yaml":           &fstest.MapFile{Data: []byte(detRule(idA, "low", "", "user.name"))},
		"wes-mapping.yaml": &fstest.MapFile{Data: []byte("class: class\n")},
	}
	_, err := LoadDir(fsys)
	if err == nil || !strings.Contains(err.Error(), "a.yaml") || !strings.Contains(err.Error(), ".yml") {
		t.Fatalf("want error naming a.yaml, got %v", err)
	}
	if strings.Contains(err.Error(), "wes-mapping") {
		t.Fatalf("wes-mapping.yaml must be allowed: %v", err)
	}
}

func TestLoadDirDetectionAndCorrelation(t *testing.T) {
	both := detRule(idA, "low", "", "user.name") + "correlation:\n  type: event_count\n  rules: [" + idB + "]\n"
	fsys := fstest.MapFS{"both.yml": &fstest.MapFile{Data: []byte(both)}}
	_, err := LoadDir(fsys)
	if err == nil || !strings.Contains(err.Error(), "both.yml") || !strings.Contains(err.Error(), "both") {
		t.Fatalf("want error naming both.yml, got %v", err)
	}
}
