package rules

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	tierA = synapsev1.CollectorTier_COLLECTOR_TIER_A
	tierC = synapsev1.CollectorTier_COLLECTOR_TIER_C
)

const mappingText = `class: class
auth.service: auth.service
auth.outcome: auth.outcome
src.ip: src.ip
user.name: user.name
http.path: http.path
http.query: http.query
http.status: http.status
source_trust: attrs.source_trust
`

var t0 = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

// uid is a UUID that ends with n.
func uid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", n) }

// rulesFS is a rules folder with one file per text: 0.yml, 1.yml and so on.
func rulesFS(texts ...string) fstest.MapFS {
	fsys := fstest.MapFS{mappingFile: {Data: []byte(mappingText)}}
	for i, s := range texts {
		fsys[fmt.Sprintf("%d.yml", i)] = &fstest.MapFile{Data: []byte(s)}
	}
	return fsys
}

// det is the detection rule uid(n), whose body is the indented detection.
func det(n int, body string) string {
	return fmt.Sprintf("title: D%d\nid: %s\nlevel: low\ndetection:\n%s\n", n, uid(n), body)
}

// service is a detection rule for auth.service, which can have any text.
func service(n int, value string) string {
	return det(n, "  sel: { auth.service: "+value+" }\n  condition: sel")
}

// corr is the correlation rule uid(n); body has its keys, in flow style.
func corr(n int, body string, refs ...int) string {
	ids := make([]string, len(refs))
	for i, r := range refs {
		ids[i] = uid(r)
	}
	return fmt.Sprintf("title: C%d\nid: %s\nlevel: high\ncorrelation: { rules: [%s], %s }\n", n, uid(n), strings.Join(ids, ", "), body)
}

func mustCompile(tb testing.TB, texts ...string) *Engine {
	tb.Helper()
	e, inactive, err := Compile(rulesFS(texts...), tierA)
	if err != nil {
		tb.Fatal(err)
	}
	if len(inactive) > 0 {
		tb.Fatalf("inactive: %v", inactive)
	}
	return e
}

// feed gives events to an engine.
type feed struct {
	e *Engine
	n int
}

// at evaluates an event that occurs and arrives d after t0, and returns the
// titles of the findings.
func (s *feed) at(d time.Duration, f Fields) string {
	return titles(s.full(d, d, f))
}

func (s *feed) full(now, at time.Duration, f Fields) []Finding {
	s.n++
	return s.e.Eval(t0.Add(now), t0.Add(at), uid(s.n), f)
}

func titles(fs []Finding) string {
	out := make([]string, 0, len(fs))
	for i := range fs {
		out = append(out, fs[i].Title)
	}
	return strings.Join(out, " ")
}

func failure(ip string) Fields { return Fields{"auth.service": "failure", "src.ip": ip} }
func success(ip string) Fields { return Fields{"auth.service": "success", "src.ip": ip} }
