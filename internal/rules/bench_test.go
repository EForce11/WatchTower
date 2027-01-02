package rules

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// expressions are like those that a pack needs against injection.
var expressions = []string{
	`(?i)\bunion\s+(all\s+)?select\b`,
	`(?i)\b(or|and)\s+["]?\w+["]?\s*=\s*["]?\w+`,
	`(?i)\b(sleep|benchmark|pg_sleep|waitfor)\s*\(`,
	"(?i)(;|\\||&&|\\$\\(|`)\\s*(cat|id|wget|curl|bash|sh|nc|python3?|perl|whoami|uname|ls|ping)\\b",
}

// thirtyRules is a pack of web rules that look for texts, of which some also
// have an expression, and of counts per address.
func thirtyRules(withExpression int) []string {
	out := make([]string, 0, 30)
	for i := range 20 {
		text := fmt.Sprintf(`  web: { class: http_activity }
  path: { http.path|contains: ['/admin%d', '/.git%d'] }
  text: { http.query|contains: ['union%d', 'sleep(%d', '../etc%d'] }
`, i, i, i, i, i)
		found := "path or text"
		if i < withExpression {
			text += "  re: { http.query|re: '" + expressions[i%len(expressions)] + "' }\n"
			found += " or re"
		}
		out = append(out, det(i, text+"  ok: { http.status: [301, 302] }\n  condition: web and ("+found+") and not ok"))
	}
	out = append(out, det(20, "  sel: { class: http_activity, http.status: 404 }\n  condition: sel"))
	for i := range 9 {
		kind := "type: event_count, condition: { gte: 20 }"
		if i%3 == 0 {
			kind = "type: value_count, condition: { field: http.path, gte: 20 }"
		}
		out = append(out, corr(21+i, kind+fmt.Sprintf(", group-by: [src.ip], timespan: %dm", i+1), 20))
	}
	return out
}

func BenchmarkEval(b *testing.B) {
	request := func(i int, path, query string) Fields {
		return Fields{"class": "http_activity", "http.status": "404", "http.path": path, "http.query": query,
			"src.ip": fmt.Sprintf("2001:db8::%x", i%100_000), "user.name": "alice"}
	}
	// It begins what the expressions look for again and again, and never ends it.
	hostile := strings.Repeat("; union or a b sleep ", 16<<10/21)
	normal := func(i int) Fields { return request(i, fmt.Sprintf("/p/%d", i), "a=1&b=two&page=3") }
	long := func(i int) Fields { return request(i, "/"+hostile, hostile) }
	for _, tc := range []struct {
		name        string
		expressions int
		event       func(i int) Fields
	}{
		{"web", 20, normal},
		{"one address", 20, func(i int) Fields { return request(0, fmt.Sprintf("/p/%d", i), "a=1&b=two&page=3") }},
		{"no rule (ssh)", 20, func(int) Fields { return failure("203.0.113.7") }},
		{"hostile 16K, no expression", 0, long},
		{"hostile 16K, 4 expressions", 4, long},
		{"hostile 16K, 20 expressions", 20, long},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := feed{e: mustCompile(b, thirtyRules(tc.expressions)...)}
			events := make([]Fields, 10_000)
			for i := range events {
				events[i] = tc.event(i)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; b.Loop(); i++ {
				s.at(time.Duration(i)*time.Millisecond, events[i%len(events)])
			}
		})
	}
}

// BenchmarkFullEngine reports the memory of an engine at its limits, where each
// group is one event short of its threshold, after others were evicted.
func BenchmarkFullEngine(b *testing.B) {
	for _, tc := range []struct {
		name, kind     string
		groups, events int
	}{
		{"event_count", "type: event_count, condition: { gte: 20 }", 60_000, 19},
		{"value_count", "type: value_count, condition: { field: http.path, gte: 20 }", 60_000, 19},
		{"threshold 1000", "type: event_count, condition: { gte: 1000 }", 1200, 999},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				s := feed{e: mustCompile(b, service(1, "failure"), corr(2, tc.kind+", group-by: [src.ip], timespan: 24h", 1))}
				f := failure("")
				for i := range tc.groups {
					f["src.ip"] = fmt.Sprint(i)
					for j := range tc.events {
						f["http.path"] = fmt.Sprint(j)
						s.at(0, f)
					}
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "MiB")
				b.ReportMetric(float64(len(s.e.groups)), "groups")
				runtime.KeepAlive(s.e)
			}
		})
	}
}

// BenchmarkExpression measures what one expression can cost on 16 KiB of the text
// that is worst for it: the ordinary ones, and the worst that the limit accepts.
func BenchmarkExpression(b *testing.B) {
	for _, tc := range []struct{ name, re, text string }{
		{"union", expressions[0], "union all "},
		{"or", expressions[1], "a "},
		{"sleep", expressions[2], "a "},
		{"command", expressions[3], "&"},
		{"repeated word", `\w{20}!`, "u"},
		{"optional parts", `(\w?\s?){15}!`, "a b "},
		{"letters", `(?i)[\pL ;]{0,45}!`, "u"},
		{"worst", `(?i)[\pL ;]{90}!`, "u"},
	} {
		match, err := regexpTest(tc.re)
		if err != nil {
			b.Fatal(err)
		}
		v := &value{text: strings.Repeat(tc.text, 16<<10/len(tc.text))}
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				if match(v) {
					b.Fatal("it matches, so the rest of the text costs nothing")
				}
			}
		})
	}
}
