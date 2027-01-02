package rules

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// thirtyRules is a pack like the one that is planned: web rules that look for
// several texts and expressions, and counts per address.
func thirtyRules() []string {
	out := make([]string, 0, 30)
	for i := range 20 {
		out = append(out, det(i, fmt.Sprintf(`  web: { class: http_activity }
  text: { http.query|contains: ['union%d', 'sleep(%d', '../etc%d'] }
  re: { http.query|re: '(?i)\b(select|insert)\b.{0,100}\bfrom%d\b' }
  ok: { http.status: [301, 302] }
  condition: web and (text or re) and not ok`, i, i, i, i)))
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
	long := strings.Repeat("select ", 16<<10/7)
	for name, event := range map[string]func(i int) Fields{
		"web":           func(i int) Fields { return request(i, fmt.Sprintf("/p/%d", i), "a=1&b=two&page=3") },
		"one address":   func(i int) Fields { return request(0, fmt.Sprintf("/p/%d", i), "a=1&b=two&page=3") },
		"hostile 16K":   func(i int) Fields { return request(i, "/"+long, long) },
		"no rule (ssh)": func(int) Fields { return failure("203.0.113.7") },
	} {
		b.Run(name, func(b *testing.B) {
			s := feed{e: mustCompile(b, thirtyRules()...)}
			events := make([]Fields, 100_000)
			if strings.HasPrefix(name, "hostile") {
				events = events[:100]
			}
			for i := range events {
				events[i] = event(i)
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
				s := feed{e: mustCompile(b, outcome(1, "failure"), corr(2, tc.kind+", group-by: [src.ip], timespan: 24h", 1))}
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
