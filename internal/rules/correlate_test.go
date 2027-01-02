package rules

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const sec = time.Second

// counting compiles an event_count of failures per address as C2.
func counting(t *testing.T, n int) *feed {
	t.Helper()
	return &feed{e: mustCompile(t, service(1, "failure"), corr(2, fmt.Sprintf("type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: %d }", n), 1))}
}

// checkState checks what must always hold for the state of an engine.
func checkState(tb testing.TB, e *Engine) {
	tb.Helper()
	groups, times := 0, 0
	for _, l := range e.lists {
		g, t := checkList(tb, e, l)
		groups += g
		times += t
	}
	if groups != len(e.groups) || times != e.times || groups > e.maxGroups || times > e.maxTimes {
		tb.Fatalf("%d groups with %d times, but %d and %d are counted", groups, times, len(e.groups), e.times)
	}
}

func checkList(tb testing.TB, e *Engine, l *groupList) (groups, times int) {
	tb.Helper()
	var newer *group
	for g := l.newest; g != nil; newer, g = g, g.older {
		if g.newer != newer || newer != nil && newer.last < g.last || e.groups[g.key] != g || g.list != l {
			tb.Fatal("the list of groups is damaged")
		}
		if need := l.corr.need; cap(g.entries) > 2*max(need, minKeep) || cap(g.steps) > need*(2*minKeep+1) {
			tb.Fatalf("a group keeps %d events and %d steps", cap(g.entries), cap(g.steps))
		}
		groups++
		times += g.size()
	}
	if l.oldest != newer || groups != l.groups || times != l.times {
		tb.Fatalf("a list of %d groups with %d times counts %d and %d", groups, times, l.groups, l.times)
	}
	return groups, times
}

func TestEventCount(t *testing.T) {
	for _, tc := range []struct {
		name  string
		times []int // seconds
		want  string
	}{
		{"5 in 60 s", []int{0, 15, 30, 45, 60}, "....C"},
		{"5 in 61 s", []int{0, 15, 30, 45, 61}, "....."},
		{"once, however long it goes on", []int{0, 1, 2, 3, 4, 5, 6, 60, 120, 121, 122, 123, 124, 125}, "....C........."},
		{"again after a window without an event", []int{0, 1, 2, 3, 4, 65, 66, 67, 68, 69}, "....C....C"},
		{"not again after exactly the window", []int{0, 1, 2, 3, 4, 64, 65, 66, 67, 68}, "....C....."},
		{"the window slides", []int{0, 50, 55, 58, 61, 62}, ".....C"},
	} {
		s := counting(t, 5)
		var got strings.Builder
		for _, at := range tc.times {
			if s.at(time.Duration(at)*sec, failure("i")) == "C2" {
				got.WriteByte('C')
			} else {
				got.WriteByte('.')
			}
		}
		if got.String() != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, &got, tc.want)
		}
	}
}

func TestGreaterThan(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"), corr(2, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gt: 2 }", 1))}
	for i, want := range []string{"", "", "C2"} {
		if got := s.at(0, failure("i")); got != want {
			t.Errorf("event %d: got %q", i, got)
		}
	}
}

// An event that matches two of the rules is one event.
func TestEventCountsOnce(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"), service(3, "fail*"), corr(2, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }", 1, 3))}
	if s.at(0, failure("i")) != "" || s.at(0, failure("i")) != "C2" {
		t.Error("an event is not counted once")
	}
}

func TestCorrelationFinding(t *testing.T) {
	s := counting(t, 3)
	s.e.Eval(t0, t0, "not a uuid", failure("i"))
	s.at(10*sec, failure("other"))
	s.at(20*sec, failure("i"))
	got := s.full(30*sec, 29*sec, failure("i"))
	if len(got) != 1 {
		t.Fatalf("got %d findings", len(got))
	}
	f := got[0]
	if f.RuleID != uid(2) || f.Level.String() != "SEVERITY_HIGH" || f.Count != 3 || f.Trust != "" ||
		!maps.Equal(f.Group, map[string]string{"src.ip": "i"}) ||
		!f.First.Equal(t0) || !f.Last.Equal(t0.Add(29*sec)) ||
		!slices.Equal(f.EventIDs, []string{uid(2), uid(3)}) {
		t.Fatalf("%+v", f)
	}
}

func TestEventIDsAreBounded(t *testing.T) {
	s := counting(t, 50)
	var got []Finding
	for range 50 {
		got = s.full(0, 0, failure("i"))
		checkState(t, s.e)
	}
	if len(got) != 1 || got[0].Count != 50 || len(got[0].EventIDs) != 20 {
		t.Fatalf("%+v", got)
	}
}

func TestGroupNeedsItsFields(t *testing.T) {
	s := counting(t, 2)
	for range 5 {
		if got := s.at(0, Fields{"auth.service": "failure"}) + s.at(0, failure("")); got != "" {
			t.Fatal("events without an address are counted")
		}
	}
	if len(s.e.groups) != 0 {
		t.Error("events without an address have a group")
	}
}

// A backlog is read at once, or in the middle of live events. What decides is
// when the events happened.
func TestBacklog(t *testing.T) {
	const now = 10 * time.Hour
	for _, tc := range []struct {
		name string
		ats  []int // seconds
		want bool
	}{
		{"5 in 60 s", []int{0, 15, 30, 45, 60}, true},
		{"5 in 61 s", []int{0, 15, 30, 45, 61}, false},
		{"5 in 60 s, mixed up", []int{45, 0, 60, 15, 30}, true},
		{"5 in 5 h", []int{0, 3600, 7200, 10800, 14400}, false},
		{"5 in 60 s between others", []int{0, 36000, 15, 35000, 30, 34000, 45, 33000, 60}, true},
	} {
		s := counting(t, 5)
		got := false
		for i, at := range tc.ats {
			got = s.full(now+time.Duration(i)*time.Millisecond, time.Duration(at)*sec, failure("i")) != nil || got
			checkState(t, s.e)
		}
		if got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
}

// All that counts together lies within one timespan, not one on each side of the
// event that arrives.
func TestWindowIsOneTimespan(t *testing.T) {
	type ev struct {
		value string
		at    int // seconds
	}
	for _, tc := range []struct {
		name, body string
		evs        []ev
		want       []int // First and Last of the finding of the last event
	}{
		{"event_count", "type: event_count, condition: { gte: 3 }", []ev{{"a", 0}, {"a", 120}, {"a", 60}}, nil},
		{"event_count", "type: event_count, condition: { gte: 3 }", []ev{{"a", 0}, {"a", 61}, {"a", 60}}, nil},
		{"event_count", "type: event_count, condition: { gte: 3 }", []ev{{"a", 0}, {"a", 60}, {"a", 30}}, []int{0, 60}},
		// The second window that has the event is the one that is full.
		{"event_count", "type: event_count, condition: { gte: 4 }", []ev{{"a", 0}, {"a", 100}, {"a", 90}, {"a", 110}, {"a", 55}}, []int{55, 110}},
		{"event_count", "type: event_count, condition: { gte: 4 }", []ev{{"a", 0}, {"a", 70}, {"a", 10}, {"a", 40}}, nil},
		{"value_count", "type: value_count, condition: { field: auth.service, gte: 3 }", []ev{{"a", 0}, {"c", 120}, {"b", 60}}, nil},
		{"value_count", "type: value_count, condition: { field: auth.service, gte: 3 }", []ev{{"a", 0}, {"c", 60}, {"b", 30}}, []int{0, 60}},
		{"value_count", "type: value_count, condition: { field: auth.service, gte: 3 }", []ev{{"a", 0}, {"b", 70}, {"c", 80}, {"a", 30}}, []int{30, 80}},
		{"temporal", "type: temporal", []ev{{"a", 0}, {"c", 120}, {"b", 60}}, nil},
		{"temporal", "type: temporal", []ev{{"c", 0}, {"a", 60}, {"b", 30}}, []int{0, 60}},
		{"temporal_ordered", "type: temporal_ordered", []ev{{"a", 0}, {"c", 120}, {"b", 60}}, nil},
		{"temporal_ordered", "type: temporal_ordered", []ev{{"a", 0}, {"c", 60}, {"b", 30}}, []int{0, 60}},
		// The sequence fits, but not together with the event that arrives.
		{"temporal_ordered", "type: temporal_ordered", []ev{{"c", 50}, {"b", 40}, {"a", 30}, {"a", 100}}, nil},
	} {
		s := feed{e: mustCompile(t, service(1, "a"), service(2, "b"), service(3, "c"),
			corr(4, tc.body+", group-by: [src.ip], timespan: 60s", 1, 2, 3))}
		var got []Finding
		for i, e := range tc.evs {
			got = s.full(100*sec+time.Duration(i), time.Duration(e.at)*sec, Fields{"auth.service": e.value, "src.ip": "i"})
			checkState(t, s.e)
		}
		if tc.want == nil && got == nil {
			continue
		}
		if tc.want == nil || len(got) != 1 || !got[0].First.Equal(t0.Add(time.Duration(tc.want[0])*sec)) || !got[0].Last.Equal(t0.Add(time.Duration(tc.want[1])*sec)) {
			t.Errorf("%s %v: got %+v, want %v", tc.name, tc.evs, got, tc.want)
		}
	}
}

// Delivery can be slower than the events were, but not for ever.
func TestArrivalsApart(t *testing.T) {
	for arrival, want := range map[time.Duration]string{120 * sec: "C2", 121 * sec: ""} {
		s := counting(t, 2)
		s.full(0, 0, failure("i"))
		if got := titles(s.full(arrival, 0, failure("i"))); got != want {
			t.Errorf("%s apart: got %q", arrival, got)
		}
	}
}

func TestClockJumps(t *testing.T) {
	s := counting(t, 3)
	s.full(0, 0, failure("i"))
	s.full(sec, sec, failure("i"))
	if s.full(2*sec, 5*time.Hour, failure("i")) != nil || s.full(3*sec, -5*time.Hour, failure("i")) != nil {
		t.Error("the jump joins what is hours apart")
	}
	s.full(4*sec, -5*time.Hour+sec, failure("i"))
	if s.full(5*sec, -5*time.Hour+2*sec, failure("i")) == nil {
		t.Error("nothing is found after the clock was set back")
	}
	checkState(t, s.e)
}

// Times that no clock has must not overflow.
func TestAbsurdTimes(t *testing.T) {
	s := counting(t, 2)
	for _, at := range []time.Time{time.Unix(-1<<60, 0), time.Unix(1<<60, 0), t0} {
		if got := s.e.Eval(t0, at, uid(1), failure("i")); got != nil {
			t.Errorf("%s joins another time", at)
		}
	}
}

func TestEventWithoutATime(t *testing.T) {
	s := counting(t, 2)
	s.at(0, failure("i"))
	got := s.e.Eval(t0.Add(60*sec), time.Time{}, uid(9), failure("i"))
	if titles(got) != "C2" || !got[0].Last.Equal(t0.Add(60*sec)) {
		t.Errorf("got %+v", got)
	}
	if s.e.Eval(t0.Add(300*sec), time.Time{}, uid(9), failure("i")) != nil {
		t.Error("the arrival does not decide")
	}
}

// Events with old times, which a client can cause with slow requests, must not
// push out live ones.
func TestStaleEventsDoNotHideAnAttack(t *testing.T) {
	s := counting(t, 20)
	got := ""
	for i := range 20 {
		for j := range 10 {
			s.full(time.Duration(i)*sec, -time.Duration(i*10+j+2)*time.Hour, failure("i"))
		}
		got += s.at(time.Duration(i)*sec, failure("i"))
	}
	if got != "C2" {
		t.Errorf("got %q", got)
	}
	checkState(t, s.e)
}

// An attack that goes on is reported each hour.
func TestRepeat(t *testing.T) {
	const count = "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 3 }"
	for _, tc := range []struct {
		name, body string
		refs       []int
	}{
		{"event_count", count, []int{1}},
		{"value_count", "type: value_count, group-by: [src.ip], timespan: 60s, condition: { field: http.path, gte: 2 }", []int{1}},
		{"temporal", "type: temporal, group-by: [src.ip], timespan: 60s", []int{1, 3}},
		{"temporal_ordered", "type: temporal_ordered, group-by: [src.ip], timespan: 60s", []int{1, 3}},
	} {
		// live, as a backlog, and with a clock that stands still
		for mode, times := range map[string][2]time.Duration{"live": {1, 1}, "backlog": {0, 1}, "clock": {1, 0}} {
			s := feed{e: mustCompile(t, service(1, "f*"), service(3, "'*e'"), corr(2, tc.body, tc.refs...))}
			var found []int
			for i := range 800 { // 10 s each
				f := failure("i")
				f["http.path"] = fmt.Sprint(i % 2)
				d := time.Duration(i) * 10 * sec
				if strings.Contains(titles(s.full(d*times[0], d*times[1], f)), "C2") {
					found = append(found, i)
				}
			}
			if len(found) != 3 || found[1] != found[0]+360 || found[2] != found[1]+360 {
				t.Errorf("%s, %s: %d findings, the first at %v", tc.name, mode, len(found), found[:min(len(found), 4)])
			}
		}
	}
}

// Live events and a backlog of one group must not repeat the finding in turn.
func TestRepeatWithTwoSources(t *testing.T) {
	for _, delays := range [][2]time.Duration{{0, 9 * time.Hour}, {9 * time.Hour, 0}} {
		s := counting(t, 2)
		found := 0
		for i := range 7200 {
			d := time.Duration(i) * sec
			found += len(s.full(d, d-delays[0], failure("i"))) + len(s.full(d, d-delays[1], failure("i")))
		}
		if found != 2 { // in two hours
			t.Errorf("delays %v: %d findings", delays, found)
		}
	}
}

// Goroutines can call Eval in another order than they took the time.
func TestArrivalGoesBack(t *testing.T) {
	s := counting(t, 3)
	s.at(10*sec, failure("j"))
	s.at(10*sec, failure("i"))
	s.at(9*sec, failure("i"))
	if s.at(8*sec, failure("i")) != "C2" {
		t.Error("not counted")
	}
	checkState(t, s.e)
}

func TestTrustSplitsTheGroup(t *testing.T) {
	s := counting(t, 3)
	forged := failure("i")
	forged["attrs.source_trust"] = "forgeable"
	s.at(0, failure("i"))
	s.at(0, failure("i"))
	if got := s.at(0, forged) + s.at(0, forged); got != "" {
		t.Fatal("forged events complete the count of real ones")
	}
	genuine := s.full(0, 0, failure("i"))
	fake := s.full(0, 0, forged)
	if titles(genuine) != "C2" || genuine[0].Trust != "" {
		t.Errorf("real: %+v", genuine)
	}
	if titles(fake) != "C2" || fake[0].Trust != "forgeable" {
		t.Errorf("forged: %+v", fake)
	}
}

func TestValueCount(t *testing.T) {
	user := func(name string) Fields {
		return Fields{"auth.service": "failure", "src.ip": "i", "user.name": name}
	}
	s := feed{e: mustCompile(t, service(1, "failure"), corr(2, "type: value_count, group-by: [src.ip], timespan: 60s, condition: { field: user.name, gte: 3 }", 1))}
	for i, step := range []struct {
		at         int
		user, want string
	}{
		{0, "a", ""}, {1, "a", ""}, {2, "a", ""}, {3, "b", ""}, {4, "", ""},
		{61, "a", ""}, {64, "c", ""}, // b is over
		{65, "b", "C2"}, {66, "d", ""},
	} {
		if got := s.at(time.Duration(step.at)*sec, user(step.user)); got != step.want {
			t.Errorf("step %d: got %q, want %q", i, got, step.want)
		}
		checkState(t, s.e)
	}
}

func TestValueCountKeepsNoText(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"), corr(2, "type: value_count, group-by: [src.ip], timespan: 60s, condition: { field: http.path, gte: 1000 }", 1))}
	got := ""
	for i := range 1000 {
		got = s.at(0, Fields{"auth.service": "failure", "src.ip": "i", "http.path": fmt.Sprint(i)})
		if (got != "") != (i == 999) {
			t.Fatalf("value %d: %q", i, got)
		}
	}
	checkState(t, s.e)
}

func TestTemporal(t *testing.T) {
	a, b, c := "a", "b", "c"
	for _, tc := range []struct {
		kind  string
		steps []string
		gap   int // seconds between the steps
		want  int // the step that gives the finding, or -1
	}{
		{"temporal", []string{a, b, c}, 1, 2},
		{"temporal", []string{c, a, b}, 1, 2},
		{"temporal", []string{a, b, a, b}, 1, -1},
		{"temporal", []string{a, b, c}, 31, -1},
		{"temporal", []string{a, b, a, c}, 25, 3},
		{"temporal_ordered", []string{a, b, c}, 30, 2},
		{"temporal_ordered", []string{a, b, c}, 31, -1},
		{"temporal_ordered", []string{c, a, b}, 1, -1},
		{"temporal_ordered", []string{b, a, c, b, c}, 1, 4},
		{"temporal_ordered", []string{a, b, a, c}, 25, -1}, // the second a has no b
		{"temporal_ordered", []string{a, a, b, c}, 20, 3},
		// An attack that goes on does not push out the start of a sequence.
		{"temporal_ordered", append(append([]string{a, b}, slices.Repeat([]string{a}, 50)...), c), 1, 52},
	} {
		s := feed{e: mustCompile(t, service(1, a), service(2, b), service(3, c),
			corr(4, "type: "+tc.kind+", group-by: [src.ip], timespan: 60s", 1, 2, 3))}
		got := -1
		for i, v := range tc.steps {
			if s.at(time.Duration(i*tc.gap)*sec, Fields{"auth.service": v, "src.ip": "i"}) != "" {
				got = i
			}
			checkState(t, s.e)
		}
		if got != tc.want {
			t.Errorf("%s %v every %d s: step %d, want %d", tc.kind, tc.steps, tc.gap, got, tc.want)
		}
	}
}

// One event cannot be both the first and the second.
func TestOrderNeedsTwoEvents(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "x"), service(2, "x*"), corr(3, "type: temporal_ordered, group-by: [src.ip], timespan: 60s", 1, 2))}
	ev := Fields{"auth.service": "x", "src.ip": "i"}
	if s.at(0, ev) != "" || s.at(0, ev) != "C3" {
		t.Error("wrong")
	}
}

// A source can deliver a little out of order. The own times decide, and for equal
// times the arrival.
func TestOrderOfLateEvents(t *testing.T) {
	type ev struct {
		value string
		at    int // seconds
	}
	for _, tc := range []struct {
		name string
		evs  []ev
		want int
	}{
		{"the last came first", []ev{{"c", 3}, {"a", 1}, {"b", 2}}, 2},
		{"the middle came last", []ev{{"a", 1}, {"c", 3}, {"b", 2}}, 2},
		{"arrived in order, but happened in another", []ev{{"a", 3}, {"b", 2}, {"c", 1}}, -1},
		{"equal times", []ev{{"a", 1}, {"b", 1}, {"c", 1}}, 2},
		{"equal times, other arrival", []ev{{"b", 1}, {"a", 1}, {"c", 1}}, -1},
		{"more than the window", []ev{{"c", 62}, {"b", 30}, {"a", 1}}, -1},
	} {
		s := feed{e: mustCompile(t, service(1, "a"), service(2, "b"), service(3, "c"),
			corr(4, "type: temporal_ordered, group-by: [src.ip], timespan: 60s", 1, 2, 3))}
		got := -1
		for i, e := range tc.evs {
			fs := s.full(100*sec+time.Duration(i), time.Duration(e.at)*sec, Fields{"auth.service": e.value, "src.ip": "i"})
			if fs != nil {
				got = i
				if len(fs[0].EventIDs) != 3 || fs[0].First.After(fs[0].Last) {
					t.Errorf("%s: %+v", tc.name, fs[0])
				}
			}
		}
		if got != tc.want {
			t.Errorf("%s: step %d, want %d", tc.name, got, tc.want)
		}
	}
}

// loginAfterFailures compiles a brute force C3 and a success after it, C4.
func loginAfterFailures(t *testing.T) *feed {
	t.Helper()
	return &feed{e: mustCompile(t, service(1, "failure"), service(2, "success"),
		corr(3, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 5 }", 1)+"custom: { generate: true }\n",
		corr(4, "type: temporal_ordered, group-by: [src.ip], timespan: 10m", 3, 2))}
}

// The attack gives its finding at the start, but lasts longer than the window
// of the outer rule.
func TestLoginAfterALongAttack(t *testing.T) {
	s := loginAfterFailures(t)
	at, found := time.Duration(0), 0
	for ; at < 50*time.Minute; at += 10 * sec {
		if s.at(at, failure("i")) != "" {
			found++
		}
	}
	if found != 1 {
		t.Errorf("the attack gave %d findings", found)
	}
	got := s.full(at+9*time.Minute, at+9*time.Minute, success("i"))
	if titles(got) != "C4" {
		t.Fatalf("the login gave %q", titles(got))
	}
}

func TestLoginAfterFewFailures(t *testing.T) {
	s := loginAfterFailures(t)
	s.at(0, success("i"))
	for i := range 4 {
		s.at(time.Duration(i)*sec, failure("i"))
	}
	if s.at(5*sec, success("i")) != "" {
		t.Error("4 failures are enough")
	}
	s.at(6*sec, failure("j"))
	s.at(6*sec, failure("i"))
	if s.at(7*sec, success("j")) != "" {
		t.Error("the login of another address counts")
	}
	if s.at(8*sec, success("i")) != "C4" {
		t.Error("no finding")
	}
}

// While the inner condition does not hold any more, its events are none for
// the outer rule.
func TestInnerConditionEnds(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"),
		corr(2, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 3 }", 1)+"custom: { generate: false }\n",
		corr(3, "type: event_count, group-by: [src.ip], timespan: 1h, condition: { gte: 3 }", 2))}
	steps := []int{0, 1, 2, 50, 100, 150, 155, 156}
	got := make([]string, 0, len(steps))
	for _, at := range steps {
		got = append(got, s.at(time.Duration(at)*sec, failure("i")))
	}
	// C2 holds at 2, 50, 155 and 156.
	if want := []string{"", "", "", "", "", "", "C3", ""}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestGroupValuesAreNotAmbiguous(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"), corr(2, "type: event_count, group-by: [user.name, src.ip], timespan: 60s, condition: { gte: 2 }", 1))}
	for _, p := range [][3]string{{"a|b", "c", ""}, {"a", "b|c", ""}, {"ab", "c", ""}, {"a", "bc", ""}, {"c", "a|b", ""}, {"b", "c", "a"}, {"a\x00", "c", ""}, {"a", "\x00c", ""}} {
		if s.at(0, Fields{"auth.service": "failure", "user.name": p[0], "src.ip": p[1], "attrs.source_trust": p[2]}) != "" {
			t.Errorf("%q has the group of another", p)
		}
	}
}

func TestGroupValuesAreBounded(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"), corr(2, "type: event_count, group-by: [user.name], timespan: 60s, condition: { gte: 2 }", 1))}
	long := "x" + strings.Repeat("é", 4000)
	s.at(0, Fields{"auth.service": "failure", "user.name": long})
	if s.at(0, Fields{"auth.service": "failure", "user.name": long + "x"}) != "" {
		t.Error("only the start of the value decides")
	}
	got := s.full(0, 0, Fields{"auth.service": "failure", "user.name": long})
	if len(got) != 1 {
		t.Fatal("no finding")
	}
	if v := got[0].Group["user.name"]; len(v) > 256 || len(v) < 250 || !utf8.ValidString(v) {
		t.Errorf("%d bytes, valid %v", len(v), utf8.ValidString(v))
	}
}

func TestEviction(t *testing.T) {
	s := counting(t, 2)
	if s.e.maxGroups != 50_000 {
		t.Fatalf("limit is %d", s.e.maxGroups)
	}
	for i := range 50_000 {
		s.at(sec, failure(fmt.Sprint(i)))
	}
	if s.at(2*sec, failure("0")) != "C2" || s.e.Evicted() != 0 {
		t.Fatal("evicted too early")
	}
	s.at(3*sec, failure("new")) // 1 is the one used least recently
	if s.e.Evicted() != 1 {
		t.Errorf("evicted %d", s.e.Evicted())
	}
	if s.at(4*sec, failure("2")) != "C2" || s.at(4*sec, failure("1")) != "" {
		t.Error("another group was evicted")
	}
	checkState(t, s.e)
}

func TestGroupInUseIsNotEvicted(t *testing.T) {
	s := counting(t, 20)
	s.e.maxTimes = 10
	got := ""
	for range 20 {
		got = s.at(0, failure("i"))
	}
	if got != "C2" {
		t.Error("the group of the event itself was evicted")
	}
}

func TestEventOfTwoRulesHasOneID(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "x"), service(2, "x*"), corr(3, "type: temporal, group-by: [src.ip], timespan: 60s", 1, 2))}
	ev := Fields{"auth.service": "x", "src.ip": "i"}
	s.full(0, 0, ev)
	// An hour of these, and the finding comes again with the events before it,
	// each of which is there twice.
	var got []Finding
	for at := 50 * sec; got == nil && at < 2*time.Hour; at += 50 * sec {
		got = s.full(at, at, ev)
	}
	if len(got) != 1 || len(got[0].EventIDs) != 2 {
		t.Errorf("%+v", got)
	}
}

// A flood pushes out its own groups, not those of another rule or of events that
// nobody can forge.
func TestFloodEvictsItsOwnGroups(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"), service(2, "success"),
		corr(3, "type: event_count, group-by: [src.ip], timespan: 1h, condition: { gte: 2 }", 1),
		corr(4, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }", 2))}
	s.e.maxGroups = 20
	s.at(0, failure("a"))
	s.at(0, success("a"))
	flood := failure("")
	flood["attrs.source_trust"] = "forgeable"
	for i := range 100 {
		flood["src.ip"] = fmt.Sprint(i)
		s.at(sec, flood)
		checkState(t, s.e)
	}
	if got := s.e.Evicted(); got != 82 {
		t.Errorf("evicted %d", got)
	}
	flood["src.ip"] = "82" // the oldest that is left
	if s.at(2*sec, flood) != "C3" {
		t.Error("not the one used least recently was evicted")
	}
	if s.at(2*sec, failure("a")) != "C3" || s.at(2*sec, success("a")) != "C4" {
		t.Error("the flood hid another group")
	}
}

// The same holds for the limit of times: few groups with many times push out
// their own.
func TestManyTimesEvictTheirOwnGroups(t *testing.T) {
	s := feed{e: mustCompile(t, service(1, "failure"), service(2, "success"),
		corr(3, "type: event_count, group-by: [src.ip], timespan: 1h, condition: { gte: 1000 }", 1),
		corr(4, "type: event_count, group-by: [src.ip], timespan: 1h, condition: { gte: 2 }", 2))}
	s.e.maxTimes = 3000
	for i := range 20 {
		s.at(0, success(fmt.Sprint(i)))
	}
	for i := range 5 {
		for range 900 {
			s.at(0, failure(fmt.Sprint(i)))
		}
		checkState(t, s.e)
	}
	if s.e.Evicted() == 0 {
		t.Error("nothing was evicted")
	}
	for i := range 20 {
		if s.at(0, success(fmt.Sprint(i))) != "C4" {
			t.Errorf("group %d was evicted for another rule", i)
		}
	}
}

func TestContainersDoNotShareCounts(t *testing.T) {
	event := func(id, name string) Fields {
		f := failure("i")
		f["attrs.source_trust"], f["container.id"], f["container.name"] = "container", id, name
		return f
	}
	s := counting(t, 2)
	for _, tc := range []struct {
		id, name string
		want     map[string]string
	}{
		{"4f2a", "web", map[string]string{"src.ip": "i", "container.id": "4f2a"}},
		{"77", "web", map[string]string{"src.ip": "i", "container.id": "77"}},
		{"", "web", map[string]string{"src.ip": "i", "container.name": "web"}},
		{"", "4f2a", map[string]string{"src.ip": "i", "container.name": "4f2a"}},
		{"", "", map[string]string{"src.ip": "i", "container.id": ""}},
	} {
		if s.at(0, event(tc.id, tc.name)) != "" {
			t.Errorf("%q %q: another container counts", tc.id, tc.name)
		}
		got := s.full(0, 0, event(tc.id, tc.name))
		if len(got) != 1 || !maps.Equal(got[0].Group, tc.want) || got[0].Trust != "container" {
			t.Errorf("%q %q: %+v", tc.id, tc.name, got)
		}
	}
	// A host knows the container of an event too, but its trust is not that.
	host := failure("i")
	host["container.id"] = "4f2a"
	s.at(0, host)
	if got := s.full(0, 0, failure("i")); len(got) != 1 || len(got[0].Group) != 1 {
		t.Errorf("real events are split by container: %+v", got)
	}
}

// One event can need more room than the two groups that each event removes.
func TestGroupsThatAreOverAreNotEvicted(t *testing.T) {
	texts := []string{service(1, "failure"), service(2, "success"),
		corr(3, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }", 1)}
	for i := range 5 {
		texts = append(texts, corr(4+i, "type: event_count, group-by: [src.ip], timespan: 1h, condition: { gte: 2 }", 2))
	}
	s := feed{e: mustCompile(t, texts...)}
	s.e.maxGroups = 10
	for i := range 10 {
		s.at(0, failure(fmt.Sprint(i)))
	}
	s.at(121*sec, success("i"))
	if s.e.Evicted() != 0 || len(s.e.groups) != 10 {
		t.Errorf("%d evicted, %d groups", s.e.Evicted(), len(s.e.groups))
	}
	checkState(t, s.e)
}

// The limits fit together: 50,000 groups with 20 events each are possible.
func TestGroupsNeedNoMoreRoomThanTheirThreshold(t *testing.T) {
	s := counting(t, 20)
	for range 19 {
		s.at(0, failure("i"))
	}
	if s.e.times > 20 || maxTimes < 20*maxGroups {
		t.Errorf("room for %d times", s.e.times)
	}
}

// Many groups with many times each must not use more memory than all groups
// with 20 times.
func TestTimesAreBoundedTogether(t *testing.T) {
	s := counting(t, 1000)
	if s.e.maxTimes != 1_000_000 {
		t.Fatalf("limit is %d", s.e.maxTimes)
	}
	s.e.maxTimes = 2000
	for i := range 5 {
		for range 900 {
			s.at(0, failure(fmt.Sprint(i)))
			checkState(t, s.e)
		}
	}
	if s.e.Evicted() == 0 {
		t.Error("nothing was evicted")
	}
	for range 99 {
		s.at(0, failure("4"))
	}
	if s.at(0, failure("4")) != "C2" {
		t.Error("the group in use was evicted")
	}
}

func TestGroupsEndWithTheirWindow(t *testing.T) {
	s := counting(t, 2)
	for i := range 1000 {
		s.at(0, failure(fmt.Sprint(i)))
	}
	for range 1000 {
		s.at(121*sec, success("x")) // counts for nothing
	}
	if len(s.e.groups) != 0 || s.e.Evicted() != 0 {
		t.Errorf("%d groups are left, %d evicted", len(s.e.groups), s.e.Evicted())
	}
	checkState(t, s.e)
}

func TestEvalByManyGoroutines(t *testing.T) {
	s := counting(t, 400)
	var wg sync.WaitGroup
	var mu sync.Mutex
	found := 0
	for g := range 8 {
		wg.Go(func() {
			for i := range 50 {
				n := len(s.e.Eval(time.Now(), time.Now(), uid(g*50+i), failure("i")))
				mu.Lock()
				found += n
				mu.Unlock()
				s.e.Evicted()
			}
		})
	}
	wg.Wait()
	if found != 1 {
		t.Errorf("%d findings", found)
	}
}
