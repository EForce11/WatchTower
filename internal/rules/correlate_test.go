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
	return &feed{e: mustCompile(t, outcome(1, "failure"), corr(2, fmt.Sprintf("type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: %d }", n), 1))}
}

// checkState checks what must always hold for the state of an engine.
func checkState(tb testing.TB, e *Engine) {
	tb.Helper()
	groups, times := 0, 0
	for _, r := range e.rules {
		if r.corr == nil {
			continue
		}
		var newer *group
		for g := r.corr.newest; g != nil; newer, g = g, g.older {
			if g.newer != newer || newer != nil && (newer.used < g.used || newer.last < g.last) || e.groups[g.key] != g {
				tb.Fatal("the list of groups is damaged")
			}
			checkGroup(tb, g)
			groups++
			times += cap(g.times)
		}
		if r.corr.oldest != newer {
			tb.Fatal("the end of the list of groups is wrong")
		}
	}
	if groups != len(e.groups) || times != e.times || groups > e.maxGroups || times > e.maxTimes {
		tb.Fatalf("%d groups with %d times, but %d and %d are counted", groups, times, len(e.groups), e.times)
	}
}

func checkGroup(tb testing.TB, g *group) {
	tb.Helper()
	if g.fired && g.ids != nil {
		tb.Fatal("a group keeps ids that no finding needs")
	}
	need := g.corr.need
	if cap(g.times) > need || cap(g.hashes) > need || cap(g.ids) > maxIDs {
		tb.Fatalf("a group keeps %d times, %d values and %d ids", cap(g.times), cap(g.hashes), cap(g.ids))
	}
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
	s := feed{e: mustCompile(t, outcome(1, "failure"), corr(2, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gt: 2 }", 1))}
	for i, want := range []string{"", "", "C2"} {
		if got := s.at(0, failure("i")); got != want {
			t.Errorf("event %d: got %q", i, got)
		}
	}
}

// An event that matches two of the rules is one event.
func TestEventCountsOnce(t *testing.T) {
	s := feed{e: mustCompile(t, outcome(1, "failure"), outcome(3, "fail*"), corr(2, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }", 1, 3))}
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
		!f.First.Equal(t0) || !f.Last.Equal(t0.Add(30*sec)) ||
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
		if got := s.at(0, Fields{"auth.outcome": "failure"}) + s.at(0, failure("")); got != "" {
			t.Fatal("events without an address are counted")
		}
	}
	if len(s.e.groups) != 0 {
		t.Error("events without an address have a group")
	}
}

func TestTimeOfTheEvent(t *testing.T) {
	s := counting(t, 2)
	now := time.Hour
	s.full(now, now-61*sec, failure("old"))
	if got := s.full(now, now-61*sec, failure("old")); got != nil {
		t.Error("events older than the window count")
	}
	s.full(now, now-60*sec, failure("edge"))
	if got := s.full(now, now-60*sec, failure("edge")); titles(got) != "C2" {
		t.Error("events as old as the window do not count")
	}
	s.full(now, now+1000*time.Hour, failure("future"))
	if got := s.full(now+61*sec, now, failure("future")); got != nil {
		t.Error("an event from the future counts for longer than the window")
	}
	s.full(now+62*sec, now+1000*time.Hour, failure("future"))
	if got := s.full(now+63*sec, now+2000*time.Hour, failure("future")); titles(got) != "C2" {
		t.Error("events from the future do not count by their arrival")
	}
	s.e.Eval(t0.Add(now+64*sec), time.Time{}, uid(1), failure("none"))
	if got := s.e.Eval(t0.Add(now+64*sec), time.Time{}, uid(2), failure("none")); titles(got) != "C2" {
		t.Error("events without a time do not count")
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
		return Fields{"auth.outcome": "failure", "src.ip": "i", "user.name": name}
	}
	s := feed{e: mustCompile(t, outcome(1, "failure"), corr(2, "type: value_count, group-by: [src.ip], timespan: 60s, condition: { field: user.name, gte: 3 }", 1))}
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
	s := feed{e: mustCompile(t, outcome(1, "failure"), corr(2, "type: value_count, group-by: [src.ip], timespan: 60s, condition: { field: http.path, gte: 1000 }", 1))}
	got := ""
	for i := range 1000 {
		got = s.at(0, Fields{"auth.outcome": "failure", "src.ip": "i", "http.path": fmt.Sprint(i)})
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
	} {
		s := feed{e: mustCompile(t, outcome(1, a), outcome(2, b), outcome(3, c),
			corr(4, "type: "+tc.kind+", group-by: [src.ip], timespan: 60s", 1, 2, 3))}
		got := -1
		for i, v := range tc.steps {
			if s.at(time.Duration(i*tc.gap)*sec, Fields{"auth.outcome": v, "src.ip": "i"}) != "" {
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
	s := feed{e: mustCompile(t, outcome(1, "x"), outcome(2, "x*"), corr(3, "type: temporal_ordered, group-by: [src.ip], timespan: 60s", 1, 2))}
	ev := Fields{"auth.outcome": "x", "src.ip": "i"}
	if s.at(0, ev) != "" || s.at(0, ev) != "C3" {
		t.Error("wrong")
	}
}

// loginAfterFailures compiles a brute force C3 and a success after it, C4.
func loginAfterFailures(t *testing.T) *feed {
	t.Helper()
	return &feed{e: mustCompile(t, outcome(1, "failure"), outcome(2, "success"),
		corr(3, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 5 }", 1)+"custom: { generate: true }\n",
		corr(4, "type: temporal_ordered, group-by: [src.ip], timespan: 10m", 3, 2))}
}

// The attack gives its finding at the start, but lasts longer than the window
// of the outer rule.
func TestLoginAfterALongAttack(t *testing.T) {
	s := loginAfterFailures(t)
	at, found := time.Duration(0), 0
	for ; at < 3*time.Hour; at += 10 * sec {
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
	s := feed{e: mustCompile(t, outcome(1, "failure"),
		corr(2, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 3 }", 1),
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
	s := feed{e: mustCompile(t, outcome(1, "failure"), corr(2, "type: event_count, group-by: [user.name, src.ip], timespan: 60s, condition: { gte: 2 }", 1))}
	for _, p := range [][3]string{{"a|b", "c", ""}, {"a", "b|c", ""}, {"ab", "c", ""}, {"a", "bc", ""}, {"c", "a|b", ""}, {"b", "c", "a"}, {"a\x00", "c", ""}, {"a", "\x00c", ""}} {
		if s.at(0, Fields{"auth.outcome": "failure", "user.name": p[0], "src.ip": p[1], "attrs.source_trust": p[2]}) != "" {
			t.Errorf("%q has the group of another", p)
		}
	}
}

func TestGroupValuesAreBounded(t *testing.T) {
	s := feed{e: mustCompile(t, outcome(1, "failure"), corr(2, "type: event_count, group-by: [user.name], timespan: 60s, condition: { gte: 2 }", 1))}
	long := "x" + strings.Repeat("é", 4000)
	s.at(0, Fields{"auth.outcome": "failure", "user.name": long})
	if s.at(0, Fields{"auth.outcome": "failure", "user.name": long + "x"}) != "" {
		t.Error("only the start of the value decides")
	}
	got := s.full(0, 0, Fields{"auth.outcome": "failure", "user.name": long})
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

// The limit is for all rules together, and the oldest of all goes first.
func TestEvictionOverRules(t *testing.T) {
	s := feed{e: mustCompile(t, outcome(1, "failure"), outcome(2, "success"),
		corr(3, "type: event_count, group-by: [src.ip], timespan: 1h, condition: { gte: 2 }", 1),
		corr(4, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }", 2))}
	s.e.maxGroups = 3
	s.at(0, failure("a"))
	s.at(0, success("a"))
	s.at(0, failure("b"))
	s.at(0, success("b")) // evicts the failure of a
	if s.e.Evicted() != 1 || s.at(0, success("a")) != "C4" {
		t.Error("the wrong group was evicted")
	}
	// The window of the successes is over: they make room first.
	s.at(61*sec, failure("c"))
	s.at(61*sec, failure("d"))
	if s.e.Evicted() != 1 || s.at(61*sec, failure("b")) != "C3" {
		t.Errorf("a group was lost although others were over, evicted %d", s.e.Evicted())
	}
	checkState(t, s.e)
}

// One event can need more room than the two groups that each event removes.
func TestGroupsThatAreOverAreNotEvicted(t *testing.T) {
	texts := []string{outcome(1, "failure"), outcome(2, "success"),
		corr(3, "type: event_count, group-by: [src.ip], timespan: 60s, condition: { gte: 2 }", 1)}
	for i := range 5 {
		texts = append(texts, corr(4+i, "type: event_count, group-by: [src.ip], timespan: 1h, condition: { gte: 2 }", 2))
	}
	s := feed{e: mustCompile(t, texts...)}
	s.e.maxGroups = 10
	for i := range 10 {
		s.at(0, failure(fmt.Sprint(i)))
	}
	s.at(61*sec, success("i"))
	if s.e.Evicted() != 0 || len(s.e.groups) != 10 {
		t.Errorf("%d evicted, %d groups", s.e.Evicted(), len(s.e.groups))
	}
	checkState(t, s.e)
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
		s.at(61*sec, success("x")) // counts for nothing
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
