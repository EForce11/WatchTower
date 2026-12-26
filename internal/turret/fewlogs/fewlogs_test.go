package fewlogs

import (
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/EForce11/WatchTower/internal/testenv"
)

func TestLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs testenv.LogBuffer
		l := New(slog.New(slog.NewTextHandler(&logs, nil)), "tests", Burst)
		expect := func(entries, reports int, number string) {
			t.Helper()
			s := logs.String()
			if n := strings.Count(s, "msg=entry"); n != entries {
				t.Fatalf("%d entries, want %d", n, entries)
			}
			if n := strings.Count(s, "left out log entries about tests"); n != reports || !strings.Contains(s, number) {
				t.Fatalf("%d reports, want %d with %q:\n%s", n, reports, number, s)
			}
		}
		flood := func(n int) {
			var wg sync.WaitGroup
			for range n {
				wg.Go(func() { l.Warn("entry", "k", "v") })
			}
			wg.Wait()
		}
		flood(Burst)
		time.Sleep(interval / 2)
		expect(Burst, 0, "k=v")
		flood(1000)
		expect(Burst, 0, "")
		time.Sleep(interval/2 + time.Second) // the report comes although nothing else does
		expect(Burst, 1, "number=1000")
		flood(Burst + 7)
		expect(2*Burst, 1, "")
		time.Sleep(interval + time.Second)
		expect(2*Burst, 2, "number=7")
		time.Sleep(10 * interval)
		flood(Burst)
		time.Sleep(2 * interval)
		expect(3*Burst, 2, "")
	})
}

// One request that is repeated must not hide another one.
func TestOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs testenv.LogBuffer
		l := New(slog.New(slog.NewTextHandler(&logs, nil)), "tests", 3)
		expect := func(want string) {
			t.Helper()
			var got string
			for line := range strings.Lines(logs.String()) {
				_, end, _ := strings.Cut(strings.TrimSpace(line), "msg=")
				got += end + ";"
			}
			if got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
		}
		for range 100 {
			l.WarnOnce("a", "a")
		}
		l.WarnOnce("b", "b")
		expect("a;b;")
		for _, key := range []string{"c", "d", "e"} { // there is room for one
			l.WarnOnce(key, key)
		}
		time.Sleep(interval + time.Second)
		const first = `a;b;c;"left out log entries about tests" number=101;`
		expect(first)
		l.WarnOnce("a", "a")
		expect(first + "a;")
		time.Sleep(2 * interval)
		l.WarnOnce("a", "a")
		expect(first + "a;a;")
	})
}
