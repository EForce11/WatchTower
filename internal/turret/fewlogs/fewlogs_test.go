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
		l := New(slog.New(slog.NewTextHandler(&logs, nil)), "tests")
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
		flood(burst)
		time.Sleep(interval / 2)
		expect(burst, 0, "k=v")
		flood(1000)
		expect(burst, 0, "")
		time.Sleep(interval/2 + time.Second) // the report comes although nothing else does
		expect(burst, 1, "number=1000")
		flood(burst + 7)
		expect(2*burst, 1, "")
		time.Sleep(interval + time.Second)
		expect(2*burst, 2, "number=7")
		time.Sleep(10 * interval)
		flood(burst)
		time.Sleep(2 * interval)
		expect(3*burst, 2, "")
	})
}
