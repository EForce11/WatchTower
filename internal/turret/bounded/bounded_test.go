package bounded

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// One call hangs. Nobody waits longer than the limit, nobody starts another one,
// and it works again afterwards.
func TestDoGivesUp(t *testing.T) {
	for name, c := range map[string]*Call{
		"own thread": New("test", 100*time.Millisecond), "shared": NewShared("test", 100*time.Millisecond), // 100 full waits take 10 s
	} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			var runs atomic.Int32
			f := func() (int, error) { runs.Add(1); <-release; return 7, nil }
			if v, err := Do(c, f); v != 0 || !errors.Is(err, ErrNoAnswer) || !strings.Contains(err.Error(), "test") {
				t.Fatalf("Do = %v, %v", v, err)
			}
			began := time.Now()
			for range 100 {
				if _, err := Do(c, f); !errors.Is(err, ErrNoAnswer) {
					t.Fatalf("err = %v", err)
				}
			}
			if d := time.Since(began); d > 5*time.Second || runs.Load() != 1 {
				t.Errorf("100 calls took %v, %d ran", d, runs.Load())
			}
			close(release)
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
				if v, err := Do(c, f); v == 7 && err == nil {
					return
				}
				if time.Now().After(end) {
					t.Fatal("still hangs")
				}
			}
		})
	}
}

// Calls that are only slow wait for each other.
func TestDoWaitsForItsTurn(t *testing.T) {
	c := New("test", 20*time.Second)
	done := make(chan error)
	for range 10 {
		go func() {
			_, err := Do(c, func() (int, error) { time.Sleep(time.Millisecond); return 0, nil })
			done <- err
		}()
	}
	for range 10 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestDoReturnsErrorsAndPanics(t *testing.T) {
	c, boom := New("test", 10*time.Second), errors.New("boom")
	if _, err := Do(c, func() (int, error) { return 0, boom }); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	if _, err := Do(c, func() (int, error) { panic("bang") }); err == nil || !strings.Contains(err.Error(), "bang") {
		t.Errorf("err = %v", err)
	}
	if v, err := Do(c, func() (int, error) { return 1, nil }); v != 1 || err != nil {
		t.Errorf("Do = %v, %v", v, err)
	}
}
