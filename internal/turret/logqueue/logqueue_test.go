package logqueue

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// output is a log whose reader can stop, and that can fail.
type output struct {
	mu   sync.Mutex
	b    bytes.Buffer
	fail bool
	gate chan struct{} // each write takes one; nil lets all through
}

func (o *output) Write(p []byte) (int, error) {
	if o.gate != nil {
		<-o.gate
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fail {
		return 0, errors.New("boom")
	}
	return o.b.Write(p)
}

func (o *output) setFail(f bool) { o.mu.Lock(); defer o.mu.Unlock(); o.fail = f }

func (o *output) lines() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.SplitAfter(strings.TrimSuffix(o.b.String(), "\n"), "\n")
}

func put(q *Queue, format string, args ...any) { fmt.Fprintf(q, format+"\n", args...) }

func quick(t *testing.T, what string, f func()) {
	t.Helper()
	began := time.Now()
	f()
	if d := time.Since(began); d > 5*time.Second {
		t.Fatalf("%s took %v", what, d)
	}
}

func TestEverythingInOrder(t *testing.T) {
	var o output
	q := New(&o)
	for i := range 5000 {
		put(q, "%d", i)
	}
	q.Close(time.Minute)
	got := o.lines()
	if len(got) != 5000 {
		t.Fatalf("%d lines", len(got))
	}
	for i, l := range got {
		if strings.TrimSpace(l) != fmt.Sprint(i) {
			t.Fatalf("line %d is %q", i, l)
		}
	}
	put(q, "late")
	q.Flush(time.Minute)
	if len(o.lines()) != 5000 {
		t.Fatal("a line after Close was written")
	}
}

func TestFullQueueDropsAndCounts(t *testing.T) {
	o := output{gate: make(chan struct{})}
	q := New(&o)
	quick(t, "writing without a reader", func() {
		for i := range maxLines + 7 {
			put(q, "%d", i)
		}
	})
	o.gate <- struct{}{} // room for one
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		q.mu.Lock()
		n := len(q.lines)
		q.mu.Unlock()
		if n < maxLines {
			break
		}
		if time.Now().After(end) {
			t.Fatal("nothing was written")
		}
	}
	put(q, "after")
	put(q, "lost at the end")
	close(o.gate)
	q.Close(time.Minute)
	got := o.lines()
	if len(got) != maxLines+3 {
		t.Fatalf("%d lines, want %d", len(got), maxLines+3)
	}
	end := got[maxLines-1:]
	if strings.TrimSpace(end[0]) != fmt.Sprint(maxLines-1) || !strings.Contains(end[1], "number=7") ||
		end[2] != "after\n" || !strings.Contains(end[3], "number=1") {
		t.Fatalf("the end is %q", end)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	o := output{gate: make(chan struct{})}
	q := New(&o)
	big := bytes.Repeat([]byte("x"), maxLine+1)
	for range 2 * maxBytes / maxLine {
		if n, err := q.Write(big); n != len(big) || err != nil {
			t.Fatal(n, err)
		}
	}
	q.mu.Lock()
	n, lost := q.bytes, q.lost
	q.mu.Unlock()
	if n != maxBytes || lost != maxBytes/maxLine {
		t.Fatalf("%d bytes, %d lost", n, lost)
	}
	close(o.gate)
	q.Close(time.Minute)
	if l := o.lines()[0]; len(l) != maxLine || !strings.HasSuffix(l, cut) {
		t.Fatalf("a long line has %d bytes and ends with %q", len(l), l[len(l)-20:])
	}
	if q.bytes != 0 {
		t.Fatalf("%d bytes in an empty queue", q.bytes)
	}
}

func TestCloseDoesNotWaitLong(t *testing.T) {
	o := output{gate: make(chan struct{})}
	q := New(&o)
	defer close(o.gate)
	put(q, "x")
	began := time.Now()
	quick(t, "Close", func() { q.Close(50 * time.Millisecond) })
	if d := time.Since(began); d < 50*time.Millisecond {
		t.Fatalf("Close gave up after %v", d)
	}
}

func TestFailedWritesAreCounted(t *testing.T) {
	o := output{fail: true}
	q := New(&o)
	for i := range 3 {
		put(q, "%d", i)
	}
	quick(t, "Flush of a broken log", func() { q.Flush(time.Minute) })
	o.setFail(false)
	put(q, "again")
	q.Close(time.Minute)
	if got := o.lines(); len(got) != 2 || !strings.Contains(got[0], "number=3") || got[1] != "again" {
		t.Fatalf("got %q", got)
	}
}

// The number of lost lines is written alone if no line follows. Close waits for it.
func TestCloseWaitsForTheNumberAlone(t *testing.T) {
	o := output{gate: make(chan struct{})}
	q := New(&o)
	q.mu.Lock()
	q.lost = 7
	q.more.Signal()
	q.mu.Unlock()
	for busy := false; !busy; time.Sleep(time.Millisecond) {
		q.mu.Lock()
		busy = q.busy
		q.mu.Unlock()
	}
	time.AfterFunc(50*time.Millisecond, func() { close(o.gate) })
	q.Close(time.Minute)
	if got := o.lines(); len(got) != 1 || !strings.Contains(got[0], "number=7") {
		t.Fatalf("got %q", got)
	}
}
