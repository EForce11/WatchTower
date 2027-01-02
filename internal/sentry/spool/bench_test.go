package spool

import (
	"log/slog"
	"os"
	"runtime"
	"testing"
	"time"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func BenchmarkAppend(b *testing.B) {
	s := realSpool(b, b.TempDir(), 256*mib)
	ev := event(1, info, 200)
	for b.Loop() {
		_ = s.Append(ev) // the limit removes old ones
	}
}

// BenchmarkRefuse is what a flood costs that the spool has no room for.
func BenchmarkRefuse(b *testing.B) {
	s := realSpool(b, b.TempDir(), 2*mib)
	for s.used+300 < s.maxBytes {
		_ = s.Append(event(1, critical, 200))
	}
	ev := event(1, info, 400)
	for b.Loop() {
		if s.Append(ev) == nil {
			b.Fatal("there was room")
		}
	}
}

func BenchmarkNext(b *testing.B) {
	s := realSpool(b, b.TempDir(), 256*mib)
	for i := range 100_000 {
		_ = s.Append(event(i, synapsev1.Severity(i%5+1), 200))
	}
	b.ResetTimer()
	for n := 0; n < b.N; {
		batch := try(b, s, 1000)
		if batch == nil {
			s.Rewind()
			continue
		}
		n += len(batch.Events)
	}
}

// TestFullSpool measures a full spool of the default size, and that opening it
// does not take its size in memory.
func TestFullSpool(t *testing.T) {
	size := int64(32 * mib)
	if os.Getenv("WT_SPOOL_FULL") != "" {
		size = 256 * mib
	}
	dir := t.TempDir()
	s := realSpool(t, dir, size)
	n := 0
	for ; s.used < size-mib; n++ {
		appendAll(t, s, event(n, synapsev1.Severity(n%5+1), 200))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	s, err := Open(dir, size, slog.New(slog.DiscardHandler))
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	try(t, s, 1000)
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("%d events, %d MiB: opened in %v, allocated %d KiB; in use while reading: %d KiB",
		n, size/mib, took, allocated>>10, (int64(after.HeapAlloc)-int64(before.HeapAlloc))>>10)
	if allocated > 4*mib {
		t.Errorf("opening allocated %d bytes", allocated)
	}
}
