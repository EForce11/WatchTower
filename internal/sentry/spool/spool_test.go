package spool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const mib = 1 << 20

func TestOrderAcrossSeverities(t *testing.T) {
	s := realSpool(t, t.TempDir(), 4*mib)
	for i := 1; i <= 100; i++ {
		ev := event(i, synapsev1.Severity(i%7), 50)
		// The clock jumps back and forward; the order stays.
		ev.Time = timestamppb.New(testTime.Add(time.Duration(i%3-1) * 24 * time.Hour))
		appendAll(t, s, ev)
	}
	got, _ := drain(t, s)
	if !slices.Equal(got, numbers(1, 100)) {
		t.Errorf("got %v", got)
	}
}

func TestEventComesBackUnchanged(t *testing.T) {
	s := realSpool(t, t.TempDir(), 4*mib)
	want := event(1, high, 50)
	want.Attrs = map[string]string{"a": "b"}
	appendAll(t, s, want)
	if b := next(t, s, 1); !proto.Equal(b.Events[0], want) {
		t.Errorf("got %v", b.Events[0])
	}
}

func TestRestart(t *testing.T) {
	for _, end := range []struct {
		name string
		do   func(*Spool)
	}{{"close", func(s *Spool) { _ = s.Close() }}, {"kill", abandon}} {
		t.Run(end.name, func(t *testing.T) {
			dir := t.TempDir()
			s := realSpool(t, dir, 4*mib)
			for i := 1; i <= 20; i++ {
				appendAll(t, s, event(i, synapsev1.Severity(i%5+1), 50))
			}
			first := next(t, s, 8)
			end.do(s)

			s = realSpool(t, dir, 4*mib)
			if got, _ := drain(t, s); !slices.Equal(got, numbers(1, 20)) {
				t.Errorf("without an acknowledgment: %v", got)
			}
			if err := s.Ack(first.BatchSeq); err != nil {
				t.Fatal(err)
			}
			end.do(s)

			s = realSpool(t, dir, 4*mib)
			appendAll(t, s, event(21, info, 50))
			got, seq := drain(t, s)
			if !slices.Equal(got, numbers(9, 21)) {
				t.Errorf("after one: %v", got)
			}
			if seq <= first.BatchSeq {
				t.Errorf("sequence %d after %d", seq, first.BatchSeq)
			}
			if gaps := gapsOf(t, s); len(gaps) != 0 {
				t.Errorf("gaps: %v", gaps)
			}
		})
	}
}

func TestNextLimitsBytes(t *testing.T) {
	s := realSpool(t, t.TempDir(), 4*mib)
	for i := range 20 {
		appendAll(t, s, event(i, info, 10<<10))
	}
	b, err := s.Next(t.Context(), 100, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	if n := proto.Size(b); n > 32<<10 || len(b.Events) < 2 {
		t.Errorf("%d events in %d bytes", len(b.Events), n)
	}
	if b, err := s.Next(t.Context(), 100, 1); err != nil || len(b.Events) != 1 {
		t.Errorf("%d events, %v, want one whatever its size", len(b.GetEvents()), err)
	}
}

func TestAck(t *testing.T) {
	s := realSpool(t, t.TempDir(), 4*mib)
	for i := 1; i <= 9; i++ {
		appendAll(t, s, event(i, info, 50))
	}
	a, b := next(t, s, 3), next(t, s, 3)
	if err := s.Ack(b.BatchSeq + 1); err == nil {
		t.Error("a sequence that was not sent was accepted")
	}
	s.Rewind()
	if got := next(t, s, 3); got.BatchSeq != a.BatchSeq {
		t.Errorf("the wrong acknowledgment changed something: %d", got.BatchSeq)
	}
	// The answer to b comes after Rewind.
	if err := s.Ack(b.BatchSeq); err != nil {
		t.Error(err)
	}
	if err := s.Ack(a.BatchSeq); err != nil {
		t.Errorf("an old one: %v", err)
	}
	if got, _ := drain(t, s); !slices.Equal(got, numbers(7, 9)) {
		t.Errorf("got %v", got)
	}
	s.Rewind()
	if got, _ := drain(t, s); !slices.Equal(got, numbers(7, 9)) {
		t.Errorf("after Rewind: %v", got)
	}
}

func TestAckRemovesSegments(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 1000, "a", nil)
	for i := 1; i <= 50; i++ {
		appendAll(t, s, event(i, info, 100))
	}
	_, seq := drain(t, s)
	before := len(d.names("1"))
	if err := s.Ack(seq); err != nil {
		t.Fatal(err)
	}
	if after := len(d.names("1")); before < 5 || after != 1 || s.used != d.size() {
		t.Errorf("%d files before, %d after; %d bytes used, %d on disk", before, after, s.used, d.size())
	}
}

func TestBatchLimits(t *testing.T) {
	s := realSpool(t, t.TempDir(), 16*mib)
	for i := 1; i <= 12; i++ {
		appendAll(t, s, event(i, info, 250<<10))
	}
	total := 0
	for total < 12 {
		b := next(t, s, 100)
		b.AgentId = strings.Repeat("a", 36)
		if n := proto.Size(b); n > maxBatch || len(b.Events) > 4 {
			t.Errorf("a batch of %d events has %d bytes", len(b.Events), n)
		}
		total += len(b.Events)
	}
	appendAll(t, s, event(13, info, 1), event(14, info, 1))
	if b := next(t, s, 0); len(b.Events) != 1 {
		t.Errorf("%d events", len(b.Events))
	}
}

func TestAppendRefusesAndCounts(t *testing.T) {
	s := realSpool(t, t.TempDir(), 4*mib)
	big, broken := event(1, high, maxEvent), event(2, high, 1)
	broken.Attrs = map[string]string{"a": "\xff"}
	if s.Append(big) == nil || s.Append(broken) == nil {
		t.Error("no error")
	}
	gaps := gapsOf(t, s)
	for _, reason := range []string{reasonTooLarge, reasonInvalid} {
		if n, _ := lostIn(gaps, reason); n != 1 {
			t.Errorf("%s: %d", reason, n)
		}
	}
	largest := event(3, high, 0)
	largest.RawExcerpt = strings.Repeat("x", maxEvent-proto.Size(largest)-4)
	if n := proto.Size(largest); n != maxEvent {
		t.Fatalf("size %d", n)
	}
	appendAll(t, s, largest)
	if b := next(t, s, 1); !proto.Equal(b.Events[0], largest) {
		t.Error("the largest event changed")
	}
}

func TestNextWaits(t *testing.T) {
	s := realSpool(t, t.TempDir(), 4*mib)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	wait := func(ctx context.Context) { _, err := s.Next(ctx, 1, maxBatch); done <- err }
	stillWaits := func() {
		t.Helper()
		select {
		case err := <-done:
			t.Fatalf("Next returned: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	go wait(ctx)
	stillWaits()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	go wait(context.Background())
	stillWaits()
	appendAll(t, s, event(1, info, 1))
	if err := <-done; err != nil {
		t.Error(err)
	}
	go wait(context.Background())
	stillWaits()
	s.Rewind()
	if err := <-done; err != nil {
		t.Errorf("after Rewind: %v", err)
	}
	go wait(context.Background())
	stillWaits()
	if err := s.Close(); err != nil {
		t.Error(err)
	}
	wantClosed(t, "Next that waits", <-done)
	_, err := s.Next(context.Background(), 1, maxBatch)
	wantClosed(t, "Next", err)
	wantClosed(t, "Append", s.Append(event(2, info, 1)))
	wantClosed(t, "Ack", s.Ack(1))
	wantClosed(t, "ReportGaps", s.ReportGaps(nil))
	s.Rewind()
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestConcurrentUse(t *testing.T) {
	s := realSpool(t, t.TempDir(), 64*mib)
	const writers, each = 4, 3000
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				if err := s.Append(event(w*each+i, synapsev1.Severity(i%5+1), 100)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	seen := map[string]bool{}
	for len(seen) < writers*each && !t.Failed() {
		b := next(t, s, 100)
		for _, ev := range b.Events {
			if seen[ev.EventId] {
				t.Errorf("event %s came twice", ev.EventId)
			}
			seen[ev.EventId] = true
		}
		if err := s.Ack(b.BatchSeq); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if err := s.ReportGaps(func(h *synapsev1.Health) error { return fmt.Errorf("gap %v", h) }); err != nil {
		t.Error(err)
	}
}

// The sequence must rise above every number that was used, also those that a
// power failure took from the disk.
func TestSequenceAfterPowerFailure(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 10000, "a", nil)
	appendAll(t, s, event(1, info, 10))
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	for i := range step + 5 {
		appendAll(t, s, event(i+2, info, 0))
	}
	used := s.next - 1
	for _, f := range d.files { // all that was not synced is gone
		f.data = slices.Clone(f.synced)
	}
	s = memSpool(t, d, mib, 10000, "b", nil)
	if s.next <= used {
		t.Errorf("goes on with %d, but %d was used", s.next, used)
	}
	if _, found := lostIn(gapsOf(t, s), reasonPower); !found {
		t.Error("no gap says that something may be missing")
	}
}

func TestSequenceNeedsSyncedBound(t *testing.T) {
	d := newMemDisk(1)
	d.failSync = errIO
	s := memSpool(t, d, mib, 10000, "a", nil)
	if s.Append(event(1, info, 1)) == nil {
		t.Error("a number was used without a synced bound")
	}
	d.failSync = nil
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, event(2, info, 1))
	s.mu.Lock()
	s.next = s.usable + 1
	s.mu.Unlock()
	if s.Append(event(3, info, 1)) == nil {
		t.Error("a number above the bound was used")
	}
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, event(4, info, 1))
	if n, _ := lostIn(gapsOf(t, s), reasonWrite); n != 2 {
		t.Errorf("%d counted", n)
	}
}

// Core would drop the events of a spool that begins again with low numbers.
func TestSequenceWithoutState(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 10000, "a", nil)
	appendAll(t, s, event(1, info, 1), event(2, info, 1))
	used := s.next - 1
	stored := maps.Clone(d.files)
	later := testTime.Add(time.Minute)

	clear(d.files) // somebody removed the folder
	s, err := memSpoolAt(later, d, mib, 10000, "a", nil)
	if err != nil || s.next <= used {
		t.Errorf("empty folder: %v, next %d, used %d", err, s.next, used)
	}
	if gaps := gapsOf(t, s); len(gaps) != 0 {
		t.Errorf("a first start reports %v", gaps)
	}

	d.files = stored
	for i := range d.files[stateName].data {
		d.files[stateName].data[i] |= 1
	}
	// The clock was set back, so only the stored events show the numbers.
	s, err = memSpoolAt(time.Unix(0, 0), d, mib, 10000, "a", nil)
	if err != nil || s.next <= used+lead {
		t.Errorf("damaged state: %v, next %d, used %d", err, s.next, used)
	}
	if got, _ := drain(t, s); !slices.Equal(got, numbers(1, 2)) {
		t.Errorf("got %v", got)
	}
	if _, found := lostIn(gapsOf(t, s), reasonState); !found {
		t.Error("no gap says that the state is lost")
	}
}

func TestEveryCutOfTheLastRecord(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 10000, "a", nil)
	appendAll(t, s, event(1, info, 10), event(2, info, 10))
	whole := s.queues[0].segs[0].size
	appendAll(t, s, event(3, info, 10))
	name := "1/" + d.names("1")[0]
	state, data := d.files[stateName].data, d.files[name].data
	for size := whole + 1; size < int64(len(data)); size++ {
		d := newMemDisk(1)
		d.files[stateName] = &memFile{data: slices.Clone(state)}
		d.files[name] = &memFile{data: slices.Clone(data[:size])}
		for range 2 { // the second start finds nothing left to complain about
			s := memSpool(t, d, mib, 10000, "a", nil)
			if got, _ := drain(t, s); !slices.Equal(got, numbers(1, 2)) {
				t.Fatalf("cut at %d: %v", size, got)
			}
		}
		s := memSpool(t, d, mib, 10000, "a", nil)
		appendAll(t, s, event(4, info, 10))
		if got, _ := drain(t, s); !slices.Equal(got, []string{"1", "2", "4"}) {
			t.Fatalf("cut at %d, then appended: %v", size, got)
		}
		gaps := gapsOf(t, s)
		if _, found := lostIn(gaps, reasonCut); !found || len(gaps) != 1 {
			t.Fatalf("cut at %d: gaps %v", size, gaps)
		}
	}
}

func TestChangedByte(t *testing.T) {
	for _, when := range []string{"stopped", "running"} {
		t.Run(when, func(t *testing.T) {
			d := newMemDisk(1)
			s := memSpool(t, d, mib, 10000, "a", nil)
			appendAll(t, s, event(1, info, 10), event(2, info, 10), event(3, info, 10))
			data := d.files["1/"+d.names("1")[0]].data
			data[len(data)/2] ^= 1
			total := uint64(0)
			for range 3 {
				if when == "stopped" {
					s = memSpool(t, d, mib, 10000, "a", nil)
				}
				s.Rewind()
				if got, _ := drain(t, s); !slices.Equal(got, []string{"1", "3"}) {
					t.Errorf("got %v", got)
				}
				n, _ := lostIn(gapsOf(t, s), reasonDamaged)
				total += n
			}
			if total != 1 {
				t.Errorf("%d counted", total)
			}
		})
	}
}

// Next must not read past the damage of a running spool, but what is appended
// later must still come.
func TestBrokenTailWhileRunning(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 10000, "a", nil)
	appendAll(t, s, event(1, info, 10), event(2, info, 10), event(3, info, 10))
	data := d.files["1/"+d.names("1")[0]].data
	data[len(data)/3+3] = 0xff // the length of the second
	got, _ := drain(t, s)
	appendAll(t, s, event(4, info, 10))
	more, _ := drain(t, s)
	if got = append(got, more...); !slices.Equal(got, []string{"1", "4"}) {
		t.Errorf("got %v", got)
	}
	if n, _ := lostIn(gapsOf(t, s), reasonDamaged); n != 2 {
		t.Errorf("%d counted", n)
	}
}

func TestSecondProcessIsRefused(t *testing.T) {
	dir := t.TempDir()
	s := realSpool(t, dir, 4*mib)
	if _, err := Open(dir, 4*mib, nil); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("got %v", err)
	}
	_ = s.Close()
	realSpool(t, dir, 4*mib)
}

func TestFilesAndFolders(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "spool")
	s := realSpool(t, dir, 4*mib)
	appendAll(t, s, event(1, info, 1), event(2, critical, 1))
	_ = s.Close()
	check := func(name string, want os.FileMode) {
		t.Helper()
		st, err := os.Lstat(name)
		if err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: %v, %v", name, st.Mode(), err)
		}
	}
	check(dir, 0o700)
	check(filepath.Join(dir, stateName), 0o600)
	for i := range queues {
		check(filepath.Join(dir, folder(i)), 0o700)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*", "*.seg"))
	if len(files) != 2 {
		t.Errorf("files: %v", files)
	}
	for _, f := range files {
		check(f, 0o600)
	}
}

func TestUnknownFilesAndLinks(t *testing.T) {
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "outside")
	s := realSpool(t, dir, 4*mib)
	_ = s.Close()
	secret := record(t, 5, event(5, info, 1))
	if err := os.WriteFile(outside, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, segmentName("1", 5))
	unknown := []string{filepath.Join(dir, "notes"), filepath.Join(dir, "1", "5.seg"), filepath.Join(dir, "1", "+0000000000000000005.seg")}
	for _, name := range unknown {
		if err := os.WriteFile(name, secret, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s, err := Open(dir, 4*mib, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := drain(t, s); len(got) != 0 {
		t.Errorf("got %v", got)
	}
	_ = s.Close()
	for _, name := range append(unknown, outside) {
		if data, err := os.ReadFile(name); err != nil || !bytes.Equal(data, secret) {
			t.Errorf("%s was touched: %v", name, err)
		}
		if name != outside && !strings.Contains(log.String(), filepath.Base(name)) {
			t.Errorf("%s is not in the log: %s", name, log.String())
		}
	}
	if _, err := os.Lstat(link); err != nil {
		t.Error(err)
	}
}

func TestLinkedFolderOrStateIsRefused(t *testing.T) {
	for _, name := range []string{"", "1", stateName} {
		dir, target := filepath.Join(t.TempDir(), "spool"), t.TempDir()
		if name != "" {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(dir, 4*mib, nil); err == nil {
			_ = s.Close()
			t.Errorf("a link at %q was followed", name)
		}
	}
}

func TestSmallLimitIsRefused(t *testing.T) {
	if _, err := Open(t.TempDir(), minBytes-1, nil); err == nil {
		t.Error("no error")
	}
}
