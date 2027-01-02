package spool

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// fill appends events of one severity until the spool has removed or refused
// something.
func fill(t *testing.T, s *Spool, first int, sev synapsev1.Severity, size int) {
	t.Helper()
	before := len(s.gaps)
	for n := 0; len(s.gaps) == before; n++ {
		if n > 10_000 {
			t.Fatal("the spool never fills up")
		}
		_ = s.Append(event(first+n, sev, size))
	}
}

// checkSurvivors wants all critical events and the newest high ones. High ones
// were removed, so nothing lower may be left.
func checkSurvivors(t *testing.T, got []string) {
	t.Helper()
	criticals := 0
	for _, id := range got {
		switch {
		case len(id) < 3 || id[0] == '1' && len(id) == 3:
			t.Errorf("event %s has a lower severity", id)
		case len(id) == 3:
			criticals++
		}
	}
	if criticals != 20 || len(got) < 50 || got[len(got)-1] != "1299" {
		t.Errorf("%d critical ones in %v", criticals, got)
	}
}

func TestLimitRemovesLowestFirst(t *testing.T) {
	d := newMemDisk(1)
	const limit = stateSize + 20_000
	s := memSpool(t, d, limit, 2000, "a", nil)
	for i := range 20 {
		appendAll(t, s, event(i, info, 100), event(100+i, low, 100), event(200+i, critical, 100))
	}
	n := 1000
	for i := range 300 {
		appendAll(t, s, event(n+i, high, 100))
		if d.size() > limit {
			t.Fatalf("%d bytes", d.size())
		}
	}
	got, _ := drain(t, s)
	checkSurvivors(t, got)
	gaps := gapsOf(t, s)
	if len(gaps) != 1 {
		t.Fatalf("gaps %v", gaps)
	}
	g := gaps[0]
	if g.Lost != uint64(360-len(got)) || g.LostClass != login || g.Source != "spool" || g.Reason != reasonFull ||
		!g.From.AsTime().Equal(testTime) || g.To.AsTime().Before(testTime.Add(1000*time.Second)) {
		t.Errorf("gap %v, %d events came", g, len(got))
	}
}

// An event of a lower severity never removes one of a higher severity.
func TestLimitRefusesLowerSeverity(t *testing.T) {
	s := memSpool(t, newMemDisk(1), stateSize+10_000, 2000, "a", nil)
	fill(t, s, 0, critical, 100)
	stored, _ := drain(t, s)
	gapsOf(t, s)
	fill(t, s, 5000, info, 100)
	gapsOf(t, s)
	before := len(s.queues[0].segs)
	large := event(6000, info, 5000)
	large.Class = web
	if s.Append(large) == nil {
		t.Error("no error")
	}
	if len(s.queues[0].segs) != before {
		t.Error("segments were removed for an event that does not fit anyway")
	}
	s.Rewind()
	got, _ := drain(t, s)
	for _, id := range stored {
		if !slices.Contains(got, id) {
			t.Errorf("critical event %s was removed", id)
		}
	}
	for _, g := range gapsOf(t, s) {
		if g.Reason != reasonFull || g.LostClass == web && g.Lost != 1 {
			t.Errorf("gap %v", g)
		}
	}
}

// The segment that is being written goes too, also while Next reads it.
func TestLimitRemovesOpenSegment(t *testing.T) {
	s := memSpool(t, newMemDisk(1), stateSize+4000, 100_000, "a", nil)
	appendAll(t, s, event(1, info, 500), event(2, info, 500), event(3, info, 500))
	b := try(t, s, 1)
	appendAll(t, s, event(4, critical, 3000))
	if err := s.Ack(b.BatchSeq); err != nil {
		t.Errorf("the batch was removed: %v", err)
	}
	if got, _ := drain(t, s); !slices.Equal(got, []string{"4"}) {
		t.Errorf("got %v", got)
	}
	if n, _ := lostIn(gapsOf(t, s), reasonFull); n != 3 {
		t.Errorf("%d counted", n)
	}
}

func TestLimitCountsOnlyUnacknowledged(t *testing.T) {
	s := memSpool(t, newMemDisk(1), stateSize+4000, 100_000, "a", nil)
	appendAll(t, s, event(1, info, 500), event(2, info, 500), event(3, info, 500))
	if err := s.Ack(try(t, s, 2).BatchSeq); err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, event(4, critical, 3000))
	if n, _ := lostIn(gapsOf(t, s), reasonFull); n != 1 {
		t.Errorf("%d counted", n)
	}
}

func TestLowerLimitAtStart(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	for i := range 100 {
		appendAll(t, s, event(i, info, 500))
	}
	s = memSpool(t, d, stateSize+10_000, 2000, "a", nil)
	got, _ := drain(t, s)
	n, _ := lostIn(gapsOf(t, s), reasonFull)
	if d.size() > stateSize+10_000 || len(got)+int(n) != 100 || got[len(got)-1] != "99" {
		t.Errorf("%d bytes, %d counted, got %v", d.size(), n, got)
	}
}

func TestGapWithoutEventTime(t *testing.T) {
	s := memSpool(t, newMemDisk(1), stateSize+1000, 1000, "a", nil)
	ev := event(1, info, 600)
	ev.Time = nil
	appendAll(t, s, ev, event(2, high, 600))
	gaps := gapsOf(t, s)
	if len(gaps) != 1 || !gaps[0].From.AsTime().Equal(testTime) || !gaps[0].To.AsTime().Equal(testTime) {
		t.Errorf("gaps %v", gaps)
	}
}

func TestReportGaps(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	big := func(class synapsev1.EventClass) {
		ev := event(1, info, maxEvent)
		ev.Class = class
		_ = s.Append(ev)
	}
	big(login)
	big(web)
	big(web)
	s = memSpool(t, d, mib, 2000, "a", nil) // a kill does not lose them
	offline := errors.New("offline")
	calls := 0
	err := s.ReportGaps(func(h *synapsev1.Health) error {
		calls++
		if calls == 2 {
			return offline
		}
		big(h.LostClass) // a new loss while the old one is sent
		return nil
	})
	if !errors.Is(err, offline) {
		t.Errorf("got %v", err)
	}
	s = memSpool(t, d, mib, 2000, "a", nil)
	got := map[synapsev1.EventClass]uint64{}
	for _, g := range gapsOf(t, s) {
		got[g.LostClass] += g.Lost
	}
	if len(got) != 2 || got[login] != 1 || got[web] != 2 {
		t.Errorf("got %v", got)
	}
	s = memSpool(t, d, mib, 2000, "a", nil)
	if gaps := gapsOf(t, s); len(gaps) != 0 {
		t.Errorf("reported again: %v", gaps)
	}
}

// All gaps that can be there at once fit in the state.
func TestStateHasRoomForAllGaps(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	late := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	s.mu.Lock()
	for class := range synapsev1.EventClass(200) {
		reasons := []string{reasonFull, reasonDisk, reasonWrite, reasonTooLarge, reasonInvalid, reasonDamaged}
		if class == 0 { // these never have one
			reasons = append(reasons, reasonCut, reasonPower, reasonState)
		}
		for _, reason := range reasons {
			g := gap{Reason: reason, Class: class, Lost: 1 << 63, From: late, To: late}
			s.gaps = add(s.gaps, &g)
			s.sending = add(s.sending, &g)
		}
	}
	s.boot = strings.Repeat("b", 36)
	s.save()
	failed := s.unsaved
	s.mu.Unlock()
	if failed {
		t.Error("the state does not fit")
	}
}

func TestFullDisk(t *testing.T) {
	var log strings.Builder
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", slog.New(slog.NewTextHandler(&log, nil)))
	appendAll(t, s, event(0, info, 100))
	for round := range 2 {
		d.failWrite = errFullD
		if round == 1 {
			d.failTruncate = errIO
		}
		for i := range 50 {
			if s.Append(event(i, info, 100)) == nil {
				t.Fatal("no error")
			}
		}
		d.failWrite, d.failTruncate = nil, nil
		for i := range 2 {
			appendAll(t, s, event(1000+2*round+i, info, 100))
			_ = s.sync()
		}
	}
	if got, _ := drain(t, s); !slices.Equal(got, []string{"0", "1000", "1001", "1002", "1003"}) {
		t.Errorf("got %v", got)
	}
	if n, _ := lostIn(gapsOf(t, s), reasonWrite); n != 100 {
		t.Errorf("%d counted", n)
	}
	lines := troubleNames[troubleWrite]
	if begin, end := strings.Count(log.String(), `"spool: `+lines), strings.Count(log.String(), "over: "+lines); begin != 2 || end != 2 {
		t.Errorf("log: %s", log.String())
	}
	if n := strings.Count(log.String(), " dropped=50\n"); n != 2 {
		t.Errorf("the number of dropped events is %d times in the log, want 2", n)
	}
	if s.used < d.size() {
		t.Errorf("%d bytes used, %d on disk", s.used, d.size())
	}
}

func TestFullDiskAtStart(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	appendAll(t, s, event(1, info, 100))
	d.failWrite = errFullD
	s = memSpool(t, d, mib, 2000, "a", nil)
	if got, _ := drain(t, s); !slices.Equal(got, []string{"1"}) {
		t.Errorf("got %v", got)
	}
	if s.Append(event(2, info, 100)) == nil {
		t.Error("no error")
	}
	d.failWrite = nil
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, event(3, info, 100))
	if got, _ := drain(t, s); !slices.Equal(got, []string{"3"}) {
		t.Errorf("got %v", got)
	}
}

// A failed sync is no loss as long as the events can be read.
func TestFailedSync(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	d.failSync = errIO
	appendAll(t, s, event(1, info, 100))
	if s.sync() == nil {
		t.Error("no error")
	}
	appendAll(t, s, event(2, info, 100))
	d.failSync = nil
	if err := s.sync(); err != nil {
		t.Error(err)
	}
	if got, _ := drain(t, s); !slices.Equal(got, numbers(1, 2)) {
		t.Errorf("got %v", got)
	}
	for _, q := range s.queues {
		for _, seg := range q.segs {
			if f := d.files[seg.name]; seg.dirty || len(f.synced) != len(f.data) {
				t.Errorf("%s is not synced", seg.name)
			}
		}
	}
}

func TestUnreadableSegment(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	appendAll(t, s, event(1, info, 100), event(2, info, 100))
	d.failRead = errIO
	for range readTries - 1 {
		if _, err := s.collect(1, maxBatch); err == nil {
			t.Error("no error")
		}
	}
	if b, err := s.collect(1, maxBatch); b != nil || err != nil {
		t.Errorf("got %v, %v", b, err)
	}
	d.failRead = nil
	appendAll(t, s, event(3, info, 100))
	if got, _ := drain(t, s); !slices.Equal(got, []string{"3"}) {
		t.Errorf("got %v", got)
	}
	if n, _ := lostIn(gapsOf(t, s), reasonDamaged); n != 2 {
		t.Errorf("%d counted", n)
	}
}

// What Core has goes before anything else, whatever its severity.
func TestLimitRemovesAcknowledgedFirst(t *testing.T) {
	s := memSpool(t, newMemDisk(1), stateSize+4000, 100_000, "a", nil)
	appendAll(t, s, event(1, critical, 1500))
	if err := s.Ack(try(t, s, 1).BatchSeq); err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, event(2, info, 1500), event(3, info, 1500))
	if got, _ := drain(t, s); !slices.Equal(got, numbers(2, 3)) {
		t.Errorf("got %v", got)
	}
	if gaps := gapsOf(t, s); len(gaps) != 0 {
		t.Errorf("gaps %v", gaps)
	}
}

// Damage is removed only after it is recorded.
func TestDamageOnFullDiskIsNotForgotten(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	appendAll(t, s, event(1, info, 100), event(2, info, 100))
	f := d.files["1/"+d.names("1")[0]]
	f.data = f.data[:len(f.data)-1]
	d.failWrite = errFullD
	memSpool(t, d, mib, 2000, "a", nil) // is killed before there is space
	d.failWrite = nil
	s = memSpool(t, d, mib, 2000, "a", nil)
	if _, found := lostIn(gapsOf(t, s), reasonCut); !found {
		t.Error("no gap")
	}
}

// If the files over the limit cannot be removed at the start, that is made up
// for without an event.
func TestLowerLimitWhenRemovingFails(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	for i := range 100 {
		appendAll(t, s, event(i, info, 500))
	}
	d.failRemove = errIO
	s = memSpool(t, d, stateSize+10_000, 2000, "a", nil)
	d.failRemove = nil
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	if d.size() > stateSize+10_000 {
		t.Errorf("%d bytes", d.size())
	}
}

// Somebody else fills the disk. Then an event takes the place of lower ones.
func TestFullDiskRemovesLowerSeverity(t *testing.T) {
	for _, full := range []error{unix.ENOSPC, unix.EDQUOT} {
		d := newMemDisk(1)
		s := memSpool(t, d, mib, 1000, "a", nil)
		for i := range 20 {
			appendAll(t, s, event(i, info, 200), event(100+i, low, 200), event(200+i, high, 200))
		}
		infos := len(s.queues[0].segs)
		d.space, d.full = d.size(), full
		appendAll(t, s, event(300, high, 200))
		if got := len(s.queues[0].segs); got != infos-1 {
			t.Errorf("%d info segments, before %d", got, infos)
		}
		gaps := gapsOf(t, s)
		if len(gaps) != 1 || gaps[0].Reason != reasonDisk || gaps[0].Lost == 0 || gaps[0].LostClass != login ||
			!gaps[0].From.AsTime().Equal(testTime) {
			t.Errorf("gaps %v", gaps)
		}

		// With nothing lower left it is dropped, and what is there stays.
		for len(s.queues[0].segs)+len(s.queues[1].segs) > 0 {
			d.space = d.size()
			_ = s.Append(event(400, critical, 200))
		}
		gapsOf(t, s)
		highs := len(s.queues[3].segs)
		d.space = d.size()
		err := s.Append(event(500, high, 900))
		if !errors.Is(err, full) || len(s.queues[3].segs) != highs {
			t.Errorf("%v; %d segments, before %d", err, len(s.queues[3].segs), highs)
		}
		if n, _ := lostIn(gapsOf(t, s), reasonWrite); n != 1 {
			t.Errorf("%d counted", n)
		}
	}
}

// Another error is no reason to remove anything, and one event removes one
// segment at most, also if that does not help.
func TestFullDiskRemovesLittle(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{{unix.EIO, 0}, {unix.ENOSPC, 1}} {
		d := newMemDisk(1)
		s := memSpool(t, d, mib, 1000, "a", nil)
		for i := range 20 {
			appendAll(t, s, event(i, info, 200))
		}
		before := len(s.queues[0].segs)
		d.failWrite = tc.err
		if s.Append(event(100, critical, 200)) == nil {
			t.Error("no error")
		}
		if got := before - len(s.queues[0].segs); got != tc.want {
			t.Errorf("%v: %d segments removed, want %d", tc.err, got, tc.want)
		}
		d.failWrite, d.failRemove = unix.ENOSPC, errIO
		for range 3 { // files that cannot be removed make no room
			_ = s.Append(event(101, critical, 200))
		}
		if got := before - len(s.queues[0].segs); got != tc.want+1 {
			t.Errorf("%v: %d segments given up, want %d", tc.err, got, tc.want+1)
		}
	}
}
