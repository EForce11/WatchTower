package spool

import (
	"testing"
	"time"
)

// slowDisk is a disk on which a sync takes until release.
type slowDisk struct {
	disk
	started, release chan struct{}
}

type slowFile struct {
	file
	d *slowDisk
}

func (d *slowDisk) open(name string, flag int) (file, error) {
	f, err := d.disk.open(name, flag)
	if err != nil {
		return nil, err
	}
	return slowFile{f, d}, nil
}

func (f slowFile) Sync() error {
	select {
	case f.d.started <- struct{}{}:
	default:
	}
	<-f.d.release
	return f.file.Sync()
}

func TestAppendDoesNotWaitForSync(t *testing.T) {
	d := &slowDisk{disk: osDisk(t.TempDir()), started: make(chan struct{}), release: make(chan struct{})}
	unlock, err := prepare(string(d.disk.(osDisk)))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	open := d.release
	d.release = make(chan struct{})
	close(d.release)
	s := memSpool(t, d, 4*mib, 10_000, "a", nil)
	d.release = open
	appendAll(t, s, event(0, info, 100))
	done := make(chan error)
	go func() { done <- s.sync() }()
	<-d.started
	for i := 1; i <= 500; i++ { // also new segments and losses
		appendAll(t, s, event(i, info, 100))
		if i%100 == 0 {
			_ = s.Append(event(i, info, maxEvent))
			if err := s.Ack(try(t, s, 10).BatchSeq); err != nil {
				t.Error(err)
			}
		}
	}
	close(open)
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// What was appended is synced within about a second, without Close.
func TestSyncInBackground(t *testing.T) {
	s := realSpool(t, t.TempDir(), 4*mib)
	appendAll(t, s, event(1, info, 100))
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		s.mu.Lock()
		clean := !s.queues[0].segs[0].dirty && !s.queues[0].dirty && s.state.synced == s.state.newest
		s.mu.Unlock()
		if clean {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("not synced")
		}
	}
}

// After a kill the events may be in memory only, and the next process has to
// sync them.
func TestSyncAfterKill(t *testing.T) {
	d := newMemDisk(1)
	s := memSpool(t, d, mib, 2000, "a", nil)
	appendAll(t, s, event(1, info, 100), event(2, high, 100))
	s = memSpool(t, d, mib, 2000, "a", nil)
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	for _, name := range append(segmentNames(s), stateName) {
		if f := d.files[name]; !f.named || len(f.synced) != len(f.data) {
			t.Errorf("%s is not synced", name)
		}
	}
}

func segmentNames(s *Spool) (names []string) {
	for i := range s.queues {
		for _, seg := range s.queues[i].segs {
			names = append(names, seg.name)
		}
	}
	return names
}
