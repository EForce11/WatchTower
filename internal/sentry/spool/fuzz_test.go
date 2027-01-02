package spool

import (
	"slices"
	"testing"
)

// FuzzOpenSegment opens a spool with any bytes as a segment.
func FuzzOpenSegment(f *testing.F) {
	a, b, c := record(f, 1, event(1, info, 10)), record(f, 2, event(2, info, 20)), record(f, 9, event(3, info, 30))
	void := slices.Clone(b)
	copy(void[4:], voidMark)
	changed := slices.Clone(b)
	changed[20] ^= 1
	f.Add(slices.Concat(a, b, c))
	f.Add(slices.Concat(a, changed, c))
	f.Add(slices.Concat(a, void, c[:len(c)-3]))
	f.Add(slices.Concat(a, make([]byte, 600), c))
	f.Add(record(f, maxSequence, event(1, info, 1)))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		d := newMemDisk(1)
		name := segmentName("1", 1)
		d.files[name] = &memFile{data: slices.Clone(data)}
		s := memSpool(t, d, 64*mib, mib, "a", nil)
		first, seq := drain(t, s)
		damage := len(s.gaps)

		// The second start finds the same events and no new damage.
		lost := s.gaps
		s = memSpool(t, d, 64*mib, mib, "a", nil)
		again, _ := drain(t, s)
		if !slices.Equal(first, again) || len(s.gaps) != damage {
			t.Errorf("first %q, %v; then %q, %v", first, lost, again, s.gaps)
		}
		for i := range s.gaps {
			if s.gaps[i].Lost != lost[i].Lost {
				t.Errorf("counted again: %v, before %v", s.gaps[i], lost[i])
			}
		}
		if err := s.Append(event(7, info, 1)); err != nil {
			t.Fatal(err)
		}
		if got := try(t, s, 1); got == nil || got.Events[0].EventId != "7" || got.BatchSeq <= seq {
			t.Errorf("after an append: %v", got)
		}
	})
}
