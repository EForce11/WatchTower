package spool

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// record returns the bytes of an event on disk.
func record(t testing.TB, seq uint64, ev *synapsev1.Event) []byte {
	t.Helper()
	rec, _, err := encode(ev)
	if err != nil {
		t.Fatal(err)
	}
	seal(rec, seq)
	return rec
}

func scan(t testing.TB, data []byte) (seqs []uint64, sc *scanner) {
	t.Helper()
	sc = &scanner{r: bytes.NewReader(data), end: int64(len(data))}
	for {
		_, seq, err := sc.next()
		if errors.Is(err, io.EOF) {
			return seqs, sc
		}
		if err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, seq)
	}
}

func TestScannerDamage(t *testing.T) {
	a, b, c := record(t, 1, event(1, info, 10)), record(t, 2, event(2, info, 20)), record(t, 3, event(3, info, 30))
	changed := func(rec []byte, at int) []byte {
		rec = slices.Clone(rec)
		rec[at] ^= 1
		return rec
	}
	void := slices.Clone(b)
	copy(void[4:], voidMark)
	huge := slices.Clone(b)
	huge[3] = 0x7f
	for _, tc := range []struct {
		name   string
		parts  [][]byte
		want   []uint64
		bad    int
		lost   uint64
		broken bool
	}{
		{"whole", [][]byte{a, b, c}, []uint64{1, 2, 3}, 0, 0, false},
		{"changed event", [][]byte{a, changed(b, 20), c}, []uint64{1, 3}, 1, 1, false},
		{"changed sequence", [][]byte{a, changed(b, 9), c}, []uint64{1, 3}, 1, 1, false},
		{"changed checksum", [][]byte{a, changed(b, 5), c}, []uint64{1, 3}, 1, 1, false},
		{"two changed", [][]byte{changed(a, 20), changed(b, 20), c}, []uint64{3}, 2, 2, false},
		{"last changed", [][]byte{a, b, changed(c, 20)}, []uint64{1, 2}, 1, 0, false},
		{"changed length", [][]byte{a, changed(b, 0), c}, []uint64{1}, 1, 0, true},
		{"length beyond the limit", [][]byte{a, huge, c}, []uint64{1}, 0, 0, true},
		{"zeros", [][]byte{a, make([]byte, 100)}, []uint64{1}, 0, 0, true},
		{"counted before", [][]byte{a, void, c}, []uint64{1, 3}, 0, 0, false},
		{"sequence falls", [][]byte{a, c, b}, []uint64{1, 3}, 1, 0, false},
		{"sequence repeats", [][]byte{a, a, b}, []uint64{1, 2}, 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, sc := scan(t, slices.Concat(tc.parts...))
			if !slices.Equal(got, tc.want) || len(sc.bad) != tc.bad || sc.lost != tc.lost || sc.broken != tc.broken {
				t.Errorf("got %v, bad %v, lost %d, broken %v", got, sc.bad, sc.lost, sc.broken)
			}
		})
	}
}

func TestDescribe(t *testing.T) {
	at := time.Date(1969, 5, 1, 2, 3, 4, 5, time.UTC)
	for _, ts := range []*timestamppb.Timestamp{nil, timestamppb.New(at), {Seconds: 1 << 60}, {Nanos: -1}, {}} {
		ev := event(1, info, 5)
		ev.Time, ev.Class = ts, web
		data, err := proto.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		class, got := describe(data)
		if class != web || !got.Equal(timeOf(ts)) {
			t.Errorf("%v: got %v, %v", ts, class, got)
		}
	}
	if class, at := describe([]byte{0xff, 0xff}); class != 0 || !at.IsZero() {
		t.Error(class, at)
	}
}
