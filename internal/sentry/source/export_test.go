package source

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func binaryField(name, value string) string {
	return name + "\n" + string(binary.LittleEndian.AppendUint64(nil, uint64(len(value)))) + value + "\n"
}

func readAll(t *testing.T, in string) ([]map[string]string, error) {
	t.Helper()
	var got []map[string]string
	err := ReadExport(strings.NewReader(in), func(f map[string][]byte) error {
		m := map[string]string{}
		for k, v := range f {
			m[k] = string(v)
		}
		got = append(got, m)
		return nil
	})
	return got, err
}

func TestReadExport(t *testing.T) {
	got, err := readAll(t, "A=1\nMESSAGE=a=b\nEMPTY=\n\n\n"+
		binaryField("MESSAGE", "two\nlines\n\nB=forged")+"B=2\n\n"+
		"lower=x\nWITH SPACE=x\n=x\n"+binaryField("bad-name", "x\nB=forged\n")+strings.Repeat("N", 65)+"=x\nC=3\n\n"+
		"R=1\n"+binaryField("R", "2")+"R=3\n\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []map[string]string{
		{"A": "1", "MESSAGE": "a=b", "EMPTY": ""},
		{"MESSAGE": "two\nlines\n\nB=forged", "B": "2"},
		{"C": "3"},
		{"R": "1\n2\n3"}, // repeated: joined, so that it equals no trusted value
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestReadExportEndsInsideEntry(t *testing.T) {
	for _, in := range []string{
		"A=1", "A=1\n", "MESSAGE", "MESSAGE\n\x05\x00", "MESSAGE\n\x05\x00\x00\x00\x00\x00\x00\x00ab",
	} {
		got, err := readAll(t, "Z=0\n\n"+in)
		if !errors.Is(err, io.ErrUnexpectedEOF) || len(got) != 1 {
			t.Errorf("%q: got %d entries and %v, want the complete one and io.ErrUnexpectedEOF", in, len(got), err)
		}
	}
	if _, err := readAll(t, "MESSAGE\n\x01\x00\x00\x00\x00\x00\x00\x00abA=1\n\n"); !errors.Is(err, errExport) {
		t.Errorf("no newline after binary data: got %v", err)
	}
	if _, err := readAll(t, strings.Repeat("N", 1<<20)+"\n\n"); !errors.Is(err, errExport) {
		t.Errorf("endless name: got %v", err)
	}
}

func TestReadExportStopsAtError(t *testing.T) {
	stop := errors.New("stop")
	n := 0
	err := ReadExport(strings.NewReader("A=1\n\nA=2\n\n"), func(map[string][]byte) error { n++; return stop })
	if !errors.Is(err, stop) || n != 1 {
		t.Errorf("got %v after %d entries", err, n)
	}
}

func TestReadExportLimits(t *testing.T) {
	long := strings.Repeat("x", 100<<10)
	var many strings.Builder
	for i := range 80 {
		many.WriteString("F" + strconv.Itoa(i) + "=v\n")
	}
	in := "T=" + long + "\n" + binaryField("B", long) + "E=" + strings.Repeat("x", maxField) + "\nR=" + long + "\nR=y\nOK=1\n\n" + many.String() + "\nLAST=1\n\n"
	var x exportReader
	var got []map[string][]byte
	if err := x.read(strings.NewReader(in), func(f map[string][]byte) error { got = append(got, f); return nil }); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"T", "B", "E", "R"} {
		if n := len(got[0][name]); n != maxField {
			t.Errorf("%s has %d bytes, want %d", name, n, maxField)
		}
	}
	if string(got[0]["OK"]) != "1" || string(got[2]["LAST"]) != "1" {
		t.Error("lost the place in the stream after a long field")
	}
	if len(got[1]) != maxFields || x.counts.skipped.Load() != 80-maxFields {
		t.Errorf("%d fields, %d skipped", len(got[1]), x.counts.skipped.Load())
	}
	if n := x.counts.cut.Load(); n != 4 { // T, B, and R twice
		t.Errorf("%d fields cut, want 4", n)
	}
}

func TestReadExportWantedFields(t *testing.T) {
	x := exportReader{want: func(name string) bool { return name == "_UID" }}
	var in strings.Builder
	for i := range 1000 {
		in.WriteString("F" + strconv.Itoa(i) + "=v\n")
	}
	in.WriteString("_UID=7\n\n")
	err := x.read(strings.NewReader(in.String()), func(f map[string][]byte) error {
		if len(f) != 1 || string(f["_UID"]) != "7" {
			t.Errorf("got %q: other fields must not push out a wanted one", f)
		}
		return nil
	})
	if err != nil || x.counts.skipped.Load() != 0 {
		t.Errorf("err %v, skipped %d", err, x.counts.skipped.Load())
	}
}

func TestReadExportDeclaredLength(t *testing.T) {
	for _, n := range []uint64{1 << 63, math.MaxUint64, 1 << 40} {
		in := append([]byte("MESSAGE\n"), binary.LittleEndian.AppendUint64(nil, n)...)
		in = append(in, "abc"...)
		if got := allocated(func() {
			if err := ReadExport(bytes.NewReader(in), nil); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("length %d: %v", n, err)
			}
		}); got > 1<<20 {
			t.Errorf("length %d allocated %d bytes", n, got)
		}
	}
}

func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// FuzzReadExport checks that no input gets past the limits, that what is kept
// is no more than what was read, and that an entry read again from its own
// fields is the same.
func FuzzReadExport(f *testing.F) {
	f.Add([]byte("A=1\n\n" + binaryField("MESSAGE", "a\nb") + "\n"))
	f.Add([]byte("MESSAGE\n\x00\x00\x00\x00\x00\x00\x00\x80abc"))
	f.Add([]byte("R=1\nR=2\nlower=3\n\n\n"))
	f.Add([]byte("A=" + strings.Repeat("x", maxField+1) + "\n\n"))
	f.Add([]byte(strings.Repeat("N", 70) + "\n\x01\x00\x00\x00\x00\x00\x00\x00a\n\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		total := 0
		entry := func(fields map[string][]byte) error {
			if len(fields) > maxFields {
				t.Fatalf("%d fields", len(fields))
			}
			var again strings.Builder
			for name, v := range fields {
				if len(v) > maxField || !validName([]byte(name)) {
					t.Fatalf("field %q with %d bytes", name, len(v))
				}
				total += len(name) + len(v)
				again.WriteString(binaryField(name, string(v)))
			}
			if len(fields) == 0 {
				return nil
			}
			n := 0
			err := ReadExport(strings.NewReader(again.String()+"\n"), func(f2 map[string][]byte) error {
				n++
				if !reflect.DeepEqual(fields, f2) {
					t.Fatalf("read again: %q, was %q", f2, fields)
				}
				return nil
			})
			if err != nil || n != 1 {
				t.Fatalf("read again: %d entries, %v", n, err)
			}
			return nil
		}
		_ = ReadExport(bytes.NewReader(in), entry)
		if total > len(in) {
			t.Fatalf("%d bytes kept of %d", total, len(in))
		}
		// The reader's buffer, and a small multiple of the input.
		if got := allocated(func() { _ = ReadExport(bytes.NewReader(in), func(map[string][]byte) error { return nil }) }); got > 1<<20+64*uint64(len(in)) {
			t.Fatalf("%d bytes allocated for %d", got, len(in))
		}
	})
}
