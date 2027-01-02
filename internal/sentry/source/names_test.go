package source

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestRotationName(t *testing.T) {
	for _, c := range []struct {
		base, name string
		want       bool
	}{
		{"access.log", "access.log.1", true},
		{"access.log", "access.log.2.gz", true},
		{"access.log", "access.log-20270102", true},
		{"access.log", "access.log-20270102.zst", true},
		{"access.log", "access.log.2027-01-02_1", true},
		{"access.log", "access.log.old", true},
		{"access.log", "access.log-old.xz", true},
		{"access.log", "access.1.log", true},
		{"access.log", "access-20270102.log.bz2", true},
		{"access.log", "access.log", false},
		{"access.log", "access.log.gz", false},
		{"access.log", "access.log.bak", false},
		{"access.log", "access.log.err", false},
		{"access.log", "access.log.1.bak", false},
		{"access.log", "access.error.log", false},
		{"access.log", "accesses.log", false},
		{"h1.log", "h10.log", false},
		{"messages", "messages.1", true},
		{"messages", "messages-old", true},
		{"messages", "messages_err", false},
	} {
		if _, got := rotationOf(c.base, c.name); got != c.want {
			t.Errorf("%s: %s is a rotated file: %v", c.base, c.name, got)
		}
	}
}

// The oldest comes first. Names of one form say it; else the time of change.
func TestRotationOrder(t *testing.T) {
	file := func(name string, changed int) rotatedFile {
		form, ok := rotationOf("access.log", name)
		if !ok {
			t.Fatal(name)
		}
		f := rotatedFile{name: name, form: form}
		f.st.Mtim.Sec = int64(changed)
		return f
	}
	for _, want := range [][]rotatedFile{
		{file("access.log.10", 9), file("access.log.2.gz", 5), file("access.log.1", 1)},
		{file("access.log-20261231", 9), file("access.log-20270101.gz", 5), file("access.log-20270102", 1)},
		{file("access.3.log", 9), file("access.1.log", 1)},
		{file("access.log.old", 1), file("access.log.2", 2), file("access.log-20270101", 3)},
		{file("access.log.2", 5), file("access.log.old", 5)},
	} {
		got := slices.Clone(want)
		slices.Reverse(got)
		slices.SortFunc(got, olderFirst)
		for i := range got {
			if got[i].name != want[i].name {
				t.Errorf("got %s at %d, want %s", got[i].name, i, want[i].name)
			}
		}
	}
}

// While a file is compressed, its copy has the time of now. With numbers that
// grow, this once turned the order around, and a file was lost without a gap.
func TestUnfinishedCopyIsNoRotatedFile(t *testing.T) {
	path := newLog(t, "")
	for i, name := range []string{".27.gz", ".28.gz", ".29", ".30"} {
		write(t, path+name, "x\n")
		at := time.Unix(1700000000+int64(i), 0)
		must(t, os.Chtimes(path+name, at, at))
	}
	write(t, path+".29.gz", "unfinis")
	tl := testFile(t, path).newTail(&sink{})
	d, err := openDir(filepath.Dir(path), false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	files, _ := tl.listRotated(d)
	got := make([]string, 0, len(files))
	for i := range files {
		got = append(got, files[i].name)
	}
	if want := []string{"access.log.27.gz", "access.log.28.gz", "access.log.29", "access.log.30"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
