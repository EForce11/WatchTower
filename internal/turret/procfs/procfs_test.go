package procfs

import (
	"os"
	"slices"
	"strconv"
	"testing"
)

func TestReads(t *testing.T) {
	pid := strconv.Itoa(os.Getpid())
	want, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err := Readlink(pid + "/exe"); err != nil || exe != want {
		t.Errorf("exe = %q, %v, want %q", exe, err, want)
	}
	if b, err := ReadFile("self/stat"); err != nil || len(b) == 0 {
		t.Errorf("stat = %q, %v", b, err)
	}
	if names, err := Names(pid + "/task"); err != nil || !slices.Contains(names, pid) {
		t.Errorf("task = %q, %v", names, err)
	}
	for _, err := range []error{
		func() error { _, err := ReadFile("none"); return err }(),
		func() error { _, err := Readlink("none"); return err }(),
		func() error { _, err := Names("none"); return err }(),
	} {
		if !os.IsNotExist(err) {
			t.Errorf("err = %v", err)
		}
	}
}
