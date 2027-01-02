package source

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// P1: numbers that grow with time, as log4j2 gives them.
func TestFileAscendingNumbers(t *testing.T) {
	for _, mode := range []string{"running", "restart", "slow"} {
		t.Run(mode, func(t *testing.T) {
			path := newLog(t, "")
			for i := 1; i <= 3; i++ {
				write(t, fmt.Sprintf("%s.%d", path, i), fmt.Sprintf("before %d\n", i))
				aged(t, fmt.Sprintf("%s.%d", path, i), i)
			}
			f, s := testFile(t, path), &sink{}
			blocked, release := blockOn(s, "a")
			if mode != "slow" {
				release()
			}
			stop := followFile(t, f, s)
			started(t, f)
			looked(t, f, 2)
			write(t, path, "a\n")
			if mode == "slow" {
				<-blocked
			} else {
				wantTexts(t, s, "a")
			}
			if mode == "restart" {
				stop()
			}
			aged(t, path, 4)
			must(t, os.Rename(path, path+".4"))
			write(t, path, "b\n")
			aged(t, path, 5)
			must(t, os.Rename(path, path+".5"))
			write(t, path, "c\n")
			if mode == "restart" {
				followFile(t, f, s)
			}
			release()
			wantTexts(t, s, "a", "b", "c")
			looked(t, f, 5)
			wantTexts(t, s, "a", "b", "c")
			noGap(t, s)
		})
	}
}

// P2: another live log with a number in its name.
func TestFileLogWithPortBeside(t *testing.T) {
	path := newLog(t, "")
	other := filepath.Join(filepath.Dir(path), "access-8080.log")
	write(t, other, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	wantTexts(t, s, "one")
	write(t, other, "not mine\n")
	must(t, os.Rename(path, path+".1"))
	write(t, path, "two\n")
	wantTexts(t, s, "one", "two")
	stop()
	write(t, other, "not mine either\n")
	followFile(t, f, s)
	looked(t, f, 5)
	wantTexts(t, s, "one", "two")
	noGap(t, s)
}

// P2: once the open file has a rotated name, files of another form are none of
// its.
func TestFileOtherFormIgnored(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	blocked, release := blockOn(s, "one")
	followFile(t, f, s)
	started(t, f)
	write(t, path, "one\n")
	<-blocked
	must(t, os.Rename(path, path+".1"))
	write(t, path+"-20270102", "of another form\n")
	write(t, path, "two\n")
	release()
	wantTexts(t, s, "one", "two")
	noGap(t, s)
}

// P3: Caddy's roller puts the time before the extension.
func TestFileCaddyNames(t *testing.T) {
	path := newLog(t, "")
	name := func(at string) string {
		return filepath.Join(filepath.Dir(path), "access-2027-01-02T"+at+"-size.log")
	}
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	stop()
	write(t, path, "one\n")
	must(t, os.Rename(path, name("10-15-40.456")))
	write(t, path, "two\n")
	must(t, os.Rename(path, name("10-15-41.000")))
	write(t, path, "three\n")
	followFile(t, f, s)
	wantTexts(t, s, "one", "two", "three")
	noGap(t, s)
}

// A rotation between the look and the open: the name then stands for another
// file.
func TestFileRotationBeforeOpen(t *testing.T) {
	for _, where := range []string{"rotated file", "path"} {
		t.Run(where, func(t *testing.T) {
			path := newLog(t, "")
			f, s := testFile(t, path), &sink{}
			done := false
			f.beforeOpen = func(name string) {
				if done || (where == "path") != (name == "access.log") {
					return
				}
				done = true
				if where == "path" {
					must(t, os.Rename(path+".1", path+".2"), os.Rename(path, path+".1"))
				} else {
					must(t, os.Rename(path+".2", path+".3"), os.Rename(path+".1", path+".2"), os.Rename(path, path+".1"))
				}
				write(t, path, "last\n")
			}
			blocked, release := blockOn(s, "one")
			followFile(t, f, s)
			started(t, f)
			write(t, path, "one\n")
			<-blocked
			want := []string{"one", "two"}
			if where == "path" {
				must(t, os.Rename(path, path+".1"))
				write(t, path, "two\n")
			} else {
				must(t, os.Rename(path, path+".2"))
				write(t, path+".1", "two\n")
				write(t, path, "three\n")
				want = append(want, "three")
			}
			release()
			wantTexts(t, s, append(want, "last")...)
			noGap(t, s)
		})
	}
}

// The open file was compressed: its compressed copy still shows where it is.
func TestFileOrderAfterCompression(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	stop := followFile(t, f, s)
	started(t, f)
	stop()
	write(t, path, "one\n")
	must(t, os.Rename(path, path+".3"))
	write(t, path, "two\n")
	must(t, os.Rename(path, path+".2"))
	write(t, path, "three\n")
	must(t, os.Rename(path, path+".1"))
	write(t, path, "four\n")
	aged(t, path+".3", 9) // late lines: it looks like the newest
	aged(t, path+".2", 5)
	aged(t, path+".1", 7)
	blocked, release := blockOn(s, "one")
	followFile(t, f, s)
	<-blocked
	gzipped(t, path+".3")
	release()
	wantTexts(t, s, "one", "two", "three", "four")
	noGap(t, s)
}

// Ascending numbers with one file to judge from, which a late line misleads:
// what was not there beside the log is newer all the same.
func TestFileNewIsNewWhateverItsNumber(t *testing.T) {
	path := newLog(t, "")
	f, s := testFile(t, path), &sink{}
	blocked, release := blockOn(s, "a")
	followFile(t, f, s)
	started(t, f)
	looked(t, f, 2)
	write(t, path, "a\n")
	<-blocked
	must(t, os.Rename(path, path+".1"))
	write(t, path, "b\n")
	must(t, os.Rename(path, path+".2"))
	write(t, path, "c\n")
	aged(t, path+".1", 9) // late lines
	aged(t, path+".2", 5)
	release()
	wantTexts(t, s, "a", "b", "c")
	noGap(t, s)
}

// What lay beside the log while it was read is older, even if times and numbers
// say otherwise.
func TestFileOlderByBeingThere(t *testing.T) {
	path := newLog(t, "")
	for i := 1; i <= 3; i++ {
		write(t, fmt.Sprintf("%s.%d", path, i), fmt.Sprintf("before %d\n", i))
		aged(t, fmt.Sprintf("%s.%d", path, i), 4-i) // as if higher were older
	}
	f, s := testFile(t, path), &sink{}
	followFile(t, f, s)
	started(t, f)
	looked(t, f, 2)
	write(t, path, "a\n")
	wantTexts(t, s, "a")
	aged(t, path, 5)
	must(t, os.Rename(path, path+".4")) // the numbers grow
	write(t, path, "b\n")
	wantTexts(t, s, "a", "b")
	looked(t, f, 5)
	wantTexts(t, s, "a", "b")
	noGap(t, s)
}
