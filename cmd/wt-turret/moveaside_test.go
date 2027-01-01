package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Where the file system cannot rename without replacing, moveAside links and then
// removes. Whatever fails, the ban state stays, and under one name if it can.
func TestMoveAsideRemovesLink(t *testing.T) {
	boom := &os.PathError{Op: "remove", Path: "bans.json", Err: unix.EPERM}
	for name, tc := range map[string]struct {
		// remove is what happens instead of the removal of src
		remove func(src string) error
		ok     bool
		kept   []string // the names that exist afterwards, with the content
	}{
		"removed":           {os.Remove, true, []string{"copy=bans"}},
		"removal fails":     {func(string) error { return boom }, false, []string{"bans.json=bans"}},
		"gone all the same": {func(src string) error { return errors.Join(os.Remove(src), boom) }, true, []string{"copy=bans"}},
		"another file by now": {func(src string) error {
			return errors.Join(os.Remove(src), os.WriteFile(src, []byte("new"), 0o600), boom)
		}, false, []string{"bans.json=new", "copy=bans"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "bans.json")
			if err := os.WriteFile(src, []byte("bans"), 0o600); err != nil {
				t.Fatal(err)
			}
			oldRename, oldRemove := renameNoReplace, removeFile
			t.Cleanup(func() { renameNoReplace, removeFile = oldRename, oldRemove })
			renameNoReplace = func(string, string) error { return unix.EINVAL }
			removeFile = func(path string) error {
				if path == src {
					return tc.remove(path)
				}
				return os.Remove(path)
			}
			to, err := moveAside(src, filepath.Join(dir, "copy"))
			switch {
			case tc.ok && (err != nil || to != filepath.Join(dir, "copy")):
				t.Errorf("to=%q err=%v", to, err)
			case !tc.ok && (err == nil || errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), src)):
				t.Errorf("err = %v", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range entries {
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, e.Name()+"="+string(b))
			}
			if strings.Join(got, " ") != strings.Join(tc.kept, " ") {
				t.Errorf("left %q, want %q", got, tc.kept)
			}
		})
	}
}
