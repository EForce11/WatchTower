package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EForce11/WatchTower/internal/testenv"
)

// fakeTree replaces the file system that checkStateDir looks at.
func fakeTree(t *testing.T, tree map[string]stateEntry) {
	t.Helper()
	old := lookAt
	t.Cleanup(func() { lookAt = old })
	lookAt = func(path string) (stateEntry, error) {
		e, ok := tree[path]
		if !ok {
			return e, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
		}
		return e, nil
	}
}

func dirEntry(uid uint32, mode fs.FileMode) stateEntry {
	return stateEntry{uid: uid, mode: fs.ModeDir | mode}
}

// The tree of an ordinary installation, with the changes of a case.
func installation(changes map[string]stateEntry) map[string]stateEntry {
	tree := map[string]stateEntry{
		"/":                          dirEntry(0, 0o755),
		"/var":                       dirEntry(0, 0o755),
		"/var/lib":                   dirEntry(0, 0o755),
		"/var/lib/watchtower":        dirEntry(0, 0o755),
		"/var/lib/watchtower/turret": dirEntry(0, 0o700),
	}
	for path, e := range changes {
		if e == (stateEntry{}) {
			delete(tree, path)
		} else {
			tree[path] = e
		}
	}
	return tree
}

func TestStateDirChain(t *testing.T) {
	const state = "/var/lib/watchtower/turret"
	const other = "use another state_dir"
	gone := stateEntry{}
	for name, tc := range map[string]struct {
		changes map[string]stateEntry
		want    []string // in this order in the error; none: accepted
	}{
		"ordinary":                {},
		"state directory not yet": {changes: map[string]stateEntry{state: gone}},
		"nothing of it yet":       {changes: map[string]stateEntry{state: gone, "/var/lib/watchtower": gone}},
		"a higher one of another user": {
			changes: map[string]stateEntry{"/var": dirEntry(7, 0o755)},
			want:    []string{"/var belongs to uid 7", other, "`chown 0 /var`"},
		},
		"a higher one writable": {
			changes: map[string]stateEntry{"/var/lib": dirEntry(0, 0o775)},
			want:    []string{"/var/lib has mode 0775", other, "`chmod go-w /var/lib`"},
		},
		// Nobody else can rename what belongs to root in a sticky directory.
		"a sticky one higher up": {changes: map[string]stateEntry{"/var": dirEntry(0, 0o777|fs.ModeSticky)}},
		"a sticky one with the entry of another user": {
			changes: map[string]stateEntry{"/var": dirEntry(0, 0o777|fs.ModeSticky), "/var/lib": dirEntry(7, 0o755)},
			want:    []string{"/var is a shared directory", "/var/lib belongs to uid 7", "/var/lib belongs to uid 7", other},
		},
		"a sticky one of another user": {
			changes: map[string]stateEntry{"/var": dirEntry(7, 0o777|fs.ModeSticky)},
			want:    []string{"/var belongs to uid 7", other},
		},
		"a sticky parent": {
			changes: map[string]stateEntry{"/var/lib/watchtower": dirEntry(0, 0o777|fs.ModeSticky)},
			want:    []string{"/var/lib/watchtower is a shared directory", other},
		},
		"all faults, the outermost first": {
			changes: map[string]stateEntry{"/var": dirEntry(0, 0o777), state: dirEntry(7, 0o700)},
			want: []string{"/var has mode 0777", other, "`chmod go-w /var`",
				state + " belongs to uid 7", "`chown 0 " + state + "`", other,
				"bans.json", "replay.json"},
		},
		"a link held by a directory of another user": {
			changes: map[string]stateEntry{
				"/var/lib/watchtower": {mode: fs.ModeSymlink, link: "../../home/a/wt"},
				"/home":               dirEntry(0, 0o755),
				"/home/a":             dirEntry(7, 0o700),
				"/home/a/wt":          {uid: 7, mode: fs.ModeSymlink, link: "/srv/wt"},
				"/srv":                dirEntry(0, 0o755),
				"/srv/wt":             dirEntry(0, 0o755),
				"/srv/wt/turret":      dirEntry(0, 0o700),
			},
			want: []string{"/home/a belongs to uid 7", other},
		},
		"a state directory that is a file": {
			changes: map[string]stateEntry{state: {mode: 0o600}},
			want:    []string{state + " is not a directory"},
		},
		"links in a circle": {
			changes: map[string]stateEntry{state: {mode: fs.ModeSymlink, link: state}},
			want:    []string{"too many"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			fakeTree(t, installation(tc.changes))
			err := checkStateDir(state, 0)
			if len(tc.want) == 0 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("not refused")
			}
			rest := err.Error()
			for _, want := range tc.want {
				i := strings.Index(rest, want)
				if i < 0 {
					t.Fatalf("no %q (in this order) in: %v", want, err)
				}
				rest = rest[i+len(want):]
			}
		})
	}
}

// Who can rename a directory higher up can put another one in its place, which
// looks safe but lacks the bans.
func TestStateDirWritableGrandparent(t *testing.T) {
	base := testenv.KeyDir(t)
	top := filepath.Join(base, "top")
	parent := filepath.Join(top, "watchtower")
	spare := filepath.Join(base, "spare")
	if err := errors.Join(os.MkdirAll(filepath.Join(parent, "turret"), 0o700), os.MkdirAll(filepath.Join(spare, "turret"), 0o700),
		os.Chmod(top, 0o777), os.Rename(parent, parent+".old"), os.Symlink(spare, parent)); err != nil { //nolint:gosec // on purpose
		t.Fatal(err)
	}
	f, err := acquireLock(filepath.Join(parent, "turret"))
	if err == nil {
		_ = f.Close()
		t.Fatal("not refused")
	}
	if !strings.Contains(err.Error(), "`chmod go-w "+top+"`") {
		t.Fatal(err)
	}
}

func TestStateDirIsAFile(t *testing.T) {
	path := filepath.Join(testenv.KeyDir(t), "state")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkStateDir(path, stateOwner); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("err = %v", err)
	}
	if err := checkStateDir("relative", stateOwner); err == nil {
		t.Fatal("a relative path was accepted")
	}
}

// What MkdirAll created is looked at as well: somebody else may have been first.
func TestStateDirCheckedAfterItIsCreated(t *testing.T) {
	dir := filepath.Join(testenv.KeyDir(t), "state")
	old := lookAt
	t.Cleanup(func() { lookAt = old })
	lookAt = func(path string) (stateEntry, error) {
		e, err := old(path)
		if path == dir && err == nil {
			e.uid++
		}
		return e, err
	}
	f, err := acquireLock(dir)
	if err == nil {
		_ = f.Close()
		t.Fatal("not refused")
	}
	if !strings.Contains(err.Error(), "belongs to uid") {
		t.Fatal(err)
	}
}

// chown follows a link, so the advice would change the directory that the other
// user chose.
func TestStateDirNoChownOfLink(t *testing.T) {
	fakeTree(t, map[string]stateEntry{
		"/":        dirEntry(0, 0o755),
		"/tmp":     dirEntry(0, 0o777|fs.ModeSticky),
		"/tmp/l":   {uid: 7, mode: fs.ModeSymlink | 0o777, link: "/opt/a/b"},
		"/opt":     dirEntry(0, 0o755),
		"/opt/a":   dirEntry(0, 0o755),
		"/opt/a/b": dirEntry(0, 0o700),
	})
	err := checkStateDir("/tmp/l", 0)
	if err == nil {
		t.Fatal("accepted a link of another user")
	}
	if msg := err.Error(); strings.Contains(msg, "chown") || !strings.Contains(msg, "/tmp/l belongs to uid 7") || !strings.Contains(msg, otherStateDir) {
		t.Errorf("error = %q", msg)
	}
}
