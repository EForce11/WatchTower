package enroll

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/EForce11/WatchTower/internal/testenv/fakecore"
)

// snapshot copies a state folder as a crash at this moment would leave it.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	to := stateDir(t)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		target := to + strings.TrimPrefix(path, dir)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case d.IsDir():
			return os.Mkdir(target, 0o700)
		}
		from, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = from.Close() }()
		data, err := io.ReadAll(from)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return to
}

func setHook(t *testing.T, hook func(string) error) {
	t.Helper()
	saved := beforeStep
	t.Cleanup(func() { beforeStep = saved })
	beforeStep = hook
}

var allSteps = []string{
	"create folder", "write agent.key", "connect", "write agent.crt", "write ca.crt", "write agent.id",
	"write server.name", "sync folder", "sync state folder", "make link", "rename link", "sync link", "remove old",
}

// A crash before any step leaves the old identity or the new one, and the next
// enrollment removes what was left over.
func TestCrash(t *testing.T) {
	for _, had := range []bool{false, true} {
		c := fakecore.Start(t, fakecore.Options{})
		o := options(c, stateDir(t))
		old := ""
		if had {
			old = mustEnroll(t, o).AgentID
			o.Token, o.Force = c.Token(), true
		}
		var steps, crashes []string
		setHook(t, func(step string) error {
			steps = append(steps, step)
			crashes = append(crashes, snapshot(t, o.StateDir))
			return nil
		})
		replaced := mustEnroll(t, o).AgentID
		beforeStep = func(string) error { return nil }
		if !slices.Equal(steps, allSteps) {
			t.Fatalf("steps %v", steps)
		}
		switched := slices.Index(steps, "rename link")
		for i, dir := range crashes {
			id, err := LoadIdentity(dir)
			switch {
			case i > switched:
				if err != nil || id.AgentID != replaced {
					t.Fatalf("crash before %q: %v, %v", steps[i], id.AgentID, err)
				}
			case had:
				if err != nil || id.AgentID != old {
					t.Fatalf("crash before %q: %v, %v", steps[i], id.AgentID, err)
				}
			default:
				if !errors.Is(err, ErrNotEnrolled) {
					t.Fatalf("crash before %q: %v, %v", steps[i], id.AgentID, err)
				}
			}
			again := o
			again.StateDir, again.Token, again.Force = dir, c.Token(), true
			next := mustEnroll(t, again)
			if got := entries(t, dir); len(got) != 7 || got[0] != "identity" || got[1] != next.Generation {
				t.Fatalf("crash before %q: left over %v", steps[i], got)
			}
		}
	}
}

// A step that fails leaves the old identity and no leftovers.
func TestFailedStep(t *testing.T) {
	for _, fail := range allSteps {
		t.Run(fail, func(t *testing.T) {
			c := fakecore.Start(t, fakecore.Options{})
			o := options(c, stateDir(t))
			old := mustEnroll(t, o)
			before := entries(t, o.StateDir)
			calls := len(c.Calls())
			o.Token, o.Force = c.Token(), true
			broken := errors.New("disk full")
			setHook(t, func(step string) error {
				if step == fail {
					return broken
				}
				return nil
			})
			_, err := Enroll(testContext(t), o)
			if !errors.Is(err, broken) {
				t.Fatalf("error %v", err)
			}
			installed := fail == "sync link" || fail == "remove old"
			if says := strings.Contains(err.Error(), "is in place"); says != installed {
				t.Fatalf("error %v", err)
			}
			id, err := LoadIdentity(o.StateDir)
			if err != nil {
				t.Fatal(err)
			}
			switch fail {
			case "sync link", "remove old": // the new one is in place already
				if id.AgentID == old.AgentID {
					t.Fatalf("still %s", id.AgentID)
				}
			default:
				if id.AgentID != old.AgentID || !slices.Equal(entries(t, o.StateDir), before) {
					t.Fatalf("%s, files %v", id.AgentID, entries(t, o.StateDir))
				}
			}
			if early := fail == "create folder" || fail == "write agent.key" || fail == "connect"; early && len(c.Calls()) != calls {
				t.Fatalf("the token was sent: %v", c.Calls())
			}
		})
	}
}

// A folder that an administrator put there is not a leftover.
func TestOnlyOwnFoldersAreRemoved(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	o := options(c, stateDir(t))
	kept := filepath.Join(o.StateDir, "identity-backup")
	left := filepath.Join(o.StateDir, "identity-123")
	if err := errors.Join(os.Mkdir(kept, 0o700), os.Mkdir(left, 0o700)); err != nil {
		t.Fatal(err)
	}
	mustEnroll(t, o)
	if _, err := os.Stat(kept); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(left); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("leftover: %v", err)
	}
}

func enrolled(t *testing.T) (dir, folder string) {
	t.Helper()
	c := fakecore.Start(t, fakecore.Options{})
	dir = stateDir(t)
	return dir, filepath.Join(dir, mustEnroll(t, options(c, dir)).Generation)
}

func TestLoadNothing(t *testing.T) {
	_, err := LoadIdentity(stateDir(t))
	if !errors.Is(err, ErrNotEnrolled) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("error %v", err)
	}
}

func TestLoadRefuses(t *testing.T) {
	otherDir, other := enrolled(t)
	must := func(t *testing.T, errs ...error) {
		t.Helper()
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
	}
	copyFrom := func(name string) func(*testing.T, string, string) {
		return func(t *testing.T, _, folder string) {
			data, err := os.ReadFile(filepath.Join(other, name))
			must(t, err, os.WriteFile(filepath.Join(folder, name), data, 0o600))
		}
	}
	content := func(name string, data []byte) func(*testing.T, string, string) {
		return func(t *testing.T, _, folder string) {
			must(t, os.WriteFile(filepath.Join(folder, name), data, 0o600))
		}
	}
	type spoil = func(t *testing.T, dir, folder string)
	cases := map[string]spoil{
		"key of another":                    copyFrom("agent.key"),
		"CA of another":                     copyFrom("ca.crt"),
		"broken key":                        content("agent.key", []byte("nonsense")),
		"broken CA":                         content("ca.crt", []byte("nonsense")),
		"empty ID":                          content("agent.id", nil),
		"ID with a path":                    content("agent.id", []byte("../x\n")),
		"bad name":                          content("server.name", []byte("a b\n")),
		"huge file":                         content("ca.crt", bytes.Repeat([]byte("a"), 1<<20)),
		"others can read the folder":        func(t *testing.T, _, folder string) { must(t, os.Chmod(folder, 0o750)) },
		"others can write the state folder": func(t *testing.T, dir, _ string) { must(t, os.Chmod(dir, 0o775)) },
		"link is a folder": func(t *testing.T, dir, folder string) {
			link := filepath.Join(dir, "identity")
			must(t, os.Remove(link), os.Rename(folder, link))
		},
		"link leads outside": func(t *testing.T, dir, _ string) {
			link := filepath.Join(dir, "identity")
			must(t, os.Remove(link), os.Symlink(other, link))
		},
		"link leads up": func(t *testing.T, dir, _ string) {
			link := filepath.Join(dir, "identity")
			must(t, os.Remove(link), os.Symlink("identity-x/../../"+filepath.Base(otherDir), link))
		},
		"folder is a link": func(t *testing.T, _, folder string) {
			must(t, os.Rename(folder, folder+".moved"), os.Symlink(folder+".moved", folder))
		},
		"link dangles": func(t *testing.T, _, folder string) { must(t, os.RemoveAll(folder)) },
		"fifo": func(t *testing.T, _, folder string) {
			path := filepath.Join(folder, "agent.key")
			must(t, os.Remove(path), syscall.Mkfifo(path, 0o600))
		},
	}
	for _, name := range []string{"agent.key", "agent.crt", "ca.crt", "agent.id", "server.name"} {
		path := func(folder string) string { return filepath.Join(folder, name) }
		cases["others can read "+name] = func(t *testing.T, _, folder string) { must(t, os.Chmod(path(folder), 0o640)) }
		cases["link as "+name] = func(t *testing.T, _, folder string) {
			must(t, os.Rename(path(folder), path(folder)+".real"), os.Symlink(path(folder)+".real", path(folder)))
		}
		cases["no "+name] = func(t *testing.T, _, folder string) { must(t, os.Remove(path(folder))) }
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			dir, folder := enrolled(t)
			spoil(t, dir, folder)
			id, err := LoadIdentity(dir)
			if err == nil || id.TLS != nil {
				t.Fatalf("loaded %+v", id)
			}
			if errors.Is(err, ErrNotEnrolled) {
				t.Fatalf("damaged, but %v", err)
			}
		})
	}
}

// A new enrollment removes the folder that a reader may be about to read.
func TestLoadWhileReplaced(t *testing.T) {
	c := fakecore.Start(t, fakecore.Options{})
	o := options(c, stateDir(t))
	mustEnroll(t, o)
	o.Force = true
	var newest string
	replaced := false
	saved := afterResolve
	t.Cleanup(func() { afterResolve = saved })
	afterResolve = func() {
		if replaced {
			return
		}
		replaced = true
		o.Token = c.Token()
		newest = mustEnroll(t, o).AgentID
	}
	id, err := LoadIdentity(o.StateDir)
	if err != nil || id.AgentID != newest {
		t.Fatalf("%v, %v; want %s", id.AgentID, err, newest)
	}
}
