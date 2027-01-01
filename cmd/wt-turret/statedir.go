package main

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// stateEntry is what the check of the state directory needs of a name on the way.
type stateEntry struct {
	uid  uint32
	mode fs.FileMode
	link string // where a symbolic link leads
}

// lookAt is os.Lstat for checkStateDir; replaced in tests.
var lookAt = func(path string) (e stateEntry, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return e, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return e, fmt.Errorf("%s: its owner is unknown", path)
	}
	e = stateEntry{uid: st.Uid, mode: fi.Mode()}
	if fi.Mode()&os.ModeSymlink != 0 {
		e.link, err = os.Readlink(path)
	}
	return e, err
}

// statePath is the way to the state directory, as the kernel takes it.
type statePath struct {
	entries map[string]stateEntry // every name that was looked at
	next    map[string][]string   // the names looked up in a directory
	end     string                // the state directory, or the nearest one above it
	exists  bool                  // the state directory does
}

// maxStateLinks is how many symbolic links the kernel follows in a path.
const maxStateLinks = 40

// walkStateDir follows the absolute path one name after the other, up to the first
// one that is missing.
func walkStateDir(dir string) (p statePath, err error) {
	root, err := lookAt("/")
	if err != nil {
		return p, err
	}
	p = statePath{entries: map[string]stateEntry{"/": root}, next: map[string][]string{}}
	at, links := "/", 0 // at has no symbolic links
	for rest := strings.Split(dir, "/"); len(rest) > 0; {
		name := rest[0]
		rest = rest[1:]
		next := filepath.Join(at, name) // also for "", "." and ".."
		if name == "" || name == "." || name == ".." {
			at = next
			continue
		}
		e, err := lookAt(next)
		if errors.Is(err, fs.ErrNotExist) {
			p.end = at
			return p, nil
		}
		if err != nil {
			return p, err
		}
		p.entries[next] = e
		p.next[at] = append(p.next[at], next)
		switch {
		case e.mode&fs.ModeSymlink != 0:
			links++
			if links > maxStateLinks {
				return p, fmt.Errorf("%s: %w", dir, unix.ELOOP)
			}
			if filepath.IsAbs(e.link) {
				at = "/"
			}
			rest = append(strings.Split(e.link, "/"), rest...)
		case e.mode.IsDir():
			at = next
		default:
			return p, fmt.Errorf("%s is not a directory", next)
		}
	}
	p.end, p.exists = at, true
	return p, nil
}

// directories returns every directory on the way, the outermost first.
func (p *statePath) directories() []string {
	var dirs []string
	for path, e := range p.entries {
		if e.mode.IsDir() {
			dirs = append(dirs, path)
		}
	}
	depth := func(dir string) int { return strings.Count(strings.TrimSuffix(dir, "/"), "/") }
	slices.SortFunc(dirs, func(a, b string) int { return cmp.Or(depth(a)-depth(b), strings.Compare(a, b)) })
	return dirs
}

// trustedAbove reports whether uid may own a directory higher up.
func trustedAbove(uid, owner uint32) bool {
	return uid == owner || uid == 0 || strconv.FormatUint(uint64(uid), 10) == hostRoot
}

const otherStateDir = "use another state_dir, to which only root can write"

// fault returns what is wrong with dir and the remedy, or "". Strict is for the
// state directory and the one above it.
func (p *statePath) fault(dir string, owner uint32, strict bool) string {
	e := p.entries[dir]
	var wrong, remedy []string
	chown := func(path string) { remedy = append(remedy, fmt.Sprintf("`chown %d %s`", owner, path)) }
	if e.uid != owner && (strict || !trustedAbove(e.uid, owner)) {
		wrong = append(wrong, fmt.Sprintf("belongs to uid %d, not %d", e.uid, owner))
		chown(dir)
	}
	// Changing the mode of a directory like /tmp would break other programs. In one,
	// nobody but its owner can rename what belongs to another user.
	switch writable, sticky := e.mode.Perm()&0o022 != 0, e.mode&fs.ModeSticky != 0; {
	case !writable:
	case !sticky:
		wrong = append(wrong, fmt.Sprintf("has mode %04o, writable by others than its owner", e.mode.Perm()))
		remedy = append(remedy, fmt.Sprintf("`chmod go-w %s`", dir))
	case strict:
		wrong = append(wrong, "is a shared directory like /tmp, where everybody can create entries")
	default:
		for _, next := range p.next[dir] {
			if uid := p.entries[next].uid; !trustedAbove(uid, owner) {
				wrong = append(wrong, fmt.Sprintf("is a shared directory in which %s belongs to uid %d, who can replace it", next, uid))
				if p.entries[next].link == "" { // chown would change what the link leads to
					chown(next)
				}
			}
		}
	}
	if len(wrong) == 0 {
		return ""
	}
	what := dir + " " + strings.Join(wrong, " and ")
	run := "run " + strings.Join(remedy, " and ")
	switch {
	case len(remedy) == 0:
		return what + ": " + otherStateDir
	case strict:
		return what + ": " + run + ", or " + otherStateDir
	}
	// Higher up there can be a directory that must stay as it is, like a home.
	return what + ": " + otherStateDir + ", or " + run
}

// checkStateDir makes sure that only owner and root can put another bans.json or
// replay record in place (docs/architecture.md §3.4). It changes nothing.
//
// The state directory and the one above it must belong to owner and nobody else
// can write to them. Every other directory on the way to them, also one that holds
// a symbolic link, must belong to owner or root, and only they can replace the
// next name in it. If the state directory does not exist yet, the nearest one
// above it is treated like it.
func checkStateDir(dir string, owner uint32) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s is not an absolute path", dir)
	}
	p, err := walkStateDir(filepath.Clean(dir))
	if err != nil {
		return err
	}
	var faults []string
	for _, d := range p.directories() {
		strict := d == p.end || (p.exists && d == filepath.Dir(p.end))
		if f := p.fault(d, owner, strict); f != "" {
			faults = append(faults, f)
		}
	}
	if len(faults) == 0 {
		return nil
	}
	msg := strings.Join(faults, "; ") + "; so others can lift bans and replay commands"
	if p.exists {
		msg += ". Before you start wt-turret again, look at the owner and the content of bans.json and replay.json in " +
			p.end + ", because somebody else may have written them"
	}
	return errors.New(msg)
}
