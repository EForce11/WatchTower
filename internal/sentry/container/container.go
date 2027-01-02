package container

import (
	"container/list"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	maxEntries = 4096
	keptFor    = time.Hour // after a container is seen to have ended

	maxDepth = 12
	maxDirs  = 20_000

	maxName = 256 // bytes of a name, an image or a comm
)

var errTooLarge = errors.New("cgroup tree too large: not all of it was read")

// Registry remembers the names of containers and finds them in the cgroup tree.
// It is safe for concurrent use.
type Registry struct {
	cgroupRoot, procRoot string

	now  func() time.Time
	read func(path string, limit int64) ([]byte, error)

	mu    sync.Mutex
	byID  map[string]*list.Element // of *entry
	order list.List                // the most recently seen first
}

type entry struct {
	id, name, image string
	ended           time.Time // zero: not seen to have ended
}

// New returns a Registry that reads the cgroup tree and /proc at these paths.
func New(cgroupRoot, procRoot string) *Registry {
	return &Registry{
		cgroupRoot: cgroupRoot, procRoot: procRoot,
		now: time.Now, read: readFile,
		byID: map[string]*list.Element{},
	}
}

// Learn remembers the name and image of a container. It takes only entries
// with a full ID, so names from the configuration do not go in. The caller
// passes only what a container runtime of the host has said
// (source.TrustContainer): any user can claim the other.
func (r *Registry) Learn(c *synapsev1.Container) {
	id := c.GetId()
	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	el := r.byID[id]
	if el == nil {
		el = r.order.PushFront(&entry{id: id})
		r.byID[id] = el
		if r.order.Len() > maxEntries {
			r.remove(r.order.Back())
		}
	}
	r.order.MoveToFront(el)
	e := el.Value.(*entry)
	e.ended = time.Time{}
	if c.GetName() != "" {
		e.name, e.image = clean(c.GetName()), clean(c.GetImage())
	}
}

func (r *Registry) remove(el *list.Element) {
	delete(r.byID, el.Value.(*entry).id)
	r.order.Remove(el)
}

// entity returns the container with what is known of it. r.mu is held.
func (r *Registry) entity(id, mainProcess string) *synapsev1.Container {
	c := &synapsev1.Container{Id: id, MainProcess: mainProcess}
	if el := r.byID[id]; el != nil {
		r.order.MoveToFront(el)
		e := el.Value.(*entry)
		e.ended = time.Time{}
		c.Name, c.Image = e.name, e.image
	}
	return c
}

// OfPID returns the container of a process, or nil if it runs in none, has
// ended, or its PID went to another process while it was read.
func (r *Registry) OfPID(pid int) *synapsev1.Container {
	if pid <= 0 {
		return nil
	}
	dir := filepath.Join(r.procRoot, strconv.Itoa(pid))
	started := r.startTime(dir)
	b, err := r.read(filepath.Join(dir, "cgroup"), 64<<10)
	if err != nil || started == "" || r.startTime(dir) != started {
		return nil
	}
	hierarchy, controller := r.hierarchy()
	id, cgroup := containerOf(string(b), controller)
	if id == "" {
		return nil
	}
	// The cgroup of the container is the shortest part of the path with its ID.
	parts := strings.Split(cgroup[1:], "/")
	top := cgroup
	for i := range parts {
		if p := "/" + strings.Join(parts[:i+1], "/"); IDFromCgroup(p) == id {
			top = p
			break
		}
	}
	found := map[string]int{}
	_ = r.walk(hierarchy, top, found) // what was found is enough for a name
	main := r.comm(found[id])
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entity(id, main)
}

// Running returns the containers that have a process, sorted by ID. If the tree
// cannot be read completely, it returns what was found and an error. Containers
// that a complete walk no longer finds are forgotten an hour later.
func (r *Registry) Running() ([]*synapsev1.Container, error) {
	hierarchy, _ := r.hierarchy()
	found := map[string]int{}
	err := r.walk(hierarchy, "/", found)
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	mains := make([]string, len(ids))
	for i, id := range ids {
		mains[i] = r.comm(found[id])
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*synapsev1.Container, len(ids))
	for i, id := range ids {
		out[i] = r.entity(id, mains[i])
	}
	if err == nil {
		now := r.now()
		for el := r.order.Front(); el != nil; {
			next := el.Next()
			switch e := el.Value.(*entry); {
			case found[e.id] > 0:
			case e.ended.IsZero():
				e.ended = now
			case now.Sub(e.ended) >= keptFor:
				r.remove(el)
			}
			el = next
		}
	}
	return out, err
}

// hierarchy returns the directory of the tree and the name of its controller in
// /proc/<pid>/cgroup: a hierarchy of cgroup v1, or "" for v2.
func (r *Registry) hierarchy() (dir, controller string) {
	for _, h := range []struct{ dir, controller string }{{"pids", "pids"}, {"memory", "memory"}, {"systemd", "name=systemd"}} {
		p := filepath.Join(r.cgroupRoot, h.dir)
		if info, err := os.Lstat(p); err == nil && info.IsDir() {
			return p, h.controller
		}
	}
	return r.cgroupRoot, ""
}

// containerOf reads /proc/<pid>/cgroup: lines "ID:controllers:path", of which
// cgroup v2 has one, "0::path".
func containerOf(file, controller string) (id, cgroup string) {
	var unified string
	for _, line := range strings.Split(file, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		switch {
		case f[0] == "0" && f[1] == "":
			unified = f[2]
		case controller != "" && slices.Contains(strings.Split(f[1], ","), controller):
			return IDFromCgroup(f[2]), f[2]
		}
	}
	return IDFromCgroup(unified), unified
}

// walk goes through the cgroup top and those below it, level by level, and
// notes for each container the lowest PID. It opens no symbolic link below
// base.
func (r *Registry) walk(base, top string, found map[string]int) error {
	type dir struct {
		path  string // as in /proc/<pid>/cgroup
		depth int
	}
	todo := []dir{{top, strings.Count(strings.TrimSuffix(top, "/"), "/")}}
	dirs, complete := 0, error(nil)
	for len(todo) > 0 {
		d := todo[0]
		todo = todo[1:]
		full := filepath.Join(base, filepath.FromSlash(d.path))
		entries, err := os.ReadDir(full)
		if err != nil {
			// A cgroup that ended meanwhile is no error, except the first one.
			if d.path == top || !errors.Is(err, fs.ErrNotExist) {
				complete = err
			}
			continue
		}
		if id := IDFromCgroup(d.path); id != "" {
			if pid := r.lowestPID(filepath.Join(full, "cgroup.procs")); pid > 0 && (found[id] == 0 || pid < found[id]) {
				found[id] = pid
			}
		}
		for _, e := range entries {
			if !e.IsDir() { // a symbolic link is none
				continue
			}
			if d.depth >= maxDepth || dirs >= maxDirs {
				complete = errTooLarge
				break
			}
			dirs++
			todo = append(todo, dir{path.Join(d.path, e.Name()), d.depth + 1})
		}
	}
	return complete
}

func (r *Registry) lowestPID(procs string) int {
	b, err := r.read(procs, 1<<20)
	if err != nil {
		return 0
	}
	lowest := 0
	for _, s := range strings.Fields(string(b)) {
		if pid, err := strconv.Atoi(s); err == nil && pid > 0 && (lowest == 0 || pid < lowest) {
			lowest = pid
		}
	}
	return lowest
}

func (r *Registry) comm(pid int) string {
	if pid == 0 {
		return ""
	}
	b, err := r.read(filepath.Join(r.procRoot, strconv.Itoa(pid), "comm"), 4<<10)
	if err != nil {
		return ""
	}
	return clean(strings.TrimSuffix(string(b), "\n"))
}

// startTime returns field 22 of /proc/<pid>/stat, which differs between two
// processes with the same PID, or "".
func (r *Registry) startTime(dir string) string {
	b, err := r.read(filepath.Join(dir, "stat"), 4<<10)
	if err != nil {
		return ""
	}
	// The name, field 2, is in brackets and can hold any byte.
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 20 {
		return ""
	}
	return f[19]
}

// readFile reads at most limit bytes of a file.
func readFile(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// clean makes a name valid UTF-8 of at most maxName bytes without control
// characters.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(s, string(utf8.RuneError)))
	if len(s) <= maxName {
		return s
	}
	n := maxName
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
