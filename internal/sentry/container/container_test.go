package container

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// fake is a cgroup tree and a /proc, as far as the registry reads them.
type fake struct {
	t             *testing.T
	cgroups, proc string
}

func newFake(t *testing.T) *fake {
	return &fake{t: t, cgroups: t.TempDir(), proc: t.TempDir()}
}

func (f *fake) write(path, text string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// group makes a cgroup with these processes.
func (f *fake) group(path string, pids ...int) {
	f.t.Helper()
	var b strings.Builder
	for _, p := range pids {
		fmt.Fprintf(&b, "%d\n", p)
	}
	f.write(filepath.Join(f.cgroups, path, "cgroup.procs"), b.String())
}

func stat(pid, start int) string {
	// The name can hold spaces and brackets.
	return fmt.Sprintf("%d (a) b) S%s %d 0 0\n", pid, strings.Repeat(" 0", 18), start)
}

func (f *fake) process(pid int, comm, cgroup string) {
	f.t.Helper()
	dir := filepath.Join(f.proc, strconv.Itoa(pid))
	f.write(filepath.Join(dir, "comm"), comm+"\n")
	f.write(filepath.Join(dir, "cgroup"), cgroup)
	f.write(filepath.Join(dir, "stat"), stat(pid, 100+pid))
}

func show(c *synapsev1.Container) string {
	if c == nil {
		return "-"
	}
	return fmt.Sprintf("%s name=%q image=%q main=%q", c.Id, c.Name, c.Image, c.MainProcess)
}

func shown(cs []*synapsev1.Container) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = show(c)
	}
	return out
}

func want(id, name, image, main string) string {
	return show(&synapsev1.Container{Id: id, Name: name, Image: image, MainProcess: main})
}

func TestLayouts(t *testing.T) {
	for name, tc := range map[string]struct {
		file, dir, hierarchy string // of /proc/<pid>/cgroup; of the tree
	}{
		"systemd driver": {"0::/system.slice/docker-" + idA + ".scope\n", "system.slice/docker-" + idA + ".scope", ""},
		"cgroupfs":       {"0::/docker/" + idA + "\n", "docker/" + idA, ""},
		"podman":         {"0::/machine.slice/libpod-" + idA + ".scope/container\n", "machine.slice/libpod-" + idA + ".scope/container", ""},
		"nested":         {"0::/docker/" + idA + "/system.slice/x.service\n", "docker/" + idA + "/system.slice/x.service", ""},
		"v1 pids": {"5:cpu,cpuacct:/\n4:pids:/docker/" + idA + "\n1:name=systemd:/system.slice/docker.service\n",
			"docker/" + idA, "pids"},
		"v1 memory":  {"4:memory:/docker/" + idA + "\n", "docker/" + idA, "memory"},
		"v1 systemd": {"1:name=systemd:/docker/" + idA + "\n0::/system.slice/containerd.service\n", "docker/" + idA, "systemd"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.group(filepath.Join(tc.hierarchy, tc.dir), 40, 31)
			f.process(31, "nginx", tc.file)
			f.process(40, "worker", tc.file)
			r := New(f.cgroups, f.proc)
			if got, w := show(r.OfPID(40)), want(idA, "", "", "nginx"); got != w {
				t.Errorf("OfPID = %s, want %s", got, w)
			}
			got, err := r.Running()
			if w := []string{want(idA, "", "", "nginx")}; err != nil || !slices.Equal(shown(got), w) {
				t.Errorf("Running = %q, %v, want %q", shown(got), err, w)
			}
		})
	}
}

// The process with the lowest PID can be in a cgroup below that of the
// container, and what it calls itself is cleaned.
func TestMainProcess(t *testing.T) {
	f := newFake(t)
	dir := "system.slice/docker-" + idB + ".scope"
	f.group(dir, 90)
	f.group(dir+"/init.scope", 12)
	f.group("system.slice/docker-"+idA+".scope", 70)
	f.group("system.slice/ssh.service", 1)
	f.process(12, "in\x1bit"+strings.Repeat("x", 300), "0::/"+dir+"/init.scope\n")
	f.process(90, "other", "0::/"+dir+"\n")
	r := New(f.cgroups, f.proc)
	main := "in�it" + strings.Repeat("x", maxName-len("in�it"))
	if got, w := show(r.OfPID(90)), want(idB, "", "", main); got != w {
		t.Errorf("OfPID = %s, want %s", got, w)
	}
	// 70 ended during the walk: no name, but the container is there.
	got, err := r.Running()
	if w := []string{want(idA, "", "", ""), want(idB, "", "", main)}; err != nil || !slices.Equal(shown(got), w) {
		t.Errorf("Running = %q, %v, want %q", shown(got), err, w)
	}
}

func TestNotInAContainer(t *testing.T) {
	f := newFake(t)
	for pid, path := range map[int]string{
		1: "/system.slice/docker-" + idA + "0.scope",
		2: "/docker/" + idA[2:],
		3: "/system.slice/ssh.service",
		4: "/user.slice/user-1000.slice/user@1000.service/docker-" + idA + ".scope",
		5: "/machine.slice/libpod-conmon-" + idA + ".scope",
	} {
		f.group(path, pid)
		f.process(pid, "x", "0::"+path+"\n")
	}
	f.group("system.slice/docker-" + idB + ".scope") // no process: not running
	f.write(filepath.Join(f.proc, "6", "stat"), stat(6, 1))
	f.write(filepath.Join(f.proc, "6", "cgroup"), "nonsense\n")
	r := New(f.cgroups, f.proc)
	for pid := -1; pid < 8; pid++ {
		if c := r.OfPID(pid); c != nil {
			t.Errorf("OfPID(%d) = %s", pid, show(c))
		}
	}
	if got, err := r.Running(); err != nil || len(got) != 0 {
		t.Errorf("Running = %q, %v", shown(got), err)
	}
}

// Between two reads the process can end and its PID go to another one.
func TestPIDReused(t *testing.T) {
	for name, change := range map[string]func(dir string) error{
		"reused": func(dir string) error { return os.WriteFile(filepath.Join(dir, "stat"), []byte(stat(7, 9999)), 0o600) },
		"ended":  func(dir string) error { return os.Remove(filepath.Join(dir, "stat")) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.group("docker/"+idA, 7)
			f.process(7, "x", "0::/docker/"+idA+"\n")
			r := New(f.cgroups, f.proc)
			if r.OfPID(7) == nil {
				t.Fatal("OfPID = nil before the change")
			}
			read := r.read
			r.read = func(path string, limit int64) ([]byte, error) {
				b, err := read(path, limit)
				if filepath.Base(path) == "cgroup" {
					if err := change(filepath.Dir(path)); err != nil {
						t.Fatal(err)
					}
				}
				return b, err
			}
			if c := r.OfPID(7); c != nil {
				t.Errorf("OfPID = %s", show(c))
			}
		})
	}
}

func TestLearn(t *testing.T) {
	f := newFake(t)
	f.group("docker/"+idA, 7)
	f.process(7, "app", "0::/docker/"+idA+"\n")
	r := New(f.cgroups, f.proc)
	check := func(name, image string) {
		t.Helper()
		if got, w := show(r.OfPID(7)), want(idA, name, image, "app"); got != w {
			t.Errorf("OfPID = %s, want %s", got, w)
		}
		got, err := r.Running()
		if w := []string{want(idA, name, image, "app")}; err != nil || !slices.Equal(shown(got), w) {
			t.Errorf("Running = %q, %v, want %q", shown(got), err, w)
		}
	}
	given := &synapsev1.Container{Id: idA, Name: "web", Image: "nginx:1"}
	r.Learn(given)
	given.Name = "changed by the caller"
	check("web", "nginx:1")
	r.Learn(&synapsev1.Container{Id: idA, Name: "web-old", Image: "nginx:1"}) // docker rename
	check("web-old", "nginx:1")
	r.Learn(&synapsev1.Container{Id: idA}) // says nothing
	check("web-old", "nginx:1")
	for _, c := range []*synapsev1.Container{
		nil, {Name: "shared-folder"}, {Id: idA[1:], Name: "short"},
		{Id: strings.ToUpper(idA), Name: "upper"}, {Id: idA + "0", Name: "long"},
		{Id: strings.Repeat("g", 64), Name: "no hex"},
	} {
		r.Learn(c)
	}
	if len(r.byID) != 1 {
		t.Errorf("%d entries", len(r.byID))
	}
	r.Learn(&synapsev1.Container{Id: idA, Name: strings.Repeat("n", 999), Image: "i"})
	check(strings.Repeat("n", maxName), "i")
}

func TestAtMost4096(t *testing.T) {
	f := newFake(t)
	r := New(f.cgroups, f.proc)
	id := func(i int) string { return fmt.Sprintf("%064x", i) }
	for i := range maxEntries {
		r.Learn(&synapsev1.Container{Id: id(i), Name: "n"})
	}
	// 0 is seen again, so 1 was seen least recently.
	f.group("docker/"+id(0), 7)
	f.process(7, "app", "0::/docker/"+id(0)+"\n")
	r.OfPID(7)
	r.Learn(&synapsev1.Container{Id: id(maxEntries), Name: "n"})
	if len(r.byID) != maxEntries || r.order.Len() != maxEntries {
		t.Errorf("%d and %d entries", len(r.byID), r.order.Len())
	}
	if r.byID[id(0)] == nil || r.byID[id(1)] != nil || r.byID[id(maxEntries)] == nil {
		t.Error("the wrong entry went")
	}
}

func TestRemovedAfterAnHour(t *testing.T) {
	f := newFake(t)
	r := New(f.cgroups, f.proc)
	now := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	scope := filepath.Join(f.cgroups, "docker", idA)
	f.group("docker/"+idA, 7)
	r.Learn(&synapsev1.Container{Id: idA, Name: "web"})
	walk := func(after time.Duration, known bool) {
		t.Helper()
		now = now.Add(after)
		if _, err := r.Running(); err != nil {
			t.Fatal(err)
		}
		if (r.byID[idA] != nil) != known || r.order.Len() != len(r.byID) {
			t.Errorf("known = %v, want %v", r.byID[idA] != nil, known)
		}
	}
	end := func() {
		if err := os.RemoveAll(scope); err != nil {
			t.Fatal(err)
		}
	}
	walk(2*time.Hour, true) // runs
	end()
	walk(time.Minute, true)    // seen to have ended
	walk(59*time.Minute, true) // 59 minutes ago
	f.group("docker/"+idA, 8)  // restarted
	walk(time.Hour, true)
	end()
	walk(time.Minute, true)
	walk(59*time.Minute, true)
	// A line of it arrives: the hour starts anew.
	r.Learn(&synapsev1.Container{Id: idA, Name: "web"})
	walk(2*time.Minute, true)
	walk(59*time.Minute, true)
	walk(time.Minute, false)
}

// A walk that did not see the whole tree says nothing about what has ended.
func TestLimits(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		f := newFake(t)
		f.group("docker/"+idA, 7)
		f.group(strings.Repeat("d.slice/", maxDepth-2)+"docker/"+idB, 8) // at the limit
		r := New(f.cgroups, f.proc)
		if got, err := r.Running(); err != nil || len(got) != 2 {
			t.Errorf("Running = %d, %v", len(got), err)
		}
		f.group(strings.Repeat("e/", maxDepth)+"e", 9)
		now := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
		r.now = func() time.Time { return now }
		r.Learn(&synapsev1.Container{Id: strings.Repeat("c", 64), Name: "gone"})
		for range 2 {
			if got, err := r.Running(); err == nil || len(got) != 2 {
				t.Errorf("Running = %d, %v, want 2 and an error", len(got), err)
			}
			now = now.Add(2 * time.Hour)
		}
		if len(r.byID) != 1 {
			t.Error("removed after a walk that was not complete")
		}
	})
	t.Run("directories", func(t *testing.T) {
		f := newFake(t)
		f.group("docker/"+idA, 7)
		f.group("zz")
		for i := range maxDirs {
			if err := os.Mkdir(filepath.Join(f.cgroups, "zz", fmt.Sprintf("x%05d", i)), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		got, err := New(f.cgroups, f.proc).Running()
		if err == nil || len(got) != 1 {
			t.Errorf("Running = %d, %v, want 1 and an error", len(got), err)
		}
	})
	t.Run("no tree", func(t *testing.T) {
		if _, err := New(filepath.Join(t.TempDir(), "none"), "").Running(); err == nil {
			t.Error("no error")
		}
	})
}

func TestSymlinksNotFollowed(t *testing.T) {
	f, other := newFake(t), newFake(t)
	other.group("docker/"+idA, 7)
	f.group("system.slice")
	if err := os.Symlink(filepath.Join(other.cgroups, "docker"), filepath.Join(f.cgroups, "docker")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.cgroups, filepath.Join(f.cgroups, "system.slice", "loop")); err != nil {
		t.Fatal(err)
	}
	if got, err := New(f.cgroups, f.proc).Running(); err != nil || len(got) != 0 {
		t.Errorf("Running = %q, %v", shown(got), err)
	}
}

// For the race detector.
func TestConcurrent(t *testing.T) {
	f := newFake(t)
	f.group("docker/"+idA, 7)
	f.process(7, "app", "0::/docker/"+idA+"\n")
	r := New(f.cgroups, f.proc)
	done := make(chan struct{})
	for range 4 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 50 {
				r.Learn(&synapsev1.Container{Id: idA, Name: "web"})
				r.OfPID(7)
				_, _ = r.Running()
			}
		}()
	}
	for range 4 {
		<-done
	}
}

func (f *fake) events(path, populated string) {
	f.t.Helper()
	f.write(filepath.Join(f.cgroups, path, "cgroup.events"), "populated "+populated+"\nfrozen 0\n")
}

// The lowest PID counts, whether it is in the container's cgroup or below, and
// OfPID looks at the whole container from any of them.
func TestLowestPIDAnywhere(t *testing.T) {
	for name, pids := range map[string]struct{ top, child int }{"in the top": {5, 50}, "below": {50, 5}} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			dir := "system.slice/docker-" + idA + ".scope"
			f.group(dir, pids.top)
			f.group(dir+"/sub", pids.child)
			f.process(5, "first", "0::/"+dir+"\n")
			f.process(50, "later", "0::/"+dir+"/sub\n")
			if pids.child == 5 {
				f.process(5, "first", "0::/"+dir+"/sub\n")
				f.process(50, "later", "0::/"+dir+"\n")
			}
			r := New(f.cgroups, f.proc)
			for _, pid := range []int{5, 50} {
				if got, w := show(r.OfPID(pid)), want(idA, "", "", "first"); got != w {
					t.Errorf("OfPID(%d) = %s, want %s", pid, got, w)
				}
				r.mains = nil
			}
			if got, err := r.Running(); err != nil || !slices.Equal(shown(got), []string{want(idA, "", "", "first")}) {
				t.Errorf("Running = %q, %v", shown(got), err)
			}
		})
	}
}

// A hierarchy of cgroup v1 that is a link is not followed.
func TestHierarchyIsNoSymlink(t *testing.T) {
	f, other := newFake(t), newFake(t)
	other.group("docker/"+idB, 8)
	f.group("docker/"+idA, 7)
	if err := os.Symlink(other.cgroups, filepath.Join(f.cgroups, "pids")); err != nil {
		t.Fatal(err)
	}
	got, err := New(f.cgroups, f.proc).Running()
	if err != nil || len(got) != 1 || got[0].Id != idA {
		t.Errorf("Running = %q, %v", shown(got), err)
	}
}

// The cgroups of a user are theirs: many or deep ones must not keep the walk
// from the containers.
func TestRunningSkipsUserManagers(t *testing.T) {
	f := newFake(t)
	f.group("system.slice/docker-"+idA+".scope", 7)
	user := "user.slice/user-1000.slice/user@1000.service/"
	f.group(user+strings.Repeat("d/", maxDepth)+"d", 9)
	f.group(user+"docker-"+idB+".scope", 10)
	if got, err := New(f.cgroups, f.proc).Running(); err != nil || len(got) != 1 || got[0].Id != idA {
		t.Errorf("Running = %q, %v", shown(got), err)
	}
}

// A container whose processes are all further down than the walk goes, or whose
// processes it could not read, is running all the same.
func TestRunningPopulated(t *testing.T) {
	f := newFake(t)
	dir := "machine.slice/libpod-" + idA + ".scope"
	f.group(dir)
	f.events(dir, "1")
	f.group(dir+"/"+strings.Repeat("d/", maxDepth)+"d", 80)
	f.group("system.slice/docker-" + idB + ".scope")
	f.events("system.slice/docker-"+idB+".scope", "0")
	now := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	r := New(f.cgroups, f.proc)
	r.now = func() time.Time { return now }
	got, err := r.Running()
	if err == nil || !slices.Equal(shown(got), []string{want(idA, "", "", "")}) {
		t.Errorf("Running = %q, %v", shown(got), err)
	}
}

// A container without a PID does not count as ended.
func TestPopulatedIsNotEnded(t *testing.T) {
	f := newFake(t)
	f.group("docker/" + idA)
	f.events("docker/"+idA, "1")
	now := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	r := New(f.cgroups, f.proc)
	r.now = func() time.Time { return now }
	r.Learn(&synapsev1.Container{Id: idA, Name: "web"})
	for range 3 {
		if got, err := r.Running(); err != nil || len(got) != 1 {
			t.Fatalf("Running = %q, %v", shown(got), err)
		}
		now = now.Add(2 * time.Hour)
	}
	if r.byID[idA] == nil {
		t.Error("forgotten")
	}
}

func TestMainProcessIsKept(t *testing.T) {
	f := newFake(t)
	dir := "docker/" + idA
	f.group(dir, 7, 9)
	f.process(7, "old", "0::/"+dir+"\n")
	f.process(9, "x", "0::/"+dir+"\n")
	now := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	r := New(f.cgroups, f.proc)
	r.now = func() time.Time { return now }
	walks := 0
	read := r.read
	r.read = func(path string, limit int64) ([]byte, error) {
		if filepath.Base(path) == "cgroup.procs" {
			walks++
		}
		return read(path, limit)
	}
	check := func(after time.Duration, name string, wantWalks int) {
		t.Helper()
		now = now.Add(after)
		if got := r.OfPID(9).GetMainProcess(); got != name || walks != wantWalks {
			t.Errorf("main process %q after %d walks, want %q after %d", got, walks, name, wantWalks)
		}
	}
	check(0, "old", 1)
	f.process(7, "new", "0::/"+dir+"\n")
	check(29*time.Second, "old", 1)
	check(time.Second, "new", 2)
	check(-time.Hour, "new", 3) // the clock went back
}

func TestMainProcessCacheIsBounded(t *testing.T) {
	f := newFake(t)
	r := New(f.cgroups, f.proc)
	for i := range maxEntries + 10 {
		r.keepMain(fmt.Sprintf("%064x", i), "x")
	}
	if len(r.mains) > maxEntries {
		t.Errorf("%d kept", len(r.mains))
	}
}
