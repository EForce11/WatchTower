//go:build netns

package proc

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
)

// These tests need no root, but user, mount and PID namespaces.

const (
	insideEnv = "WT_PROC_INSIDE"
	binDir    = "/usr/local/bin/" // one of systemPrefixes
	// asUser is an ordinary user's uid in the tests' namespace.
	asUser = 1000
)

const (
	roleHide = "hide" // hide:<path>: run a copy of itself as <path> on a tmpfs of its own
	roleKill = "kill" // kill:<pid>:<start>:<path>: print what Kill returns
)

func init() {
	helperRoles[roleHide] = func(path string) error {
		dir := filepath.Dir(path)
		if _, err := os.Lstat(dir); err != nil { // one that only it has
			if err := errors.Join(mountTmpfs(filepath.Dir(dir)), os.Mkdir(dir, 0o755)); err != nil {
				return err
			}
		} else if err := mountTmpfs(dir); err != nil {
			return err
		}
		if err := copyFile("/proc/self/exe", path); err != nil {
			return err
		}
		return unix.Exec(path, []string{path}, append(os.Environ(), helperEnv+"="+roleSleep))
	}
	helperRoles[roleKill] = func(arg string) error {
		f := strings.SplitN(arg, ":", 3)
		pid, _ := strconv.Atoi(f[0])
		start, _ := strconv.ParseUint(f[1], 10, 64)
		fmt.Println(killProcess(pid, f[2], start, nil))
		return nil
	}
}

func mountTmpfs(dir string) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=755"); err != nil {
		return fmt.Errorf("mount on %s: %w", dir, err)
	}
	return nil
}

// inside runs the calling test again as PID 1 of new user, mount and PID
// namespaces with an empty binDir, where it has the given uid and may mount. It
// returns true there; outside it returns false when that run has passed.
func inside(t *testing.T, uid int) bool {
	t.Helper()
	if os.Getenv(insideEnv) != "" {
		if err := mountTmpfs(binDir); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount("proc", "/proc", "proc", 0, ""); err != nil {
			t.Fatal(err)
		}
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), insideEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN},
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("inside the namespaces: %v\n%s", err, out)
	}
	return false
}

// target is a running helper.
type target struct {
	pid   int
	path  string
	start uint64
	done  chan error
}

// run starts file with a role and waits until it runs as path.
func run(t *testing.T, file, role, path string, attr *syscall.SysProcAttr) target {
	t.Helper()
	cmd, done, err := startRole(t, file, role, attr)
	if err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); exe == path {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("no process with exe %s", path)
		}
	}
	i, err := Inspect(pid)
	if err != nil {
		t.Fatal(err)
	}
	return target{pid, path, i.StartTime, done}
}

// startInstalled runs a program that everybody sees at binDir.
func startInstalled(t *testing.T, name string, attr *syscall.SysProcAttr) target {
	t.Helper()
	path := binDir + name
	if _, err := os.Stat(path); err != nil {
		if err := copyFile("/proc/self/exe", path); err != nil {
			t.Fatal(err)
		}
	}
	return run(t, path, roleSleep, path, attr)
}

// startHidden runs another program at the same path, which only it sees there.
func startHidden(t *testing.T, name string, attr *syscall.SysProcAttr) target {
	t.Helper()
	return run(t, "/proc/self/exe", roleHide+":"+binDir+name, binDir+name, attr)
}

func (p target) mustDie(t *testing.T, serviceUIDs ...int) {
	t.Helper()
	if err := killProcess(p.pid, p.path, p.start, serviceUIDs); err != nil {
		t.Errorf("Kill %s: %v", p.path, err)
		return
	}
	assertKilled(t, p.done)
}

func (p target) mustLive(t *testing.T, serviceUIDs ...int) {
	t.Helper()
	if err := killProcess(p.pid, p.path, p.start, serviceUIDs); !errors.Is(err, ErrImmune) {
		t.Errorf("Kill %s: %v, want %v", p.path, err, ErrImmune)
		return
	}
	assertAlive(t, p.done)
}

var protectedNames = []string{"wt-turret", "wt-sentry", "wt-core", "wg", "wireguard-go", "sshd"}

// A user who creates a user and a mount namespace can run anything at any path.
func TestUserCannotFakeImmunityWithMounts(t *testing.T) {
	if !inside(t, asUser) {
		return
	}
	for _, name := range protectedNames {
		startHidden(t, name, &syscall.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: asUser, Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: asUser, Size: 1}},
		}).mustDie(t)
	}
}

// A user can also run the installed programs, and put other code into them:
// LD_PRELOAD does it for those that are linked dynamically, ptrace for all.
func TestUserCannotHideInInstalledProgram(t *testing.T) {
	if !inside(t, asUser) {
		return
	}
	for _, name := range protectedNames {
		startInstalled(t, name, nil).mustDie(t)
		startInstalled(t, name, nil).mustDie(t, asUser+1)
	}
}

func TestServicesAreImmune(t *testing.T) {
	if !inside(t, asUser) {
		return
	}
	for _, name := range protectedNames {
		p := startInstalled(t, name, nil)
		if slices.Contains([]string{"wt-sentry", "wt-core"}, name) {
			p.mustLive(t, asUser+1, asUser)
		} else {
			p.mustDie(t, asUser+1, asUser) // these run as root only
		}
	}
}

func TestRootProgramsAreImmune(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	for _, name := range protectedNames {
		p := startInstalled(t, name, nil)
		p.mustLive(t)
		// Like a hardened systemd unit.
		startInstalled(t, name, &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}).mustLive(t)
		// An upgrade replaces the file; the old one runs on.
		if err := os.Remove(p.path); err != nil {
			t.Fatal(err)
		}
		p.mustLive(t)
		if err := copyFile("/proc/self/exe", p.path); err != nil {
			t.Fatal(err)
		}
		p.mustLive(t)
	}
}

// Every user can make looks into the kernel's cache of names fail by chance. A
// protected program with a mount namespace of its own must not be killed for that.
func TestChanceDoesNotEndImmunity(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	p := startInstalled(t, "sshd", &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS})
	for _, percent := range []int{90, 97} {
		withOpenat2(t, func(dir int, path string, how *unix.OpenHow) (int, error) {
			if rand.IntN(100) < percent {
				return -1, unix.EAGAIN
			}
			return unix.Openat2(dir, path, how)
		})
		for range 50 {
			p.mustLive(t)
			if t.Failed() {
				return
			}
		}
	}
	withOpenat2(t, func(int, string, *unix.OpenHow) (int, error) { return -1, unix.EAGAIN })
	p.mustLive(t) // the file system is asked
}

// blind makes the kernel's cache of names lose name.
func blind(t *testing.T, name string) {
	withOpenat2(t, func(dir int, path string, how *unix.OpenHow) (int, error) {
		if path == name {
			return -1, unix.EAGAIN
		}
		return unix.Openat2(dir, path, how)
	})
}

// The kernel does not keep a name in its cache that the file of a running process
// got later. That it is not there means nothing.
func TestImmunityOfNameThatLeftTheCache(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	for _, again := range []bool{true, false} {
		p := startInstalled(t, "sshd", ownMountsOf(0))
		keep := p.path + ".keep"
		if err := errors.Join(os.Link(p.path, keep), os.Remove(p.path)); err != nil {
			t.Fatal(err)
		}
		path := p.path
		p.path += deletedSuffix
		var err error
		if again {
			err = os.Link(keep, path)
		} else {
			err = copyFile("/proc/self/exe", path)
		}
		if err != nil {
			t.Fatal(err)
		}
		blind(t, "sshd")
		if again {
			p.mustLive(t)
		} else {
			p.mustDie(t)
		}
		_ = os.Remove(keep)
		_ = os.Remove(path)
	}
}

// Such a look can hang. Then the process stays alive, and other kills go on.
func TestLookForInstalledProgramThatHangs(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	old := lookUps
	lookUps = bounded.New("test", 200*time.Millisecond)
	defer func() { lookUps = old }()
	p := startInstalled(t, "sshd", ownMountsOf(0))
	other := startInstalled(t, "other", nil)
	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_, _ = bounded.Do(lookUps, func() (bool, error) { close(started); <-release; return false, nil })
	}()
	<-started
	defer close(release)
	// No clear answer, and kernels or seccomp filters without such looks. More
	// kills than there are places for.
	for _, no := range []error{unix.EAGAIN, unix.EINVAL, unix.ENOSYS, unix.EPERM} {
		withOpenat2(t, func(int, string, *unix.OpenHow) (int, error) { return -1, no })
		if err := killProcess(p.pid, p.path, p.start, nil); !errors.Is(err, bounded.ErrNoAnswer) {
			t.Errorf("Kill with %v: %v, want %v", no, err, bounded.ErrNoAnswer)
		}
		assertAlive(t, p.done)
	}
	other.mustDie(t)
}

// A symbolic link of the host at the made-up path must not save malware.
func TestLinkOfHostDoesNotGiveImmunity(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	for name, to := range map[string]string{"dangling": "/nowhere/x", "loop": binDir + "loop", "proc": "/proc/self/cwd"} {
		dir := binDir + name
		p := run(t, "/proc/self/exe", roleHide+":"+dir+"/sshd", dir+"/sshd", ownMountsOf(0))
		if err := os.Symlink(to, dir); err != nil {
			t.Fatal(err)
		}
		p.mustDie(t)
	}
}

// A path that this host does not have protects nobody.
func TestPathOnlyInContainerIsNotImmune(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	startHidden(t, "sshd", &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}).mustDie(t)
}

// Root in a container has uid 0 too, but its programs are other files.
func TestContainerRootIsNotImmune(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	for _, name := range protectedNames {
		p := startHidden(t, name, &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS})
		if err := copyFile("/proc/self/exe", p.path); err != nil { // the host has it as well
			t.Fatal(err)
		}
		p.mustDie(t)
	}
}

// Turret can be in a mount namespace of its own. A replaced sshd of the host
// must stay immune all the same, with nlink 0 or 1.
func TestImmunityFromOwnMountNamespace(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	for _, extraLink := range []bool{false, true} {
		p := startInstalled(t, "sshd", nil)
		expectExe := p.path
		keep := p.path + ".keep"
		if extraLink {
			if err := os.Link(p.path, keep); err != nil {
				t.Fatal(err)
			}
			expectExe = p.path + deletedSuffix
		}
		if err := os.Remove(p.path); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/proc/self/exe")
		cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s:%d:%d:%s", helperEnv, roleKill, p.pid, p.start, expectExe))
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		out, err := cmd.CombinedOutput()
		_ = os.Remove(keep)
		if err != nil || strings.TrimSpace(string(out)) != ErrImmune.Error() {
			t.Fatalf("extraLink=%v Kill: %s (%v)", extraLink, out, err)
		}
		assertAlive(t, p.done)
	}
}

// Combinations of the " (deleted)" suffix, nlink 0 and 1, and same vs other
// mount namespace.
func TestImmunityDeletedSuffixMatrix(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	otherNS := &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}

	// Same mount namespace, replaced with a second hard link (nlink = 1).
	for _, name := range protectedNames {
		p := startInstalled(t, name, nil)
		keep := p.path + ".keep"
		if err := os.Link(p.path, keep); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(p.path); err != nil {
			t.Fatal(err)
		}
		p.path += deletedSuffix
		p.mustLive(t)
		if err := copyFile("/proc/self/exe", binDir+name); err != nil {
			t.Fatal(err)
		}
		p.mustLive(t)
		_ = os.Remove(keep)
	}

	// Hardened unit (other mount namespace, started from the host's installed
	// binary): replaced with nlink 0 or 1 loses immunity once the host binary
	// is gone, because Turret cannot verify the inode across mount namespaces.
	for _, extraLink := range []bool{false, true} {
		_ = os.Remove(binDir + "sshd")
		p := startInstalled(t, "sshd", otherNS)
		p.mustLive(t)
		keep := binDir + "sshd.keep"
		if extraLink {
			if err := os.Link(p.path, keep); err != nil {
				t.Fatal(err)
			}
			p.path += deletedSuffix
		}
		if err := os.Remove(binDir + "sshd"); err != nil {
			t.Fatal(err)
		}
		p.mustDie(t)
		_ = os.Remove(keep)
	}

	// Container / hidden binary in another mount namespace: suffix and nlink 0/1
	// must never grant immunity.
	startHidden(t, "sshd"+deletedSuffix, otherNS).mustDie(t)
	for _, extraLink := range []bool{false, true} {
		p := startHidden(t, "sshd", otherNS)
		inChild := fmt.Sprintf("/proc/%d/root%s", p.pid, p.path)
		if extraLink {
			if err := os.Link(inChild, inChild+".keep"); err != nil {
				t.Fatal(err)
			}
			p.path += deletedSuffix
		}
		if err := os.Remove(inChild); err != nil {
			t.Fatal(err)
		}
		p.mustDie(t)
	}

	// Host-installed real file named "sshd (deleted)" in same and other mount ns.
	same := startInstalled(t, "sshd"+deletedSuffix, nil)
	other := startInstalled(t, "sshd"+deletedSuffix, otherNS)
	same.mustLive(t)
	other.mustLive(t)
	if err := os.Remove(same.path); err != nil { // nlink = 0
		t.Fatal(err)
	}
	same.mustLive(t)
	other.mustDie(t)
}

// The same file at its path again, by another link: it is the installed one, though
// the kernel goes on calling the path deleted.
func TestImmunityOfFileLinkedAgain(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	otherNS := &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	for _, name := range protectedNames {
		_ = os.Remove(binDir + name)
		p := startInstalled(t, name, otherNS)
		keep := p.path + ".keep"
		if err := errors.Join(os.Link(p.path, keep), os.Remove(p.path), os.Link(keep, p.path)); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(keep)
		p.path += deletedSuffix
		p.mustLive(t)
	}
}

// A FUSE file system in a user namespace of its own tells root outside only its
// device. That must not save the malware that runs from it.
func TestFileSystemThatRefusesStat(t *testing.T) {
	if !inside(t, 0) {
		return
	}
	refuse := func(p target) {
		var exe unix.Statx_t
		if err := unix.Statx(unix.AT_FDCWD, fmt.Sprintf("/proc/%d/exe", p.pid), 0, unix.STATX_INO, &exe); err != nil {
			t.Fatal(err)
		}
		statx = func(dir int, path string, flags, mask int, st *unix.Statx_t) error {
			err := unix.Statx(dir, path, flags, mask, st)
			if err == nil && st.Dev_major == exe.Dev_major && st.Dev_minor == exe.Dev_minor {
				if mask != 0 {
					return unix.EACCES
				}
				st.Mask, st.Ino, st.Nlink = 0, 0, 0
			}
			return err
		}
	}
	defer func() { statx = unix.Statx }()

	installed := startInstalled(t, "sshd", ownMountsOf(0))
	hidden := startHidden(t, "sshd", ownMountsOf(0))
	named := startHidden(t, "evil"+deletedSuffix, ownMountsOf(0))
	refuse(installed) // on the same device: this cannot be told
	if err := killProcess(installed.pid, installed.path, installed.start, nil); !errors.Is(err, unix.EACCES) {
		t.Errorf("Kill the installed program: %v, want %v", err, unix.EACCES)
	}
	assertAlive(t, installed.done)
	refuse(hidden)
	hidden.mustDie(t)
	refuse(named)
	named.mustDie(t)
}
