//go:build netns

package safety

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/testenv/heldlock"
)

const mountEnv = "WT_SAFETY_MOUNT"

// onMount runs the calling test again in a mount namespace of its own, where it
// returns an empty file system of this type. Outside it returns "".
func onMount(t *testing.T, fsType string) (dir string) {
	t.Helper()
	if os.Getenv(mountEnv) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), mountEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return ""
	}
	dir = t.TempDir()
	if err := errors.Join(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""), unix.Mount(fsType, dir, fsType, 0, "")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	return dir
}

// A file that does not answer keeps nobody waiting, costs no protection, and is
// read again afterwards.
func TestDiscoverWithHeldDirectory(t *testing.T) {
	held := onMount(t, "ramfs") // on a tmpfs, which /tmp can be, a missing file is known
	if held == "" {
		return
	}
	f := newFixture(t)
	var logs bytes.Buffer
	f.src.Log = slog.New(slog.NewTextHandler(&logs, nil))
	discover := func(most time.Duration, missing ...string) *Protected {
		t.Helper()
		began := time.Now()
		p, err := Discover(f.cfg, f.src)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(began); d > most {
			t.Fatalf("took %v, want at most %v", d, most)
		}
		if !slices.Equal(p.Missing(), missing) {
			t.Fatalf("missing = %q, want %q", p.Missing(), missing)
		}
		f.src.Previous = p
		return p
	}
	before := discover(5 * time.Second)

	// Names that nobody has looked for yet, so the kernel must look into the
	// directory.
	resolv, resolved := filepath.Join(held, "resolv.conf"), filepath.Join(held, "resolved.conf")
	f.src.ResolvConf, f.src.ResolvedConf = resolv, resolved
	release := heldlock.Dir(t, held)
	after := discover(10 * time.Second)
	if !slices.Equal(before.Prefixes(), after.Prefixes()) {
		t.Errorf("protected before: %v, now: %v", before.Prefixes(), after.Prefixes())
	}
	for range 5 {
		discover(time.Second)
	}
	if n := strings.Count(logs.String(), "level=ERROR"); n != 2 {
		t.Errorf("logged %d times, want once per file:\n%s", n, logs.String())
	}

	// The first Discover has nothing to go back to.
	f.src.Previous = nil
	discover(10*time.Second, resolv, resolved)

	release()
	if err := os.WriteFile(resolv, []byte("nameserver 203.0.113.77\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		p, err := Discover(f.cfg, f.src)
		if err != nil {
			t.Fatal(err)
		}
		f.src.Previous = p
		if _, hit := p.Overlaps(netip.MustParsePrefix("203.0.113.77/32")); hit && len(p.Missing()) == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("still missing: %q", p.Missing())
		}
	}
}

// Without systemd-resolved its directory is missing in /run. Who keeps the one
// above locked must not make Turret refuse new bans for that.
func TestMissingResolvedInHeldDirectory(t *testing.T) {
	run := onMount(t, "tmpfs")
	if run == "" {
		return
	}
	f := newFixture(t)
	f.src.ResolvedConf = filepath.Join(run, "resolve", "resolv.conf")
	defer heldlock.Dir(t, run)()
	p, err := Discover(f.cfg, f.src)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Missing()) != 0 {
		t.Errorf("missing = %q", p.Missing())
	}
	// Nothing is missing, but the time was spent waiting all the same.
	if !p.Unanswered() {
		t.Error("the look that did not end counts as an answer")
	}
}

// /etc/resolv.conf is usually a link into the directory of systemd-resolved. Neither
// that account nor, where the directory is missing, any other user must be able to
// turn off new bans with a file there that does not answer.
func TestResolvConfLinksIntoHeldDirectory(t *testing.T) {
	if onMount(t, "tmpfs") == "" {
		return
	}
	for name, prepare := range map[string]func(dir, disk string) (held string, err error){
		"no directory": func(dir, _ string) (string, error) { return filepath.Dir(dir), nil },
		"no file":      func(dir, _ string) (string, error) { return dir, os.Mkdir(dir, 0o700) },
		"link to a held directory": func(dir, disk string) (string, error) {
			return disk, errors.Join(os.Mkdir(dir, 0o700), os.Symlink(filepath.Join(disk, "none"), filepath.Join(dir, "stub-resolv.conf")))
		},
		"not of systemd-resolved": func(dir, _ string) (string, error) { return filepath.Dir(dir), nil },
		"over two links":          func(dir, _ string) (string, error) { return filepath.Dir(dir), nil },
		"over a linked directory": func(dir, _ string) (string, error) { return filepath.Dir(dir), nil },
	} {
		t.Run(name, func(t *testing.T) {
			// heldlock holds only what is below a directory of this subtest.
			run, disk := t.TempDir(), t.TempDir()
			if err := errors.Join(unix.Mount("tmpfs", run, "tmpfs", 0, ""),
				unix.Mount("ramfs", disk, "ramfs", 0, "")); err != nil { // /tmp can be a tmpfs
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = unix.Unmount(run, unix.MNT_DETACH)
				_ = unix.Unmount(disk, unix.MNT_DETACH)
			})
			f := newFixture(t)
			systemd, err := os.MkdirTemp(run, "")
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(systemd, "resolve")
			held, err := prepare(dir, disk)
			f.src.ResolvConf = filepath.Join(f.dir, "etc-resolv.conf")
			target := filepath.Join(dir, "stub-resolv.conf")
			switch name {
			case "over two links":
				err = errors.Join(err, os.Symlink(target, filepath.Join(f.dir, "second")))
				target = "second"
			case "over a linked directory": // like /etc/resolvconf/run
				err = errors.Join(err, os.Symlink(dir, filepath.Join(f.dir, "run")))
				target = "run/stub-resolv.conf"
			}
			if err := errors.Join(err, os.Symlink(target, f.src.ResolvConf)); err != nil {
				t.Fatal(err)
			}
			if name != "not of systemd-resolved" && name != "over a linked directory" {
				f.src.ResolvedConf = filepath.Join(dir, "resolv.conf")
			}
			defer heldlock.Dir(t, held)()
			for range 2 {
				p, err := Discover(f.cfg, f.src)
				if err != nil {
					t.Fatal(err)
				}
				if len(p.Missing()) != 0 {
					t.Errorf("missing = %q", p.Missing())
				}
				f.src.Previous = p
			}
		})
	}
}
