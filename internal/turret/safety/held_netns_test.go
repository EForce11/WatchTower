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

// A file that does not answer keeps nobody waiting, costs no protection, and is
// read again afterwards.
func TestDiscoverWithHeldDirectory(t *testing.T) {
	f := newFixture(t)
	var logs bytes.Buffer
	f.src.Log = slog.New(slog.NewTextHandler(&logs, nil))
	held := t.TempDir()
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

const tmpfsEnv = "WT_SAFETY_TMPFS"

// Without systemd-resolved its directory is missing in /run. Who keeps the one
// above locked must not make Turret refuse new bans for that.
func TestMissingResolvedInHeldDirectory(t *testing.T) {
	if os.Getenv(tmpfsEnv) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), tmpfsEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	run := t.TempDir()
	if err := errors.Join(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""),
		unix.Mount("tmpfs", run, "tmpfs", 0, "size=64k")); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Unmount(run, unix.MNT_DETACH) }()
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
}
