//go:build netns

package safety

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
