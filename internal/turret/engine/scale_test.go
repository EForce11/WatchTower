package engine

import (
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/nft"
)

// manyBans returns a store with n bans whose deadlines are a second apart,
// the first one a second after now.
func manyBans(tb testing.TB, n int, now time.Time) *banStore {
	tb.Helper()
	s := &banStore{path: filepath.Join(tb.TempDir(), stateFile), recs: map[recKey]int64{}}
	a := netip.MustParseAddr("2001:db8::")
	for i := range n {
		a = a.Next().Next()
		s.put(recKey{netip.PrefixFrom(a, 128), nft.KindBan}, now.Unix()+int64(i)+1)
	}
	return s
}

func TestStateWith50000Bans(t *testing.T) {
	const n = 50_000
	now := time.Unix(1_800_000_000, 0)
	s := manyBans(t, n, now)
	if err := s.persist(now); err != nil {
		t.Fatal(err)
	}
	got, err := loadStore(s.path, now, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.recs) != n {
		t.Fatalf("%d bans loaded, want %d", len(got.recs), n)
	}
	for k, exp := range s.recs {
		if got.recs[k] != exp {
			t.Fatalf("%v expires at %d, want %d", k.prefix, got.recs[k], exp)
		}
	}
	if got, err = loadStore(s.path, now.Add(20_000*time.Second), slog.Default()); err != nil || len(got.recs) != n-20_000 {
		t.Fatalf("%d bans left after 20000 expired (err %v), want %d", len(got.recs), err, n-20_000)
	}
}

func BenchmarkStateWith50000Bans(b *testing.B) {
	now := time.Unix(1_800_000_000, 0)
	s := manyBans(b, 50_000, now)
	b.Run("save", func(b *testing.B) {
		for b.Loop() {
			if err := s.persist(now); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("load", func(b *testing.B) {
		for b.Loop() {
			if _, err := loadStore(s.path, now, slog.Default()); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("load, all but one expired", func(b *testing.B) {
		for b.Loop() {
			if err := s.persist(now); err != nil {
				b.Fatal(err)
			}
			if _, err := loadStore(s.path, now.Add(49_999*time.Second), slog.Default()); err != nil {
				b.Fatal(err)
			}
		}
	})
}
