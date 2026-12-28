package engine

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/nft"
)

// BanRecord is one persisted ban. ExpiresAt is Unix seconds; 0 means
// permanent.
type BanRecord struct {
	Prefix    string `json:"prefix"`
	Kind      string `json:"kind"`
	ExpiresAt int64  `json:"expires_at"`
}

type recKey struct {
	prefix netip.Prefix
	kind   nft.Kind
}

// banStore is the in-memory view of <state_dir>/bans.json. It is not
// internally synchronized; the Engine serializes access.
type banStore struct {
	path string
	recs map[recKey]int64
}

var kindByName = map[string]nft.Kind{
	nft.KindBan.String():       nft.KindBan,
	nft.KindPerm.String():      nft.KindPerm,
	nft.KindRateLimit.String(): nft.KindRateLimit,
}

// loadStore reads the state file, dropping records that expired before now.
// A missing file is an empty store; a corrupt one is an error (fail closed).
// If records were dropped the file is rewritten; a failure of that is only logged.
func loadStore(path string, now time.Time, log *slog.Logger) (*banStore, error) {
	s := &banStore{path: path, recs: map[recKey]int64{}}
	b, err := os.ReadFile(path) //nolint:gosec // operator-configured state path
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ban state: %w", err)
	}
	var loaded []BanRecord
	if err := json.Unmarshal(b, &loaded); err != nil || loaded == nil {
		return nil, fmt.Errorf("corrupt ban state %s: %v", path, err)
	}
	pruned := false
	for _, r := range loaded {
		k, err := parseRecord(r)
		if err != nil {
			return nil, fmt.Errorf("corrupt ban state %s: %w", path, err)
		}
		if r.ExpiresAt != 0 && r.ExpiresAt <= now.Unix() {
			pruned = true
			continue
		}
		s.put(k, r.ExpiresAt)
	}
	if pruned {
		if err := s.persist(now); err != nil {
			// A full disk must not keep the recorded bans from being enforced. The
			// file still holds all of them.
			log.Error("rewriting the ban state without its expired records failed; going on", "file", path, "err", err)
		}
	}
	return s, nil
}

func parseRecord(r BanRecord) (recKey, error) {
	p, err := netip.ParsePrefix(r.Prefix)
	if err != nil || p.Masked() != p {
		return recKey{}, fmt.Errorf("bad prefix %q", r.Prefix)
	}
	k, ok := kindByName[r.Kind]
	if !ok {
		return recKey{}, fmt.Errorf("bad kind %q", r.Kind)
	}
	if k == nft.KindRateLimit && p.Bits() != p.Addr().BitLen() {
		return recKey{}, fmt.Errorf("ratelimit record %q is not a single address", r.Prefix)
	}
	// Only a permanent ban has no expiry. Another one would be neither enforced
	// nor ever removed. With an expiry, nobody knows whether the ban is permanent.
	// No version has written either.
	if k != nft.KindPerm && r.ExpiresAt == 0 {
		return recKey{}, fmt.Errorf("%s record %q has no expiry", r.Kind, r.Prefix)
	}
	if k == nft.KindPerm && r.ExpiresAt != 0 {
		return recKey{}, fmt.Errorf("%s record %q has an expiry", r.Kind, r.Prefix)
	}
	return recKey{p, k}, nil
}

// put stores a record, keeping the later expiry for the same prefix and kind
// (mirrors the firewall's never-shorten rule). Permanent (0) only occurs for
// KindPerm.
func (s *banStore) put(k recKey, exp int64) {
	if k.kind == nft.KindPerm {
		s.recs[k] = 0
		return
	}
	if old, ok := s.recs[k]; ok && old > exp {
		return
	}
	s.recs[k] = exp
}

// overlap returns the recorded bans that affect p at now.
func (s *banStore) overlap(p netip.Prefix, now time.Time) nft.Overlap {
	var o nft.Overlap
	for k, exp := range s.recs {
		switch {
		case k.kind == nft.KindRateLimit || (exp != 0 && exp <= now.Unix()) || !k.prefix.Overlaps(p):
		case k.prefix.Bits() <= p.Bits():
			c := nft.Covering{Kind: k.kind, Prefixes: []netip.Prefix{k.prefix}}
			if exp != 0 {
				c.Deadline = time.Unix(exp, 0)
			}
			o.Covering = append(o.Covering, c)
		default:
			o.Inside++
		}
	}
	return o
}

// deletePrefix removes every record with exactly this prefix.
func (s *banStore) deletePrefix(p netip.Prefix) {
	for _, k := range kindByName {
		delete(s.recs, recKey{p, k})
	}
}

// sorted returns the records in a deterministic order.
func (s *banStore) sorted() []BanRecord {
	out := make([]BanRecord, 0, len(s.recs))
	for k, exp := range s.recs {
		out = append(out, BanRecord{Prefix: k.prefix.String(), Kind: k.kind.String(), ExpiresAt: exp})
	}
	slices.SortFunc(out, func(a, b BanRecord) int {
		return cmp.Or(cmp.Compare(a.Prefix, b.Prefix), cmp.Compare(a.Kind, b.Kind))
	})
	return out
}

// pruneExpired drops timed records that expired at or before now.
func (s *banStore) pruneExpired(now time.Time) {
	for k, exp := range s.recs {
		if exp != 0 && exp <= now.Unix() {
			delete(s.recs, k)
		}
	}
}

// persist prunes expired records and writes the store atomically (temp
// file, fsync, rename).
func (s *banStore) persist(now time.Time) error {
	s.pruneExpired(now)
	b, err := json.Marshal(s.sorted())
	if err != nil {
		return fmt.Errorf("encode ban state: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create ban state temp: %w", err)
	}
	tmp := f.Name()
	fail := func(op string, err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("%s ban state temp: %w", op, err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail("chmod", err)
	}
	if _, err := f.Write(b); err != nil {
		return fail("write", err)
	}
	if err := f.Sync(); err != nil {
		return fail("sync", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close ban state temp: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename ban state: %w", err)
	}
	if d, err := os.Open(filepath.Dir(s.path)); err == nil { //nolint:gosec // state dir
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
