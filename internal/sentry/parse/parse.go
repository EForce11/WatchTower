// Package parse turns records of logs into events. The text of a record is
// written by attackers, and the address of an event can later be banned: an
// address is taken only from the place where the logging program writes it, and
// none is reported if that place is not certain.
package parse

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// NewID gives the ID of the n-th event of a record: a UUIDv7 (RFC 9562) with
// the time in milliseconds, whose other bits are taken from SHA-256 over all
// arguments. A record that is read again after a crash thus keeps its ID.
func NewID(t time.Time, agentID, sourceName, pos string, n int) string {
	ms := uint64(max(t.UnixMilli(), 0)) //nolint:gosec // not negative
	h := sha256.New()
	for _, s := range []string{strconv.FormatUint(ms, 10), agentID, sourceName, pos, strconv.Itoa(n)} {
		// With its length, so that no two lists of arguments read the same.
		fmt.Fprintf(h, "%d:%s", len(s), s)
	}
	var id [16]byte
	copy(id[:], h.Sum(nil))
	var at [8]byte
	binary.BigEndian.PutUint64(at[:], ms)
	copy(id[:6], at[2:])
	id[6] = id[6]&0x0f | 0x70 // version 7
	id[8] = id[8]&0x3f | 0x80 // variant of RFC 9562
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

// clean makes text of a log valid UTF-8 of at most limit bytes without control
// characters.
func clean(s string, limit int) string { return cleanBut(s, utf8.RuneError, limit) }

// cleanBut is clean, but keeps one control character.
func cleanBut(s string, keep rune, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != keep {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(s, string(utf8.RuneError)))
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

// address reads an address and a port. The address is given in its canonical
// form, without a zone, and an IPv4 address that is mapped into IPv6 as IPv4.
func address(host, port string) (ip string, n uint32, ok bool) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", 0, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", 0, false
	}
	return a.WithZone("").Unmap().String(), uint32(p), true
}
