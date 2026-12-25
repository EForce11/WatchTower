package flood

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/nft"
)

// Kind says which end of an offender's lifecycle an Event reports.
type Kind string

// Event kinds.
const (
	KindStarted Kind = "offender_started" // the source appeared in an offenders set
	KindEnded   Kind = "offender_ended"   // its entry expired
)

// Event is one change in the offenders sets.
type Event struct {
	Time      time.Time        `json:"time"` // the poll that noticed the change
	Kind      Kind             `json:"kind"`
	Meter     nft.Meter        `json:"meter"`
	Source    netip.Addr       `json:"source"`
	Mode      config.FloodMode `json:"mode"`
	FirstSeen time.Time        `json:"first_seen"`
	LastSeen  time.Time        `json:"last_seen"` // the last poll that listed the source
}

// Sink receives offender events.
type Sink interface {
	Write(Event) error
}

// DefaultMaxEventFile is the size at which flood-events.jsonl is rotated.
const DefaultMaxEventFile = 10 << 20

// JSONLSink appends events to a file, one JSON object per line. The file never
// exceeds its size limit: it is rotated to path.1, replacing the previous one.
// Writes are not synced, so a flood costs no fsyncs. It is not safe for
// concurrent use.
type JSONLSink struct {
	path     string
	maxBytes int64
	f        *os.File // nil until reopened after a rotation
	size     int64
	dirty    bool // the file ends in a partial line
}

// NewJSONLSink opens, or continues, the event file at path with mode 0600. A
// symlink or anything but a regular file at path is refused. A file already
// over maxBytes is rotated to path.1 as it is, and the next rotation replaces
// it.
func NewJSONLSink(path string, maxBytes int64) (*JSONLSink, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("flood: event file limit must be positive, got %d", maxBytes)
	}
	s := &JSONLSink{path: path, maxBytes: maxBytes}
	if err := s.open(); err != nil {
		return nil, err
	}
	return s, nil
}

// Write appends e, rotating first if it would not fit. After an error the sink
// stays usable and the next Write tries again.
func (s *JSONLSink) Write(e Event) error { //nolint:gocritic // Sink takes events by value
	line, err := json.Marshal(&e)
	if err != nil {
		return fmt.Errorf("flood: encoding event: %w", err)
	}
	line = append(line, '\n')
	if n := int64(len(line)); n > s.maxBytes {
		return fmt.Errorf("flood: event of %d bytes exceeds the file limit of %d", n, s.maxBytes)
	}
	if err := s.prepare(int64(len(line))); err != nil {
		return err
	}
	if s.dirty {
		line = append([]byte{'\n'}, line...)
	}
	written, err := s.f.Write(line)
	if err != nil {
		s.discard(line[:written])
		return fmt.Errorf("flood: writing event: %w", err)
	}
	s.size += int64(written)
	s.dirty = false
	return nil
}

// prepare leaves a file open with room for a line of n bytes.
func (s *JSONLSink) prepare(n int64) error {
	if s.f == nil {
		if err := s.open(); err != nil {
			return err
		}
	}
	if s.dirty {
		n++ // the newline that ends the partial line
	}
	if s.size == 0 || s.size+n <= s.maxBytes {
		return nil
	}
	if err := s.rotate(); err != nil {
		return err
	}
	return s.open()
}

// discard removes the written bytes of a failed write. If it cannot, they stay
// and the next line starts after a newline.
func (s *JSONLSink) discard(written []byte) {
	n := int64(len(written))
	if n == 0 {
		return
	}
	// The bytes are the last ones in the file (O_APPEND). The tracked size says
	// where they begin only if nobody else changed the file, and truncating to
	// more than its real size would fill the difference with NUL bytes.
	if fi, err := s.f.Stat(); err == nil && fi.Size() >= n {
		start := fi.Size() - n
		if s.f.Truncate(start) == nil {
			s.size = start
			s.dirty, err = unterminated(s.f, start)
			s.dirty = s.dirty || err != nil // an extra newline does no harm
			return
		}
		s.size = start
	}
	s.size += n
	s.dirty = written[n-1] != '\n'
}

// rotate moves the file to path.1 and closes it. If the move fails the file
// stays open and full, so nothing more is written to it.
func (s *JSONLSink) rotate() error {
	// A file someone removed leaves nothing to keep.
	if err := os.Rename(s.path, s.path+".1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("flood: rotating event file: %w", err)
	}
	// The file is already moved, and there is nothing to retry: an error here
	// must not cost the event waiting to be written.
	_ = s.f.Close()
	s.f = nil
	return nil
}

func (s *JSONLSink) open() error {
	// O_NONBLOCK keeps a FIFO planted at the path from hanging the daemon.
	f, err := os.OpenFile(s.path, os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return fmt.Errorf("flood: opening event file: %w", err)
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
	case !fi.Mode().IsRegular():
		err = errors.New("not a regular file")
	default:
		err = f.Chmod(0o600) // the file may predate us with a wider mode
	}
	dirty := false
	if err == nil {
		dirty, err = unterminated(f, fi.Size())
	}
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("flood: event file %s: %w", s.path, err)
	}
	s.f, s.size, s.dirty = f, fi.Size(), dirty
	return nil
}

// unterminated reports whether f ends in a partial line, as a crash or a full
// disk can leave it.
func unterminated(f *os.File, size int64) (bool, error) {
	if size == 0 {
		return false, nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], size-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}
