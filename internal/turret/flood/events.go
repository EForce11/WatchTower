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
}

// NewJSONLSink opens, or continues, the event file at path with mode 0600. A
// symlink or anything but a regular file at path is refused.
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
	n := int64(len(line))
	if n > s.maxBytes {
		return fmt.Errorf("flood: event of %d bytes exceeds the file limit of %d", n, s.maxBytes)
	}
	if s.f != nil && s.size+n > s.maxBytes {
		if err := s.rotate(); err != nil {
			return err
		}
	}
	if s.f == nil {
		if err := s.open(); err != nil {
			return err
		}
	}
	written, err := s.f.Write(line)
	s.size += int64(written)
	if err != nil {
		return fmt.Errorf("flood: writing event: %w", err)
	}
	return nil
}

// rotate moves the file to path.1 and closes it. If the move fails the file
// stays open and full, so nothing more is written to it.
func (s *JSONLSink) rotate() error {
	// A file someone removed leaves nothing to keep.
	if err := os.Rename(s.path, s.path+".1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("flood: rotating event file: %w", err)
	}
	err := s.f.Close()
	s.f = nil
	if err != nil {
		return fmt.Errorf("flood: closing rotated event file: %w", err)
	}
	return nil
}

func (s *JSONLSink) open() error {
	// O_NONBLOCK keeps a FIFO planted at the path from hanging the daemon.
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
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
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("flood: event file %s: %w", s.path, err)
	}
	s.f, s.size = f, fi.Size()
	return nil
}
