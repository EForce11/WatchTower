package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxSources    = 1024
	maxPosition   = 4 << 10  // bytes of a source name or a position
	maxPositions  = 16 << 20 // bytes of the file
	writeInterval = time.Second
)

// Positions remembers how far each source was read. The file is written at
// most once per second and at Close, so after a crash up to one second is read
// again, and nothing is skipped.
type Positions struct {
	path    string
	damaged bool

	mu     sync.Mutex // protects the fields below; never held during a write
	m      map[string]string
	size   int // at least the bytes of m in the file
	dirty  bool
	timer  *time.Timer // the next write, if one is due
	closed bool
	failed bool // the last write failed; the error was logged
	full   bool // a position was refused; it was logged

	write sync.Mutex // held during a write
}

// OpenPositions reads the positions in path. A missing file is an empty one.
// If the file is damaged or cannot be read, it returns an error together with
// usable empty Positions whose Damaged is true.
func OpenPositions(path string) (*Positions, error) {
	m, err := readPositions(path)
	if err != nil {
		return &Positions{path: path, damaged: true, size: 2}, fmt.Errorf("read positions: %w", err)
	}
	p := &Positions{path: path, m: m, size: 2}
	for source, pos := range m {
		p.size += encodedSize(source, pos)
	}
	return p, nil
}

func readPositions(path string) (map[string]string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // in the state directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxPositions+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPositions {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxPositions)
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if m == nil || len(m) > maxSources {
		return nil, fmt.Errorf("%s: want a map of at most %d sources", path, maxSources)
	}
	for source, pos := range m {
		if !storable(source) || !storable(pos) {
			return nil, fmt.Errorf("%s: an entry is longer than %d bytes", path, maxPosition)
		}
	}
	return m, nil
}

// encodedSize is how much an entry takes in the file. JSON writes a control
// character as six bytes.
func encodedSize(source, pos string) int {
	a, _ := json.Marshal(source) // a string cannot fail
	b, _ := json.Marshal(pos)
	return len(a) + len(b) + 2 // colon and comma
}

func storable(s string) bool { return len(s) <= maxPosition && utf8.ValidString(s) }

// Damaged reports whether the file was there but could not be used. A source
// without a position must then report a gap.
func (p *Positions) Damaged() bool { return p.damaged }

// Get returns the position of source, or "" if there is none.
func (p *Positions) Get(source string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[source]
}

// Set remembers the position of source. It does not wait for the disk. A
// position over the limits is refused and logged once; the old one stays.
func (p *Positions) Set(source, pos string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	old, known := p.m[source]
	size := p.size + encodedSize(source, pos)
	if known {
		size -= encodedSize(source, old)
	}
	if !storable(source) || !storable(pos) || size > maxPositions || (!known && len(p.m) >= maxSources) {
		if !p.full {
			p.full = true
			slog.Error("position not saved: too many sources or too long", "source", cleanText([]byte(source), maxName), "sources", len(p.m), "bytes", len(pos))
		}
		return
	}
	if p.m == nil {
		p.m = make(map[string]string)
	}
	p.m[source], p.size = pos, size
	p.dirty = true
	p.schedule()
}

// schedule plans the next write. p.mu is held.
func (p *Positions) schedule() {
	if p.timer == nil && !p.closed && p.path != "" {
		p.timer = time.AfterFunc(writeInterval, p.writeLater)
	}
}

func (p *Positions) writeLater() {
	err := p.save()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil && !p.failed {
		slog.Error("positions not saved; after a restart, logs are read again from the last saved position", "err", err)
	}
	p.failed = err != nil
	p.timer = nil
	if p.dirty {
		p.schedule()
	}
}

// Close writes the positions. Later changes are not saved.
func (p *Positions) Close() error {
	p.mu.Lock()
	p.closed = true
	if p.timer != nil {
		p.timer.Stop()
	}
	p.mu.Unlock()
	return p.save()
}

// save replaces the file, so that a crash leaves the old one or the new one.
func (p *Positions) save() (err error) {
	p.write.Lock()
	defer p.write.Unlock()
	p.mu.Lock()
	if !p.dirty || p.path == "" {
		p.mu.Unlock()
		return nil
	}
	data, err := json.Marshal(p.m)
	p.dirty = false
	p.mu.Unlock()
	defer func() {
		if err != nil {
			p.mu.Lock()
			p.dirty = true
			p.mu.Unlock()
			err = fmt.Errorf("write positions: %w", err)
		}
	}()
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // in the state directory
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, p.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
