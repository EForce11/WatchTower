package spool

import (
	"cmp"
	"errors"
	"io"
	"io/fs"
	"maps"
	"math/rand"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// errKilled is the panic of a memDisk at which the process "dies".
var errKilled = errors.New("killed")

// memDisk is a file system in memory that can fail, and that knows what a power
// failure leaves.
type memDisk struct {
	files map[string]*memFile
	gone  map[string]*memFile // removed, and the folder is not synced
	rng   *rand.Rand

	failWrite, failSync, failRead, failRemove, failTruncate error
	full                                                    error            // when space is used up; nil: ENOSPC
	space                                                   int64            // bytes of all files that fit; 0: any
	killIn                                                  int              // operations until the kill; 0: none
	onWrite                                                 func(rec []byte) // sees what goes to segments
}

type memFile struct {
	data, synced []byte
	named        bool // the folder was synced since it was made
}

type memHandle struct {
	d    *memDisk
	f    *memFile
	name string
}

func newMemDisk(seed int64) *memDisk {
	return &memDisk{files: map[string]*memFile{}, gone: map[string]*memFile{}, rng: rand.New(rand.NewSource(seed))}
}

func (d *memDisk) tick() {
	if d.killIn == 0 {
		return
	}
	d.killIn--
	if d.killIn == 0 {
		panic(errKilled)
	}
}

func (d *memDisk) size() (n int64) {
	for _, f := range d.files {
		n += int64(len(f.data))
	}
	return n
}

func (d *memDisk) names(dir string) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(d.files)) {
		if path.Dir(name) == dir {
			out = append(out, path.Base(name))
		}
	}
	return out
}

func (d *memDisk) list(dir string) (files, others []string, err error) {
	files = d.names(dir)
	d.rng.Shuffle(len(files), func(i, j int) { files[i], files[j] = files[j], files[i] })
	return files, nil, nil
}

func (d *memDisk) open(name string, flag int) (file, error) {
	d.tick()
	f := d.files[name]
	if f != nil && flag&os.O_EXCL != 0 {
		return nil, fs.ErrExist
	}
	if f == nil {
		if flag&os.O_CREATE == 0 {
			return nil, fs.ErrNotExist
		}
		if d.failWrite != nil {
			return nil, d.failWrite
		}
		f = &memFile{}
		d.files[name] = f
	}
	return &memHandle{d, f, name}, nil
}

func (d *memDisk) remove(name string) error {
	d.tick()
	if d.failRemove != nil {
		return d.failRemove
	}
	f := d.files[name]
	if f == nil {
		return fs.ErrNotExist
	}
	delete(d.files, name)
	if f.named {
		d.gone[name] = f
	}
	return nil
}

func (d *memDisk) syncDir(dir string) error {
	d.tick()
	if d.failSync != nil {
		return d.failSync
	}
	for name, f := range d.files {
		if path.Dir(name) == dir {
			f.named = true
		}
	}
	for name := range d.gone {
		if path.Dir(name) == dir {
			delete(d.gone, name)
		}
	}
	return nil
}

// powerFailure leaves what was synced. Of the rest, any part can be there.
func (d *memDisk) powerFailure() {
	for _, name := range slices.Sorted(maps.Keys(d.gone)) {
		if d.rng.Intn(2) == 0 {
			d.files[name] = d.gone[name]
		}
	}
	d.gone = map[string]*memFile{}
	for _, name := range slices.Sorted(maps.Keys(d.files)) {
		f := d.files[name]
		if !f.named && d.rng.Intn(2) == 0 {
			delete(d.files, name)
			continue
		}
		size := len(f.synced)
		if grown := len(f.data) - size; grown > 0 {
			size += d.rng.Intn(grown + 1)
		} else if d.rng.Intn(2) == 0 {
			size = len(f.data)
		}
		const block = 512
		out := make([]byte, size)
		copy(out, f.synced)
		for at := 0; at < size; at += block {
			end := min(at+block, size)
			switch d.rng.Intn(5) {
			case 0, 1, 2:
				if at < len(f.data) {
					copy(out[at:end], f.data[at:])
				}
			case 3:
				if at >= len(f.synced) {
					d.rng.Read(out[at:end])
				}
			}
		}
		f.data, f.synced, f.named = out, slices.Clone(out), true
	}
}

func (h *memHandle) ReadAt(p []byte, off int64) (int, error) {
	h.d.tick()
	if h.d.failRead != nil {
		return 0, h.d.failRead
	}
	if off >= int64(len(h.f.data)) {
		return 0, io.EOF
	}
	n := copy(p, h.f.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (h *memHandle) WriteAt(p []byte, off int64) (int, error) {
	if h.d.onWrite != nil && strings.HasSuffix(h.name, suffix) {
		h.d.onWrite(p)
	}
	n, err := len(p), h.d.failWrite
	if err != nil {
		n = h.d.rng.Intn(len(p)) // a short write
	}
	if grows := off + int64(n) - int64(len(h.f.data)); err == nil && h.d.space > 0 && grows > 0 {
		if over := h.d.size() + grows - h.d.space; over > 0 {
			n, err = max(0, n-int(over)), cmp.Or(h.d.full, error(errFullD))
		}
	}
	if h.d.killIn == 1 { // dies in the middle
		n = h.d.rng.Intn(n + 1)
	}
	if need := int(off) + n; need > len(h.f.data) {
		h.f.data = append(h.f.data, make([]byte, need-len(h.f.data))...)
	}
	copy(h.f.data[off:], p[:n])
	h.d.tick()
	return n, err
}

func (h *memHandle) Truncate(size int64) error {
	h.d.tick()
	if h.d.failTruncate != nil {
		return h.d.failTruncate
	}
	h.f.data = h.f.data[:size:size]
	return nil
}

func (h *memHandle) Sync() error {
	h.d.tick()
	if h.d.failSync != nil {
		if h.d.rng.Intn(2) == 0 { // the kernel forgets what it could not write
			clear(h.f.data)
			copy(h.f.data, h.f.synced)
		}
		return h.d.failSync
	}
	h.f.synced = slices.Clone(h.f.data)
	return nil
}

func (h *memHandle) Close() error { return nil }

func (h *memHandle) info() (size int64, modified time.Time, err error) {
	return int64(len(h.f.data)), testTime, nil
}

var (
	testTime = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	errFullD = unix.ENOSPC
	errIO    = unix.EIO
)
