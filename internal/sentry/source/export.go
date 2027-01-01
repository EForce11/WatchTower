package source

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

const (
	maxField     = 16 << 10 // bytes kept of one field
	maxFields    = 64       // fields kept of one entry
	maxFieldName = 64       // journald accepts no longer name
	readBuffer   = 64 << 10
)

var errExport = errors.New("not in the journal export format")

// ReadExport reads entries in the journal export format
// (https://systemd.io/JOURNAL_EXPORT_FORMATS) and calls emit for each complete
// one. It keeps at most 16 KiB of a field and 64 fields of an entry, whatever
// length the input declares. Fields with a name outside ^[A-Z0-9_]{1,64}$ are
// skipped. The values of a repeated field are joined with a newline, so that
// they are equal to none of the single values that decide trust. An input that
// ends inside an entry gives io.ErrUnexpectedEOF.
func ReadExport(r io.Reader, emit func(fields map[string][]byte) error) error {
	var x exportReader
	return x.read(r, emit)
}

// exportCounts counts what the limits discarded. It may be read at any time.
type exportCounts struct {
	cut     atomic.Uint64 // values over maxField
	skipped atomic.Uint64 // fields over maxFields
}

type exportReader struct {
	// want selects the fields to keep; nil keeps all. Others do not count
	// towards maxFields, so they cannot push out a wanted one.
	want   func(name string) bool
	counts *exportCounts // may be nil

	br     *bufio.Reader
	fields map[string][]byte
}

func (x *exportReader) read(r io.Reader, emit func(map[string][]byte) error) error {
	if x.counts == nil {
		x.counts = &exportCounts{}
	}
	x.br = bufio.NewReaderSize(r, readBuffer)
	x.fields = nil
	inEntry := false
	for {
		line, err := x.br.ReadSlice('\n')
		long := errors.Is(err, bufio.ErrBufferFull)
		switch {
		case err == nil || long:
		case !errors.Is(err, io.EOF):
			return err
		case inEntry || len(line) > 0:
			return io.ErrUnexpectedEOF
		default:
			return nil
		}
		if len(line) == 1 { // the empty line after an entry
			if inEntry {
				if err := emit(x.fields); err != nil {
					return err
				}
			}
			inEntry, x.fields = false, nil
			continue
		}
		if !inEntry {
			inEntry, x.fields = true, make(map[string][]byte)
		}
		if err := x.field(line, long); err != nil {
			return err
		}
	}
}

// field reads one field. line is its first line, or the start of it if long.
func (x *exportReader) field(line []byte, long bool) error {
	name, value, isText := bytes.Cut(line, []byte("="))
	if !isText {
		if long {
			return fmt.Errorf("%w: a field name has no end", errExport)
		}
		return x.binaryField(x.begin(line[:len(line)-1]))
	}
	v := x.begin(name)
	for long {
		v.add(value)
		var err error
		value, err = x.br.ReadSlice('\n')
		if long = errors.Is(err, bufio.ErrBufferFull); err != nil && !long {
			return unexpected(err)
		}
	}
	v.add(bytes.TrimSuffix(value, []byte("\n")))
	return nil
}

// binaryField reads a 64-bit little-endian length, that many bytes and a
// newline.
func (x *exportReader) binaryField(v *fieldValue) error {
	var head [8]byte
	if _, err := io.ReadFull(x.br, head[:]); err != nil {
		return unexpected(err)
	}
	for left := binary.LittleEndian.Uint64(head[:]); left > 0; {
		part, err := x.br.Peek(int(min(left, 4096))) //nolint:gosec // at most 4096
		if err != nil {
			return unexpected(err)
		}
		v.add(part)
		left -= uint64(len(part))
		if _, err := x.br.Discard(len(part)); err != nil {
			return unexpected(err)
		}
	}
	switch b, err := x.br.ReadByte(); {
	case err != nil:
		return unexpected(err)
	case b != '\n':
		return fmt.Errorf("%w: no newline after binary data", errExport)
	}
	return nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// fieldValue collects the value of one field. A nil one discards it.
type fieldValue struct {
	x    *exportReader
	name string
	cut  bool
}

func (x *exportReader) begin(name []byte) *fieldValue {
	if !validName(name) {
		return nil
	}
	v := &fieldValue{x: x, name: string(name)}
	if x.want != nil && !x.want(v.name) {
		return nil
	}
	if _, repeated := x.fields[v.name]; repeated {
		v.add([]byte("\n"))
		return v
	}
	if len(x.fields) >= maxFields {
		x.counts.skipped.Add(1)
		return nil
	}
	x.fields[v.name] = []byte{}
	return v
}

func (v *fieldValue) add(part []byte) {
	if v == nil {
		return
	}
	old := v.x.fields[v.name]
	if room := maxField - len(old); len(part) > room {
		part = part[:room]
		if !v.cut {
			v.cut = true
			v.x.counts.cut.Add(1)
		}
	}
	v.x.fields[v.name] = append(old, part...)
}

func validName(name []byte) bool {
	if len(name) == 0 || len(name) > maxFieldName {
		return false
	}
	for _, c := range name {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
