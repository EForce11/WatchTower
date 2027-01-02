package spool

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// A record is, in little-endian order:
//
//	4 bytes  length of the sequence and the event
//	4 bytes  CRC-32C of the sequence and the event
//	8 bytes  sequence
//	         event (protobuf)
//
// Sequence 0 marks a record that was found damaged and is counted. Its checksum
// covers only the sequence.
const (
	prefixSize = 8
	headSize   = prefixSize + 8
	maxEvent   = 256 << 10
	maxRecord  = headSize + maxEvent
	windowSize = maxRecord + 64<<10

	maxSequence = 1 << 62 // of a file at the start; leaves room to go on above it
)

var (
	castagnoli = crc32.MakeTable(crc32.Castagnoli)
	voidMark   = func() []byte {
		b := make([]byte, headSize)
		seal(b, 0)
		return b[4:]
	}()
)

// seal fills in the head of rec. The event begins at headSize.
func seal(rec []byte, seq uint64) {
	binary.LittleEndian.PutUint32(rec, uint32(len(rec)-prefixSize)) //nolint:gosec // at most maxRecord
	binary.LittleEndian.PutUint64(rec[prefixSize:], seq)
	binary.LittleEndian.PutUint32(rec[4:], crc32.Checksum(rec[prefixSize:], castagnoli))
}

// scanner reads the records of a segment and trusts nothing in it. A damaged
// record is skipped if its length leads to a whole one, or to the end.
// Otherwise nothing behind it can be found.
type scanner struct {
	r     io.ReaderAt
	off   int64
	end   int64
	after uint64 // the sequence of the last record; they only rise
	most  uint64 // a higher sequence is damaged; 0: any is good

	mem []byte
	buf []byte // what was read from off on; part of mem

	good   int64   // where the last whole record ends
	bad    []int64 // where the damaged records begin
	lost   uint64  // how many of bad have a whole record behind them
	broken bool    // nothing behind good can be found
}

// next returns the next whole record, which is valid until the next call. It
// returns io.EOF at the end, and then broken says if there was more. After
// another error the same record can be tried again.
func (s *scanner) next() (rec []byte, seq uint64, err error) {
	for !s.broken && s.off < s.end {
		rec, err = s.record()
		if errors.Is(err, io.EOF) {
			s.broken = true
			break
		}
		if err != nil {
			return nil, 0, err
		}
		start := s.off
		s.off += int64(len(rec))
		s.buf = s.buf[len(rec):]
		seq = binary.LittleEndian.Uint64(rec[prefixSize:])
		void := bytes.Equal(rec[4:headSize], voidMark)
		whole := seq > s.after && (s.most == 0 || seq <= s.most) &&
			binary.LittleEndian.Uint32(rec[4:]) == crc32.Checksum(rec[prefixSize:], castagnoli)
		if !void && !whole {
			s.bad = append(s.bad, start)
			continue
		}
		s.good, s.lost = s.off, uint64(len(s.bad))
		if whole {
			s.after = seq
			return rec, seq, nil
		}
	}
	return nil, 0, io.EOF
}

// record returns the bytes of the record at off, or io.EOF if there is none.
func (s *scanner) record() ([]byte, error) {
	head, err := s.peek(headSize)
	if err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(head)
	if n < headSize-prefixSize || n > maxRecord-prefixSize {
		return nil, io.EOF
	}
	return s.peek(prefixSize + int(n))
}

func (s *scanner) peek(n int) ([]byte, error) {
	if len(s.buf) >= n {
		return s.buf[:n], nil
	}
	if s.off+int64(n) > s.end {
		return nil, io.EOF
	}
	if s.mem == nil {
		s.mem = make([]byte, windowSize)
	}
	have := copy(s.mem, s.buf)
	s.buf = s.mem[:have]
	want := min(int64(len(s.mem)), s.end-s.off)
	got, err := s.r.ReadAt(s.mem[have:want], s.off+int64(have))
	s.buf = s.mem[:have+got]
	if len(s.buf) >= n {
		return s.buf[:n], nil
	}
	if err == nil {
		err = io.ErrNoProgress
	}
	return nil, err
}

// describe reads the class and the time of an event without decoding the rest.
// The time is zero if the event has no valid one.
func describe(event []byte) (class synapsev1.EventClass, at time.Time) {
	for len(event) > 0 {
		num, typ, n := protowire.ConsumeTag(event)
		if n < 0 {
			break
		}
		event = event[n:]
		switch {
		case num == 4 && typ == protowire.VarintType:
			v, _ := protowire.ConsumeVarint(event)
			class = synapsev1.EventClass(v) //nolint:gosec // as protobuf does
		case num == 2 && typ == protowire.BytesType:
			b, _ := protowire.ConsumeBytes(event)
			at = decodeTime(b)
		}
		if n = protowire.ConsumeFieldValue(num, typ, event); n < 0 {
			break
		}
		event = event[n:]
	}
	return class, at
}

func decodeTime(b []byte) time.Time {
	var ts timestamppb.Timestamp
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return time.Time{}
		}
		b = b[n:]
		if typ == protowire.VarintType {
			v, _ := protowire.ConsumeVarint(b)
			switch num {
			case 1:
				ts.Seconds = int64(v) //nolint:gosec // as protobuf does
			case 2:
				ts.Nanos = int32(v) //nolint:gosec // as protobuf does
			}
		}
		if n = protowire.ConsumeFieldValue(num, typ, b); n < 0 {
			return time.Time{}
		}
		b = b[n:]
	}
	return timeOf(&ts)
}

// timeOf returns the zero time if ts is missing or no valid time.
func timeOf(ts *timestamppb.Timestamp) time.Time {
	if !ts.IsValid() {
		return time.Time{}
	}
	return ts.AsTime()
}
