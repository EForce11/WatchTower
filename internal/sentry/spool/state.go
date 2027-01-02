package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

const (
	stateName = "state"
	slotSize  = 16 << 10
	slots     = 4
	stateSize = slots * slotSize
	noSlot    = -1
)

var errNoState = errors.New("no whole state in the file")

// state is what the spool must remember besides the events.
type state struct {
	Bound uint64 `json:"bound"` // no higher sequence was ever used
	Acked uint64 `json:"acked"`
	Clean bool   `json:"clean"` // closed in order, and Bound is exact
	Boot  string `json:"boot"`
	Gaps  []gap  `json:"gaps,omitempty"`
}

// stateFile keeps the state in four slots of one file. Writing to a slot
// survives the end of the process without a sync, and needs no new space on most
// file systems. Three slots are never written: the last one that was synced,
// the one that is being synced, and the newest. So a power failure or a kill in
// the middle of a write leaves a whole state.
type stateFile struct {
	d          disk
	f          file   // nil: could not be opened yet
	gen        uint64 // rises with every write; the highest is the newest
	synced     int
	syncing    int
	newest     int
	loaded     []byte // the record of the loaded state, until it is settled
	unsettled  bool   // settle failed, and nothing may be written before it works
	needDirFix bool   // the folder may not be synced since the file was made
}

// load reads the newest state. found is false if there never was one; if there
// was one and no slot is whole, it returns errNoState.
func (sf *stateFile) load() (st state, found bool, err error) {
	sf.synced, sf.syncing, sf.newest = noSlot, noSlot, noSlot
	f, err := sf.d.open(stateName, os.O_RDWR)
	if errors.Is(err, fs.ErrNotExist) {
		return st, false, nil
	}
	if err != nil {
		return st, false, err
	}
	data := make([]byte, stateSize)
	n, err := f.ReadAt(data, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		_ = f.Close()
		return st, false, err
	}
	// A kill may have come before the folder was synced.
	sf.f, sf.needDirFix = f, true
	empty := true
	for _, b := range data[:n] {
		empty = empty && b == 0
	}
	if empty { // stopped before the first state was written
		return st, false, nil
	}
	for i := range slots {
		part := data[min(n, i*slotSize):min(n, (i+1)*slotSize)]
		sc := scanner{r: nil, buf: part, end: int64(len(part))}
		rec, gen, err := sc.next()
		if err != nil || gen <= sf.gen {
			continue
		}
		var got state
		if json.Unmarshal(rec[headSize:], &got) != nil {
			continue
		}
		st, sf.gen, sf.newest, sf.loaded = got, gen, i, rec
	}
	sf.synced = sf.newest
	sf.unsettled = sf.settle() != nil
	if sf.newest == noSlot {
		return st, false, errNoState
	}
	return st, true, nil
}

// settle makes the loaded state the only one. After a kill it may be in memory
// only, with an older one on disk. After a power failure another slot can hold
// half of a newer one, which a later write and a second power failure could
// make whole again.
func (sf *stateFile) settle() error {
	if sf.newest != noSlot {
		// Written again, because after a failed sync the kernel may have
		// forgotten it, and the next sync succeeds all the same.
		if _, err := sf.f.WriteAt(sf.loaded, int64(sf.newest)*slotSize); err != nil {
			return err
		}
	}
	if err := sf.f.Sync(); err != nil {
		return err
	}
	for i := range slots {
		if i == sf.synced {
			continue
		}
		if _, err := sf.f.WriteAt(make([]byte, slotSize), int64(i)*slotSize); err != nil {
			return err
		}
	}
	if err := sf.f.Sync(); err != nil {
		return err
	}
	sf.loaded = nil
	return nil
}

// write puts st into a free slot. It does not sync.
func (sf *stateFile) write(st *state) error {
	if sf.unsettled {
		return errors.New("the last state is not settled")
	}
	if sf.f == nil {
		if err := sf.create(); err != nil {
			return err
		}
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if len(data) > slotSize-headSize {
		return fmt.Errorf("the state needs %d bytes", len(data))
	}
	rec := append(make([]byte, headSize, slotSize), data...)
	seal(rec, sf.gen+1)
	slot := 0
	for slot == sf.synced || slot == sf.syncing || slot == sf.newest {
		slot++
	}
	if _, err := sf.f.WriteAt(rec, int64(slot)*slotSize); err != nil {
		return err
	}
	sf.gen++
	sf.newest = slot
	return nil
}

func (sf *stateFile) create() error {
	f, err := sf.d.open(stateName, os.O_RDWR|os.O_CREATE)
	if err != nil {
		return err
	}
	// Takes the space now, so that a full disk later does no harm.
	if _, err := f.WriteAt(make([]byte, stateSize), 0); err != nil {
		_ = f.Close()
		return err
	}
	sf.f, sf.needDirFix = f, true
	return nil
}
