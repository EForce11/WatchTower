package source

import (
	"container/list"
	"strconv"
	"sync"
)

// Loggers cut long lines and send each piece as an entry of its own. A piece
// that is not the first begins with whatever the writer of the line put at that
// place, such as an address of a client's choice.
//
//   - dockerd numbers the pieces (moby: daemon/logger/copier.go and journald),
//     so a later one is surely one and is no record.
//   - conmon marks only the pieces that are not the last (conmon:
//     src/ctr_logging.c, write_journald), and journald marks the entry that it
//     broke, of a stream of stdout or stderr (systemd:
//     src/journal/journald-stream.c). Whether the next entry is the rest of
//     that line is not said, so nothing is dropped: an entry that may be one is
//     passed on as Uncertain.
//
// conmon has one partial line for stdout and one for stderr, and reads a
// priority such as "<3>" at the beginning of any piece, which hides which
// stream it is from. So an entry of a container is certain only if no priority
// has a piece to come and its own priority was seen since the state began.
//
// What this does not see: a piece that the journal never stored; and, for
// conmon, a claimed priority that the other stream made known, if the state
// began inside the line, or that clears it, if both streams had a cut line.
type pieces struct {
	mu                            sync.Mutex
	streams, containers, rootless lastSeen
	limit                         int // tests lower the sizes to this
}

const (
	maxStreams    = 4096
	maxContainers = 4096 // of the conmon of root
	maxRootless   = 256  // of users, who choose the IDs
	maxKey        = 128  // bytes of an ID
)

// lineState is what is known about one stream of journald, or one container of
// conmon: for each priority a bit.
type lineState struct {
	known   uint16 // an entry that ends a line was seen
	pending uint16 // the rest of a line is to come
}

// next notes an entry and reports whether it certainly begins a line.
func (s *lineState) next(bit uint16, partial bool) (certain bool) {
	certain = s.pending == 0 && s.known&bit != 0
	if partial {
		s.pending |= bit
	} else {
		s.pending &^= bit
		s.known |= bit
	}
	return certain
}

// lastSeen keeps the states of those seen last.
type lastSeen struct {
	byKey map[string]*list.Element // of *keyed
	order list.List
}

type keyed struct {
	key string
	lineState
}

func (l *lastSeen) len() int { return len(l.byKey) }

// get returns the state of key, a new one if it is not known.
func (l *lastSeen) get(key string, size int) *lineState {
	if el := l.byKey[key]; el != nil {
		l.order.MoveToFront(el)
		return &el.Value.(*keyed).lineState
	}
	if l.byKey == nil {
		l.byKey = map[string]*list.Element{}
	}
	if len(l.byKey) >= size {
		oldest := l.order.Back()
		delete(l.byKey, oldest.Value.(*keyed).key)
		l.order.Remove(oldest)
	}
	k := &keyed{key: key}
	l.byKey[key] = l.order.PushFront(k)
	return &k.lineState
}

func (l *lastSeen) remove(key string) {
	if el := l.byKey[key]; el != nil {
		delete(l.byKey, key)
		l.order.Remove(el)
	}
}

func (p *pieces) size(of int) int {
	if p.limit > 0 {
		return p.limit
	}
	return of
}

// see notes an entry. drop: it is a later piece of a line. cut: the line goes
// on. uncertain: its text may begin in the middle of a line.
func (p *pieces) see(f map[string][]byte) (drop, cut, uncertain bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, partial := f["CONTAINER_PARTIAL_MESSAGE"]
	if fromConmon(f) {
		state, bit := p.ofContainer(f)
		return false, partial, state == nil || !state.next(bit, partial)
	}
	if n, ok := f["CONTAINER_PARTIAL_ORDINAL"]; ok {
		number, err := strconv.ParseUint(string(n), 10, 32)
		return err == nil && number > 1, partial, string(n) != "1"
	}
	if id := string(f["_STREAM_ID"]); id != "" && len(id) <= maxKey {
		reason := string(f["_LINE_BREAK"])
		broken := reason == "line-max" || reason == "nul"
		certain := p.streams.get(id, p.size(maxStreams)).next(1, broken)
		if reason == "eof" {
			p.streams.remove(id)
		}
		return false, reason != "", !certain
	}
	// dockerd before it numbered the pieces.
	return false, partial, partial
}

func fromConmon(f map[string][]byte) bool {
	return string(f["_COMM"]) == "conmon" &&
		(f["CONTAINER_ID_FULL"] != nil || f["CONTAINER_ID"] != nil || f["CONTAINER_NAME"] != nil)
}

// ofContainer returns the state of the container of an entry of conmon, and the
// bit of its priority. The state is nil if the entry is not from where the
// conmon of root or of a user runs.
func (p *pieces) ofContainer(f map[string][]byte) (state *lineState, bit uint16) {
	bit = 1 << 8 // not a priority
	if s := f["PRIORITY"]; len(s) == 1 && s[0] >= '0' && s[0] <= '7' {
		bit = 1 << (s[0] - '0')
	}
	id := string(f["CONTAINER_ID_FULL"])
	if id == "" || len(id) > maxKey {
		return nil, bit
	}
	switch trust, _, c := trustOf(f); {
	case trust == TrustContainer:
		return p.containers.get("0/"+id, p.size(maxContainers)), bit
	case c != nil && string(f["_UID"]) != "0": // rootless
		return p.rootless.get(string(f["_UID"])+"/"+id, p.size(maxRootless)), bit
	}
	return nil, bit
}

// observe notes an entry that was read before the start, so its record was
// passed on then. Of a container it only says that a piece may follow, as
// nothing is known of its other stream.
func (p *pieces) observe(f map[string][]byte) {
	if !fromConmon(f) {
		p.see(f)
		return
	}
	if _, partial := f["CONTAINER_PARTIAL_MESSAGE"]; partial {
		p.mu.Lock()
		defer p.mu.Unlock()
		if state, bit := p.ofContainer(f); state != nil {
			state.pending |= bit
		}
	}
}

// forget is called when entries are missing: nothing is certain of what was
// known.
func (p *pieces) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.streams, p.containers, p.rootless = lastSeen{}, lastSeen{}, lastSeen{}
}
