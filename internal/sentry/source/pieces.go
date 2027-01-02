package source

import (
	"container/list"
	"strconv"
	"sync"
	"time"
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
// stream it is from. So of a container one priority is pending: that of the
// first piece, which no client chooses. An entry is certain only if nothing is
// pending and its priority was seen since the state began; and, as the state
// can begin inside a line of stdout, whose rest can claim any priority, only
// once a line of stdout was seen or 10 s have passed. A line that is not complete
// 10 s after its first piece is given up, with all that was known.
//
// What this does not see, so that a later piece can pass as certain: a piece
// that the journal never stored; and, for conmon,
//
//   - cut lines of stdout and stderr at the same moment, both with text of a
//     client (nginx limits its error lines to 2048 bytes);
//   - a cut line that begins while the priority of an earlier one is still
//     pending, because its last piece claimed another, and then a line that
//     ends that priority;
//   - a state that begins inside a cut line of stderr, then a line of stdout,
//     and a rest that claims a priority that is known;
//   - a line that takes more than 10 s.
//
// Nor does it see lines that were mixed before they got here: several processes
// that write to one pipe (docs/architecture.md §9).
//
// A client can also take the address, not the event, from the next line of its
// container with each request over 8 KiB.
type pieces struct {
	mu                   sync.Mutex
	streams              lastSeen[streamState]
	containers, rootless lastSeen[containerState]
	limit                int // tests lower the sizes to this
}

const (
	maxStreams    = 4096
	maxContainers = 4096 // of the conmon of root
	maxRootless   = 256  // of users, who choose the IDs
	maxKey        = 128  // bytes of an ID
)

// streamState is what is known about one stream of journald.
type streamState struct {
	known   bool // an entry that ends a line was seen
	pending bool // the rest of a line is to come
}

// next notes an entry and reports whether it certainly begins a line.
func (s *streamState) next(partial bool) (certain bool) {
	certain = s.known && !s.pending
	s.pending = partial
	s.known = s.known || !partial
	return certain
}

// containerState is what is known about one container of conmon. A priority is
// a bit.
type containerState struct {
	known   uint16 // an entry that ends a line was seen
	pending uint16 // of the first piece of the line whose rest is to come, or 0
	begun   bool
	// Times of entries, in µs: of the first one after the state was created,
	// and of the piece whose priority is pending.
	since, cutAt int64
}

const (
	stdout = uint16(1 << 6) // the priority with which conmon writes stdout
	// settle is how long the rest of a line is waited for, and how long a new
	// state without a line of stdout is not trusted.
	settle = int64(10 * time.Second / time.Microsecond)
)

// next notes an entry that journald received at a time, and reports whether it
// certainly begins a line.
func (s *containerState) next(bit uint16, partial bool, at int64) (certain bool) {
	if s.pending != 0 && (at-s.cutAt > settle || s.cutAt-at > settle) {
		*s = containerState{}
	}
	if !s.begun || at < s.since { // a clock that went back starts the wait anew
		s.begun, s.since = true, at
	}
	certain = s.pending == 0 && s.known&bit != 0 && (s.known&stdout != 0 || at-s.since >= settle)
	switch {
	case partial:
		s.cut(bit, at)
	default:
		s.known |= bit
		if s.pending == bit {
			s.pending = 0
		}
	}
	return certain
}

// cut notes a piece that is not the last.
func (s *containerState) cut(bit uint16, at int64) {
	// Later pieces do not extend the time: they can be of a newer line, and a
	// client that sends long lines could keep an old priority pending for good.
	if s.pending == 0 {
		s.pending, s.cutAt = bit, at
	}
}

// lastSeen keeps the states of those seen last.
type lastSeen[S any] struct {
	byKey map[string]*list.Element // of *keyed[S]
	order list.List
}

type keyed[S any] struct {
	key   string
	state S
}

func (l *lastSeen[S]) len() int { return len(l.byKey) }

// get returns the state of key, a new one if it is not known.
func (l *lastSeen[S]) get(key string, size int) *S {
	if el := l.byKey[key]; el != nil {
		l.order.MoveToFront(el)
		return &el.Value.(*keyed[S]).state
	}
	if l.byKey == nil {
		l.byKey = map[string]*list.Element{}
	}
	if len(l.byKey) >= size {
		oldest := l.order.Back()
		delete(l.byKey, oldest.Value.(*keyed[S]).key)
		l.order.Remove(oldest)
	}
	k := &keyed[S]{key: key}
	l.byKey[key] = l.order.PushFront(k)
	return &k.state
}

func (l *lastSeen[S]) remove(key string) {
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
		return false, partial, state == nil || !state.next(bit, partial, entryTime(f))
	}
	if n, ok := f["CONTAINER_PARTIAL_ORDINAL"]; ok {
		number, err := strconv.ParseUint(string(n), 10, 32)
		return err == nil && number > 1, partial, string(n) != "1"
	}
	if id := string(f["_STREAM_ID"]); id != "" && len(id) <= maxKey {
		reason := string(f["_LINE_BREAK"])
		broken := reason == "line-max" || reason == "nul"
		certain := p.streams.get(id, p.size(maxStreams)).next(broken)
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
func (p *pieces) ofContainer(f map[string][]byte) (state *containerState, bit uint16) {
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
			at := entryTime(f)
			if !state.begun {
				state.begun, state.since = true, at
			}
			state.cut(bit, at)
		}
	}
}

// forget is called when entries are missing: nothing is certain of what was
// known.
func (p *pieces) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.streams = lastSeen[streamState]{}
	p.containers, p.rootless = lastSeen[containerState]{}, lastSeen[containerState]{}
}
