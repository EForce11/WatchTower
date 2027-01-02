package source

import "sync"

// Loggers cut long lines and send each piece as an entry of its own. A piece
// that is not the first begins with whatever the writer of the line put at that
// place, such as an address of a client's choice, so none of them is a record.
//
//   - dockerd numbers the pieces (moby: daemon/logger/copier.go and journald).
//   - conmon marks only the pieces that are not the last (conmon:
//     src/ctr_logging.c, write_journald), so the entry that follows one of a
//     container is a piece too. Its other stream can come in between, and the
//     rest of the line can claim any priority, so all entries of the container
//     are dropped up to one of the priority of the piece.
//   - journald marks the entry that it broke, of a stream of stdout or stderr
//     (systemd: src/journal/journald-stream.c), and the next entry of the same
//     stream continues it.
//
// What is not seen: a first piece that conmon or journald sent and that the
// journal never stored.
type pieces struct {
	mu         sync.Mutex
	streams    map[string]bool             // those whose last entry was broken
	containers map[string]*containerPieces // of conmon, that an entry was seen of
}

type containerPieces struct {
	cut      bool // the rest of a line is to come
	priority string
	dropped  int
}

const (
	maxPieces = 4096 // streams, and containers
	// maxAfterPiece is how many entries of a container are dropped at most
	// while none of the priority of its piece comes.
	maxAfterPiece = 64
	maxKey        = 128 // bytes of an ID
)

func ofStream(f map[string][]byte) (id string, broken, ok bool) {
	id = string(f["_STREAM_ID"])
	_, broken = f["_LINE_BREAK"]
	return id, broken, id != "" && len(id) <= maxKey
}

// ofConmon returns the key of the container of an entry of conmon. It has the
// writer in it, so that a user's conmon says nothing about that of root.
func ofConmon(f map[string][]byte) (key string, partial, ok bool) {
	id := f["CONTAINER_ID_FULL"]
	_, partial = f["CONTAINER_PARTIAL_MESSAGE"]
	if string(f["_COMM"]) != "conmon" || len(id) == 0 || len(id) > maxKey {
		return "", partial, false
	}
	return string(f["_UID"]) + "/" + string(id), partial, true
}

// see notes an entry. drop: it is, or may be, a later piece of a line. cut: it
// is the first piece of a cut line.
func (p *pieces) see(f map[string][]byte) (drop, cut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, partial := f["CONTAINER_PARTIAL_MESSAGE"]; partial {
		cut = true
	}
	if n, ok := f["CONTAINER_PARTIAL_ORDINAL"]; ok {
		return string(n) != "1", cut
	}
	if id, broken, ok := ofStream(f); ok {
		drop = p.streams[id]
		p.noteStream(id, broken)
		cut = cut || broken
	}
	if key, partial, ok := ofConmon(f); ok {
		drop = p.noteConmon(key, string(f["PRIORITY"]), partial) || drop
	}
	return drop, cut && !drop
}

// observe notes an entry that was read before the start, so its record was
// passed on then. It only says that a piece follows.
func (p *pieces) observe(f map[string][]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id, broken, ok := ofStream(f); ok && broken {
		p.noteStream(id, true)
	}
	if key, partial, ok := ofConmon(f); ok && partial {
		p.container(key).cut = true
		p.container(key).priority = string(f["PRIORITY"])
	}
}

// forget is called when entries are missing: the next one of each container of
// conmon is uncertain.
func (p *pieces) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.containers = nil
}

func (p *pieces) noteStream(id string, broken bool) {
	if !broken {
		delete(p.streams, id)
		return
	}
	if p.streams == nil || len(p.streams) >= maxPieces {
		p.streams = map[string]bool{}
	}
	p.streams[id] = true
}

// container returns what is known of a container. When there are too many, all
// are forgotten, which only drops more.
func (p *pieces) container(key string) *containerPieces {
	c := p.containers[key]
	if c == nil {
		if p.containers == nil || len(p.containers) >= maxPieces {
			p.containers = map[string]*containerPieces{}
		}
		c = &containerPieces{}
		p.containers[key] = c
	}
	return c
}

func (p *pieces) noteConmon(key, priority string, partial bool) (drop bool) {
	_, known := p.containers[key]
	c := p.container(key)
	if c.cut {
		if c.dropped < maxAfterPiece {
			c.dropped++
			c.cut = partial || priority != c.priority
			return true
		}
		c.cut = false
	}
	if partial {
		c.cut, c.priority, c.dropped = true, priority, 0
	}
	// The first entry after a start or a gap can be the rest of a line.
	return !known
}
