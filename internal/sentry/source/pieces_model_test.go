package source

import (
	"math/rand/v2"
	"os"
	"strconv"
	"testing"
)

// The model plays containers of conmon that write lines of several pieces on
// both streams, and streams of journald, with gaps, restarts and evictions.
// A client chooses the text at which a later piece begins, and so its priority.
//
// A record that is certain must be the beginning of a line. The rule cannot
// keep that in two cases, which the model counts apart:
//
//   - The state began in the middle of the line (a start, a gap, an eviction),
//     and the other stream then made the claimed priority known.
//   - Both streams of a container had a cut line open at the same time, and
//     pieces of one cleared the priority of the other.
type modelLine struct {
	pieces, next int
	forgot       bool // the state lost something since the first piece
	both         bool // a line of the other stream was open at the same time
}

// advance returns the line after one more of its pieces, nil after the last.
func (l *modelLine) advance() *modelLine {
	l.next++
	if l.next == l.pieces {
		return nil
	}
	return l
}

type modelCount struct{ entries, certain, forgot, both int }

//nolint:gocyclo // one run of the model
func playPieces(t *testing.T, seed uint64, count *modelCount) {
	rng := rand.New(rand.NewPCG(seed, seed))
	const containers = 3
	var lines [containers][2]*modelLine
	var p pieces
	limit := 0 // 0: the real one
	if rng.IntN(3) == 0 {
		limit = 1 + rng.IntN(2) // fewer than there are, so that some are evicted
	}
	p.limit = limit
	var last map[string][]byte // the entry of the position
	forget := func() {
		for i := range lines {
			for _, l := range lines[i] {
				if l != nil && l.next > 0 {
					l.forgot = true
				}
			}
		}
	}
	long := 1 + rng.IntN(200)
	chance := 2 + rng.IntN(50) // of a gap or a restart
	for range 400 {
		switch rng.IntN(chance * 4) {
		case 0: // entries are lost, and the gap is reported
			for range rng.IntN(5) {
				c, s := rng.IntN(containers), rng.IntN(2)
				if l := lines[c][s]; l != nil {
					lines[c][s] = l.advance()
				}
			}
			p.forget()
			forget()
		case 1: // a restart: the entry of the position is read again
			p = pieces{limit: limit}
			forget()
			if last != nil {
				p.observe(last)
			}
		}
		c, s := rng.IntN(containers), rng.IntN(2)
		if lines[c][s] == nil {
			n := 1
			if rng.IntN(3) == 0 {
				n = 1 + rng.IntN(long)
			}
			lines[c][s] = &modelLine{pieces: n}
		}
		l := lines[c][s]
		if o := lines[c][1-s]; o != nil && o.next > 0 && l.pieces > 1 {
			l.both, o.both = true, true
		}
		// A line begins with text of the server: the priority of its stream.
		priority := []string{"6", "3"}[s]
		if l.next > 0 && rng.IntN(2) == 0 {
			priority = strconv.Itoa(rng.IntN(8))
		}
		id := strconv.Itoa(c)
		if p.containers.byKey["0/"+id] == nil && l.next > 0 {
			l.forgot = true // evicted
		}
		f := conmon(id, priority, l.next < l.pieces-1)
		drop, _, uncertain := p.see(f)
		if drop {
			t.Fatalf("seed %d: an entry of conmon was dropped", seed)
		}
		count.entries++
		if !uncertain {
			count.certain++
			switch {
			case l.next == 0:
			case l.forgot:
				count.forgot++
			case l.both:
				count.both++
			default:
				t.Fatalf("seed %d: piece %d of %d is certain", seed, l.next+1, l.pieces)
			}
		}
		for other := range lines { // evicted by this entry
			if p.containers.byKey["0/"+strconv.Itoa(other)] == nil {
				for _, o := range lines[other] {
					if o != nil && o.next > 0 {
						o.forgot = true
					}
				}
			}
		}
		last = f
		lines[c][s] = l.advance()
	}
}

// Without pieces and gaps, only the first entry of each priority is uncertain.
func playWhole(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, ^seed))
	var p pieces
	seen := map[string]bool{}
	for range 400 {
		var f map[string][]byte
		var key string
		switch id := strconv.Itoa(rng.IntN(3)); rng.IntN(3) {
		case 0:
			priority := strconv.Itoa(rng.IntN(8))
			f, key = conmon(id, priority, false), "c"+id+priority
		case 1:
			priority := strconv.Itoa(rng.IntN(8))
			f, key = rootless(id, priority, false), "r"+id+priority
		default:
			f, key = stream(id, ""), "s"+id
		}
		drop, cut, uncertain := p.see(f)
		if drop || cut || uncertain == seen[key] {
			t.Fatalf("seed %d: %s seen %v: drop %v, cut %v, uncertain %v", seed, key, seen[key], drop, cut, uncertain)
		}
		seen[key] = true
	}
}

// A stream of journald has one writer after another, never two at once: a
// certain record of it is always the beginning of a line.
//
//nolint:gocyclo // one run of the model
func playStreams(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed+1))
	var lines [3]*modelLine
	var p pieces
	if rng.IntN(3) == 0 {
		p.limit = 1 + rng.IntN(2)
	}
	var last map[string][]byte
	for range 400 {
		switch rng.IntN(40) {
		case 0:
			for i := range lines {
				if lines[i] != nil && rng.IntN(2) == 0 {
					lines[i] = lines[i].advance()
				}
			}
			p.forget()
		case 1:
			p = pieces{limit: p.limit}
			if last != nil {
				p.observe(last)
			}
		}
		i := rng.IntN(len(lines))
		if lines[i] == nil {
			lines[i] = &modelLine{pieces: 1}
			if rng.IntN(3) == 0 {
				lines[i].pieces = 1 + rng.IntN(200)
			}
		}
		l := lines[i]
		lineBreak := ""
		if l.next < l.pieces-1 {
			lineBreak = []string{"line-max", "nul"}[rng.IntN(2)]
		}
		f := stream(strconv.Itoa(i), lineBreak)
		drop, _, uncertain := p.see(f)
		if drop || !uncertain && l.next > 0 {
			t.Fatalf("seed %d: drop %v, piece %d certain", seed, drop, l.next+1)
		}
		last = f
		lines[i] = l.advance()
	}
}

func TestPiecesModel(t *testing.T) {
	seeds := 300
	if s := os.Getenv("WT_MODEL_SEEDS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		seeds = n
	}
	var count modelCount
	for seed := range uint64(seeds) { //nolint:gosec // not negative
		playPieces(t, seed, &count)
		playWhole(t, seed)
		playStreams(t, seed)
	}
	t.Logf("%d seeds, %d entries of conmon, %d certain; certain although not a beginning: %d after the state began inside the line, %d with both streams open",
		seeds, count.entries, count.certain, count.forgot, count.both)
}
