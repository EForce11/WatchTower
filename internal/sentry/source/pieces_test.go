package source

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// seen is what the pieces say about a sequence of entries: "-" dropped, "."
// certain, "c" certain and cut, "u" uncertain, "U" uncertain and cut.
func seen(p *pieces, entries ...map[string][]byte) string {
	var b strings.Builder
	for _, f := range entries {
		switch drop, cut, uncertain := p.see(f); {
		case drop:
			b.WriteByte('-')
		case cut && uncertain:
			b.WriteByte('U')
		case cut:
			b.WriteByte('c')
		case uncertain:
			b.WriteByte('u')
		default:
			b.WriteByte('.')
		}
	}
	return b.String()
}

// at gives an entry the time at which journald received it, in seconds.
func at(seconds float64, f map[string][]byte) map[string][]byte {
	f["__REALTIME_TIMESTAMP"] = fmt.Appendf(nil, "%d", int64((t0+seconds)*1e6))
	return f
}

// dockerd: Copier.copySrc and journald.Log of moby.
func docker(ordinal int, last bool) map[string][]byte {
	f := fields("_COMM", "dockerd", "CONTAINER_ID_FULL", "a", "CONTAINER_PARTIAL_ID", "x",
		"CONTAINER_PARTIAL_ORDINAL", fmt.Sprint(ordinal), "CONTAINER_PARTIAL_LAST", fmt.Sprint(last))
	if !last {
		f["CONTAINER_PARTIAL_MESSAGE"] = []byte("true")
	}
	return f
}

// conmon: write_journald. It marks only the pieces that are not the last.
func conmon(id, priority string, partial bool) map[string][]byte {
	f := fields("_COMM", "conmon", "_UID", "0", "_SYSTEMD_CGROUP", "/system.slice/x.service", "CONTAINER_ID_FULL", id, "PRIORITY", priority)
	if partial {
		f["CONTAINER_PARTIAL_MESSAGE"] = []byte("true")
	}
	return f
}

// rootless is an entry of a conmon of a user.
func rootless(id, priority string, partial bool) map[string][]byte {
	f := conmon(id, priority, partial)
	f["_UID"] = []byte("1000")
	return f
}

// journald: stdout_stream_log. _LINE_BREAK is on the entry that was broken.
func stream(id, lineBreak string) map[string][]byte {
	f := fields("_TRANSPORT", "stdout", "_STREAM_ID", id)
	if lineBreak != "" {
		f["_LINE_BREAK"] = []byte(lineBreak)
	}
	return f
}

func TestPieces(t *testing.T) {
	whole := fields("_COMM", "dockerd", "CONTAINER_ID_FULL", "a")
	ordinal := func(n string) map[string][]byte {
		return fields("_COMM", "dockerd", "CONTAINER_PARTIAL_ORDINAL", n, "CONTAINER_PARTIAL_MESSAGE", "true")
	}
	type m = []map[string][]byte
	c := func(priority string, partial bool) map[string][]byte { return conmon("a", priority, partial) }
	const full, part = false, true
	for name, tc := range map[string]struct {
		entries m
		want    string
	}{
		"dockerd":             {m{whole, docker(1, false), docker(2, false), docker(3, true), whole}, ".c--."},
		"dockerd, first lost": {m{docker(2, true)}, "-"},
		// Only a number above 1 says surely that the piece is not the first.
		"dockerd, odd ordinal": {m{ordinal("2\n1"), ordinal("0"), ordinal("x"), ordinal("10")}, "UUU-"},
		"dockerd, no ordinal":  {m{fields("_COMM", "dockerd", "CONTAINER_PARTIAL_MESSAGE", "true")}, "U"},

		"conmon, first of each priority": {m{c("6", full), c("6", full), c("3", full), c("3", full), c("6", full)}, "u.u.."},
		"conmon":                         {m{c("6", full), c("6", full), c("6", part), c("6", part), c("6", full), c("6", full)}, "u.cUu."},
		"conmon, first is a piece":       {m{c("6", part), c("6", full), c("6", full)}, "Uu."},
		// The rest of the cut line begins with "<3>" or "<0>", which conmon
		// reads as its priority. What is pending is the priority of the first
		// piece.
		"conmon, other stream between":   {m{c("6", full), c("3", full), c("6", part), c("3", full), c("6", full), c("6", full)}, "uucuu."},
		"conmon, rest claims a priority": {m{c("6", full), c("3", full), c("6", part), c("3", full), c("3", full)}, "uucuu"},
		"conmon, a claim does not stay":  {m{c("6", full), c("6", part), c("0", part), c("6", full), c("6", full), c("0", full), c("6", full)}, "ucUu.u."},
		"conmon, another container":      {m{c("6", full), conmon("b", "6", full), c("6", part), conmon("b", "6", full), c("6", full)}, "uuc.u"},
		"conmon, odd priority":           {m{c("6", full), c("x", full), c("x", full), c("", part), c("x", full), c("x", full)}, "uu.cu."},
		// Without a line of stdout, nothing says that stdout is not in the
		// middle of one, until time has passed.
		"conmon, stderr only": {m{at(0, c("3", full)), at(1, c("3", full)), at(9.9, c("3", full)), at(10, c("3", full))}, "uuu."},
		// A piece whose rest does not come is given up after 10 s, with all
		// that was known.
		"conmon, pending too long":             {m{at(0, c("6", full)), at(1, c("3", part)), at(11.1, c("6", full)), at(12, c("6", full))}, "uUu."},
		"conmon, pieces that keep coming":      {m{at(0, c("6", full)), at(1, c("6", part)), at(9, c("6", part)), at(18, c("6", part)), at(27, c("6", full)), at(28, c("6", full))}, "ucUUu."},
		"conmon, clock went back":              {m{at(100, c("6", full)), at(101, c("6", part)), at(50, c("6", full)), at(51, c("6", full))}, "ucu."},
		"conmon, clock went back, stderr only": {m{at(100, c("3", full)), at(50, c("3", full)), at(60, c("3", full))}, "uu."},
		// The rest of a line of stdout after a start claims the priority that
		// stderr made known.
		"conmon, began inside a line": {m{c("3", full), c("3", full)}, "uu"},
		// Not seen: the state began inside a line of stderr, then came a line
		// of stdout, and the rest of that of stderr claimed "<6>".
		"conmon, not seen: began inside a line of stderr": {m{c("6", full), c("6", full)}, "u."},
		// Not seen either, though the cut lines were not open at the same time:
		// the last piece of a line of stdout claimed "<3>", so 6 stayed pending
		// when a cut line of stderr began, and a line of stdout ended that. The
		// rest of the line of stderr, the last entry, passes as certain.
		"conmon, not seen: a priority that stayed": {m{c("6", full), c("3", full), c("6", part), c("3", full), c("3", part), c("6", full), c("3", full)}, "uucuUu."},
		// Accepted: both streams had a cut line at the same moment, and the
		// rest of that of stderr claimed "<6>".
		"conmon, not seen: both streams": {m{c("6", full), c("3", full), c("6", part), c("3", part), c("6", full), c("3", full), c("6", full)}, "uucUu.."},
		// A user cannot speak for the container of root.
		"rootless": {m{rootless("a", "6", full), rootless("a", "6", full), c("6", full), rootless("a", "6", part), c("6", full), c("6", full)}, "u.uc.."},
		// A conmon that is not where the host runs one.
		"conmon, not accepted": {m{func() map[string][]byte {
			f := c("6", full)
			delete(f, "_SYSTEMD_CGROUP")
			return f
		}()}, "u"},

		"stdout":                {m{stream("s", ""), stream("s", ""), stream("s", "line-max"), stream("s", "line-max"), stream("s", ""), stream("s", "")}, "u.cUu."},
		"stdout, nul":           {m{stream("s", ""), stream("s", "nul"), stream("t", ""), stream("s", ""), stream("s", "")}, "ucuu."},
		"stdout, end of stream": {m{stream("s", ""), stream("s", "eof"), stream("s", "")}, "ucu"},
		"stdout, other writer":  {m{stream("s", ""), stream("s", "pid-change"), stream("s", "")}, "uc."},
	} {
		if got := seen(&pieces{}, tc.entries...); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// A state that begins inside a cut line, whose next piece claims "<0>", and then
// a client that sends a long line every 9 s: the lines between them get their
// address back.
func TestPiecesPendingEnds(t *testing.T) {
	var p pieces
	p.see(at(0, conmon("a", "0", true)))
	certain, lines := 0, 0
	for s := 9.0; s < 3600; s += 9 {
		p.see(at(s, conmon("a", "6", true)))
		p.see(at(s+0.01, conmon("a", "6", false)))
		for n := range 20 {
			lines++
			if _, _, uncertain := p.see(at(s+0.1+float64(n)*0.1, conmon("a", "6", false))); !uncertain {
				certain++
			}
		}
	}
	if certain < lines*9/10 {
		t.Errorf("%d of %d lines are certain", certain, lines)
	}
}

func TestPiecesAfterGap(t *testing.T) {
	var p pieces
	all := func() string {
		return seen(&p, conmon("a", "6", false), rootless("b", "6", false), stream("s", ""))
	}
	got := all() + all()
	p.forget()
	got += all() + all()
	if got != "uuu...uuu..." {
		t.Errorf("%s", got)
	}
}

// An entry that was read before the start says that a piece may follow. It
// says nothing of the other stream of a container, so that stays unknown.
func TestPiecesObserve(t *testing.T) {
	var p pieces
	p.observe(stream("s", "line-max"))
	p.observe(stream("t", ""))
	p.observe(conmon("a", "6", true))
	p.observe(conmon("b", "6", false))
	got := seen(&p, stream("s", ""), stream("t", ""), conmon("a", "6", false), conmon("a", "6", false), conmon("b", "6", false))
	if got != "u.u.u" {
		t.Errorf("%s, want u.u.u", got)
	}
}

// Those seen least recently go first, never all of them.
func TestPiecesAreBounded(t *testing.T) {
	var p pieces
	keep := []map[string][]byte{conmon("keep", "6", false), rootless("keep", "6", false), stream("keep", "")}
	seen(&p, keep...)
	for i := range maxStreams + maxContainers {
		id := fmt.Sprint(i)
		seen(&p, conmon(id, "6", false), rootless(id, "6", false), stream(id, ""))
		if i%100 == 0 {
			if got := seen(&p, keep...); got != "..." {
				t.Fatalf("after %d: %s", i, got)
			}
		}
	}
	if p.containers.len() != maxContainers || p.rootless.len() != maxRootless || p.streams.len() != maxStreams {
		t.Errorf("%d containers, %d rootless, %d streams", p.containers.len(), p.rootless.len(), p.streams.len())
	}
	if got := seen(&p, conmon("0", "6", false), conmon(fmt.Sprint(maxStreams+maxContainers-1), "6", false)); got != "u." {
		t.Errorf("%s, want u.", got)
	}
}

func TestCutRecord(t *testing.T) {
	long := strings.Repeat("a", maxField)
	for text, want := range map[string]bool{"short": false, long[1:]: false, long: true,
		// Not over the limit of the field, but of the text once cleaned.
		strings.Repeat("a\xff", maxField/3): true,
	} {
		r, ok := recordOf(fields("MESSAGE", text))
		if !ok || r.Cut != want {
			t.Errorf("message of %d bytes: Cut = %v", len(text), r.Cut)
		}
	}
	// conmon keeps the newline at the end in MESSAGE; Podman removes it.
	r, _ := recordOf(fields("_COMM", "conmon", "MESSAGE", "line\n"))
	if r.Text != "line" {
		t.Errorf("text %q", r.Text)
	}
}

// fed runs a Journald on these entries, and returns the texts of its records,
// with "?" before those that are not certain.
func fed(t *testing.T, saved *Positions, entries ...map[string][]byte) []string {
	t.Helper()
	s := &sink{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j := &Journald{
		Positions: saved, Log: slog.New(slog.DiscardHandler),
		boot: func() string { return "" },
		read: func(_ context.Context, _ []string, _ time.Duration, handle func(map[string][]byte) error) (ending, error) {
			for i, f := range entries {
				f["__CURSOR"] = []byte(fakeCursor(i + 1))
				f["__REALTIME_TIMESTAMP"] = fmt.Appendf(nil, "%d", (t0+int64(i)+1)*1_000_000)
				if err := handle(f); err != nil {
					return ending{}, err
				}
			}
			cancel()
			return ending{}, ctx.Err()
		},
	}
	_ = j.Run(ctx, s)
	out := s.lines()
	for i := range out {
		if s.records[i].Uncertain {
			out[i] = "?" + out[i]
		}
	}
	return out
}

func entry(f map[string][]byte, text string) map[string][]byte {
	f["MESSAGE"] = []byte("line " + text)
	return f
}

func TestJournaldForgetsAtAGap(t *testing.T) {
	got := fed(t, &Positions{},
		entry(conmon("a", "6", false), "first"),
		entry(conmon("a", "6", false), "one"),
		// journald says that it dropped entries.
		fields("_TRANSPORT", "driver", "_UID", "0", "_COMM", "systemd-journal", "MESSAGE", "Suppressed 5 messages from a.service"),
		entry(conmon("a", "6", false), "after the gap"),
		entry(conmon("a", "6", false), "two"),
	)
	want := []string{"?first", "one", "Suppressed 5 messages from a.service", "?after the gap", "two"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The entry of the saved position was passed on before the restart. If it was
// broken, the next one is its rest.
func TestJournaldReadsTheEntryOfThePosition(t *testing.T) {
	for first, want := range map[string][]string{
		"line-max": {"?the next", "and one more"},
		"":         {"the next", "and one more"},
	} {
		got := fed(t, savedAt(t, fakeCursor(1)),
			entry(stream("s", first), "saved"),
			entry(stream("s", ""), "the next"),
			entry(stream("s", ""), "and one more"),
		)
		if !slices.Equal(got, want) {
			t.Errorf("after %q: %q, want %q", first, got, want)
		}
	}
}

func TestPiecesAreCounted(t *testing.T) {
	j := &Journald{Log: slog.New(slog.DiscardHandler)}
	s := &sink{}
	for _, f := range []map[string][]byte{
		entry(docker(2, true), "later"), entry(conmon("a", "6", false), "first"),
		entry(conmon("a", "6", false), "certain"), conmon("a", "3", false),
	} {
		if _, err := j.deliver(context.Background(), f, "", s); err != nil {
			t.Fatal(err)
		}
	}
	// An entry without text is no record, certain or not.
	if dropped, uncertain := j.Pieces(); dropped != 1 || uncertain != 1 {
		t.Errorf("dropped %d, uncertain %d", dropped, uncertain)
	}
}
