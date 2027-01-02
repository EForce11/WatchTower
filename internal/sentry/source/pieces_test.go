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

// seen is what the pieces say about a sequence of entries: "-" dropped, "c" the
// first piece of a cut line, "." a whole one.
func seen(p *pieces, entries ...map[string][]byte) string {
	var b strings.Builder
	for _, f := range entries {
		switch drop, cut := p.see(f); {
		case drop:
			b.WriteByte('-')
		case cut:
			b.WriteByte('c')
		default:
			b.WriteByte('.')
		}
	}
	return b.String()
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
	f := fields("_COMM", "conmon", "_UID", "0", "CONTAINER_ID_FULL", id, "PRIORITY", priority)
	if partial {
		f["CONTAINER_PARTIAL_MESSAGE"] = []byte("true")
	}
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
	for name, tc := range map[string]struct {
		entries []map[string][]byte
		want    string
	}{
		"dockerd": {[]map[string][]byte{whole, docker(1, false), docker(2, false), docker(3, true), whole}, ".c--."},
		// An earlier piece that is lost: the ordinal still says it.
		"dockerd, first lost": {[]map[string][]byte{docker(2, true)}, "-"},

		"conmon, first entry": {[]map[string][]byte{conmon("a", "6", false), conmon("a", "6", false)}, "-."},
		"conmon": {[]map[string][]byte{conmon("a", "6", false), conmon("a", "6", true), conmon("a", "6", true),
			conmon("a", "6", false), conmon("a", "6", false)}, "-c--."},
		"conmon, first is a piece": {[]map[string][]byte{conmon("a", "6", true), conmon("a", "6", false), conmon("a", "6", false)}, "--."},
		// A line of stderr comes in between, and the rest of the cut line
		// begins with "<3>", which conmon reads as its priority.
		"conmon, other stream between": {[]map[string][]byte{conmon("a", "6", false), conmon("a", "6", true),
			conmon("a", "3", false), conmon("a", "6", false), conmon("a", "6", false)}, "-c--."},
		"conmon, rest claims a priority": {[]map[string][]byte{conmon("a", "6", false), conmon("a", "6", true),
			conmon("a", "3", false), conmon("a", "6", false)}, "-c--"},
		"conmon, another container": {[]map[string][]byte{conmon("a", "6", false), conmon("b", "6", false),
			conmon("a", "6", true), conmon("b", "6", false), conmon("a", "6", false)}, "--c.-"},

		"stdout, line-max":     {[]map[string][]byte{stream("s", "line-max"), stream("s", "line-max"), stream("s", ""), stream("s", "")}, "c--."},
		"stdout, nul":          {[]map[string][]byte{stream("s", "nul"), stream("t", ""), stream("s", ""), stream("s", "")}, "c.-."},
		"stdout, other writer": {[]map[string][]byte{stream("s", "pid-change"), stream("s", "")}, "c-"},
	} {
		if got := seen(&pieces{}, tc.entries...); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// A stream of one priority that never comes back must not silence the other.
func TestPiecesGiveUp(t *testing.T) {
	var p pieces
	entries := []map[string][]byte{conmon("a", "6", false), conmon("a", "3", true)}
	for range maxAfterPiece + 2 {
		entries = append(entries, conmon("a", "6", false))
	}
	if got, want := seen(&p, entries...), "-c"+strings.Repeat("-", maxAfterPiece)+".."; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestPiecesAfterGap(t *testing.T) {
	var p pieces
	got := seen(&p, conmon("a", "6", false), conmon("a", "6", false), stream("s", "line-max"))
	p.forget()
	got += seen(&p, conmon("a", "6", false), stream("s", ""), conmon("a", "6", false))
	if got != "-.c--." {
		t.Errorf("%s", got)
	}
}

// An entry that was read before the start says only that a piece follows.
func TestPiecesObserve(t *testing.T) {
	var p pieces
	p.observe(stream("s", "line-max"))
	p.observe(conmon("a", "6", true))
	p.observe(conmon("b", "6", false))
	if got := seen(&p, stream("s", ""), conmon("a", "6", false), conmon("a", "6", false), conmon("b", "6", false)); got != "--.-" {
		t.Errorf("%s", got)
	}
}

func TestPiecesAreBounded(t *testing.T) {
	var p pieces
	for i := range 3 * maxPieces {
		p.see(stream(fmt.Sprint(i), "line-max"))
		p.see(conmon(fmt.Sprint(i), "6", false))
	}
	if len(p.streams) > maxPieces || len(p.containers) > maxPieces {
		t.Errorf("%d streams, %d containers", len(p.streams), len(p.containers))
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

// fed runs a Journald on these entries, and returns the texts of its records.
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
	return s.lines()
}

func entry(f map[string][]byte, text string) map[string][]byte {
	f["MESSAGE"] = []byte("line " + text)
	return f
}

func TestJournaldForgetsAtAGap(t *testing.T) {
	got := fed(t, &Positions{},
		entry(conmon("a", "6", false), "uncertain"),
		entry(conmon("a", "6", false), "one"),
		// journald says that it dropped entries.
		entry(fields("_TRANSPORT", "driver", "_UID", "0", "_COMM", "systemd-journal"), "x"),
		fields("_TRANSPORT", "driver", "_UID", "0", "_COMM", "systemd-journal", "MESSAGE", "Suppressed 5 messages from a.service"),
		entry(conmon("a", "6", false), "after the gap"),
		entry(conmon("a", "6", false), "two"),
	)
	if want := []string{"one", "x", "Suppressed 5 messages from a.service", "two"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The entry of the saved position was passed on before the restart. If it was
// broken, the next one is its rest.
func TestJournaldReadsTheEntryOfThePosition(t *testing.T) {
	got := fed(t, savedAt(t, fakeCursor(1)),
		entry(stream("s", "line-max"), "broken"),
		entry(stream("s", ""), "the rest"),
		entry(stream("s", ""), "next"),
	)
	if want := []string{"next"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
