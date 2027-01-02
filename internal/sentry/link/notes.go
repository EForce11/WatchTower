package link

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxText = 300 // bytes of a text of Core in the log
	// noteInterval is the shortest time between two entries of one kind. Core can
	// cause most of them, and must not fill the log.
	noteInterval = time.Minute
)

// localPort differs in every connection, so it would make a new reason of an
// old one.
var localPort = regexp.MustCompile(`\S+:\d+->`)

// closed is how a connection looks that Core has closed. The text depends on
// whether it was read from or written to first, so it is no reason of its own.
var closed = regexp.MustCompile(`((read|write) tcp \S+ )?((read|write): )?(connection reset by peer|broken pipe)|\b(unexpected )?EOF\b|io: read/write on closed pipe`)

// notes writes the log of a Link. The kinds are fixed texts of this package or
// of the spool, never of Core, so there are few.
type notes struct {
	log *slog.Logger

	mu    sync.Mutex // protects the fields below
	kinds map[string]*note
	lost  map[string]*loss
}

type note struct {
	failing    bool // the log says so
	reason     string
	last       time.Time // of the last entry that is limited
	suppressed int
}

// loss counts what is gone since the last entry.
type loss struct {
	n      uint64
	reason string // the last one
}

func newNotes(log *slog.Logger) *notes {
	return &notes{log: log, kinds: map[string]*note{}, lost: map[string]*loss{}}
}

// fail logs a trouble when it begins and when its reason changes.
func (n *notes) fail(what string, err error) {
	reason := explain(err)
	n.mu.Lock()
	defer n.mu.Unlock()
	k := n.kind(what)
	if k.failing && k.reason == reason {
		return
	}
	if args, ok := k.due("err", reason); ok {
		k.failing, k.reason = true, reason
		n.log.Warn("link: this does not work, trying again: "+what, args...)
	}
}

// ok logs the end of a trouble. It needs no limit of its own, because each end
// has a beginning in the log.
func (n *notes) ok(what string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if k := n.kind(what); k.failing {
		k.failing = false
		n.log.Info("link: this works again: " + what)
	}
}

// info logs something that is no trouble.
func (n *notes) info(what string, args ...any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if args, ok := n.kind(what).due(args...); ok {
		n.log.Info("link: "+what, args...)
	}
}

// lose counts what is gone for good. tell logs it.
func (n *notes) lose(what string, count uint64, reason string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	l := n.lost[what]
	if l == nil {
		l = &loss{}
		n.lost[what] = l
	}
	l.n += count
	l.reason = reason
}

// tell logs what was lost since the last call. It runs once per noteInterval and
// at the end.
func (n *notes) tell() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, what := range slices.Sorted(maps.Keys(n.lost)) {
		n.log.Error("link: lost: "+what, "lost", n.lost[what].n, "reason", n.lost[what].reason)
	}
	clear(n.lost)
}

func (n *notes) kind(what string) *note {
	k := n.kinds[what]
	if k == nil {
		k = &note{}
		n.kinds[what] = k
	}
	return k
}

// due says whether an entry may be written now, and adds to args how many were
// not.
func (k *note) due(args ...any) ([]any, bool) {
	if !k.last.IsZero() && time.Since(k.last) < noteInterval {
		k.suppressed++
		return nil, false
	}
	if k.suppressed > 0 {
		args = append(args, "suppressed", k.suppressed)
	}
	k.last, k.suppressed = time.Now(), 0
	return args, true
}

// explain gives the text of err for the log. What can come from Core is quoted
// and cut.
func explain(err error) string {
	var call interface{ GRPCStatus() *status.Status }
	if !errors.As(err, &call) {
		return err.Error()
	}
	st := call.GRPCStatus()
	if st.Code() == codes.DeadlineExceeded {
		// gRPC has more than one text for it, and does not say which it was.
		return "Core did not answer in time, or allows too few streams at once"
	}
	message := localPort.ReplaceAllString(st.Message(), "")
	if st.Code() == codes.Unavailable {
		message = closed.ReplaceAllString(message, "the connection was closed")
	}
	text := fmt.Sprintf("%s: %s", st.Code(), quote(message, maxText))
	if refused(err) {
		text += "; Core does not accept this sensor: look there whether it was revoked or removed, or enroll it again (wt-sentry enroll --force)"
	}
	return text
}

// quote makes a text of somebody else safe for the log.
func quote(s string, limit int) string {
	if len(s) > limit {
		s = cut(s, limit) + "..."
	}
	return fmt.Sprintf("%q", s)
}

// cut returns at most limit bytes of s, and no half character at the end.
func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
