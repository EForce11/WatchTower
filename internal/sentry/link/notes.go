package link

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxText = 300 // bytes of a text of Core in the log
	maxKey  = 64  // bytes of a key_id in the log
)

// localPort differs in every connection, so it would make a new reason of an
// old one.
var localPort = regexp.MustCompile(`\S+:\d+->`)

// notes logs each trouble when it begins, when its reason changes and when it is
// over.
type notes struct {
	log *slog.Logger

	mu      sync.Mutex
	reasons map[string]string // by what does not work
}

func (n *notes) fail(what string, err error) {
	reason := explain(err)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.reasons[what] != reason {
		n.reasons[what] = reason
		n.log.Warn("link: this does not work, trying again: "+what, "err", reason)
	}
}

func (n *notes) ok(what string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, failed := n.reasons[what]; failed {
		delete(n.reasons, what)
		n.log.Info("link: this works again: " + what)
	}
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
		return "Core did not answer in time" // gRPC has more than one text for it
	}
	text := fmt.Sprintf("%s: %s", st.Code(), quote(localPort.ReplaceAllString(st.Message(), ""), maxText))
	if refused(err) {
		text += "; Core does not accept this sensor: look there whether it was revoked or removed, or enroll it again (wt-sentry enroll --force)"
	}
	return text
}

// quote makes a text of somebody else safe for the log.
func quote(s string, limit int) string {
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "") + "..."
	}
	return fmt.Sprintf("%q", s)
}
