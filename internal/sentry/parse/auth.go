package parse

import (
	"container/list"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/EForce11/WatchTower/internal/sentry/source"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	maxUser = 64  // bytes of a user name
	maxHost = 255 // bytes of attrs["src_host"]

	maxConnections = 4096
	connectionTTL  = 10 * time.Minute

	// OpenSSH cuts a message at 1023 bytes. No line that it writes without
	// text of the client after the address is as long as this.
	maxWholeLine = 900

	preauth = " [preauth]" // sshd adds it to lines of a connection before login
)

// Auth finds attempts to authenticate in the records of sshd, sudo, su and
// login, and reports each one once. It remembers, by PID, at most 4096
// processes that reported a failure, each for 10 minutes; the one that was
// quiet longest goes first. Times of records are only compared with each other,
// so that old records are read as new ones are. Without a PID nothing is
// remembered, and every line counts.
type Auth struct {
	mu    sync.Mutex
	byKey map[processKey]*list.Element // of *process
	order list.List                    // the least recently seen first
}

// NewAuth returns an empty Auth.
func NewAuth() *Auth {
	return &Auth{byKey: map[processKey]*list.Element{}}
}

type processKey struct {
	service   string
	pid       int
	forgeable bool // so that a forged line cannot hide a real one
}

// process is a process that reported a failure.
type process struct {
	key  processKey
	peer string // of the connection of sshd; empty: not known
	seen time.Time
	// invalid: "Invalid user" was reported, and the first "Failed" line for
	// that user is the same attempt.
	invalid bool
}

type lineKind uint8

const (
	lineFailure lineKind = iota // of sshd "Failed …", of sudo and su the line of PAM
	lineSuccess
	lineInvalidUser
	lineClosed
	lineMaximum       // "maximum authentication attempts exceeded"
	lineSummary       // of sudo and su, after the line of PAM
	lineNewConnection // no attempt
)

// attempt is what one line says.
type attempt struct {
	kind             lineKind
	method, user     string
	host, port       string // empty: none, or not certain
	invalid          bool   // there is no such user
	uid              uint32 // 0: not named
	numberOfAttempts string
}

// Parse returns the event of a record, or nil if it is no attempt to
// authenticate or one that was reported already. The event has no event_id and
// no agent_id.
func (a *Auth) Parse(r *source.Record) *synapsev1.Event {
	var service string
	var parse func(string) (attempt, bool)
	switch r.Program {
	case "sshd", "sshd-session", "sshd-auth":
		service, parse = "sshd", parseSSHD
	case "sudo":
		service, parse = "sudo", parseSudo
	case "su":
		service, parse = "su", parseSu
	case "login":
		service, parse = "login", parseLogin
	default:
		return nil
	}
	forgeable, ok := trusted(r, service)
	if !ok {
		return nil
	}
	l, ok := parse(r.Text)
	if !ok || a.repeats(processKey{service, r.PID, forgeable}, &l, r.Time) {
		return nil
	}
	return event(r, service, forgeable, &l)
}

// trusted says whether a record can be an attempt to authenticate, and whether
// a local user could have forged it.
func trusted(r *source.Record, service string) (forgeable, ok bool) {
	switch {
	case r.Container != nil:
		return false, false
	case r.Trust == source.TrustSystem:
		return false, true
	case r.Trust != source.TrustForgeable:
		return false, false
	}
	// journald records sudo and su with the user who called them. What else it
	// knows to be forgeable is a program of a user. A file says nothing.
	return true, service == "sudo" || service == "su" || strings.HasPrefix(r.Source, "/")
}

// repeats says whether the line is no attempt of its own, and remembers what is
// needed to say so about later lines.
func (a *Auth) repeats(k processKey, l *attempt, at time.Time) bool {
	// "Maximum attempts exceeded" only follows the lines of those attempts.
	if k.pid <= 0 {
		return l.kind == lineMaximum || l.kind == lineNewConnection
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	peer := ""
	if l.host != "" {
		peer = clean(l.host, maxHost) + " " + l.port // a copy, not the line
	}
	p := a.find(k, peer, at)
	switch l.kind {
	case lineNewConnection:
		a.forget(k)
		return true
	case lineSuccess:
		a.forget(k)
		return false
	case lineClosed, lineSummary: // the end of the connection or of the program
		a.forget(k)
		return p != nil
	case lineMaximum:
		a.remember(k, peer, at)
		return p != nil
	case lineInvalidUser:
		a.remember(k, peer, at).invalid = true
		return false
	}
	same := p != nil && p.invalid && l.invalid
	a.remember(k, peer, at).invalid = false
	return same
}

// find returns the process if it is still the same one.
func (a *Auth) find(k processKey, peer string, at time.Time) *process {
	e := a.byKey[k]
	if e == nil {
		return nil
	}
	p := e.Value.(*process)
	// A PID is used again: by another connection, or after a long time.
	if at.Sub(p.seen).Abs() > connectionTTL || peer != "" && p.peer != "" && peer != p.peer {
		a.forget(k)
		return nil
	}
	return p
}

func (a *Auth) remember(k processKey, peer string, at time.Time) *process {
	e := a.byKey[k]
	if e == nil {
		if len(a.byKey) >= maxConnections {
			a.forget(a.order.Front().Value.(*process).key)
		}
		e = a.order.PushBack(&process{key: k})
		a.byKey[k] = e
	}
	a.order.MoveToBack(e)
	p := e.Value.(*process)
	p.seen = at
	if peer != "" {
		p.peer = peer
	}
	return p
}

func (a *Auth) forget(k processKey) {
	if e := a.byKey[k]; e != nil {
		a.order.Remove(e)
		delete(a.byKey, k)
	}
}

func event(r *source.Record, service string, forgeable bool, l *attempt) *synapsev1.Event {
	auth := &synapsev1.Auth{Outcome: synapsev1.AuthOutcome_AUTH_OUTCOME_FAILURE, Method: l.method, Service: service}
	e := &synapsev1.Event{
		Time:     timestamppb.New(r.Time),
		Class:    synapsev1.EventClass_EVENT_CLASS_AUTHENTICATION,
		Severity: synapsev1.Severity_SEVERITY_LOW,
		User:     &synapsev1.User{Name: clean(l.user, maxUser), Uid: l.uid},
		Auth:     auth,
	}
	attrs := map[string]string{}
	if l.kind == lineSuccess {
		auth.Outcome, e.Severity = synapsev1.AuthOutcome_AUTH_OUTCOME_SUCCESS, synapsev1.Severity_SEVERITY_INFO
	} else if l.invalid {
		attrs["invalid_user"] = "true"
	}
	if ip, port, ok := address(l.host, l.port); ok {
		e.Src = &synapsev1.Endpoint{Ip: ip, Port: port}
	} else if l.host != "" {
		attrs["src_host"] = clean(l.host, maxHost)
	}
	if forgeable {
		attrs["source_trust"] = "forgeable"
	}
	if l.numberOfAttempts != "" {
		attrs["attempts"] = l.numberOfAttempts
	}
	if len(attrs) > 0 {
		e.Attrs = attrs
	}
	return e
}

// The lines of sshd: auth.c (auth_log, auth_maxtries_exceeded, getpwnamallow),
// packet.c (sshpkt_vfatal) and sshd-session.c of OpenSSH 8.4 to 10.0. Each
// pattern is anchored at the beginning, which sshd writes, and takes the
// address from the end: the user name can hold anything.
var (
	sshResult  = regexp.MustCompile(`^(Accepted|Failed) ([a-z][a-z0-9-]*)(?:/[a-z0-9-]+)? for (invalid user )?`)
	sshFrom    = regexp.MustCompile(` from (\S+) port (\d{1,5}) ssh2`)
	sshKey     = regexp.MustCompile(`^(?:: [A-Z][A-Z0-9-]* (?:SHA256:[A-Za-z0-9+/]+|MD5:[0-9a-f:]+)(?:, signature count = \d+)?)?(?: \[preauth\])?$`)
	sshMaximum = regexp.MustCompile(`^error: maximum authentication attempts exceeded for (invalid user )?(.*) from (\S+) port (\d{1,5}) ssh2$`)
	sshInvalid = regexp.MustCompile(`^Invalid user (.*) from (\S+) port (\d{1,5})$`)
	sshClosed  = regexp.MustCompile(`^Connection (?:closed|reset) by (invalid|authenticating) user (.*) (\S+) port (\d{1,5})$`)
	sshNew     = regexp.MustCompile(`^Connection from \S+ port \d{1,5} on `)
)

func parseSSHD(text string) (attempt, bool) {
	// A result can end in text of the client, which can read like the suffix
	// that is removed below.
	if m := sshResult.FindStringSubmatch(text); m != nil {
		return parseResult(m, text[len(m[0]):], len(text))
	}
	text = strings.TrimSuffix(text, preauth)
	if m := sshInvalid.FindStringSubmatch(text); m != nil {
		return attempt{kind: lineInvalidUser, method: "none", user: m[1], host: m[2], port: m[3], invalid: true}, true
	}
	if m := sshClosed.FindStringSubmatch(text); m != nil {
		return attempt{kind: lineClosed, method: "none", user: m[2], host: m[3], port: m[4], invalid: m[1] == "invalid"}, true
	}
	if m := sshMaximum.FindStringSubmatch(text); m != nil {
		return attempt{kind: lineMaximum, method: "none", user: m[2], host: m[3], port: m[4], invalid: m[1] != ""}, true
	}
	if sshNew.MatchString(text) {
		return attempt{kind: lineNewConnection}, true
	}
	return attempt{}, false
}

// parseResult reads "USER from ADDR port N ssh2[: EXTRA]", the rest of an
// "Accepted" or "Failed" line of length bytes.
//
// The user name before the address is text of the client, and so is a part of
// EXTRA: the ID of a certificate, the names of hostbased authentication, the
// principal of GSSAPI. If the line holds the form of an address more than once,
// the last one is taken only if what follows it cannot be such text.
func parseResult(m []string, rest string, length int) (attempt, bool) {
	l := attempt{method: m[2], invalid: m[3] != ""}
	if m[1] == "Accepted" {
		l.kind = lineSuccess
	} else if l.method == "none" && !l.invalid {
		// With LogLevel VERBOSE every login begins so, to ask for the methods.
		return attempt{}, false
	}
	// "for invalid user from …" is about an account of that name. The real
	// address must be found in every line: without it, a later one would count.
	if l.invalid && strings.HasPrefix(rest, "from ") {
		l.invalid, rest = false, "invalid user "+rest
	}
	var found [][]int
	for _, f := range sshFrom.FindAllStringSubmatchIndex(rest, -1) {
		if after := rest[f[1]:]; after == "" || after == preauth || strings.HasPrefix(after, ": ") {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return attempt{}, false
	}
	last := found[len(found)-1]
	l.user = rest[:last[0]]
	whole := length <= maxWholeLine && !strings.HasPrefix(l.method, "gssapi")
	if len(found) > 1 && !(whole && sshKey.MatchString(rest[last[1]:])) {
		l.user = rest[:found[0][0]]
		return l, true
	}
	l.host, l.port = rest[last[2]:last[3]], rest[last[4]:last[5]]
	return l, true
}

// The lines of PAM (pam_unix: support.c), sudo (lib/eventlog/eventlog.c) and su
// (util-linux: su-common.c).
var (
	pamFailure = regexp.MustCompile(`^pam_unix\((sudo|sudo-i|su|su-l|login):auth\): authentication failure; ` +
		`logname=\S* uid=(\d{1,10}) euid=\d+ tty=\S* ruser=(\S*) rhost=.*?(?: user=(.*))?$`)
	pamLogin  = regexp.MustCompile(`^pam_unix\(login:session\): session opened for user ([^ (]+)(?:\(uid=(\d{1,10})\))? by `)
	sudoEntry = regexp.MustCompile(`^ *([^:]+?) : (?:(\d{1,9}) incorrect password attempts? ;|(?:HOST|TTY|PWD|USER)=)`)
	suEntry   = regexp.MustCompile(`^(FAILED SU )?\(to (\S+)\) \S* on \S+$`)
)

// parsePAM reads the failure that pam_unix logs for a service. It logs only the
// first one of a run of the program.
func parsePAM(text, service string) (l attempt, caller string, uid uint32, ok bool) {
	m := pamFailure.FindStringSubmatch(text)
	if m == nil {
		return attempt{}, "", 0, false
	}
	// "sudo-i" and "su-l" are the services of login shells.
	if name, _, _ := strings.Cut(m[1], "-"); name != service {
		return attempt{}, "", 0, false
	}
	return attempt{kind: lineFailure, method: "password", user: m[4]}, m[3], number(m[2]), true
}

func number(s string) uint32 {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func parseSudo(text string) (attempt, bool) {
	if l, caller, uid, ok := parsePAM(text, "sudo"); ok {
		// The uid is that of the caller, who need not be asked for their own
		// password (rootpw, targetpw).
		if l.user == caller {
			l.uid = uid
		}
		return l, true
	}
	m := sudoEntry.FindStringSubmatch(text)
	switch {
	case m == nil:
		return attempt{}, false
	case m[2] != "":
		return attempt{kind: lineSummary, method: "password", user: m[1], numberOfAttempts: m[2]}, true
	}
	return attempt{kind: lineSuccess, method: "none", user: m[1]}, true
}

func parseSu(text string) (attempt, bool) {
	if l, _, _, ok := parsePAM(text, "su"); ok {
		return l, true
	}
	m := suEntry.FindStringSubmatch(text)
	switch {
	case m == nil:
		return attempt{}, false
	case m[1] != "":
		return attempt{kind: lineSummary, method: "none", user: m[2]}, true
	}
	return attempt{kind: lineSuccess, method: "none", user: m[2]}, true
}

// parseLogin reads the lines of PAM only: those of login itself ("FAILED
// LOGIN", "LOGIN ON") repeat them.
func parseLogin(text string) (attempt, bool) {
	if l, _, _, ok := parsePAM(text, "login"); ok {
		return l, true
	}
	if m := pamLogin.FindStringSubmatch(text); m != nil {
		return attempt{kind: lineSuccess, method: "none", user: m[1], uid: number(m[2])}, true
	}
	return attempt{}, false
}
