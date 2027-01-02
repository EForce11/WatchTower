package parse

import (
	"container/list"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/EForce11/WatchTower/internal/sentry/source"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	maxUser   = 64  // bytes of a user name
	maxHost   = 255 // bytes of attrs["src_host"]
	maxMethod = 40  // bytes of auth.method

	maxProcesses = 4096
	processTTL   = 10 * time.Minute
	// Between the lines of one run of sudo or su, and of the modules of PAM.
	pairTTL = 2 * time.Minute

	// sshd passes at most 500 bytes to syslog ("%.500s", log.c), and journald
	// removes spaces at the end. In a line about the end of a connection, which
	// is escaped twice, a long name pushes the address out and can put another
	// one at the end. Such a line is at least 400 bytes long, so a longer one
	// than this gives no address.
	maxEndLine = 300

	preauth = " [preauth]" // sshd adds it to lines of a connection before login
)

// Auth finds attempts to authenticate in the records of sshd, sudo, su and
// login, and reports each one once. It remembers at most 4096 processes, each
// for 10 minutes; the one that was quiet longest goes first. Records without a
// PID of sudo and su are remembered by user. Times of records are only compared
// with each other, so that old records are read as new ones are.
//
// An address is remembered with the process. It fills in for a later line of the
// same user that gives none; the address of "Connection from" for any user. A
// different address in a later line is a new connection only if the line cannot
// be wrong about it (see attempt.certain); otherwise it is reported without an
// address, and the remembered one is dropped. A line about the end of a
// connection ends what is remembered. If no event of the connection had an
// address, that line gives one more that has it.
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
	service string
	pid     int
	user    string // only if pid is 0
	// Forged lines have a state of their own, so that they change nothing of
	// what real ones have said.
	forgeable bool
}

// process is what is remembered of a process, or of a user of sudo or su.
type process struct {
	key        processKey
	host, port string // of the connection of sshd; empty: not known
	user       string
	seen       time.Time
	reported   bool // a failure was reported
	addressed  bool // a reported failure had an address
	anyUser    bool // the address is that of "Connection from"
	// invalid: the attempt was reported by a line before "Failed", so the first
	// "Failed" line for an unknown user is the same attempt.
	invalid bool
	module  string // of PAM, the one that reported
	pending int    // by user: failures of PAM whose summary is still to come
}

type lineKind uint8

const (
	lineFailure lineKind = iota // of sshd "Failed …", of sudo and su the line of PAM
	lineSuccess
	lineInvalidUser
	lineEnd           // the connection of sshd ended
	lineSummary       // of sudo and su, after the line of PAM
	lineNewConnection // no attempt
)

// attempt is what one line says.
type attempt struct {
	kind         lineKind
	method, user string
	host, port   string // empty: none, or not certain
	caller       string // of sudo and su: who ran the program, if the line says
	// certain: no text of the client can be taken for the address of this line.
	certain          bool
	invalid          bool    // there is no such user
	uid              *uint32 // nil: not named
	module           string  // of PAM
	numberOfAttempts string
}

// Parse returns the event of a record, or nil if it is no attempt to
// authenticate or one that was reported already. The event has no event_id and
// no agent_id.
func (a *Auth) Parse(r *source.Record) *synapsev1.Event {
	// A record that may begin in the middle of a line can name any program and
	// address. Only streams of stdout or stderr and logs of containers can be
	// uncertain, and sshd and sudo log by syslog.
	if r.Uncertain {
		return nil
	}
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
	forgeable, ok := trusted(r)
	if !ok {
		return nil
	}
	l, ok := parse(r.Text)
	if !ok || a.repeats(processKey{service: service, pid: max(r.PID, 0), forgeable: forgeable}, &l, r.Time) {
		return nil
	}
	return event(r, service, forgeable, &l)
}

// trusted says whether a record can be an attempt to authenticate, and whether
// a local user could have forged it. A forgeable record of journald names one of
// the programs above only if that is plausible (source.Record).
func trusted(r *source.Record) (forgeable, ok bool) {
	switch {
	case r.Container != nil:
		return false, false
	case r.Trust == source.TrustSystem:
		return false, true
	case r.Trust == source.TrustForgeable:
		return true, true
	}
	return false, false
}

// repeats says whether the line is no attempt of its own, and remembers what is
// needed to say so about later lines. It can take the address from l, or give it
// a remembered one.
func (a *Auth) repeats(k processKey, l *attempt, at time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if k.forgeable && a.explained(k, l, at) {
		return true
	}
	if k.service == "sshd" {
		return k.pid > 0 && a.repeatsSSHD(k, l, at)
	}
	return a.repeatsLocal(k, l, at)
}

// explained: a forgeable line that only ends what real lines of the same process
// have reported. journald misses who wrote the last lines of a process.
func (a *Auth) explained(k processKey, l *attempt, at time.Time) bool {
	if k.pid <= 0 || l.kind != lineEnd && l.kind != lineSummary {
		return false
	}
	k.forgeable = false
	// Only looked at: the time of a forged line must not make it expire.
	e := a.byKey[k]
	if e == nil {
		return false
	}
	p := e.Value.(*process)
	// The address that the real lines did not have is still worth an event.
	known := l.kind == lineSummary || p.addressed || l.host == ""
	return known && p.reported && !p.old(at) && !p.elsewhere(l)
}

func (p *process) old(at time.Time) bool { return at.Sub(p.seen).Abs() > processTTL }

func (p *process) elsewhere(l *attempt) bool {
	return l.host != "" && p.host != "" && (clean(l.host, maxHost) != p.host || l.port != p.port)
}

func (a *Auth) repeatsSSHD(k processKey, l *attempt, at time.Time) bool {
	if l.kind == lineNewConnection {
		a.connected(k, l, at)
		return true
	}
	p := a.peer(k, l, at)
	switch l.kind {
	case lineSuccess:
		a.forget(k)
		return false
	case lineEnd:
		a.forget(k)
		// One more event if no event had an address and this line has one.
		return p != nil && (p.addressed || l.host == "")
	}
	return a.failed(k, l, at)
}

// failed remembers a failure, and says whether it was reported already.
func (a *Auth) failed(k processKey, l *attempt, at time.Time) bool {
	p := a.remember(k, at)
	if l.host != "" {
		// Copies, so that the line is not kept.
		p.host, p.port = strings.Clone(clean(l.host, maxHost)), strings.Clone(l.port)
	}
	p.user = strings.Clone(clean(l.user, maxUser))
	// "Failed none" only asks which methods there are.
	none := l.kind == lineFailure && l.method == "none" && l.invalid
	if none && p.reported {
		return true
	}
	same := l.kind == lineFailure && l.invalid && p.invalid
	p.reported, p.invalid = true, l.kind == lineInvalidUser || none
	p.addressed = p.addressed || !same && l.host != ""
	return same
}

// connected starts a new connection of a PID with its address. The line that
// says so holds no text of the client.
func (a *Auth) connected(k processKey, l *attempt, at time.Time) {
	a.forget(k)
	p := a.remember(k, at)
	p.host, p.port, p.anyUser = strings.Clone(clean(l.host, maxHost)), strings.Clone(l.port), true
}

// peer compares the address of the line with the remembered one. It returns
// what is remembered if the line belongs to the same connection, and gives the
// line the address if it has none.
func (a *Auth) peer(k processKey, l *attempt, at time.Time) *process {
	p := a.find(k, at)
	if p == nil {
		return nil
	}
	// The PID is used again, or one of the two lines was misread.
	if p.elsewhere(l) {
		a.forget(k)
		if !l.certain {
			l.host, l.port = "", ""
		}
		return nil
	}
	// Only what began with a line that holds its own address ("Connection from",
	// "Invalid user") can be filled: for other users the remembered address may be
	// that of an earlier connection, if the end of that one was not recognized.
	if l.host == "" && (p.anyUser || l.invalid && p.user == clean(l.user, maxUser)) {
		l.host, l.port = p.host, p.port
	}
	return p
}

// repeatsLocal is for sudo, su and login, which have no address.
func (a *Auth) repeatsLocal(k processKey, l *attempt, at time.Time) bool {
	// With rootpw or targetpw, PAM names whose password it asked for, and the
	// summary of sudo names who ran it: the caller is what both have.
	name := l.caller
	if name == "" {
		name = l.user
	}
	byUser := processKey{service: k.service, user: clean(name, maxUser), forgeable: k.forgeable}
	switch l.kind {
	case lineSuccess:
		a.forget(byUser)
		a.forget(k)
		return false
	case lineSummary:
		p := a.find(k, at)
		a.forget(k)
		if p != nil && p.reported {
			return true
		}
		return a.paired(byUser, at)
	}
	if k.pid <= 0 {
		k = byUser
	}
	p := a.find(k, at)
	// Another module about the attempt that was just reported.
	if p != nil && p.module != "" && p.module != l.module && at.Sub(p.seen).Abs() <= pairTTL {
		return true
	}
	p = a.remember(k, at)
	if p.module == "" {
		p.module = strings.Clone(l.module)
	}
	p.reported = true
	p.pending++
	return false
}

// paired: the summary of a run of which the line of PAM, without a PID, was
// reported.
func (a *Auth) paired(k processKey, at time.Time) bool {
	p := a.find(k, at)
	if p == nil || p.pending == 0 || at.Sub(p.seen).Abs() > pairTTL {
		return false
	}
	p.pending--
	return true
}

// find returns what is remembered, unless it is too old.
func (a *Auth) find(k processKey, at time.Time) *process {
	e := a.byKey[k]
	if e == nil {
		return nil
	}
	p := e.Value.(*process)
	if p.old(at) {
		a.forget(k)
		return nil
	}
	return p
}

func (a *Auth) remember(k processKey, at time.Time) *process {
	e := a.byKey[k]
	if e == nil {
		if len(a.byKey) >= maxProcesses {
			a.forget(a.order.Front().Value.(*process).key)
		}
		k.user = strings.Clone(k.user)
		e = a.order.PushBack(&process{key: k})
		a.byKey[k] = e
	}
	a.order.MoveToBack(e)
	p := e.Value.(*process)
	p.seen = at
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

// The lines of sshd: auth.c (auth_log, getpwnamallow), packet.c
// (sshpkt_vfatal) and sshd-session.c of OpenSSH 8.4 to 10.0. Each pattern is
// anchored at the beginning, which sshd writes, and takes the address from the
// end: the user name can hold anything.
var (
	sshResult  = regexp.MustCompile(`^(Accepted|Failed) (\S+) for (invalid user )?`)
	sshFrom    = regexp.MustCompile(` from (\S+) port (\d{1,5}) ssh2`)
	sshInvalid = regexp.MustCompile(`^Invalid user (.*) from (\S+) port (\d{1,5})$`)
	sshClosed  = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (invalid|authenticating) user (.*) (\S+) port (\d{1,5})$`)
	sshTimeout = regexp.MustCompile(`^Connection from (invalid|authenticating) user (.*) (\S+) port (\d{1,5}) timed out$`)
	sshNew     = regexp.MustCompile(`^Connection from (\S+) port (\d{1,5}) on `)
	// sshd gives up. Only for a user who exists: the same line says why sshd
	// disconnects, and one reason quotes the client ("Change of username or
	// service not allowed: (,) -> (…"). With an empty user name and service
	// that leaves exactly 49 bytes for its text, enough for an address and
	// these words. A user who exists has a name, and the service
	// "ssh-connection", which leaves too little.
	sshTooMany = regexp.MustCompile(`^Disconnecting (authenticating) user (.*) (\S+) port (\d{1,5}): Too many authentication failures$`)
	methodName = regexp.MustCompile(`^[a-z0-9@.,/_-]+$`)
)

// The methods of sshd. Only these make a line without an address a result.
var sshMethods = []string{"none", "password", "publickey", "hostbased", "keyboard-interactive", "gssapi-with-mic", "gssapi-keyex", "unknown"}

func parseSSHD(text string) (attempt, bool) {
	// A result can end in text of the client, which can read like the suffix
	// that is removed below.
	if m := sshResult.FindStringSubmatch(text); m != nil {
		return parseResult(m, text[len(m[0]):])
	}
	length := len(text)
	text = strings.TrimSuffix(text, preauth)
	if m := sshInvalid.FindStringSubmatch(text); m != nil {
		return attempt{kind: lineInvalidUser, method: "none", user: m[1], host: m[2], port: m[3], certain: true, invalid: true}, true
	}
	var m []string
	for _, end := range []*regexp.Regexp{sshClosed, sshTimeout, sshTooMany} {
		if m == nil {
			m = end.FindStringSubmatch(text)
		}
	}
	if m != nil {
		l := attempt{kind: lineEnd, method: "none", user: m[2], invalid: m[1] == "invalid"}
		if length <= maxEndLine {
			// Short enough that nothing was cut: the address is the last one.
			l.host, l.port, l.certain = m[3], m[4], true
		}
		return l, true
	}
	if m := sshNew.FindStringSubmatch(text); m != nil {
		return attempt{kind: lineNewConnection, host: m[1], port: m[2]}, true
	}
	return attempt{}, false
}

// parseResult reads "USER from ADDR port N ssh2[: EXTRA]", the rest of an
// "Accepted" or "Failed" line.
//
// The user name before the address is text of the client, and so is a part of
// EXTRA: the ID of a certificate, the names of hostbased authentication, the
// principal of GSSAPI. If the line holds the form of an address more than once,
// the last one is taken only for a method that has no EXTRA.
//
// A line whose end was cut is still a result, without an address.
func parseResult(m []string, rest string) (attempt, bool) {
	method, _, _ := strings.Cut(m[2], "/") // "keyboard-interactive/pam"
	l := attempt{method: method, invalid: m[3] != ""}
	if m[1] == "Accepted" {
		l.kind = lineSuccess
	} else if method == "none" && !l.invalid {
		// With LogLevel VERBOSE every login begins so, to ask for the methods.
		return attempt{}, false
	}
	noExtra := method == "none" || method == "password" || method == "keyboard-interactive"
	known := slices.Contains(sshMethods, method)
	l.method = methodOf(method)
	// "for invalid user from …" is about an account of that name. The real
	// address must be found in every line: without it, a later one would count.
	if l.invalid && strings.HasPrefix(rest, "from ") {
		l.invalid, rest = false, "invalid user "+rest
	}
	found := addresses(rest)
	if len(found) == 0 {
		l.user = rest
		if i := strings.LastIndex(rest, " from "); i >= 0 {
			l.user = rest[:i]
		}
		return l, known
	}
	last := found[len(found)-1]
	atEnd := rest[last[1]:] == "" || rest[last[1]:] == preauth
	l.user = rest[:last[0]]
	if len(found) > 1 && !(noExtra && atEnd) {
		l.user = rest[:found[0][0]]
		return l, true
	}
	l.host, l.port = rest[last[2]:last[3]], rest[last[4]:last[5]]
	l.certain = noExtra && atEnd
	return l, true
}

// methodOf bounds the method, which is written by sshd but read from a log.
func methodOf(s string) string {
	if len(s) > maxMethod || !methodName.MatchString(s) {
		return "other"
	}
	return s
}

// addresses finds what has the form in which sshd writes the peer of a result.
func addresses(rest string) (found [][]int) {
	for _, f := range sshFrom.FindAllStringSubmatchIndex(rest, -1) {
		// The colon of a line that was cut after it has no space.
		if after := rest[f[1]:]; after == "" || after == preauth || after == ":" || strings.HasPrefix(after, ": ") {
			found = append(found, f)
		}
	}
	return found
}

// The lines of PAM (pam_unix: support.c; other modules write the same), sudo
// (lib/eventlog/eventlog.c) and su (util-linux: su-common.c).
var (
	pamFailure = regexp.MustCompile(`^(pam_[a-z0-9_]+)\((sudo|sudo-i|su|su-l|login):auth\): authentication failure(?:;(.*))?$`)
	pamUID     = regexp.MustCompile(` uid=(\d{1,10})(?: |$)`)
	pamRUser   = regexp.MustCompile(` ruser=(\S*)`)
	pamUser    = regexp.MustCompile(` user=(.*)$`)
	pamLogin   = regexp.MustCompile(`^pam_unix\(login:session\): session opened for user ([^ (]+)(?:\(uid=(\d{1,10})\))? by `)
	sudoEntry  = regexp.MustCompile(`^ *([^:]+?) : +(?:(\d{1,9}) incorrect password attempts? ;|(?:HOST|TTY|PWD|USER)=)`)
	suEntry    = regexp.MustCompile(`^(FAILED SU )?\(to (\S+)\) (\S*) on \S+$`)
)

// parsePAM reads the failure that a module of PAM logs for a service. pam_unix
// logs only the first one of a run of the program.
func parsePAM(text, service string) (l attempt, uid *uint32, ok bool) {
	m := pamFailure.FindStringSubmatch(text)
	if m == nil {
		return attempt{}, nil, false
	}
	// "sudo-i" and "su-l" are the services of login shells.
	if name, _, _ := strings.Cut(m[2], "-"); name != service {
		return attempt{}, nil, false
	}
	l = attempt{kind: lineFailure, method: "password", module: m[1]}
	if f := pamUser.FindStringSubmatch(m[3]); f != nil {
		l.user = f[1]
	}
	if f := pamRUser.FindStringSubmatch(m[3]); f != nil {
		l.caller = f[1]
	}
	if f := pamUID.FindStringSubmatch(m[3]); f != nil {
		uid = number(f[1])
	}
	return l, uid, true
}

// number returns nil if s is no uid.
func number(s string) *uint32 {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return nil
	}
	u := uint32(n)
	return &u
}

func parseSudo(text string) (attempt, bool) {
	if l, uid, ok := parsePAM(text, "sudo"); ok {
		// The uid is that of the caller, who need not be asked for their own
		// password (rootpw, targetpw).
		if l.user != "" && l.user == l.caller {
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
	if l, _, ok := parsePAM(text, "su"); ok {
		return l, true
	}
	m := suEntry.FindStringSubmatch(text)
	switch {
	case m == nil:
		return attempt{}, false
	case m[1] != "":
		return attempt{kind: lineSummary, method: "none", user: m[2], caller: m[3]}, true
	}
	return attempt{kind: lineSuccess, method: "none", user: m[2], caller: m[3]}, true
}

// parseLogin reads the lines of PAM only: those of login itself ("FAILED
// LOGIN", "LOGIN ON") repeat them.
func parseLogin(text string) (attempt, bool) {
	if l, _, ok := parsePAM(text, "login"); ok {
		return l, true
	}
	if m := pamLogin.FindStringSubmatch(text); m != nil {
		return attempt{kind: lineSuccess, method: "none", user: m[1], uid: number(m[2])}, true
	}
	return attempt{}, false
}
