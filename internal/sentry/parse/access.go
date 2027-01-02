package parse

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/EForce11/WatchTower/internal/sentry/source"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Access logs of web servers and proxies.
//
// The client chooses the method, target, version, referrer, user agent, Host
// header, X-Forwarded-For and the user name of basic authentication. The
// address of an event is the peer of the connection, and for each format below
// it is taken from a place in the line that no such text comes before or can
// move. This holds for whole lines in the formats as they are described, and
// for the first piece of a line that was cut. Loggers send what follows the cut
// as lines of their own, which begin with text of the client; the sources hand
// on none of those (source.Record.Cut).
//
// A format that puts any text of the client in front of the address, such as
// X-Forwarded-For or $http_host, can look exactly like the common format, and
// cannot be recognized. Nor can it be seen what the server itself takes for the
// peer: Nginx Proxy Manager sets it from the header X-Real-IP if the sender is
// in a private network or in the ranges of a CDN, and Apache with
// HostnameLookups writes a name that whoever controls the reverse DNS of the
// client chooses, which can look like an address.

const (
	maxVerb      = 16       // bytes of http.method
	maxPath      = 1024     // bytes of http.path
	maxAgent     = 256      // bytes of http.user_agent
	maxForwarded = 1024     // bytes of Request.ForwardedFor
	maxMatched   = 16 << 10 // bytes of Request.Path and Request.Query, as of a line
	maxNesting   = 20       // of the JSON of Caddy

	future = 24 * time.Hour
)

// Request is an HTTP request of an access log.
type Request struct {
	Event *synapsev1.Event // without event_id and agent_id
	// Path is the decoded path as a whole, of which the event has the start.
	// Query is the text after "?" or "#", decoded (see decodeQuery). Both are
	// matched in memory, so that padding cannot hide what a request asks for.
	// Query never leaves Sentry, as it often holds secrets.
	Path, Query string
	// ForwardedFor is the header X-Forwarded-For, which the client chooses but
	// for what trusted proxies added at its end. If it is too long, its end is
	// kept.
	ForwardedFor string
}

// access is what a line says, before it is bounded.
type access struct {
	peer      string // an address, or a host name
	port      string
	time      time.Time // zero: unreadable
	status    int       // 0: unknown
	cut       bool
	method    string
	target    string
	userAgent string
	forwarded string
}

// Access reads a line of an access log, or returns nil if it is none. The
// formats are the common and combined ones of nginx, Apache (also
// vhost_combined) and Traefik, those of Nginx Proxy Manager, and the JSON of
// Caddy. Of a line that was cut, or has no end, it reports what stands before
// the cut, with attrs["cut"] and the status 0 unless it is there. A record that
// may begin in the middle of a line (Record.Uncertain) gives no address and no
// ForwardedFor, attrs["uncertain"], and only a whole request.
func Access(r *source.Record) *Request {
	var a access
	var ok bool
	switch {
	case strings.HasPrefix(r.Text, "{"):
		a, ok = parseCaddy(r.Text, r.Cut)
	case strings.HasPrefix(r.Text, "["):
		a, ok = parseNPM(r.Text, r.Cut)
	default:
		a, ok = parseCLF(r.Text, r.Cut)
	}
	if !ok || a.status != 0 && (a.status < 100 || a.status > 999) {
		return nil
	}
	a.cut = a.cut || r.Cut
	if r.Uncertain && !a.withoutBeginning() {
		return nil
	}
	return a.requestOf(r)
}

// withoutBeginning drops what stands at the beginning of a line or after its
// request, for a record that may begin in the middle of one. It reports whether
// a whole request is left.
func (a *access) withoutBeginning() bool {
	a.peer, a.port, a.forwarded = "", "", ""
	return a.status != 0 && (method(a.method) != "other" || a.target != "")
}

func (a *access) requestOf(r *source.Record) *Request {
	at := a.time
	if at.Year() < 1970 || at.After(r.Time.Add(future)) {
		at = r.Time
	}
	path, query := splitTarget(a.target)
	path = clean(percentDecode(path), maxMatched)
	e := &synapsev1.Event{
		Time:     timestamppb.New(at),
		Class:    synapsev1.EventClass_EVENT_CLASS_HTTP_ACTIVITY,
		Severity: synapsev1.Severity_SEVERITY_INFO,
		Http: &synapsev1.Http{
			Method:    method(a.method),
			Path:      clean(path, maxPath),
			Status:    uint32(a.status), //nolint:gosec // 0 or 100 to 999
			UserAgent: clean(a.userAgent, maxAgent),
		},
		Container: r.Container,
		Attrs:     map[string]string{},
	}
	if a.port == "" {
		a.port = "0" // unknown
	}
	if ip, port, ok := address(a.peer, a.port); ok {
		e.Src = &synapsev1.Endpoint{Ip: ip, Port: port}
	} else if a.peer != "" {
		e.Attrs["src_host"] = clean(a.peer, maxHost)
	}
	if a.cut {
		e.Attrs["cut"] = "true"
	}
	if r.Uncertain {
		e.Attrs["uncertain"] = "true"
	}
	switch r.Trust {
	case source.TrustForgeable:
		e.Attrs["source_trust"] = "forgeable"
	case source.TrustContainer:
		// A compromised container can write any address into its own log.
		e.Attrs["source_trust"] = "container"
	}
	if len(e.Attrs) == 0 {
		e.Attrs = nil
	}
	return &Request{Event: e, Path: path, Query: decodeQuery(query), ForwardedFor: forwarded(a.forwarded)}
}

func method(s string) string {
	if s == "" || s == "-" || len(s) > maxVerb || strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ-") != "" {
		return "other"
	}
	return s
}

var authority = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/]*`)

// splitTarget splits the target of a request into its path, still encoded, and
// the text after "?", or after "#" if that comes first.
func splitTarget(target string) (path, query string) {
	path = target
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path, query = path[:i], path[i+1:]
	}
	if m := authority.FindString(path); m != "" {
		if path = path[len(m):]; path == "" {
			path = "/"
		}
	}
	return path, query
}

// plainSpaces makes the space characters that SQL and shells accept a space, but
// for the newline, which ends a command.
var plainSpaces = strings.NewReplacer("\t", " ", "\v", " ", "\f", " ", "\r", " ")

// decodeQuery decodes a query for rules, as servers do with a form: a plus is a
// space, and each %XX is decoded once. It is the only place that does so. What
// separates parameters cannot be told from what they hold afterwards. Control
// characters are replaced, but a newline stays.
func decodeQuery(s string) string {
	s = percentDecode(strings.ReplaceAll(s, "+", " "))
	return cleanBut(plainSpaces.Replace(s), '\n', maxMatched)
}

// percentDecode decodes each %XX once. What is no such escape stays.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// forwarded bounds the header X-Forwarded-For. Proxies add to its end, so that
// is kept, and only whole addresses of it.
func forwarded(s string) string {
	if s == "-" {
		return ""
	}
	s = clean(s, 3*len(s)) // not cut
	if len(s) <= maxForwarded {
		return s
	}
	_, s, _ = strings.Cut(s[len(s)-maxForwarded:], ",")
	// The cut can have split a rune, but not behind a comma.
	return strings.TrimLeft(s, " ")
}

// unescape undoes the escaping of nginx (\xHH, ngx_http_log_escape) and of
// Apache (\xHH, \", \\ and \n and the like, ap_escape_logitem).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if c := strings.IndexByte(`"\bnrtv`, s[i]); c >= 0 {
			b.WriteByte("\"\\\b\n\r\t\v"[c])
			continue
		}
		if s[i] == 'x' && i+2 < len(s) {
			if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				i += 2
				continue
			}
		}
		b.WriteByte('\\')
		b.WriteByte(s[i])
	}
	return b.String()
}

// quote returns the position of the first quote in s that is not escaped, or -1.
func quote(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

var statusAndSize = regexp.MustCompile(`^ \d{3} (?:\d+|-)(?: |$)`)

// requestField reads the request of the common format. nginx and Apache escape
// its quotes, but Traefik does not, and a target has no space: the request ends
// at the first quote that a status and a size follow, or else at the first
// quote.
func requestField(s string) (request, rest string, ok bool) {
	for i := 1; i < len(s); {
		n := quote(s[i:])
		if n < 0 {
			break
		}
		if i += n + 1; statusAndSize.MatchString(s[i:]) {
			return s[1 : i-1], s[i:], true
		}
	}
	return field(s)
}

// field reads a field in quotes at the start of s, which ends at the first
// quote that is not escaped.
func field(s string) (value, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", s, false
	}
	n := quote(s[1:])
	if n < 0 {
		return "", s, false
	}
	return s[1 : n+1], s[n+2:], true
}

// nextField reads a field in quotes after a space.
func nextField(s string) (value, rest string, ok bool) {
	if !strings.HasPrefix(s, " ") {
		return "", s, false
	}
	return field(s[1:])
}

const (
	clfLayout = "02/Jan/2006:15:04:05 -0700"
	clfTime   = `\[(\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]`
)

var (
	requestStart = regexp.MustCompile(` ` + clfTime + ` "`)
	vhost        = regexp.MustCompile(`:\d{1,5}$`)
	afterRequest = regexp.MustCompile(`^ (\d{3})(?: [^ "]+|$)`) // status and size
	cutStatus    = regexp.MustCompile(`^ ?\d{0,2}$`)
	// An unescaped quote that opens a text follows a time only before the
	// request.
	anotherRequest = regexp.MustCompile(clfTime + ` "[^ ]`)
)

// parseCLF reads the common and combined formats:
//
//	peer ident user [time] "request" status size "referrer" "user agent"
//
// nginx: ngx_http_combined_fmt; Apache: "combined", "common" and Debian's
// "vhost_combined", which has "server name:port " in front; Traefik writes
// more fields behind.
//
// Why the client cannot move the peer: it is the first field, or the second
// after the configured server name, and only the server writes what comes
// before it. Then comes "-" for ident, which tells the two layouts apart. The
// user name is the first text of the client. It can hold spaces and brackets,
// but nginx and Apache escape its quotes, so the first time followed by a quote
// that is not escaped is that of the request.
//
// Traefik escapes neither the user name nor the request, and writes the header
// X-Forwarded-For in the place of the peer if it trusts the sender. A header
// that holds a whole line is seen by the real request that follows it, and the
// line is refused; a header that holds one address cannot be told apart.
func parseCLF(line string, cut bool) (a access, ok bool) {
	peer, user, ok := clfPeer(line)
	if !ok || user > len(line) { // nothing follows ident "-"
		return a, false
	}
	a.peer = peer
	t := requestStart.FindStringSubmatchIndex(line[user:])
	if t == nil {
		// Cut before the request: only the peer is certain.
		_, _, isAddress := address(peer, "0")
		return a, cut && isAddress
	}
	open := user + t[1] - 1
	if anotherRequest.MatchString(line[open+1:]) {
		return a, false
	}
	a.time, _ = time.Parse(clfLayout, line[user+t[2]:user+t[3]])
	request, rest, ok := requestField(line[open:])
	var m []string
	if ok {
		m = afterRequest.FindStringSubmatch(rest)
	}
	switch {
	case m != nil:
		a.status, _ = strconv.Atoi(m[1])
		a.method, a.target = requestLine(unescape(request))
		a.userAgent, a.forwarded = clfFields(rest[len(m[0]):])
	case ok && cutStatus.MatchString(rest):
		a.cut = true
		a.method, a.target = requestLine(unescape(request))
	case !ok || cut: // in a cut line of Traefik, a quote of the target
		a.cut = true
		a.method, a.target = requestLine(unescape(withoutEnd(line[open+1:])))
	default:
		return a, false
	}
	return a, true
}

// What a cut can leave behind: a part of the version or of an escape.
var cutEnd = regexp.MustCompile(`( +H(T(T(P(/[\d.]*)?)?)?)?|\\(x[0-9A-Fa-f]?)?)$`)

func withoutEnd(request string) string {
	return cutEnd.ReplaceAllString(request, "")
}

// clfPeer returns the peer of a line and where its user name begins.
func clfPeer(line string) (peer string, user int, ok bool) {
	f := strings.SplitN(line, " ", 4)
	switch {
	case len(f) >= 3 && f[1] == "-":
		return f[0], len(f[0]) + len(" - "), true
	case len(f) >= 3 && f[2] == "-" && vhost.MatchString(f[0]):
		// An IPv6 address with no ident "-" after it is no server name.
		_, _, isAddress := address(f[0], "0")
		return f[1], len(f[0]) + len(f[1]) + len("  - "), !isAddress
	}
	return "", 0, false
}

// clfFields reads what follows the size: the referrer, the user agent and, if
// it is the only field behind them, X-Forwarded-For as in the "main" format of
// nginx.conf.
func clfFields(s string) (userAgent, forwarded string) {
	_, s, ok := nextField(s) // referrer
	if !ok {
		return "", ""
	}
	agent, s, ok := nextField(s)
	if !ok {
		return "", ""
	}
	if agent != "-" {
		userAgent = unescape(agent)
	}
	if v, end, ok := nextField(s); ok && end == "" {
		forwarded = unescape(v)
	}
	return userAgent, forwarded
}

var httpVersion = regexp.MustCompile(` +HTTP/\d+(\.\d+)?$`)

// requestLine splits "method target version". Servers accept spaces around the
// target and at the end. What is no HTTP gives nothing.
func requestLine(s string) (verb, target string) {
	s = strings.TrimRight(s, " ")
	version := httpVersion.FindString(s)
	verb, target, ok := strings.Cut(strings.TrimSuffix(s, version), " ")
	target = strings.Trim(target, " ")
	isTarget := strings.HasPrefix(target, "/") || authority.MatchString(target)
	if !ok || version == "" && (method(verb) == "other" || !isTarget) {
		return "", ""
	}
	return verb, target
}

var (
	npmHead = regexp.MustCompile(`^` + clfTime + ` [-A-Z0-9 ,:]*?(\d{3}) - ([-A-Z_]+) https? [^"]*"`)
	npmPeer = regexp.MustCompile(`^ \[Client ([^\] ]*)\]`)
	npmRest = regexp.MustCompile(`^ \[Length [^\]]*\] \[Gzip [^\]]*\] (\[Sent-to [^"]*\] )?`)
)

// parseNPM reads the formats "proxy" and "standard" of Nginx Proxy Manager
// (docker/rootfs/etc/nginx/conf.d/include/log-proxy.conf):
//
//	[time] (cache upstream_status)? status - method scheme host "uri" [Client peer]
//	[Length n] [Gzip x] ([Sent-to server])? "user agent" "referrer"
//
// Why the client cannot move the peer: its method and host come before it, but
// nginx escapes their quotes, so the first quote of the line opens the URI, and
// the first quote after it that is not escaped closes it. The peer follows
// right there. The status stands before any text of the client.
func parseNPM(line string, cut bool) (a access, ok bool) {
	h := npmHead.FindStringSubmatch(line)
	if h == nil {
		return a, false
	}
	a.time, _ = time.Parse(clfLayout, h[1])
	a.status, _ = strconv.Atoi(h[2])
	a.method = h[3]
	quoted := line[len(h[0])-1:]
	uri, rest, ok := field(quoted)
	if !ok {
		a.cut, uri = true, withoutEnd(quoted[1:])
	}
	if a.target = unescape(uri); a.target == "-" {
		a.target = ""
	}
	if a.cut {
		return a, true
	}
	p := npmPeer.FindStringSubmatch(rest)
	if p == nil {
		// Cut before the peer.
		a.cut = true
		return a, cut || strings.HasPrefix(" [Client ", rest) //nolint:gocritic // rest is its start
	}
	a.peer, rest = p[1], rest[len(p[0]):]
	more := npmRest.FindString(rest)
	if more == "" {
		return a, cut
	}
	if agent, _, ok := field(rest[len(more):]); ok && agent != "-" {
		a.userAgent = unescape(agent)
	}
	return a, true
}

var errFormat = errors.New("not the expected format")

// parseCaddy reads the access log of Caddy in JSON (logger "http.log.access",
// modules/caddyhttp/marshalers.go).
//
// Why the client cannot move the peer: it is request.remote_ip, which Caddy
// takes from the connection. Text of the client is in JSON strings, which it
// cannot leave. request.client_ip can come from a header and is not used.
// Names of fields are compared exactly, and none that is used may come twice.
func parseCaddy(line string, cut bool) (a access, ok bool) {
	if !json.Valid([]byte(line)) {
		if !cut && !endsEarly(line) {
			return a, false
		}
		cut = true
	}
	c := caddyReader{d: json.NewDecoder(strings.NewReader(line)), line: line, cut: cut}
	c.d.UseNumber()
	err := object(c.d, 1, map[string]func(int) error{
		"logger": c.text(&c.logger), "request": c.request, "status": c.status, "ts": c.time,
	})
	if !c.hasRequest || !isAccessLogger(c.logger) {
		return a, false
	}
	switch {
	case cut:
		// What was read before the end counts. A field that may come twice
		// still refuses the line, and so does a list that a proxy appends to.
		if errors.Is(err, errFormat) || c.a.peer == "" && c.a.target == "" {
			return a, false
		}
		if !c.hasForwardedFor {
			c.forwardedFor = nil
		}
		c.a.cut = true
	case err != nil || c.a.status == 0:
		return a, false
	default:
		if _, err := c.d.Token(); !errors.Is(err, io.EOF) {
			return a, false
		}
	}
	if len(c.agent) > 0 {
		c.a.userAgent = c.agent[0]
	}
	// Several header lines are one list (RFC 9110, 5.3).
	c.a.forwarded = strings.Join(c.forwardedFor, ", ")
	return c.a, true
}

// isAccessLogger reports whether an entry is of an access log of Caddy.
func isAccessLogger(name string) bool {
	return name == "http.log.access" || strings.HasPrefix(name, "http.log.access.")
}

// endsEarly reports whether line is JSON as far as it goes. A Decoder says of
// every value that ends too early that it does.
func endsEarly(line string) bool {
	var v json.RawMessage
	return errors.Is(json.NewDecoder(strings.NewReader(line)).Decode(&v), io.ErrUnexpectedEOF)
}

// caddyReader reads the fields of an entry that are used.
type caddyReader struct {
	d                   *json.Decoder
	line                string
	cut                 bool   // the line has no end
	a                   access // its status is 0 if there is none
	logger              string
	hasRequest          bool
	hasForwardedFor     bool // the whole list was read
	agent, forwardedFor []string
}

func (c *caddyReader) request(depth int) error {
	c.hasRequest = true
	return object(c.d, depth, map[string]func(int) error{
		"remote_ip": c.text(&c.a.peer), "remote_port": c.text(&c.a.port), "method": c.text(&c.a.method),
		"uri": c.uri, "headers": c.headers,
	})
}

// uri reads the target, or as much of it as there is.
func (c *caddyReader) uri(depth int) error {
	from := c.d.InputOffset()
	err := c.text(&c.a.target)(depth)
	if err != nil && c.cut {
		c.a.target = openString(c.line[from:])
	}
	return err
}

// openString returns the text of a string that has no end, after ":".
func openString(s string) string {
	s = strings.TrimLeft(s, ": \t")
	if !strings.HasPrefix(s, `"`) {
		return ""
	}
	// Up to an escape and a rune can be cut in half.
	for end := len(s); end > 0 && end > len(s)-8; end-- {
		var v string
		if json.Unmarshal([]byte(s[:end]+`"`), &v) == nil {
			return v
		}
	}
	return ""
}

func (c *caddyReader) headers(depth int) error {
	return object(c.d, depth, map[string]func(int) error{
		"User-Agent": c.list(&c.agent), "X-Forwarded-For": func(depth int) error {
			err := c.list(&c.forwardedFor)(depth)
			c.hasForwardedFor = err == nil
			return err
		},
	})
}

func (c *caddyReader) status(depth int) error {
	t, err := value(c.d, depth)
	if err != nil {
		return err
	}
	n, ok := t.(json.Number)
	if !ok {
		return errFormat
	}
	// A number at the end of a cut line may have lost digits.
	if c.cut && c.d.InputOffset() >= int64(len(c.line)) {
		return nil
	}
	status, err := strconv.Atoi(string(n))
	if err != nil {
		return errFormat
	}
	if status == 0 {
		status = 200 // no handler wrote a response
	}
	c.a.status = status
	return nil
}

func (c *caddyReader) time(depth int) error {
	t, err := value(c.d, depth)
	if !c.cut || c.d.InputOffset() < int64(len(c.line)) {
		c.a.time = caddyTime(t)
	}
	return err
}

// text reads a string.
func (c *caddyReader) text(to *string) func(int) error {
	return func(depth int) error {
		t, err := value(c.d, depth)
		if err != nil {
			return err
		}
		s, ok := t.(string)
		if !ok {
			return errFormat
		}
		*to = s
		return nil
	}
}

// list reads an array of strings.
func (c *caddyReader) list(to *[]string) func(int) error {
	return func(depth int) error {
		switch t, err := c.d.Token(); {
		case err != nil:
			return err
		case t != json.Delim('[') || depth > maxNesting:
			return errFormat
		}
		for c.d.More() {
			var s string
			if err := c.text(&s)(depth + 1); err != nil {
				return err
			}
			*to = append(*to, s)
		}
		_, err := c.d.Token()
		return err
	}
}

// object reads an object at this depth and calls fields[name] to read the value
// of each field with such a name, which may come only once.
func object(d *json.Decoder, depth int, fields map[string]func(depth int) error) error {
	switch t, err := d.Token(); {
	case err != nil:
		return err
	case t != json.Delim('{') || depth > maxNesting:
		return errFormat
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := t.(string)
		if !ok {
			return errFormat
		}
		if read := fields[name]; read != nil {
			if seen[name] {
				return errFormat
			}
			seen[name] = true
			err = read(depth + 1)
		} else {
			_, err = value(d, depth+1)
		}
		if err != nil {
			return err
		}
	}
	_, err := d.Token()
	return err
}

// value reads a value at this depth and returns its first token.
func value(d *json.Decoder, depth int) (json.Token, error) {
	first, err := d.Token()
	if _, nested := first.(json.Delim); err != nil || !nested {
		return first, err
	}
	if depth > maxNesting {
		return nil, errFormat
	}
	for d.More() {
		if first == json.Delim('{') {
			if _, err := d.Token(); err != nil { // the name
				return nil, err
			}
		}
		if _, err := value(d, depth+1); err != nil {
			return nil, err
		}
	}
	_, err = d.Token()
	return first, err
}

// The forms of time_format that Caddy names. Those without a zone are UTC
// unless time_local is set, which the line does not say.
var caddyLayouts = []string{
	time.RFC3339, "2006-01-02T15:04:05.000Z0700", clfLayout,
	"2006/01/02 15:04:05", // also with a fraction
}

// caddyTime reads ts: a number of seconds (the default), milliseconds or
// nanoseconds, or a text. The zero time means that it is unreadable.
func caddyTime(t json.Token) time.Time {
	switch v := t.(type) {
	case string:
		for _, layout := range caddyLayouts {
			if at, err := time.Parse(layout, v); err == nil {
				return at
			}
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 1e17 {
			return time.Unix(0, n)
		}
		f, err := v.Float64()
		if err != nil || f < 0 || f >= 1e14 {
			break
		}
		whole, part := math.Modf(f)
		if f < 1e11 {
			return time.Unix(int64(whole), int64(part*1e9))
		}
		return time.UnixMilli(int64(whole)).Add(time.Duration(part * 1e6))
	}
	return time.Time{}
}
