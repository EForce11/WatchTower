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
// move. This holds for the formats as they are described. A format that puts
// text of the client in front, such as one that begins with X-Forwarded-For,
// can look exactly like the common format, and cannot be recognized. Nor can it
// be seen what the server itself takes for the peer: Nginx Proxy Manager sets
// it from the header X-Real-IP if the sender is in a private network or in the
// ranges of a CDN, and Apache with HostnameLookups writes a name that whoever
// controls the reverse DNS of the client chooses, which can look like an
// address.

const (
	maxVerb      = 16   // bytes of http.method
	maxPath      = 1024 // bytes of http.path
	maxAgent     = 256  // bytes of http.user_agent
	maxQuery     = 4096 // bytes of Request.Query
	maxForwarded = 1024 // bytes of Request.ForwardedFor
	maxNesting   = 20   // of the JSON of Caddy

	future = 24 * time.Hour
)

// Request is an HTTP request of an access log.
type Request struct {
	Event *synapsev1.Event // without event_id and agent_id
	// Query is the text after "?" as the client sent it. It is matched in
	// memory and never leaves Sentry, as it often holds secrets.
	Query string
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
	status    int
	method    string
	target    string
	userAgent string
	forwarded string
}

// Access reads a line of an access log, or returns nil if it is none. The
// formats are the common and combined ones of nginx, Apache (also
// vhost_combined) and Traefik, those of Nginx Proxy Manager, and the JSON of
// Caddy.
func Access(r *source.Record) *Request {
	var a access
	var ok bool
	switch {
	case strings.HasPrefix(r.Text, "{"):
		a, ok = parseCaddy(r.Text)
	case strings.HasPrefix(r.Text, "["):
		a, ok = parseNPM(r.Text)
	default:
		a, ok = parseCLF(r.Text)
	}
	if !ok || a.status < 100 || a.status > 999 {
		return nil
	}
	return a.requestOf(r)
}

func (a *access) requestOf(r *source.Record) *Request {
	at := a.time
	if at.Year() < 1970 || at.After(r.Time.Add(future)) {
		at = r.Time
	}
	path, query := splitTarget(a.target)
	e := &synapsev1.Event{
		Time:     timestamppb.New(at),
		Class:    synapsev1.EventClass_EVENT_CLASS_HTTP_ACTIVITY,
		Severity: synapsev1.Severity_SEVERITY_INFO,
		Http: &synapsev1.Http{
			Method:    method(a.method),
			Path:      clean(percentDecode(path), maxPath),
			Status:    uint32(a.status), //nolint:gosec // 100 to 999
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
	return &Request{Event: e, Query: clean(query, maxQuery), ForwardedFor: forwarded(a.forwarded)}
}

func method(s string) string {
	if s == "" || s == "-" || len(s) > maxVerb || strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ-") != "" {
		return "other"
	}
	return s
}

var authority = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/]*`)

// splitTarget splits the target of a request into its path, still encoded, and
// the text after "?".
func splitTarget(target string) (path, query string) {
	path = target
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	_, query, _ = strings.Cut(target, "?")
	if m := authority.FindString(path); m != "" {
		if path = path[len(m):]; path == "" {
			path = "/"
		}
	}
	return path, query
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
	timeBeforeRequest = regexp.MustCompile(` ` + clfTime + ` $`)
	vhost             = regexp.MustCompile(`:\d{1,5}$`)
	afterRequest      = regexp.MustCompile(`^ (\d{3})(?: [^ "]+|$)`) // status and size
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
// but nginx and Apache escape its quotes, so the first quote that is not
// escaped opens the request (after the `""` that Apache writes for an empty
// name), and the time stands right before it.
//
// Traefik escapes neither the user name nor the request, and writes the header
// X-Forwarded-For in the place of the peer if it trusts the sender. A header
// that holds a whole line is seen by the real request that follows it, and the
// line is refused; a header that holds one address cannot be told apart.
func parseCLF(line string) (a access, ok bool) {
	peer, user, ok := clfPeer(line)
	if !ok {
		return a, false
	}
	open := quote(line)
	if open >= 0 && open == user && strings.HasPrefix(line[open:], `"" [`) {
		if n := quote(line[open+2:]); n >= 0 {
			open += 2 + n
		}
	}
	if open < 0 {
		return a, false
	}
	t := timeBeforeRequest.FindStringSubmatchIndex(line[:open])
	if len(t) == 0 || t[0] < user || anotherRequest.MatchString(line[open+1:]) {
		return a, false
	}
	request, rest, ok := field(line[open:])
	if !ok {
		return a, false
	}
	m := afterRequest.FindStringSubmatch(rest)
	if m == nil {
		return a, false
	}
	a.peer = peer
	a.time, _ = time.Parse(clfLayout, line[t[2]:t[3]])
	a.status, _ = strconv.Atoi(m[1])
	a.method, a.target = requestLine(unescape(request))
	a.userAgent, a.forwarded = clfFields(rest[len(m[0]):])
	return a, true
}

// clfPeer returns the peer of a line and where its user name begins.
func clfPeer(line string) (peer string, user int, ok bool) {
	f := strings.SplitN(line, " ", 4)
	switch {
	case len(f) == 4 && f[1] == "-":
		return f[0], len(f[0]) + len(" - "), true
	case len(f) == 4 && f[2] == "-" && vhost.MatchString(f[0]):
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

var httpVersion = regexp.MustCompile(` HTTP/\d(\.\d)?$`)

// requestLine splits "method target version". What is no HTTP gives nothing.
func requestLine(s string) (verb, target string) {
	version := httpVersion.FindString(s)
	verb, target, ok := strings.Cut(strings.TrimSuffix(s, version), " ")
	// HTTP/0.9 has no version.
	if !ok || version == "" && (method(verb) == "other" || !strings.HasPrefix(target, "/") || strings.Contains(target, " ")) {
		return "", ""
	}
	return verb, target
}

var (
	npmHead = regexp.MustCompile(`^` + clfTime + ` [-A-Z0-9 ,:]*?(\d{3}) - ([-A-Z_]+) https? [^"]*"`)
	npmPeer = regexp.MustCompile(`^ \[Client ([^\] ]*)\] \[Length [^\]]*\] \[Gzip [^\]]*\] (\[Sent-to [^"]*\] )?`)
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
func parseNPM(line string) (a access, ok bool) {
	h := npmHead.FindStringSubmatch(line)
	if h == nil {
		return a, false
	}
	uri, rest, ok := field(line[len(h[0])-1:])
	if !ok {
		return a, false
	}
	p := npmPeer.FindStringSubmatch(rest)
	if p == nil {
		return a, false
	}
	a.time, _ = time.Parse(clfLayout, h[1])
	a.status, _ = strconv.Atoi(h[2])
	a.method, a.peer = h[3], p[1]
	if a.target = unescape(uri); a.target == "-" {
		a.target = ""
	}
	if agent, _, ok := field(rest[len(p[0]):]); ok && agent != "-" {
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
func parseCaddy(line string) (a access, ok bool) {
	if !json.Valid([]byte(line)) {
		return a, false
	}
	c := caddyReader{d: json.NewDecoder(strings.NewReader(line))}
	c.d.UseNumber()
	err := object(c.d, 1, map[string]func(int) error{
		"logger": c.text(&c.logger), "request": c.request, "status": c.status, "ts": c.time,
	})
	if err != nil || !c.hasRequest || c.logger != "http.log.access" && !strings.HasPrefix(c.logger, "http.log.access.") {
		return a, false
	}
	if _, err := c.d.Token(); !errors.Is(err, io.EOF) {
		return a, false
	}
	if len(c.agent) > 0 {
		c.a.userAgent = c.agent[0]
	}
	// Several header lines are one list (RFC 9110, 5.3).
	c.a.forwarded = strings.Join(c.forwardedFor, ", ")
	return c.a, true
}

// caddyReader reads the fields of an entry that are used.
type caddyReader struct {
	d                   *json.Decoder
	a                   access // its status is 0 if there is none
	logger              string
	hasRequest          bool
	agent, forwardedFor []string
}

func (c *caddyReader) request(depth int) error {
	c.hasRequest = true
	return object(c.d, depth, map[string]func(int) error{
		"remote_ip": c.text(&c.a.peer), "remote_port": c.text(&c.a.port), "method": c.text(&c.a.method),
		"uri": c.text(&c.a.target), "headers": c.headers,
	})
}

func (c *caddyReader) headers(depth int) error {
	return object(c.d, depth, map[string]func(int) error{
		"User-Agent": c.list(&c.agent), "X-Forwarded-For": c.list(&c.forwardedFor),
	})
}

func (c *caddyReader) status(depth int) error {
	t, err := value(c.d, depth)
	n, ok := t.(json.Number)
	if err != nil || !ok {
		return errFormat
	}
	c.a.status, err = strconv.Atoi(string(n))
	return err
}

func (c *caddyReader) time(depth int) error {
	t, err := value(c.d, depth)
	c.a.time = caddyTime(t)
	return err
}

// text reads a string.
func (c *caddyReader) text(to *string) func(int) error {
	return func(depth int) error {
		t, err := value(c.d, depth)
		s, ok := t.(string)
		if err != nil || !ok {
			return errFormat
		}
		*to = s
		return nil
	}
}

// list reads an array of strings.
func (c *caddyReader) list(to *[]string) func(int) error {
	return func(depth int) error {
		if t, err := c.d.Token(); err != nil || t != json.Delim('[') || depth > maxNesting {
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
	if t, err := d.Token(); err != nil || t != json.Delim('{') || depth > maxNesting {
		return errFormat
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		name, ok := t.(string)
		if err != nil || !ok {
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
