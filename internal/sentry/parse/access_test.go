package parse

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/EForce11/WatchTower/internal/sentry/source"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func line(text string) *source.Record {
	return &source.Record{Time: at, Text: text, Source: "/var/log/x", Trust: source.TrustSystem}
}

// request renders a request; only what is not empty is shown.
func request(q *Request) string {
	if q == nil {
		return "-"
	}
	e := q.Event
	s := fmt.Sprintf("%s %q %d", e.GetHttp().GetMethod(), e.GetHttp().GetPath(), e.GetHttp().GetStatus())
	if e.Src != nil {
		s += " src=" + e.Src.Ip
		if e.Src.Port != 0 {
			s += fmt.Sprintf(" port=%d", e.Src.Port)
		}
	}
	for _, f := range []struct{ name, value string }{
		{"ua", e.GetHttp().GetUserAgent()}, {"query", q.Query}, {"xff", q.ForwardedFor},
		{"src_host", e.Attrs["src_host"]}, {"trust", e.Attrs["source_trust"]}, {"cut", e.Attrs["cut"]}, {"uncertain", e.Attrs["uncertain"]},
	} {
		if f.value != "" {
			s += fmt.Sprintf(" %s=%q", f.name, f.value)
		}
	}
	return s
}

// validRequest checks what every event of an access log must fulfill.
//
//nolint:gocyclo // a list of checks
func validRequest(t testing.TB, q *Request) {
	t.Helper()
	if q == nil {
		return
	}
	e := q.Event
	if e.EventId != "" || e.AgentId != "" || e.RawExcerpt != "" {
		t.Errorf("event_id, agent_id and raw_excerpt must be empty: %v", e)
	}
	e.EventId, e.AgentId = "id", "agent"
	if err := synapsev1.ValidateEvent(e); err != nil {
		t.Errorf("ValidateEvent: %v", err)
	}
	e.EventId, e.AgentId = "", ""
	if e.Class != synapsev1.EventClass_EVENT_CLASS_HTTP_ACTIVITY || e.Severity != synapsev1.Severity_SEVERITY_INFO {
		t.Errorf("class %v, severity %v", e.Class, e.Severity)
	}
	if err := e.Time.CheckValid(); err != nil {
		t.Errorf("time: %v", err)
	}
	h := e.GetHttp()
	if len(h.Method) > 16 || len(h.Path) > 1024 || len(h.UserAgent) > 256 || h.Status != 0 && h.Status < 100 || h.Status > 999 {
		t.Errorf("http %d %d %d %d", len(h.Method), len(h.Path), len(h.UserAgent), h.Status)
	}
	if len(q.Query) > 16<<10 || len(q.Path) > 16<<10 || len(q.ForwardedFor) > 1024 {
		t.Errorf("query of %d, forwarded for of %d bytes", len(q.Query), len(q.ForwardedFor))
	}
	if !utf8.ValidString(q.Query) || strings.ContainsFunc(q.Query, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }) {
		t.Errorf("query %q", q.Query)
	}
}

const (
	stamp  = "[02/Jan/2027:03:04:05 +0000]"
	before = "203.0.113.7 - - " + stamp + " "
)

func checkAccess(t *testing.T, tests map[string]struct{ line, want string }) {
	t.Helper()
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			q := Access(line(tc.line))
			if got := request(q); got != tc.want {
				t.Errorf("Access(%q)\n got %s\nwant %s", tc.line, got, tc.want)
			}
			validRequest(t, q)
		})
	}
}

type cases = map[string]struct{ line, want string }

func TestAccessCommon(t *testing.T) {
	const src = " src=203.0.113.7"
	checkAccess(t, cases{
		"common":              {before + `"GET /a HTTP/1.1" 200 12`, `GET "/a" 200` + src},
		"common without size": {before + `"GET /a HTTP/1.1" 304 -`, `GET "/a" 304` + src},
		"combined":            {before + `"GET /a?x=1&y=%20 HTTP/1.1" 404 12 "https://e.example/" "curl/8"`, `GET "/a" 404` + src + ` ua="curl/8" query="x=1&y= "`},
		"no user agent":       {before + `"GET / HTTP/2.0" 200 1 "-" "-"`, `GET "/" 200` + src},
		"nginx main": {before + `"GET / HTTP/1.1" 200 1 "-" "ua" "198.51.100.1, 192.0.2.4"`,
			`GET "/" 200` + src + ` ua="ua" xff="198.51.100.1, 192.0.2.4"`},
		"no forwarded for":   {before + `"GET / HTTP/1.1" 200 1 "-" "ua" "-"`, `GET "/" 200` + src + ` ua="ua"`},
		"combinedio":         {before + `"GET / HTTP/1.1" 200 1 "-" "ua" 120 512`, `GET "/" 200` + src + ` ua="ua"`},
		"more than one more": {before + `"GET / HTTP/1.1" 200 1 "-" "ua" "198.51.100.1" "x"`, `GET "/" 200` + src + ` ua="ua"`},
		"traefik": {before + `"GET /a HTTP/1.1" 200 12 "-" "ua" 42 "web@docker" "http://172.18.0.2:80" 3ms`,
			`GET "/a" 200` + src + ` ua="ua"`},
		"ipv6":                {`2001:db8:0:0::7 - - ` + stamp + ` "GET / HTTP/1.1" 200 1`, `GET "/" 200 src=2001:db8::7`},
		"mapped ipv4":         {`::ffff:203.0.113.7 - - ` + stamp + ` "GET / HTTP/1.1" 200 1`, `GET "/" 200` + src},
		"vhost":               {`example.org:443 203.0.113.7 - - ` + stamp + ` "GET / HTTP/1.1" 200 1 "-" "ua"`, `GET "/" 200` + src + ` ua="ua"`},
		"vhost, ipv6":         {`example.org:80 2001:db8::7 - - ` + stamp + ` "GET / HTTP/1.1" 200 1`, `GET "/" 200 src=2001:db8::7`},
		"vhost is an address": {`192.0.2.1:80 203.0.113.7 - - ` + stamp + ` "GET / HTTP/1.1" 200 1`, `GET "/" 200` + src},
		"host name":           {`client.example.org - - ` + stamp + ` "GET / HTTP/1.1" 200 1`, `GET "/" 200 src_host="client.example.org"`},
		"host name with vhost": {`example.org:443 client.example.org - - ` + stamp + ` "GET / HTTP/1.1" 200 1`,
			`GET "/" 200 src_host="client.example.org"`},
		"unix socket": {`unix: - - ` + stamp + ` "GET / HTTP/1.1" 200 1`, `GET "/" 200 src_host="unix:"`},

		// Text of the client.
		"quotes of nginx":     {before + `"GET / HTTP/1.1" 200 1 "-" "a\x22 \x22198.51.100.1\x5C"`, `GET "/" 200` + src + ` ua="a\" \"198.51.100.1\\"`},
		"quotes of apache":    {before + `"GET / HTTP/1.1" 200 1 "-" "a\" \"198.51.100.1\\"`, `GET "/" 200` + src + ` ua="a\" \"198.51.100.1\\"`},
		"quote in the target": {before + `"GET /a\"%22\x22 HTTP/1.1" 404 1`, `GET "/a\"\"\"" 404` + src},
		"user like a line": {`203.0.113.7 - 198.51.100.1 - - ` + stamp + ` \x22GET /ok HTTP/1.1\x22 200 1 ` + stamp + ` "GET /x HTTP/1.1" 401 1`,
			`GET "/x" 401` + src},
		"user with quotes, apache": {`203.0.113.7 - a\" [x] \"b\" ` + stamp + ` "GET /q HTTP/1.1" 401 1`, `GET "/q" 401` + src},
		"user with a space":        {`203.0.113.7 - a b [c] ` + stamp + ` "GET / HTTP/1.1" 401 1`, `GET "/" 401` + src},
		"user is a dash":           {`203.0.113.7 - - - ` + stamp + ` "GET / HTTP/1.1" 401 1`, `GET "/" 401` + src},
		"empty user, apache":       {`203.0.113.7 - "" ` + stamp + ` "GET /e HTTP/1.1" 401 1`, `GET "/e" 401` + src},
		"vhost, user like common":  {`example.org:443 203.0.113.7 - x - ` + stamp + ` "GET / HTTP/1.1" 401 1`, `GET "/" 401` + src},

		// Request lines.
		"TLS":                   {before + `"\x16\x03\x01" 400 150 "-" "-"`, `other "" 400` + src},
		"empty":                 {before + `"" 400 0`, `other "" 400` + src},
		"dash":                  {before + `"-" 408 0`, `other "" 408` + src},
		"one word":              {before + `"quit" 400 0`, `other "" 400` + src},
		"words":                 {before + `"give me everything" 400 0`, `other "" 400` + src},
		"HTTP/0.9":              {before + `"GET /a" 200 1`, `GET "/a" 200` + src},
		"spaces in target":      {before + `"GET /a b HTTP/1.0" 400 1`, `GET "/a b" 400` + src},
		"odd method":            {before + `"gEt /a HTTP/1.1" 405 1`, `other "/a" 405` + src},
		"long method":           {before + `"ABCDEFGHIJKLMNOPQ /a HTTP/1.1" 405 1`, `other "/a" 405` + src},
		"absolute URL":          {before + `"GET http://e.example:8080/a/b?c HTTP/1.1" 200 1`, `GET "/a/b" 200` + src + ` query="c"`},
		"absolute URL, no path": {before + `"GET https://e.example?c HTTP/1.1" 200 1`, `GET "/" 200` + src + ` query="c"`},
		"URL in the path":       {before + `"GET /a/http://e.example/ HTTP/1.1" 200 1`, `GET "/a/http://e.example/" 200` + src},
		"star":                  {before + `"OPTIONS * HTTP/1.1" 200 1`, `OPTIONS "*" 200` + src},
		"fragment":              {before + `"GET /a#b?c HTTP/1.1" 200 1`, `GET "/a" 200` + src + ` query="b?c"`},
		"fragment after query":  {before + `"GET /a?b#c HTTP/1.1" 200 1`, `GET "/a" 200` + src + ` query="b#c"`},
		"decoded once":          {before + `"GET /%252e%2e/%41?q=%41 HTTP/1.1" 200 1`, `GET "/%2e./A" 200` + src + ` query="q=A"`},
		"bad escapes":           {before + `"GET /%zz%4%%41 HTTP/1.1" 200 1`, `GET "/%zz%4%A" 200` + src},
		"control, not UTF-8":    {before + `"GET /a%00%0a\x1B\x09\n%FF%c3%a9 HTTP/1.1" 200 1`, `GET "/a` + strings.Repeat("\ufffd", 6) + `é" 200` + src},
		"log escapes first":     {before + `"GET /\x2541 HTTP/1.1" 200 1`, `GET "/A" 200` + src},
	})
}

func TestAccessNotRecognised(t *testing.T) {
	const req = `"GET / HTTP/1.1"`
	for _, text := range []string{
		"", "hello", `"`, "{}", "[]",
		before + req + " x 1", before + req + " 099 1", before + req + " 2000 1", before + req + " 20 1",
		before + req + `x 200 1`,
		"203.0.113.7 - - " + req + " 200 1", // no time
		"203.0.113.7 - " + stamp + " " + req + " 200 1",
		"203.0.113.7 " + stamp + " " + req + " 200 1",
		stamp + " " + req + " 200 1",
		// A format that has something else in front.
		"x 203.0.113.7 - - " + stamp + " " + req + " 200 1",
		"x:y 203.0.113.7 - - " + stamp + " " + req + " 200 1",
		"2027-01-02 " + before + req + " 200 1",
		// Traefik writes the header X-Forwarded-For of a trusted proxy first,
		// as it is.
		"198.51.100.1, 203.0.113.7 - - " + stamp + " " + req + " 200 1",
		// Here the header holds a whole line, and the real one follows.
		`198.51.100.1 - - ` + stamp + ` "GET / HTTP/1.1" 200 1 "-" "-", 203.0.113.7 - - ` + stamp + ` "GET /x HTTP/1.1" 404 1`,
		`198.51.100.1 - - ` + stamp + ` "GET / HTTP/1.1" 200 1 "-" " 203.0.113.7 - - ` + stamp + ` "GET /x HTTP/1.1" 404 1`,
		"Invalid user x - from 198.51.100.1 port 1",
		`Failed password for - - ` + stamp + ` "x" from 203.0.113.7 port 1 ssh2`,
	} {
		if q := Access(line(text)); q != nil {
			t.Errorf("Access(%q) = %s", text, request(q))
		}
	}
	// A field of the client that ends with a time is no second request.
	q := Access(line(before + `"GET / HTTP/1.1" 200 1 "x ` + stamp + ` " "y ` + stamp + ` "`))
	if got, want := request(q), `GET "/" 200 src=203.0.113.7 ua="y `+stamp+` "`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestAccessNginxProxyManager(t *testing.T) {
	const (
		src   = " src=203.0.113.7"
		proxy = stamp + ` - 200 200 - GET https app.example.org "/a?b=1" [Client 203.0.113.7] [Length 12] [Gzip -] [Sent-to web] "ua" "-"`
		std   = stamp + ` 301 - GET http app.example.org "/a" [Client 2001:db8::7] [Length 169] [Gzip -] "ua" "https://e.example/"`
	)
	rest := ` [Client 203.0.113.7] [Length 1] [Gzip -] "ua" "-"`
	checkAccess(t, cases{
		"proxy":                {proxy, `GET "/a" 200` + src + ` ua="ua" query="b=1"`},
		"standard":             {std, `GET "/a" 301 src=2001:db8::7 ua="ua"`},
		"cached":               {stamp + ` HIT - 200 - GET https h "/" [Client 203.0.113.7] [Length 1] [Gzip 2.5] [Sent-to web] "ua" "-"`, `GET "/" 200` + src + ` ua="ua"`},
		"two upstreams":        {stamp + ` - 502, 504 : 200 200 - GET http h "/"` + rest, `GET "/" 200` + src + ` ua="ua"`},
		"no upstream":          {stamp + ` - - 400 - - http localhost "-"` + rest, `other "" 400` + src + ` ua="ua"`},
		"host like a client":   {stamp + ` - 200 200 - GET https x [Client 198.51.100.1] "/"` + ` [Client 203.0.113.7] [Length 1] [Gzip -] "ua" "-"`, `GET "/" 200 src=203.0.113.7 ua="ua"`},
		"target like a client": {stamp + ` 200 - GET https h "/\x22 [Client 198.51.100.1] "` + rest, `GET "/\" [Client 198.51.100.1] " 200` + src + ` ua="ua"`},
		"agent like a client":  {stamp + ` 200 - GET https h "/" [Client 203.0.113.7] [Length 1] [Gzip -] "[Client 198.51.100.1]" "-"`, `GET "/" 200` + src + ` ua="[Client 198.51.100.1]"`},
		"not an address":       {stamp + ` 200 - GET https h "/" [Client unix:] [Length 1] [Gzip -] "ua" "-"`, `GET "/" 200 ua="ua" src_host="unix:"`},
	})
	for _, text := range []string{
		stamp + ` 200 - GET https h "/" [Length 1] [Gzip -] "ua" "-"`,
		stamp + ` 099 - GET https h "/"` + rest,
		stamp + ` 200 - GET ftp h "/"` + rest,
		stamp + ` GET https h "/"` + rest,
		`[error] 200 - GET https h "/"` + rest,
		`[error] ` + stamp + ` 200 - GET https h "/"` + rest,
	} {
		if q := Access(line(text)); q != nil {
			t.Errorf("Access(%q) = %s", text, request(q))
		}
	}
}

// caddy is an entry as Caddy's documentation shows it.
const caddy = `{"level":"info","ts":1798859045.5,"logger":"http.log.access.log0","msg":"handled request",` +
	`"request":{"remote_ip":"203.0.113.7","remote_port":"41342","client_ip":"198.51.100.1","proto":"HTTP/2.0","method":"GET",` +
	`"host":"localhost","uri":"/a%20b?c=\"d","headers":{"User-Agent":["curl/8"],"X-Forwarded-For":["198.51.100.1","192.0.2.4"],"Accept":["*/*"]},` +
	`"tls":{"resumed":false,"version":772,"proto":"h2","server_name":"e.example"}},"bytes_read":0,"user_id":"","duration":0.000929,` +
	`"size":10900,"status":200,"resp_headers":{"Server":["Caddy"],"Content-Type":["text/html"]}}`

func TestAccessCaddy(t *testing.T) {
	const full = `GET "/a b" 200 src=203.0.113.7 port=41342 ua="curl/8" query="c=\"d" xff="198.51.100.1, 192.0.2.4"`
	deep := func(n int) string {
		return strings.Repeat("[", n) + strings.Repeat("]", n)
	}
	small := func(request, more string) string {
		return `{"logger":"http.log.access","status":404,"request":{` + request + `}` + more + `}`
	}
	const req = `"remote_ip":"203.0.113.7","method":"GET","uri":"/"`
	const got = `GET "/" 404 src=203.0.113.7`
	checkAccess(t, cases{
		"documented":    {caddy, full},
		"fewest":        {small(req, ""), got},
		"other order":   {`{"status":404,"request":{` + req + `},"logger":"http.log.access"}`, got},
		"depth 20":      {small(req, `,"x":`+deep(19)), got},
		"depth 21":      {small(req, `,"x":`+deep(20)), "-"},
		"deep inside":   {small(req+`,"x":`+deep(19), ""), "-"},
		"name":          {small(`"remote_ip":"client.example","method":"GET","uri":"/"`, ""), `GET "/" 404 src_host="client.example"`},
		"no address":    {small(`"method":"GET","uri":"/"`, ""), `GET "/" 404`},
		"client_ip":     {small(`"client_ip":"198.51.100.1",`+req, ""), got},
		"another case":  {small(req+`,"Remote_IP":"198.51.100.1","REMOTE_IP":"198.51.100.1"`, `,"Status":200,"Logger":"x"`), got},
		"nested":        {small(req+`,"headers":{"remote_ip":["198.51.100.1"]}`, ""), got},
		"twice, unused": {small(req, `,"x":1,"x":2`), got},

		"status twice":    {small(req, `,"status":200`), "-"},
		"request twice":   {small(req, `,"request":{"remote_ip":"198.51.100.1"}`), "-"},
		"logger twice":    {small(req, `,"logger":"http.log.access"`), "-"},
		"ts twice":        {small(req, `,"ts":1,"ts":2`), "-"},
		"address twice":   {small(req+`,"remote_ip":"198.51.100.1"`, ""), "-"},
		"uri twice":       {small(req+`,"uri":"/b"`, ""), "-"},
		"method twice":    {small(req+`,"method":"PUT"`, ""), "-"},
		"headers twice":   {small(req+`,"headers":{},"headers":{}`, ""), "-"},
		"agent twice":     {small(req+`,"headers":{"User-Agent":["a"],"User-Agent":["b"]}`, ""), "-"},
		"forwarded twice": {small(req+`,"headers":{"X-Forwarded-For":["a"],"X-Forwarded-For":["b"]}`, ""), "-"},

		"other logger":     {`{"logger":"http.handlers.reverse_proxy","status":200,"request":{` + req + `}}`, "-"},
		"like the logger":  {`{"logger":"http.log.accessory","status":200,"request":{` + req + `}}`, "-"},
		"no logger":        {`{"status":200,"request":{` + req + `}}`, "-"},
		"no request":       {`{"logger":"http.log.access","status":200}`, "-"},
		"no status":        {`{"logger":"http.log.access","request":{` + req + `}}`, "-"},
		"status 1":         {`{"logger":"http.log.access","status":1,"request":{` + req + `}}`, "-"},
		"status 1000":      {`{"logger":"http.log.access","status":1000,"request":{` + req + `}}`, "-"},
		"status 200.5":     {`{"logger":"http.log.access","status":200.5,"request":{` + req + `}}`, "-"},
		"status as text":   {`{"logger":"http.log.access","status":"200","request":{` + req + `}}`, "-"},
		"request as text":  {`{"logger":"http.log.access","status":200,"request":"x"}`, "-"},
		"address a number": {small(`"remote_ip":5`, ""), "-"},
		"agent as text":    {small(req+`,"headers":{"User-Agent":"a"}`, ""), "-"},
		"text after":       {small(req, "") + " x", "-"},
		"two objects":      {small(req, "") + "{}", "-"},
	})
	// From the journal of caddy.service.
	r := line(caddy)
	r.Program, r.Source = "caddy", "journald"
	if s := request(Access(r)); s != full {
		t.Errorf("journal: %s", s)
	}
}

func TestAccessTime(t *testing.T) {
	want := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	clf := func(s string) string { return `203.0.113.7 - - [` + s + `] "GET / HTTP/1.1" 200 1` }
	npm := func(s string) string {
		return `[` + s + `] 200 - GET https h "/" [Client 203.0.113.7] [Length 1] [Gzip -] "ua" "-"`
	}
	js := func(ts string) string {
		return `{"logger":"http.log.access","status":200,"request":{},"ts":` + ts + `}`
	}
	half := want.Add(500 * time.Millisecond)
	fallback := at.Add(time.Hour) // Record.Time in this test
	for text, w := range map[string]time.Time{
		clf("02/Jan/2027:03:04:05 +0000"): want,
		clf("02/Jan/2027:06:04:05 +0300"): want,
		clf("01/Jan/2027:22:04:05 -0500"): want,
		npm("02/Jan/2027:03:04:05 +0000"): want,
		// A user name that holds a time does not set the time.
		`203.0.113.7 - x [01/Jan/2020:00:00:00 +0000] y [02/Jan/2027:03:04:05 +0000] "GET / HTTP/1.1" 401 1`: want,
		clf("02/Jan/2020:03:04:05 +0000"): want.AddDate(-7, 0, 0),
		clf("03/Jan/2027:03:04:05 +0000"): want.AddDate(0, 0, 1), // 23 h ahead
		clf("04/Jan/2027:03:04:05 +0000"): fallback,
		clf("99/Jan/2027:03:04:05 +0000"): fallback,
		clf("02/Jan/0000:03:04:05 +0000"): fallback,

		js("1798859045"):                      want,
		js("1798859045.5"):                    half,
		js("1798859045500"):                   half,
		js("1798859045500.25"):                half.Add(250 * time.Microsecond),
		js("1798859045500000000"):             half,
		js(`"2027-01-02T03:04:05.500Z"`):      half,
		js(`"2027-01-02T06:04:05.500+0300"`):  half,
		js(`"2027-01-02T06:04:05+03:00"`):     want,
		js(`"2027-01-02T03:04:05.5Z"`):        half,
		js(`"2027/01/02 03:04:05"`):           want,
		js(`"2027/01/02 03:04:05.500"`):       half,
		js(`"2027/01/02 03:04:05.500000000"`): half,
		js(`"02/Jan/2027:03:04:05 +0000"`):    want,
		js(`"yesterday"`):                     fallback,
		js(`null`):                            fallback,
		js(`true`):                            fallback,
		js(`{}`):                              fallback,
		js(`-5`):                              fallback,
		js(`1e300`):                           fallback,
		js(`1e999`):                           fallback,
		js(`4000000000`):                      fallback,
		js(`"9999-01-01T00:00:00Z"`):          fallback,
		`{"logger":"http.log.access","status":200,"request":{}}`: fallback,
	} {
		r := line(text)
		r.Time = fallback
		q := Access(r)
		if q == nil {
			t.Errorf("Access(%q) = nil", text)
			continue
		}
		if got := q.Event.Time.AsTime(); !got.Equal(w) {
			t.Errorf("Access(%q): time %v, want %v", text, got, w)
		}
	}
}

func TestAccessLimits(t *testing.T) {
	long := strings.Repeat("a", 16<<10)
	// Cut on a rune boundary: "é" has two bytes.
	q := Access(line(before + `"GET /` + strings.Repeat("%c3%a9", 1000) + ` HTTP/1.1" 200 1`))
	if p := q.Event.Http.Path; p != "/"+strings.Repeat("é", 511) {
		t.Errorf("path of %d bytes", len(p))
	}
	q = Access(line(before + `"GET /` + long[:15<<10] + ` HTTP/1.1" 200 1`))
	if len(q.Event.Http.Path) != 1024 {
		t.Errorf("path of %d bytes", len(q.Event.Http.Path))
	}
	if len(q.Path) != 1+15<<10 {
		t.Errorf("full path of %d bytes", len(q.Path))
	}
	q = Access(line(before + `"GET /?` + long[:5000] + ` HTTP/1.1" 200 1 "-" "` + long[:999] + `"`))
	if len(q.Query) != 5000 || len(q.Event.Http.UserAgent) != 256 {
		t.Errorf("query of %d, user agent of %d bytes", len(q.Query), len(q.Event.Http.UserAgent))
	}
	validRequest(t, q)
	q = Access(line(strings.Repeat("h", 999) + ` - - ` + stamp + ` "GET / HTTP/1.1" 200 1`))
	if len(q.Event.Attrs["src_host"]) != 255 {
		t.Errorf("src_host of %d bytes", len(q.Event.Attrs["src_host"]))
	}
	// A proxy appends to X-Forwarded-For, so its end counts, and no address
	// may be cut into another one.
	list := make([]string, 0, 200)
	for i := range 200 {
		list = append(list, fmt.Sprintf("198.51.100.%d", i))
	}
	all := strings.Join(list, ", ")
	q = Access(line(before + `"GET / HTTP/1.1" 200 1 "-" "ua" "` + all + `"`))
	kept := strings.Split(q.ForwardedFor, ", ")
	if len(q.ForwardedFor) > 1024 || len(kept) < 60 || !slices.Equal(kept, list[len(list)-len(kept):]) {
		t.Errorf("forwarded for %q", q.ForwardedFor)
	}
	q = Access(line(before + `"GET / HTTP/1.1" 200 1 "-" "ua" "` + long[:2000] + `"`))
	if q.ForwardedFor != "" {
		t.Errorf("forwarded for of %d bytes without a comma", len(q.ForwardedFor))
	}
	// A field that was cut with the line says nothing.
	q = Access(line(before + `"GET / HTTP/1.1" 200 1 "-" "ua" "198.51.100.1, 192.0.2`))
	if q.ForwardedFor != "" {
		t.Errorf("forwarded for %q", q.ForwardedFor)
	}
}

func TestAccessSource(t *testing.T) {
	c := &synapsev1.Container{Id: strings.Repeat("a", 64), Name: "web"}
	for trust, want := range map[source.Trust]string{
		source.TrustSystem: "", source.TrustForgeable: "forgeable", source.TrustContainer: "container",
	} {
		r := line(before + `"GET / HTTP/1.1" 200 1`)
		r.Trust, r.Container = trust, c
		q := Access(r)
		if got := q.Event.Attrs["source_trust"]; got != want || q.Event.Container.GetName() != "web" {
			t.Errorf("trust %d: %q, %v", trust, got, q.Event.Container)
		}
		validRequest(t, q)
	}
}

// Servers accept and log requests that are not in the usual form. What they
// ask for must not be lost.
func TestAccessUnusualRequests(t *testing.T) {
	const src = " src=203.0.113.7"
	//nolint:gocritic // %q would quote as Go does
	req := func(r string, status int) string { return fmt.Sprintf(`%s"%s" %d 146 "-" "-"`, before, r, status) }
	const got = `GET "/etc/passwd" 200` + src + ` query="id=1"`
	checkAccess(t, cases{
		"space at the end":         {req("GET /etc/passwd?id=1 HTTP/1.1 ", 200), got},
		"HTTP/1.10":                {req("GET /etc/passwd?id=1 HTTP/1.10", 200), got},
		"two spaces":               {req("GET  /etc/passwd?id=1 HTTP/1.1", 200), got},
		"two before the version":   {req("GET /etc/passwd?id=1  HTTP/1.1", 200), got},
		"0.9 with a space":         {req("GET /etc/passwd?id=1 ", 200), got},
		"two spaces, absolute URL": {req("GET  http://h/etc/passwd?id=1 HTTP/1.1", 200), got},
		"0.9, absolute URL":        {req("GET http://h/etc/passwd?id=1", 200), got},
		"no version, spaces":       {req("GET /a b/../etc/passwd", 400), `GET "/a b/../etc/passwd" 400` + src},
		// As Apache of Debian 13 wrote it.
		"binary target": {before + `"GET /\xff\xfe\x01\" 200" 400 483 "-" "-"`, "GET \"/\ufffd\ufffd\\\" 200\" 400" + src},
		"not HTTP":      {req("give /me everything", 400), `other "" 400` + src},
		// nginx logs 000 if no response was sent.
		"status 000": {before + `"GET /a HTTP/1.1" 000 0 "-" "-"`, `GET "/a" 0` + src},

		// Traefik does not escape the query.
		"quotes in the query": {before + `"GET /p?id=1"or"1"="1 HTTP/1.1" 200 12 "-" "ua" 42 "web@docker" "http://172.18.0.2:80" 3ms`,
			`GET "/p" 200` + src + ` ua="ua" query="id=1\"or\"1\"=\"1"`},
		"quote at the end":       {before + `"GET /p?id=" HTTP/1.1" 200 - "-" "-" 1 "r" "u" 1ms`, `GET "/p" 200` + src + ` query="id=\""`},
		"quote in the user name": {`203.0.113.7 - a" [x] "b ` + stamp + ` "GET /p HTTP/1.1" 401 17 "-" "-" 1 "r" "u" 1ms`, `GET "/p" 401` + src},
		// Without a size the first quote ends the request, as before.
		"no size": {before + `"GET /a HTTP/1.1" 200`, `GET "/a" 200` + src},
	})
}

// A line that was cut, or has no end, says what stands before the cut.
func TestAccessCut(t *testing.T) {
	const src = " src=203.0.113.7"
	const cut = ` cut="true"`
	const npm = stamp + ` - 200 200 - GET https h "`
	const js = `{"level":"info","ts":1798859045,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.7","remote_port":"7",`
	for name, tc := range map[string]struct {
		line string
		flag bool // Record.Cut
		want string
	}{
		"request":                 {before + `"GET /etc/passwd?a=b`, false, `GET "/etc/passwd" 0` + src + ` query="a=b"` + cut},
		"request, cut":            {before + `"GET /etc/passwd HT`, true, `GET "/etc/passwd" 0` + src + cut},
		"in the version":          {before + `"GET /etc/passwd HTTP/1.`, true, `GET "/etc/passwd" 0` + src + cut},
		"in an escape":            {before + `"GET /etc/passwd\x2`, true, `GET "/etc/passwd" 0` + src + cut},
		"before the status":       {before + `"GET / HTTP/1.1"`, false, `GET "/" 0` + src + cut},
		"in the status":           {before + `"GET / HTTP/1.1" 20`, false, `GET "/" 0` + src + cut},
		"after the status":        {before + `"GET / HTTP/1.1" 200`, true, `GET "/" 200` + src + cut},
		"in the user agent":       {before + `"GET / HTTP/1.1" 200 1 "-" "cur`, true, `GET "/" 200` + src + cut},
		"quotes of Traefik":       {before + `"GET /p?id=1"or"1`, true, `GET "/p" 0` + src + ` query="id=1\"or\"1"` + cut},
		"before the request":      {`203.0.113.7 - ` + strings.Repeat(`\xFF`, 100), true, `other "" 0` + src + cut},
		"user, empty for Apache":  {`203.0.113.7 - "" ` + stamp + ` "GET /e`, true, `GET "/e" 0` + src + cut},
		"NPM, in the URI":         {npm + `/etc/passwd?\x22\x22\x`, false, `GET "/etc/passwd" 200 query="\"\""` + cut},
		"NPM, after the peer":     {npm + `/" [Client 203.0.113.7] [Len`, true, `GET "/" 200` + src + cut},
		"NPM, in the peer":        {npm + `/" [Client 203.0.11`, true, `GET "/" 200` + cut},
		"Caddy, in the URI":       {js + `"method":"GET","uri":"/etc/passwd?a=\"b\u00`, false, `GET "/etc/passwd" 0` + src + ` port=7 query="a=\"b"` + cut},
		"Caddy, in the headers":   {js + `"method":"GET","uri":"/","headers":{"User-Agent":["curl"],"X-Forwarded-For":["198.51.100.1"`, false, `GET "/" 0` + src + ` port=7 ua="curl"` + cut},
		"Caddy, after the status": {js + `"method":"GET","uri":"/"},"status":404,"resp_headers":{"A`, true, `GET "/" 404` + src + ` port=7` + cut},
		"Caddy, in the status":    {js + `"method":"GET","uri":"/"},"status":40`, true, `GET "/" 0` + src + ` port=7` + cut},
		"Caddy, in the address":   {`{"logger":"http.log.access","request":{"remote_ip":"203.0.11`, true, "-"},
		"Caddy, address, then cut": {`{"logger":"http.log.access","request":{"remote_ip":"203.0.113.7","x":"`, true,
			`other "" 0` + src + cut},
		"Caddy, other logger":         {`{"logger":"http.handlers","request":{"remote_ip":"203.0.113.7","uri":"/`, true, "-"},
		"Caddy, logger not seen":      {`{"request":{"remote_ip":"203.0.113.7","uri":"/`, true, "-"},
		"Caddy, not cut but no JSON":  {js + `"uri":"/"}} x`, false, "-"},
		"Caddy, twice, then cut":      {js + `"remote_ip":"198.51.100.1","uri":"/`, true, "-"},
		"no address, no request":      {`client - ` + strings.Repeat("a", 100), true, "-"},
		"no log":                      {`connection from 203.0.113.7`, true, "-"},
		"no address in a dash line":   {`x - y`, true, "-"},
		"not cut, no time, no quotes": {`203.0.113.7 - something`, false, "-"},
	} {
		t.Run(name, func(t *testing.T) {
			r := line(tc.line)
			r.Cut = tc.flag
			q := Access(r)
			if got := request(q); got != tc.want {
				t.Errorf("Access(%q)\n got %s\nwant %s", tc.line, got, tc.want)
			}
			validRequest(t, q)
		})
	}
}

// Padding must not push what a request asks for behind the limits.
func TestAccessFullPathAndQuery(t *testing.T) {
	q := Access(line(before + `"GET ` + strings.Repeat("/", 1100) + `../../etc/passwd?a=` + strings.Repeat("a", 4100) + `&id=1'union+select HTTP/1.1" 200 1`))
	if !strings.HasSuffix(q.Path, "/../../etc/passwd") || !strings.HasSuffix(q.Query, "union select") {
		t.Errorf("path of %d, query of %d bytes", len(q.Path), len(q.Query))
	}
	if len(q.Event.Http.Path) != 1024 {
		t.Errorf("event path of %d bytes", len(q.Event.Http.Path))
	}
}

// Caddy logs 0 if no handler wrote a response, and the client gets 200.
func TestAccessCaddyStatus0(t *testing.T) {
	q := Access(line(`{"logger":"http.log.access","status":0,"request":{"remote_ip":"203.0.113.7","method":"GET","uri":"/"}}`))
	if got := request(q); got != `GET "/" 200 src=203.0.113.7` {
		t.Errorf("got %s", got)
	}
}

// The user name of a line begins after "ident", which can be the end of it.
func TestAccessEndsBeforeTheUser(t *testing.T) {
	for _, text := range []string{
		"db:5432 ready -", "a:80 b -", "a:80 b - ", "a:80  -", "x - ", "x -", " - ", "a:1 - -", "example.org:443 203.0.113.7 -",
	} {
		for _, cut := range []bool{false, true} {
			r := line(text)
			r.Cut = cut
			validRequest(t, Access(r))
		}
	}
}

// A record that may begin in the middle of a line has no address to offer, and
// says something only if it holds a whole request.
func TestAccessUncertain(t *testing.T) {
	const unsure = ` uncertain="true"`
	for name, tc := range map[string]struct{ line, want string }{
		"whole":     {before + `"GET /a?b HTTP/1.1" 200 1 "-" "ua" "198.51.100.1"`, `GET "/a" 200 ua="ua" query="b"` + unsure},
		"host name": {`client.example - - ` + stamp + ` "GET /a HTTP/1.1" 200 1`, `GET "/a" 200` + unsure},
		"scan":      {before + `"\x16\x03" 400 1`, "-"},
		"NPM":       {stamp + ` 200 - GET https h "/a" [Client 203.0.113.7] [Length 1] [Gzip -] "ua" "-"`, `GET "/a" 200 ua="ua"` + unsure},
		"Caddy": {`{"logger":"http.log.access","status":200,"request":{"remote_ip":"203.0.113.7","method":"GET","uri":"/a","headers":{"X-Forwarded-For":["198.51.100.1"]}}}`,
			`GET "/a" 200` + unsure},
		"no status":         {before + `"GET /a HTTP/1.1"`, "-"},
		"request cut":       {before + `"GET /a`, "-"},
		"status 000":        {before + `"GET /a HTTP/1.1" 000 0`, "-"},
		"only a peer":       {`203.0.113.7 - ` + strings.Repeat("a", 100), "-"},
		"no request":        {before + `"" 400 0`, "-"},
		"the end of a line": {`a HTTP/1.1" 200 1 "-" "ua"`, "-"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, cut := range []bool{false, true} {
				if cut && strings.HasPrefix(name, "only") {
					continue
				}
				r := line(tc.line)
				r.Uncertain, r.Cut = true, cut
				q := Access(r)
				want := tc.want
				if cut && want != "-" {
					want = strings.Replace(want, unsure, ` cut="true"`+unsure, 1)
				}
				if got := request(q); got != want {
					t.Errorf("Access(%q), cut %v\n got %s\nwant %s", tc.line, cut, got, want)
				}
				validRequest(t, q)
			}
		})
	}
}

// Rules match the query, so what an encoding hides must be visible in it.
func TestAccessQueryIsDecodedOnce(t *testing.T) {
	for raw, want := range map[string]string{
		"a=1&b=2":                    "a=1&b=2",
		"q=union%20select":           "q=union select",
		"q=union+select":             "q=union select",
		"q=%55nIoN%2f%2A*/sElect":    "q=UnIoN/**/sElect",
		"q=1%2B1":                    "q=1+1",
		"q=%2527":                    "q=%27", // once, not twice
		"q=100%&r=%zz&s=%2":          "q=100%&r=%zz&s=%2",
		"q=a%09b%0bc%0cd%0de":        "q=a b c d e",
		"q=a%0aid":                   "q=a\nid", // a shell takes it as the end of a command
		"q=a%00b%1bc":                "q=a\ufffdb\ufffdc",
		"q=%ff":                      "q=\ufffd",
		"q=%C3%A9":                   "q=é",
		"q=..%2f..%5c":               `q=../..\`,
		"x=%26y%3D1":                 "x=&y=1",
		strings.Repeat("%41", 5<<10): strings.Repeat("A", 5<<10),
		"q=%ff%ffa%ff":               "q=\ufffda\ufffd",
	} {
		q := Access(line(before + `"GET /a?` + raw + ` HTTP/1.1" 200 1`))
		if q == nil || q.Query != want {
			t.Errorf("%.60q: %.60q, want %.60q", raw, q.Query, want)
		}
		validRequest(t, q)
	}
	// The path is no form: a plus stays one.
	if q := Access(line(before + `"GET /a+b%20c%0ad HTTP/1.1" 200 1`)); q.Path != "/a+b c\ufffdd" {
		t.Errorf("path %q", q.Path)
	}
}
