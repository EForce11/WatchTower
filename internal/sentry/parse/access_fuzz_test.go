package parse

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// nginx escapes as ngx_http_log_escape does.
func nginx(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			fmt.Fprintf(&b, `\x%02X`, c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// apache escapes as ap_escape_logitem does.
func apache(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c == '"' || c == '\\':
			b.WriteString(`\` + string(rune(c)))
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\v':
			b.WriteString(`\v`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// traefik escapes quotes only, and only of the fields that are in quotes.
func traefik(s string) string { return strings.ReplaceAll(s, `"`, `\"`) }

// asRecord does to a line what the sources do (source.cleanText).
func asRecord(line string) string {
	return strings.Map(func(r rune) rune {
		if r != '\t' && unicode.IsControl(r) {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(line, "�"))
}

var escapes = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// decodedPath is the path of a target that begins with "/", worked out on its
// own.
func decodedPath(target string) string {
	path := strings.SplitN(strings.SplitN(target, "?", 2)[0], "#", 2)[0]
	path = escapes.ReplaceAllStringFunc(path, func(e string) string {
		var c uint64
		c, _ = strconv.ParseUint(e[1:], 16, 8)
		return string([]byte{byte(c)})
	})
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(path, "�") {
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > 1024 {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// keep removes bytes that cannot arrive in that place of a request.
func keep(s, without string) string {
	s = s[:min(len(s), 1500)]
	for _, c := range []byte(without) {
		s = strings.ReplaceAll(s, string([]byte{c}), "")
	}
	return s
}

// asCut is a line as the sources hand it on: at most 16 KiB, and flagged if it
// was longer.
func asCut(text string) (string, bool) {
	s := asRecord(text)
	if len(s) <= 16<<10 {
		return s, false
	}
	n := 16 << 10
	for !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

var (
	fuzzMethods  = []string{"GET", "POST", "PROPFIND", "gEt", "", "A_B", "ABCDEFGHIJKLMNOPQ", "-"}
	fuzzVersions = []string{" HTTP/1.1", " HTTP/1.10", " HTTP/2.0", " HTTP/3", "", " HTTP/1.1 ", "  HTTP/1.0", " "}
	aRequest     = regexp.MustCompile(`\[\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] "`)
)

// FuzzAccess builds lines as the servers write them from texts of a client, and
// cuts the long ones as the sources do. The address is that of the peer or
// there is none, and a line in which the peer is still in place gives an event.
//
//nolint:gocyclo,gocritic // one case per format; %q would quote as Go does
func FuzzAccess(f *testing.F) {
	forged := `x [02/Jan/2027:03:04:05 +0000] "GET /y HTTP/1.1" 200 1 "-" "`
	for format := range uint8(7) {
		f.Add(format, uint8(0), uint8(0), uint8(0), uint8(0), uint16(404), "admin", "a%20b?c=d", "curl/8", "-", "example.org", "192.0.2.4")
		f.Add(format, uint8(1), uint8(1), uint8(1), uint8(0), uint16(200), forged, `" 200 1 "`+forged, `" "`+forged+`\`, `\" [Client 198.51.100.1] "`,
			`x [Client 198.51.100.1] "/" `, forged+`, 198.51.100.1`)
		f.Add(format, uint8(2), uint8(3), uint8(4), uint8(0), uint16(999), `a"b`, `%2541\x00\t\xff?q="or"1`, "[02/Jan/2027:03:04:05 +0000] ", `"`, `"`, `\`)
		for long := range uint8(5) {
			f.Add(format, uint8(0), uint8(0), uint8(0), long+1, uint16(404), `198.51.100.1 - - `, `/x?a="`, `"x`, "y", "h", "198.51.100.1")
		}
	}
	peers := []string{"203.0.113.7", "2001:db8::7", "198.51.100.255"}
	f.Fuzz(func(t *testing.T, format, which, verb, version, long uint8, status uint16, user, target, agent, referer, host, xff string) {
		// A line of any content must not crash, and its event is valid.
		for _, text := range []string{user, target, `{"logger":"http.log.access",` + agent, "[" + referer, "203.0.113.7 - " + host} {
			for _, cut := range []bool{false, true} {
				r := line(asRecord(text))
				r.Cut = cut
				validRequest(t, Access(r))
			}
		}

		peer := peers[int(which)%len(peers)]
		st := 100 + int(status)%900
		// CR, LF and NUL end a request or header.
		user, agent, referer = keep(user, "\r\n\x00"), keep(agent, "\r\n\x00"), keep(referer, "\r\n\x00")
		xff, host = keep(xff, "\r\n\x00"), keep(host, "\r\n\x00")
		target = "/" + keep(target, "\r\n")
		// One of the texts can be long enough to be cut.
		pad := func(s string) string {
			if s == "" {
				return s
			}
			return strings.Repeat(s, 1+17000/len(s))
		}
		switch long % 6 {
		case 1:
			user = pad(user)
		case 2:
			target = "/" + pad(target[1:])
		case 3:
			agent = pad(agent)
		case 4:
			host = pad(host)
		case 5:
			xff = pad(xff)
		}
		or := func(s string) string {
			if s == "" {
				return "-"
			}
			return s
		}
		m, v := fuzzMethods[int(verb)%len(fuzzMethods)], fuzzVersions[int(version)%len(fuzzVersions)]
		wantMethod := m
		if method(m) != m {
			wantMethod = "other"
		}
		var text, peerField string
		mayBeRefused, forwards := false, ""
		wantTarget := strings.TrimRight(target, " ")
		// request gives the request line, and what is to be read from it. A
		// request without a version has to look like one.
		request := func() string {
			if strings.TrimRight(v, " ") == "" {
				if httpVersion.MatchString(wantTarget) {
					t.Skip("the target ends like a version")
				}
				if wantMethod == "other" {
					wantTarget = ""
				}
			}
			return m + " " + target + v
		}
		switch format % 7 {
		case 0, 1, 2: // nginx, Apache, Apache with the server name
			esc, name := nginx, nginx(or(user))
			if format%7 > 0 {
				esc, name = apache, apache(user)
				if user == "" {
					name = `""`
				}
			}
			peerField = peer + " - "
			if format%7 == 2 {
				peerField = "example.org:443 " + peerField
			}
			text = fmt.Sprintf(`%s%s %s "%s" %d 12 "%s" "%s"`, peerField, name, stamp,
				esc(request()), st, esc(or(referer)), esc(or(agent)))
			if format%7 != 2 {
				text += ` "` + esc(or(xff)) + `"`
				forwards = or(xff)
			}
		case 3: // Traefik
			// Traefik logs URL.String() of the target, which escapes the path
			// but not the query. A target has no space or control character.
			// The user name comes as it is.
			u, err := url.ParseRequestURI("/" + keep(target[1:], " \t\x00"))
			if err != nil {
				return
			}
			target, wantTarget = u.String(), u.String()
			v = strings.TrimRight(v, " ")
			if v == "" {
				v = " HTTP/1.1"
			}
			// Go refuses a request without a method.
			if m == "" {
				m, wantMethod = "GET", "GET"
			}
			// A user name that holds the start of a request cannot be told
			// from a forged line.
			mayBeRefused = aRequest.MatchString(user)
			peerField = peer + " - "
			text = fmt.Sprintf(`%s%s %s "%s" %d 12 "%s" "%s" 7 "web@docker" "http://172.18.0.2:80" 3ms`,
				peerField, or(user), stamp, request(), st, traefik(or(referer)), traefik(or(agent)))
		case 4, 5: // Nginx Proxy Manager
			head := "MISS 502, 200 "
			if format%7 == 5 {
				head = ""
			}
			if m == "" {
				m = "-"
			}
			wantMethod = m
			if method(m) != m {
				wantMethod = "other"
			}
			if strings.Trim(m, "ABCDEFGHIJKLMNOPQRSTUVWXYZ-_") != "" {
				return // nginx refuses it
			}
			wantTarget = target
			text = fmt.Sprintf(`%s %s%d - %s https %s "%s" [Client %s] [Length 12] [Gzip -] "%s" "%s"`,
				stamp, head, st, m, nginx(host), nginx(target), peer, nginx(or(agent)), nginx(or(referer)))
			// The peer stands behind the URI, and the URI behind the host.
			peerField = text[:strings.Index(text, `[Client `+peer+`]`)+len(`[Client `+peer+`]`)]
		case 6: // Caddy, in the order of its fields
			j := func(s any) string {
				b, err := json.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			peerField = `{"level":"info","ts":1798859045.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":` + j(peer)
			wantMethod, wantTarget = m, target
			if method(m) != m {
				wantMethod = "other"
			}
			text = peerField + `,"client_ip":` + j(host) + `,"method":` + j(m) + `,"host":` + j(host) + `,"uri":` + j(target) +
				`,"headers":{"User-Agent":[` + j(agent) + `],"Referer":[` + j(referer) + `],"X-Forwarded-For":[` + j(xff) + `]}},"user_id":` + j(user) +
				`,"status":` + fmt.Sprint(st) + `,"resp_headers":{}}`
			// JSON replaces invalid UTF-8.
			wantTarget, forwards = string([]rune(target)), string([]rune(xff))
		}
		text, cut := asCut(text)
		r := line(text)
		r.Cut = cut
		// A record that may begin inside a line has no address.
		r.Uncertain = true
		if u := Access(r); u != nil {
			validRequest(t, u)
			if u.Event.Src != nil || u.Event.Attrs["src_host"] != "" || u.ForwardedFor != "" || u.Event.Attrs["uncertain"] != "true" {
				t.Fatalf("uncertain %q: %v %q", text, u.Event, u.ForwardedFor)
			}
		}
		r.Uncertain = false
		q := Access(r)
		inPlace := strings.HasPrefix(text, asRecord(peerField))
		if q == nil {
			if mayBeRefused || !inPlace {
				return
			}
			t.Fatalf("refused (cut %v): %q", cut, text)
		}
		validRequest(t, q)
		e := q.Event
		if ip := e.GetSrc().GetIp(); ip != peer && (ip != "" || inPlace) || e.Attrs["src_host"] != "" {
			t.Fatalf("%q: src %v %q, want %s", text, e.Src, e.Attrs["src_host"], peer)
		}
		if got := int(e.Http.Status); got != st && (!cut || got != 0) || (e.Attrs["cut"] == "true") != cut {
			t.Fatalf("%q: status %d, want %d (cut %v %q)", text, got, st, cut, e.Attrs["cut"])
		}
		if cut {
			return // the rest is only as far as it goes
		}
		// What is no HTTP has neither.
		if wantTarget == "" {
			wantMethod = "other"
		}
		if e.Http.Method != wantMethod {
			t.Fatalf("%q: method %q, want %q", text, e.Http.Method, wantMethod)
		}
		if want := decodedPath(wantTarget); e.Http.Path != want {
			t.Fatalf("%q: path %q, want %q", text, e.Http.Path, want)
		}
		if forwards != "-" && len(forwards) < 300 && forwards != "" {
			if got, w := q.ForwardedFor, clean(forwards, 1024); got != w {
				t.Fatalf("%q: forwarded for %q, want %q", text, got, w)
			}
		}
	})
}
