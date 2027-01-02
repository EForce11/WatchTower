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

// FuzzAccess builds lines as the servers write them from texts of a client. No
// text moves the address, changes the status or the path.
//
//nolint:gocyclo,gocritic // one case per format; %q would quote as Go does
func FuzzAccess(f *testing.F) {
	forged := `x [02/Jan/2027:03:04:05 +0000] "GET /y HTTP/1.1" 200 1 "-" "`
	for format := range uint8(7) {
		f.Add(format, uint8(0), uint16(404), "admin", "/a%20b?c=d", "curl/8", "-", "example.org", "192.0.2.4")
		f.Add(format, uint8(1), uint16(200), forged, `/" 200 1 "`+forged, `" "`+forged+`\`, `\" [Client 198.51.100.1] "`,
			`x [Client 198.51.100.1] "/" `, forged+`, 198.51.100.1`)
		f.Add(format, uint8(2), uint16(999), `""`, "/%2541\x00\t\xff", "[02/Jan/2027:03:04:05 +0000] ", `"`, `"`, `\`)
	}
	peers := []string{"203.0.113.7", "2001:db8::7", "198.51.100.255"}
	f.Fuzz(func(t *testing.T, format, which uint8, status uint16, user, target, agent, referer, host, xff string) {
		// A line of any content must not crash, and its event is valid.
		for _, text := range []string{user, target, `{"logger":"http.log.access",` + agent, "[" + referer, "203.0.113.7 - " + host} {
			validRequest(t, Access(line(asRecord(text))))
		}

		peer := peers[int(which)%len(peers)]
		st := 100 + int(status)%900
		// CR, LF and NUL end a request or header.
		user, agent, referer = keep(user, "\r\n\x00"), keep(agent, "\r\n\x00"), keep(referer, "\r\n\x00")
		xff, host = keep(xff, "\r\n\x00"), keep(host, "\r\n\x00")
		target = "/" + keep(target, "\r\n")
		or := func(s string) string {
			if s == "" {
				return "-"
			}
			return s
		}
		var text string
		mayBeRefused, forwards := false, ""
		switch format % 7 {
		case 0, 1, 2: // nginx, Apache, Apache with the server name
			esc, name := nginx, nginx(or(user))
			if format%7 > 0 {
				esc, name = apache, apache(user)
				if user == "" {
					name = `""`
				}
			}
			text = fmt.Sprintf(`%s - %s %s "%s" %d 12 "%s" "%s"`, peer, name, stamp,
				esc("GET "+target+" HTTP/1.1"), st, esc(or(referer)), esc(or(agent)))
			if format%7 == 2 {
				text = "example.org:443 " + text
			} else {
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
			target = u.String()
			// A quote in the query ends the request too early if a space or
			// the end follows it, which a target cannot have.
			mayBeRefused = user != "admin" || strings.Contains(target, `"`)
			text = fmt.Sprintf(`%s - %s %s "GET %s HTTP/1.1" %d 12 "%s" "%s" 7 "web@docker" "http://172.18.0.2:80" 3ms`,
				peer, or(user), stamp, target, st, traefik(or(referer)), traefik(or(agent)))
		case 4, 5: // Nginx Proxy Manager
			head := "MISS 502, 200 "
			if format%7 == 5 {
				head = ""
			}
			text = fmt.Sprintf(`%s %s%d - GET https %s "%s" [Client %s] [Length 12] [Gzip -] "%s" "%s"`,
				stamp, head, st, nginx(host), nginx(target), peer, nginx(or(agent)), nginx(or(referer)))
		case 6: // Caddy
			b, err := json.Marshal(map[string]any{
				"logger": "http.log.access", "ts": 1798859045.5, "status": st, "user_id": user,
				"request": map[string]any{
					"remote_ip": peer, "client_ip": host, "method": "GET", "host": host, "uri": target,
					"headers": map[string][]string{"User-Agent": {agent}, "Referer": {referer}, "X-Forwarded-For": {xff}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			text = string(b)
			// JSON replaces invalid UTF-8.
			target, forwards = string([]rune(target)), string([]rune(xff))
		}
		if len(text) > 16<<10 {
			return // cut by the source
		}
		q := Access(line(asRecord(text)))
		if q == nil {
			if mayBeRefused {
				return
			}
			t.Fatalf("refused: %q", text)
		}
		validRequest(t, q)
		e := q.Event
		if e.GetSrc().GetIp() != peer || e.Attrs["src_host"] != "" || int(e.Http.Status) != st {
			t.Fatalf("%q: src %v, status %d, want %s, %d", text, e.Src, e.Http.Status, peer, st)
		}
		want := decodedPath(target)
		if e.Http.Path != want {
			t.Fatalf("%q: path %q, want %q", text, e.Http.Path, want)
		}
		if forwards != "-" && len(forwards) < 300 && forwards != "" {
			if got, w := q.ForwardedFor, clean(forwards, 1024); got != w {
				t.Fatalf("%q: forwarded for %q, want %q", text, got, w)
			}
		}
	})
}
