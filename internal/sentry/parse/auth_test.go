package parse

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/sentry/source"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

var at = time.Date(2027, 1, 2, 3, 4, 5, 6_000_000, time.UTC)

func record(program string, pid int, text string) *source.Record {
	return &source.Record{Time: at, Program: program, PID: pid, Text: text, Source: "journald", Trust: source.TrustSystem}
}

func sshd(pid int, text string) *source.Record { return record("sshd", pid, text) }

// describe renders an event as the files in testdata expect it.
func describe(e *synapsev1.Event) string {
	if e == nil {
		return "-"
	}
	outcome := "failure"
	if e.GetAuth().GetOutcome() == synapsev1.AuthOutcome_AUTH_OUTCOME_SUCCESS {
		outcome = "success"
	}
	s := fmt.Sprintf("%s service=%s method=%s user=%q", outcome, e.GetAuth().GetService(), e.GetAuth().GetMethod(), e.GetUser().GetName())
	if uid := e.GetUser().GetUid(); uid != 0 {
		s += fmt.Sprintf(" uid=%d", uid)
	}
	if e.Src != nil {
		s += " src=" + net.JoinHostPort(e.Src.Ip, strconv.Itoa(int(e.Src.Port)))
	}
	keys := make([]string, 0, len(e.Attrs))
	for k := range e.Attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		s += " " + k + "=" + e.Attrs[k]
	}
	return s
}

// valid checks what every event must fulfill.
func valid(t testing.TB, e *synapsev1.Event) {
	t.Helper()
	if e == nil {
		return
	}
	if e.EventId != "" || e.AgentId != "" || e.RawExcerpt != "" {
		t.Errorf("event_id, agent_id and raw_excerpt must be empty: %v", e)
	}
	e.EventId, e.AgentId = "id", "agent"
	if err := synapsev1.ValidateEvent(e); err != nil {
		t.Errorf("ValidateEvent: %v", err)
	}
	e.EventId, e.AgentId = "", ""
	want := synapsev1.Severity_SEVERITY_LOW
	if e.GetAuth().GetOutcome() == synapsev1.AuthOutcome_AUTH_OUTCOME_SUCCESS {
		want = synapsev1.Severity_SEVERITY_INFO
	}
	if e.Class != synapsev1.EventClass_EVENT_CLASS_AUTHENTICATION || e.Severity != want || !e.Time.AsTime().Equal(at) {
		t.Errorf("class %v, severity %v, time %v", e.Class, e.Severity, e.Time.AsTime())
	}
	if len(e.GetUser().GetName()) > maxUser {
		t.Errorf("user name of %d bytes", len(e.GetUser().GetName()))
	}
}

var logLine = regexp.MustCompile(`^([a-z-]+)\[(\d+)\]: (.*)$`)

func TestAuth(t *testing.T) {
	files, err := filepath.Glob("testdata/auth/*.txt")
	if err != nil || len(files) != 5 {
		t.Fatalf("testdata: %v, %v", files, err)
	}
	for _, name := range files {
		t.Run(filepath.Base(name), func(t *testing.T) {
			f, err := os.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			a := NewAuth()
			var e *synapsev1.Event
			var text string
			s := bufio.NewScanner(f)
			for s.Scan() {
				line := s.Text()
				switch m := logLine.FindStringSubmatch(line); {
				case strings.HasPrefix(line, "#"):
				case strings.HasPrefix(line, "= "):
					if got := describe(e); got != line[2:] {
						t.Errorf("%s\n got %s\nwant %s", text, got, line[2:])
					}
				case m != nil:
					pid, _ := strconv.Atoi(m[2])
					e, text = a.Parse(record(m[1], pid, m[3])), line
					valid(t, e)
				default:
					t.Fatalf("bad line %q", line)
				}
			}
			if err := s.Err(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Review Focus 1: the attacker chooses the user name.
func TestAuthAddress(t *testing.T) {
	const key = " ssh2: RSA SHA256:AbCd"
	tests := []struct{ line, addr string }{
		{"Failed password for invalid user root from 198.51.100.1 port 22 ssh2 from 203.0.113.9 port 4711 ssh2", "203.0.113.9"},
		{"Invalid user a from 198.51.100.1 port 22 from 203.0.113.9 port 4711", "203.0.113.9"},
		{"Invalid user x from 198.51.100.1 port 5 ssh2 from 203.0.113.9 port 4711", "203.0.113.9"},
		{"Connection closed by invalid user a 198.51.100.1 port 22 203.0.113.9 port 4711 [preauth]", "203.0.113.9"},
		{"Connection closed by invalid user from 198.51.100.1 port 22 203.0.113.9 port 4711 [preauth]", "203.0.113.9"},
		{"error: maximum authentication attempts exceeded for invalid user a from 198.51.100.1 port 5 ssh2 from 203.0.113.9 port 4711 ssh2 [preauth]", "203.0.113.9"},
		{"Failed publickey for invalid user a from 198.51.100.1 port 5 ssh2 from 203.0.113.9 port 4711" + key, "203.0.113.9"},
		// OpenSSH escapes control characters.
		{`Failed password for invalid user root\nFailed password for root from 198.51.100.1 port 5 ssh2 from 203.0.113.9 port 4711 ssh2`, "203.0.113.9"},
		{`Invalid user root\012Accepted password for root from 198.51.100.1 port 5 ssh2 from 203.0.113.9 port 4711`, "203.0.113.9"},
		// A certificate carries an ID that its maker chooses, logged after the address.
		{"Failed publickey for root from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID k (serial 0) CA RSA SHA256:EfGh", "203.0.113.9"},
		// A fake that is not followed as sshd would follow it does not count.
		{"Failed publickey for root from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID x from 198.51.100.1 port 5 ssh2 (serial 0) CA RSA SHA256:EfGh", "203.0.113.9"},
		// One that is could as well be the real one, after a user name.
		{"Failed publickey for root from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID x from 198.51.100.1 port 5 ssh2: RSA SHA256:q (serial 0) CA RSA SHA256:EfGh", ""},
		// The same with the names that a client of hostbased authentication sends.
		{`Failed hostbased for root from 203.0.113.9 port 4711 ssh2: RSA SHA256:AbCd, client user "x from 198.51.100.1 port 5 ssh2", client host "h"`, "203.0.113.9"},
		{`Failed hostbased for root from 203.0.113.9 port 4711 ssh2: RSA SHA256:AbCd, client user "x from 198.51.100.1 port 5 ssh2: ", client host "h"`, ""},
		// A principal of GSSAPI ends the line.
		{"Accepted gssapi-with-mic for a from 203.0.113.9 port 4711 ssh2: x from 198.51.100.1 port 5 ssh2", ""},
		// An account called "invalid user": its line reads like the words of sshd,
		// and the real address must still be seen.
		{"Accepted gssapi-with-mic for invalid user from 203.0.113.9 port 4711 ssh2: x from 198.51.100.1 port 5 ssh2", ""},
		{"Failed publickey for invalid user from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID x from 198.51.100.1 port 5 ssh2: y (serial 0) CA RSA SHA256:EfGh", ""},
		{"Accepted password for invalid user from 203.0.113.9 port 4711 ssh2", "203.0.113.9"},
		// Text of the client that reads like the suffix of sshd.
		{"Accepted gssapi-with-mic for a from 203.0.113.9 port 4711 ssh2: [preauth]", "203.0.113.9"},
		// Should a version of sshd mark a result with it.
		{"Failed password for a from 203.0.113.9 port 4711 ssh2 [preauth]", "203.0.113.9"},
		{"Failed password for a from 198.51.100.1 port 5 ssh2 from 203.0.113.9 port 4711 ssh2 [preauth]", "203.0.113.9"},
		// OpenSSH cuts a message at 1023 bytes, which the maker of the ID can aim at.
		{cut("Failed publickey for root from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID ", " from 198.51.100.1 port 5 ssh2"), ""},
		// Text that the client chooses and that has no address of sshd.
		{"Received disconnect from 203.0.113.9 port 4711:11: Failed password for root from 198.51.100.1 port 5 ssh2 [preauth]", ""},
		{"Bad protocol version identification 'Invalid user a from 198.51.100.1 port 5' from 203.0.113.9 port 4711", ""},
	}
	for _, tt := range tests {
		e := NewAuth().Parse(sshd(1, tt.line))
		valid(t, e)
		// Only the last two lines are no attempt.
		text := strings.HasPrefix(tt.line, "Received") || strings.HasPrefix(tt.line, "Bad protocol")
		if (e == nil) != text {
			t.Errorf("%.200q: event %v", tt.line, e)
		}
		if got := e.GetSrc().GetIp(); got != tt.addr {
			t.Errorf("%.200q: address %q, want %q", tt.line, got, tt.addr)
		}
	}
}

// cut gives a line of the length at which OpenSSH cuts, ending in end.
func cut(start, end string) string {
	return start + strings.Repeat("A", 1023-len(start)-len(end)) + end
}

func TestAuthUserName(t *testing.T) {
	for name, want := range map[string]string{
		"has a space":                 "has a space",
		strings.Repeat("a", 100):      strings.Repeat("a", 64),
		"a\x1b[2Jb\tc\x00":            "a\ufffd[2Jb\ufffdc\ufffd",
		"a\xff\xfeb":                  "a\ufffdb",
		strings.Repeat("é", 40):       strings.Repeat("é", 32),
		"x" + strings.Repeat("é", 40): "x" + strings.Repeat("é", 31),
	} {
		e := NewAuth().Parse(sshd(1, "Invalid user "+name+" from 203.0.113.9 port 4711"))
		valid(t, e)
		if e.GetUser().GetName() != want {
			t.Errorf("%q: user %q, want %q", name, e.GetUser().GetName(), want)
		}
	}
	e := NewAuth().Parse(sshd(1, "Invalid user a from "+strings.Repeat("h", 300)+" port 4711"))
	valid(t, e)
	if e.GetSrc() != nil || e.GetAttrs()["src_host"] != strings.Repeat("h", 255) {
		t.Errorf("long host: %v", e)
	}
}

func TestAuthTrust(t *testing.T) {
	const (
		fail = "Failed password for root from 203.0.113.9 port 4711 ssh2"
		pam  = "pam_unix(%s:auth): authentication failure; logname=a uid=1000 euid=0 tty=/dev/pts/0 ruser=a rhost=  user=a"
	)
	lines := map[string]string{
		"sshd": fail, "sshd-session": fail, "sshd-auth": fail,
		"sudo": fmt.Sprintf(pam, "sudo"), "su": fmt.Sprintf(pam, "su"), "login": fmt.Sprintf(pam, "login"),
	}
	tests := []struct {
		name   string
		source string
		trust  source.Trust
		// what each program gives: "" nothing, "ok", or "forgeable"
		ssh, sudo, login string
	}{
		{"system", "journald", source.TrustSystem, "ok", "ok", "ok"},
		{"system file", "/var/log/auth.log", source.TrustSystem, "ok", "ok", "ok"},
		{"container", "journald", source.TrustContainer, "", "", ""},
		{"container file", "/srv/npm/auth.log", source.TrustContainer, "", "", ""},
		{"forgeable file", "/var/log/auth.log", source.TrustForgeable, "forgeable", "forgeable", "forgeable"},
		{"forgeable journal", "journald", source.TrustForgeable, "", "forgeable", ""},
		{"unknown trust", "journald", source.TrustSystem + 1, "", "", ""},
	}
	for _, tt := range tests {
		for program, text := range lines {
			want := tt.ssh
			switch program {
			case "sudo", "su":
				want = tt.sudo
			case "login":
				want = tt.login
			}
			r := record(program, 1, text)
			r.Source, r.Trust = tt.source, tt.trust
			e := NewAuth().Parse(r)
			valid(t, e)
			got := ""
			if e != nil {
				got = "ok"
				if e.Attrs["source_trust"] != "" {
					got = e.Attrs["source_trust"]
				}
			}
			if got != want {
				t.Errorf("%s, %s: %q, want %q", tt.name, program, got, want)
			}
			// A record of a container never counts, whatever its trust.
			r.Container = &synapsev1.Container{Name: "web"}
			if e := NewAuth().Parse(r); e != nil {
				t.Errorf("%s, %s with a container: %v", tt.name, program, e)
			}
		}
	}
	for _, program := range []string{"", "nginx", "logger", "sshd2", "systemd-logind"} {
		if e := NewAuth().Parse(record(program, 1, fail)); e != nil {
			t.Errorf("program %q: %v", program, e)
		}
	}
}

// step parses a line d after at and says whether it gave an event.
func step(a *Auth, pid int, d time.Duration, text string) bool {
	r := sshd(pid, text)
	r.Time = at.Add(d)
	return a.Parse(r) != nil
}

const (
	invalid = "Invalid user a from 203.0.113.9 port 4711"
	failed  = "Failed password for invalid user a from 203.0.113.9 port 4711 ssh2"
	closed  = "Connection closed by invalid user a 203.0.113.9 port 4711 [preauth]"
	maximum = "error: maximum authentication attempts exceeded for invalid user a from 203.0.113.9 port 4711 ssh2 [preauth]"
)

func TestAuthState(t *testing.T) {
	type line struct {
		after time.Duration
		pid   int
		text  string
		want  bool
	}
	const day = 24 * time.Hour
	other := strings.ReplaceAll(failed, "203.0.113.9", "198.51.100.7")
	tests := map[string][]line{
		"one attempt":     {{0, 7, invalid, true}, {0, 7, failed, false}, {0, 7, failed, true}, {0, 7, closed, false}},
		"other PID":       {{0, 7, invalid, true}, {0, 8, failed, true}},
		"other address":   {{0, 7, invalid, true}, {0, 7, other, true}},
		"other port":      {{0, 7, invalid, true}, {0, 7, strings.ReplaceAll(failed, "4711", "4712"), true}},
		"new connection":  {{0, 7, invalid, true}, {0, 7, "Connection from 203.0.113.9 port 4711 on 192.0.2.1 port 22", false}, {0, 7, failed, true}},
		"after a close":   {{0, 7, invalid, true}, {0, 7, closed, false}, {0, 7, failed, true}},
		"close twice":     {{0, 7, closed, true}, {0, 7, failed, true}},
		"after a success": {{0, 7, failed, true}, {0, 7, "Accepted password for a from 203.0.113.9 port 4711 ssh2", true}, {0, 7, closed, true}},
		"maximum":         {{0, 7, maximum, true}, {0, 7, closed, false}},
		"within 10 min":   {{0, 7, invalid, true}, {9 * time.Minute, 7, failed, false}},
		"after 10 min":    {{0, 7, invalid, true}, {11 * time.Minute, 7, failed, true}},
		"clock back":      {{0, 7, invalid, true}, {-day, 7, failed, true}},
		// Times are compared with each other only, so a backlog is read as new lines are.
		"old backlog": {{-365 * day, 7, invalid, true}, {-365 * day, 7, failed, false}, {-365 * day, 7, closed, false}},
		// Without a PID each line counts, except the one that is never an attempt.
		"no PID": {{0, 0, invalid, true}, {0, 0, failed, true}, {0, 0, closed, true}, {0, 0, maximum, false}},
		"ambiguous close": {
			{0, 7, "Failed publickey for a from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID x from 198.51.100.1 port 5 ssh2: RSA SHA256:q (serial 0) CA RSA SHA256:EfGh", true},
			{0, 7, "Connection closed by authenticating user a 203.0.113.9 port 4711 [preauth]", false},
		},
	}
	for name, lines := range tests {
		a := NewAuth()
		for i, l := range lines {
			if got := step(a, l.pid, l.after, l.text); got != l.want {
				t.Errorf("%s, line %d (%s): event %v, want %v", name, i+1, l.text, got, l.want)
			}
		}
	}
}

func TestAuthStateBound(t *testing.T) {
	a := NewAuth()
	for pid := 1; pid <= 4096; pid++ {
		step(a, pid, 0, invalid)
	}
	step(a, 1, 0, maximum) // PID 2 is now the oldest
	step(a, 4097, 0, invalid)
	if len(a.byKey) != 4096 || a.order.Len() != 4096 {
		t.Fatalf("%d entries, %d in order", len(a.byKey), a.order.Len())
	}
	for pid, want := range map[int]bool{1: false, 4097: false, 3: false, 2: true} {
		if got := step(a, pid, 0, closed); got != want {
			t.Errorf("PID %d: event %v, want %v", pid, got, want)
		}
	}
	if len(a.byKey) != a.order.Len() {
		t.Errorf("%d entries, %d in order", len(a.byKey), a.order.Len())
	}
}

// What is remembered of a line is bounded, however long the line is.
func TestAuthStateSize(t *testing.T) {
	a := NewAuth()
	step(a, 1, 0, "Invalid user a from "+strings.Repeat("h", 16000)+" port 4711")
	if p := a.byKey[processKey{"sshd", 1, false}].Value.(*process); len(p.peer) > maxHost+6 {
		t.Errorf("%d bytes remembered", len(p.peer))
	}
}

func TestNewID(t *testing.T) {
	id := NewID(at, "agent", "journald", "s=1", 0)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("not a UUIDv7: %s", id)
	}
	ms, err := strconv.ParseInt(strings.ReplaceAll(id, "-", "")[:12], 16, 64)
	if err != nil || ms != at.UnixMilli() {
		t.Errorf("time %d, want %d", ms, at.UnixMilli())
	}
	if again := NewID(at, "agent", "journald", "s=1", 0); again != id {
		t.Errorf("not stable: %s, %s", id, again)
	}
	seen := map[string]bool{id: true}
	for _, other := range []string{
		NewID(at.Add(time.Millisecond), "agent", "journald", "s=1", 0),
		NewID(at, "agent2", "journald", "s=1", 0),
		NewID(at, "agent", "/var/log/auth.log", "s=1", 0),
		NewID(at, "agent", "journald", "s=2", 0),
		NewID(at, "agent", "journald", "s=1", 1),
		NewID(at, "agentj", "ournald", "s=1", 0),
	} {
		if seen[other] {
			t.Errorf("twice: %s", other)
		}
		seen[other] = true
	}
	if old := NewID(time.Unix(-1, 0), "a", "b", "c", 0); !strings.HasPrefix(old, "00000000-0000-7") {
		t.Errorf("before 1970: %s", old)
	}
}

// vis escapes a string as OpenSSH does before it logs it.
func vis(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c == '\n':
			b.WriteString(`\n`)
		case c < ' ' || c >= 0x7f:
			fmt.Fprintf(&b, `\%03o`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// formats are the lines of sshd with an address. {U} is the user name, {X} other
// text of the client, {A} the address. free: such text follows the address, so that an address
// in a name can make the line ambiguous.
var formats = []struct {
	line string
	free bool
}{
	{"Failed password for {U} from {A} port 4711 ssh2", false},
	{"Failed password for invalid user {U} from {A} port 4711 ssh2", false},
	{"Accepted password for {U} from {A} port 4711 ssh2", false},
	{"Accepted publickey for {U} from {A} port 4711 ssh2: ED25519 SHA256:AbCd", false},
	{"Failed publickey for {U} from {A} port 4711 ssh2: ECDSA-SK SHA256:AbCd, signature count = 3", false},
	{"Invalid user {U} from {A} port 4711", false},
	{"Connection closed by invalid user {U} {A} port 4711 [preauth]", false},
	{"Connection reset by authenticating user {U} {A} port 4711 [preauth]", false},
	{"error: maximum authentication attempts exceeded for {U} from {A} port 4711 ssh2 [preauth]", false},
	{"Failed publickey for {U} from {A} port 4711 ssh2: RSA-CERT SHA256:AbCd ID {X} (serial 0) CA RSA SHA256:EfGh", true},
	{`Failed hostbased for {U} from {A} port 4711 ssh2: RSA SHA256:AbCd, client user "{X}", client host "h"`, true},
	{`Failed hostbased for {U} from {A} port 4711 ssh2: RSA SHA256:AbCd, client user "c", client host "{X}"`, true},
	{"Accepted gssapi-with-mic for {U} from {A} port 4711 ssh2: {X}", true},
}

var (
	// The last, and the only, address in the form in which sshd writes it.
	lastFrom  = regexp.MustCompile(`(?s)^.* from (\S+) port \d+ ssh2(?:: .*)?$`)
	onlyFrom  = regexp.MustCompile(` from (\S+) port \d+ ssh2(?:: |$)`)
	endFrom   = regexp.MustCompile(` from (\S+) port \d+$`)
	beforeEnd = regexp.MustCompile(`(\S+) port \d+$`)
)

func FuzzAuth(f *testing.F) {
	const fake = "x from 198.51.100.1 port 5 ssh2"
	for _, name := range []string{"root", "", "has space", fake, fake + ": RSA SHA256:q", "a 198.51.100.1 port 22", "root\nFailed password for root", "invalid user x", "invalid user", "[preauth]", " [preauth]", strings.Repeat("A", 2000)} {
		for i := range formats {
			f.Add(uint8(i), name, fake, false)
			f.Add(uint8(i), "root", name, true)
		}
	}
	for _, line := range []string{
		"Failed password for invalid user root from 198.51.100.1 port 22 ssh2 from 203.0.113.9 port 4711 ssh2",
		"Failed publickey for root from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID x from 198.51.100.1 port 5 ssh2",
		"Connection closed by invalid user a 198.51.100.1 port 22 203.0.113.9 port 4711 [preauth]",
	} {
		f.Add(uint8(0), line, "", false)
	}
	f.Add(uint8(9), "root", strings.Repeat("A", 900)+" from 198.51.100.1 port 5 ssh2", false)
	f.Fuzz(func(t *testing.T, i uint8, user, other string, v6 bool) {
		checkAnyLine(t, user+other)
		peer := "203.0.113.9"
		if v6 {
			peer = "2001:db8::9"
		}
		checkLineOfSSHD(t, int(i)%len(formats), user, other, peer)
	})
}

// checkAnyLine: a reported address stands where sshd writes it.
func checkAnyLine(t *testing.T, line string) {
	e := NewAuth().Parse(sshd(1, line))
	valid(t, e)
	ip := e.GetSrc().GetIp()
	if ip == "" {
		return
	}
	var at []string
	trimmed := strings.TrimSuffix(line, " [preauth]")
	if all := onlyFrom.FindAllStringSubmatch(trimmed, -1); len(all) == 1 {
		at = append(at, all[0][1])
	}
	for _, end := range []*regexp.Regexp{lastFrom, endFrom, beforeEnd} {
		if m := end.FindStringSubmatch(trimmed); m != nil {
			at = append(at, m[1])
		}
	}
	if !slices.ContainsFunc(at, func(s string) bool { return canonical(s) == ip }) {
		t.Errorf("%q: address %s is not at the end", line, ip)
	}
}

// checkLineOfSSHD: of a line as sshd writes it, the address of the peer is
// reported, or none.
func checkLineOfSSHD(t *testing.T, i int, user, other, peer string) {
	format := formats[i]
	name := user[:min(len(user), 100)]
	line := strings.NewReplacer("{U}", vis(name), "{X}", vis(other), "{A}", peer).Replace(format.line)
	whole := len(line) <= 1023
	line = line[:min(len(line), 1023)]
	e := NewAuth().Parse(sshd(1, line))
	valid(t, e)
	switch got := e.GetSrc().GetIp(); {
	case got != "" && got != peer:
		t.Errorf("%q: address %s, peer %s", line, got, peer)
	case got == "" && whole && !format.free:
		t.Errorf("%q: no address", line)
	}
	if e == nil && whole {
		t.Errorf("%q: no event", line)
	}
}

// canonical is the form in which an address is reported.
func canonical(s string) string {
	ip, _, _ := address(s, "1")
	return ip
}
