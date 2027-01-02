package parse

import (
	"bufio"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/sentry/source"
)

const (
	peer1 = "203.0.113.9"
	peer2 = "198.51.100.7"
	fake  = "198.51.100.1"
)

// brief renders what the tests below are about: "-" or outcome and address.
func brief(a *Auth, r *source.Record) string {
	e := a.Parse(r)
	switch {
	case e == nil:
		return "-"
	case e.Src == nil:
		return e.GetAuth().GetOutcome().String()[len("AUTH_OUTCOME_"):][:4] + " ?"
	}
	return e.GetAuth().GetOutcome().String()[len("AUTH_OUTCOME_"):][:4] + " " + e.Src.Ip
}

type step2 struct {
	after   time.Duration
	program string // empty: sshd
	pid     int
	forged  bool // forgeable
	text    string
	want    string
}

func run(t *testing.T, tests map[string][]step2) {
	t.Helper()
	for name, steps := range tests {
		a := NewAuth()
		for i, s := range steps {
			program := s.program
			if program == "" {
				program = "sshd"
			}
			r := record(program, s.pid, s.text)
			r.Time = at.Add(s.after)
			if s.forged {
				r.Source, r.Trust = "/var/log/auth.log", source.TrustForgeable
			}
			if got := brief(a, r); got != s.want {
				t.Errorf("%s, line %d (%.150s): %s, want %s", name, i+1, s.text, got, s.want)
			}
		}
	}
}

func password(user, addr string) string {
	return "Failed password for " + user + " from " + addr + " port 4711 ssh2"
}

func accepted(user, addr string) string {
	return "Accepted password for " + user + " from " + addr + " port 4711 ssh2"
}

// cert is a line whose certificate ID holds the form of an address, so that it
// cannot be told which one is the peer's.
func cert(verb, user, addr string) string {
	return verb + " publickey for " + user + " from " + addr + " port 4711 ssh2: ED25519-CERT SHA256:AbCd ID x from " + fake + " port 5 ssh2"
}

func publickey(user, addr string) string {
	return "Failed publickey for " + user + " from " + addr + " port 4711 ssh2: ED25519 SHA256:AbCd"
}

func connectionFrom(addr string) string {
	return "Connection from " + addr + " port 4711 on 192.0.2.1 port 22"
}

func closedBy(user, addr string) string {
	return "Connection closed by authenticating user " + user + " " + addr + " port 4711 [preauth]"
}

// closedOfLength is a close line of exactly n bytes.
func closedOfLength(n int) string {
	return closedBy(strings.Repeat("u", n-len(closedBy("", peer1))), peer1)
}

// Attacks on the address: lines of sshd 10.0 are cut at 500 bytes.
func TestAuthCut(t *testing.T) {
	const child = `\\200` // a byte 0x80 in a line that was escaped twice
	shifted := "Connection closed by invalid user " + strings.Repeat(child, 89) + " " + fake + " port 22"
	if len(shifted) != 500 {
		t.Fatalf("%d bytes", len(shifted))
	}
	partly := "Connection closed by invalid user " + strings.Repeat(child, 87) + " " + fake + " port 22 127."
	prefix := "Failed publickey for root from " + peer1 + " port 4711 ssh2: ED25519-CERT SHA256:AbCd ID "
	end := " from " + fake + " port 5 ssh2"
	cutCert := prefix + strings.Repeat("A", 500-len(prefix)-len(end)) + end
	// Journald removes the spaces at the end, so a cut line can be shorter.
	short := "Connection closed by invalid user " + strings.Repeat(child, 74) + " " + fake + " port 22"
	run(t, map[string][]step2{
		"name pushes the address out": {{pid: 1, text: shifted, want: "FAIL ?"}},
		"cut within the address":      {{pid: 1, text: partly, want: "-"}}, // "Invalid user" has reported it
		"shorter than 500":            {{pid: 1, text: short, want: "FAIL ?"}},
		"disconnected":                {{pid: 1, text: strings.Replace(shifted, "Connection closed by", "Disconnected from", 1), want: "FAIL ?"}},
		"certificate ID":              {{pid: 1, text: cutCert, want: "FAIL ?"}},
		"300 bytes":                   {{pid: 1, text: closedOfLength(300), want: "FAIL " + peer1}},
		"301 bytes":                   {{pid: 1, text: closedOfLength(301), want: "FAIL ?"}},
		// The end of a line with a long name and address is cut off.
		"end cut":           {{pid: 1, text: "Failed password for root from 2001:db8::1 port 47", want: "FAIL ?"}},
		"end cut, accepted": {{pid: 1, text: "Accepted password for root from 2001:db8::1 port 47", want: "SUCC ?"}},
		"end cut, known peer": {
			{pid: 1, text: "Invalid user a from " + peer1 + " port 4711", want: "FAIL " + peer1},
			{pid: 1, text: "Failed keyboard-interactive/pam for invalid user a from " + peer1 + " port 47", want: "-"},
			{pid: 1, text: "Failed keyboard-interactive/pam for invalid user a from " + peer1 + " port 47", want: "FAIL " + peer1},
			{pid: 1, text: "Failed password for invalid user a fr", want: "FAIL ?"},
		},
		"no method of sshd": {{pid: 1, text: "Failed to set up for root", want: "-"}},
	})
}

func TestAuthPeer(t *testing.T) {
	run(t, map[string][]step2{
		"filled": {
			{pid: 7, text: connectionFrom(peer1), want: "-"},
			{pid: 7, text: cert("Failed", "root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: cert("Accepted", "root", peer1), want: "SUCC " + peer1},
			{pid: 7, text: cert("Failed", "root", peer1), want: "FAIL ?"}, // forgotten
		},
		// The password can belong to an earlier connection of the same PID.
		"not for a user who exists": {
			{pid: 7, text: password("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: cert("Failed", "root", peer2), want: "FAIL ?"},
			{pid: 7, text: cert("Accepted", "root", peer2), want: "SUCC ?"},
		},
		"only for the same unknown user": {
			{pid: 7, text: "Invalid user a from " + peer1 + " port 4711", want: "FAIL " + peer1},
			{pid: 7, text: "Failed password for invalid user b from " + peer1 + " port 47", want: "-"},
			{pid: 7, text: "Failed password for invalid user c from " + peer1 + " port 47", want: "FAIL ?"},
		},
		"only for 10 minutes": {
			{pid: 7, text: connectionFrom(peer1), want: "-"},
			{after: 10 * time.Minute, pid: 7, text: cert("Failed", "root", peer1), want: "FAIL " + peer1},
			{after: 20*time.Minute + time.Second, pid: 7, text: cert("Failed", "root", peer1), want: "FAIL ?"},
		},
		// Lines that cannot be wrong about the address: another one means
		// that the PID is used again.
		"reused PID, password": {
			{pid: 7, text: password("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: password("root", peer2), want: "FAIL " + peer2},
		},
		"reused PID, invalid user": {
			{pid: 7, text: "Invalid user a from " + peer1 + " port 4711", want: "FAIL " + peer1},
			{pid: 7, text: "Invalid user a from " + peer2 + " port 4711", want: "FAIL " + peer2},
		},
		// Lines in which text of the client comes near the address.
		"other address in a publickey line": {
			{pid: 7, text: password("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: publickey("root", peer2), want: "FAIL ?"},
			{pid: 7, text: cert("Failed", "root", peer2), want: "FAIL ?"},
		},
		// A short close line cannot be wrong either.
		"other address in a close line": {
			{pid: 7, text: password("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: closedBy("root", peer2), want: "FAIL " + peer2},
		},
		"new connection": {
			{pid: 7, text: password("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: "Connection from " + peer2 + " port 4711 on 192.0.2.1 port 22", want: "-"},
			{pid: 7, text: publickey("root", peer2), want: "FAIL " + peer2},
		},
	})
}

// The other ways in which sshd says that a connection ended.
func TestAuthEnds(t *testing.T) {
	for _, line := range []string{
		"Disconnected from authenticating user root " + peer1 + " port 4711 [preauth]",
		"Disconnected from invalid user a " + peer1 + " port 4711 [preauth]",
		"Connection from authenticating user root " + peer1 + " port 4711 timed out [preauth]",
		"Connection reset by invalid user a " + peer1 + " port 4711 [preauth]",
	} {
		run(t, map[string][]step2{
			line: {{pid: 1, text: line, want: "FAIL " + peer1}, {pid: 2, text: password("root", peer1), want: "FAIL " + peer1}, {pid: 2, text: line, want: "-"}},
		})
	}
	run(t, map[string][]step2{
		"after login": {{pid: 1, text: "Disconnected from user alice " + peer1 + " port 4711", want: "-"}},
		"no user":     {{pid: 1, text: "Disconnected from " + peer1 + " port 4711 [preauth]", want: "-"}},
	})
}

func TestAuthNone(t *testing.T) {
	const none = "Failed none for invalid user a from " + peer1 + " port 4711 ssh2"
	pw := password("invalid user a", peer1)
	run(t, map[string][]step2{
		"after Invalid user": {
			{pid: 1, text: "Invalid user a from " + peer1 + " port 4711", want: "FAIL " + peer1},
			{pid: 1, text: none, want: "-"},
			{pid: 1, text: pw, want: "-"},
			{pid: 1, text: none, want: "-"},
			{pid: 1, text: pw, want: "FAIL " + peer1},
		},
		// A user who is not allowed has no "Invalid user" line.
		"first of all": {{pid: 1, text: none, want: "FAIL " + peer1}, {pid: 1, text: pw, want: "-"}, {pid: 1, text: pw, want: "FAIL " + peer1}},
	})
}

// Forged lines must not hide real ones (design §3.1).
func TestAuthForged(t *testing.T) {
	pw, end := password("root", peer1), closedBy("root", peer1)
	run(t, map[string][]step2{
		"forged lines first": {
			{pid: 7, forged: true, text: "Invalid user a from " + peer1 + " port 4711", want: "FAIL " + peer1},
			{pid: 7, text: password("invalid user a", peer1), want: "FAIL " + peer1},
			{pid: 7, forged: true, text: password("root", peer1), want: "FAIL " + peer1},
		},
		"forged close": {
			{pid: 8, forged: true, text: end, want: "FAIL " + peer1},
			{pid: 8, text: end, want: "FAIL " + peer1},
		},
		"late address in a forged end": {
			{pid: 9, text: cert("Failed", "root", peer1), want: "FAIL ?"},
			{pid: 9, forged: true, text: end, want: "FAIL " + peer1},
		},
		"forged end of a real connection": {
			{pid: 9, text: connectionFrom(peer1), want: "-"},
			{pid: 9, text: pw, want: "FAIL " + peer1},
			{pid: 9, forged: true, text: end, want: "-"}, // explained
			{pid: 9, forged: true, text: closedBy("root", peer2), want: "FAIL " + peer2},
			{pid: 9, forged: true, text: accepted("root", peer2), want: "SUCC " + peer2},
			{pid: 9, forged: true, text: "Connection from " + peer2 + " port 1 on 192.0.2.1 port 22", want: "-"},
			{pid: 9, text: cert("Failed", "root", peer1), want: "FAIL " + peer1}, // still known
			{pid: 9, text: end, want: "-"},
		},
		"forged state explains nothing real": {
			{pid: 10, forged: true, text: pw, want: "FAIL " + peer1},
			{pid: 10, text: end, want: "FAIL " + peer1},
			{pid: 10, text: cert("Failed", "root", peer1), want: "FAIL ?"},
		},
	})
}

func pam(module, service, user string) string {
	return "pam_" + module + "(" + service + ":auth): authentication failure; logname=a uid=1000 euid=0 tty=/dev/pts/0 ruser=a rhost=  user=" + user
}

func summary(user string) string {
	return "   " + user + " : 3 incorrect password attempts ; PWD=/home/a ; USER=root ; COMMAND=/usr/bin/id"
}

// In auth.log, sudo writes no PID, and the line of PAM of su has none.
func TestAuthWithoutPID(t *testing.T) {
	const success = "   a : PWD=/home/a ; USER=root ; COMMAND=/usr/bin/id"
	line := func(after time.Duration, program string, pid int, text, want string) step2 {
		return step2{after: after, program: program, pid: pid, forged: true, text: text, want: want}
	}
	sudo := func(after time.Duration, text, want string) step2 { return line(after, "sudo", 0, text, want) }
	run(t, map[string][]step2{
		"one run": {sudo(0, pam("unix", "sudo", "a"), "FAIL ?"), sudo(0, summary("a"), "-"), sudo(0, summary("a"), "FAIL ?")},
		"two runs at once": {
			sudo(0, pam("unix", "sudo", "a"), "FAIL ?"), sudo(0, pam("unix", "sudo", "a"), "FAIL ?"),
			sudo(0, summary("a"), "-"), sudo(0, summary("a"), "-"), sudo(0, summary("a"), "FAIL ?"),
		},
		"2 minutes":          {sudo(0, pam("unix", "sudo", "a"), "FAIL ?"), sudo(2*time.Minute, summary("a"), "-")},
		"later":              {sudo(0, pam("unix", "sudo", "a"), "FAIL ?"), sudo(2*time.Minute+time.Second, summary("a"), "FAIL ?")},
		"other user":         {sudo(0, pam("unix", "sudo", "a"), "FAIL ?"), sudo(0, summary("b"), "FAIL ?")},
		"success in between": {sudo(0, pam("unix", "sudo", "a"), "FAIL ?"), sudo(0, success, "SUCC ?"), sudo(0, summary("a"), "FAIL ?")},
		"su": {
			line(0, "su", 0, pam("unix", "su", "root"), "FAIL ?"),
			line(0, "su", 500, "FAILED SU (to root) a on pts/0", "-"),
			line(0, "su", 501, "FAILED SU (to root) a on pts/0", "FAIL ?"),
		},
		"su is not sudo": {sudo(0, pam("unix", "sudo", "a"), "FAIL ?"), line(0, "su", 500, "FAILED SU (to a) a on pts/0", "FAIL ?")},
	})
}

// A stack can have several modules, and each one logs the same attempt.
func TestAuthPAMModules(t *testing.T) {
	line := func(after time.Duration, pid int, text, want string) step2 {
		return step2{after: after, program: "sudo", pid: pid, text: text, want: want}
	}
	for _, pid := range []int{0, 12} {
		run(t, map[string][]step2{
			"second module": {line(0, pid, pam("unix", "sudo", "a"), "FAIL ?"), line(0, pid, pam("sss", "sudo", "a"), "-")},
			"module alone":  {line(0, pid, pam("sss", "sudo", "a"), "FAIL ?")},
			"two attempts": {
				line(0, pid, pam("unix", "sudo", "a"), "FAIL ?"), line(0, pid, pam("sss", "sudo", "a"), "-"),
				line(0, pid, pam("unix", "sudo", "a"), "FAIL ?"), line(0, pid, pam("sss", "sudo", "a"), "-"),
			},
			"much later": {line(0, pid, pam("unix", "sudo", "a"), "FAIL ?"), line(3*time.Minute, pid, pam("sss", "sudo", "a"), "FAIL ?")},
		})
	}
	e := NewAuth().Parse(record("sudo", 1, "pam_sss(sudo:auth): authentication failure; logname=a uid=1000 euid=0 tty= ruser=a rhost= user=a"))
	if got := describe(e); got != `failure service=sudo method=password user="a" uid=1000` {
		t.Errorf("pam_sss: %s", got)
	}
	// The uid is that of the caller. Without a name it is nobody's.
	e = NewAuth().Parse(record("sudo", 1, "pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 tty= ruser= rhost="))
	if got := describe(e); strings.Contains(got, "uid=") {
		t.Errorf("no name: %s", got)
	}
}

func TestAuthFields(t *testing.T) {
	for line, want := range map[string]string{
		"Failed " + strings.Repeat("m", 40) + " for root from " + peer1 + " port 5 ssh2": strings.Repeat("m", 40),
		"Failed " + strings.Repeat("m", 41) + " for root from " + peer1 + " port 5 ssh2": "other",
		"Failed Pass!word for root from " + peer1 + " port 5 ssh2":                       "other",
		"Accepted a.b@c,d_e-f for root from " + peer1 + " port 5 ssh2":                   "a.b@c,d_e-f",
		"Failed keyboard-interactive/pam for root from " + peer1 + " port 5 ssh2":        "keyboard-interactive",
	} {
		e := NewAuth().Parse(sshd(1, line))
		valid(t, e)
		if got := e.GetAuth().GetMethod(); got != want {
			t.Errorf("%q: method %q, want %q", line, got, want)
		}
	}
	// A uid is set only where the line names one, and root has one too.
	for text, want := range map[string]string{
		"pam_unix(login:session): session opened for user root(uid=0) by LOGIN(uid=0)": `success service=login method=none user="root" uid=0`,
		"pam_unix(login:session): session opened for user root by LOGIN(uid=0)":        `success service=login method=none user="root"`,
	} {
		if got := describe(NewAuth().Parse(record("login", 1, text))); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
	// sudo-rs writes two spaces.
	e := NewAuth().Parse(record("sudo", 9, "alice :  PWD=/home/a ; USER=root ; COMMAND=/usr/bin/id"))
	if got := describe(e); got != `success service=sudo method=none user="alice"` {
		t.Errorf("sudo-rs: %s", got)
	}
}

// Records of a Debian 13 VM (OpenSSH 10.0, sudo 1.9), as journald and auth.log
// have them: every attempt once, from the addresses that made it.
func TestAuthVM(t *testing.T) {
	ssh := []string{
		"failure alice 127.0.0.1", "success alice 127.0.0.1", "failure alice ::1", "failure nobodyhere 127.0.0.1", "failure root 127.0.0.1",
		"failure alice 127.0.0.1", "success alice 127.0.0.1", "failure alice ::1", "failure nobodyhere 127.0.0.1", "failure root 127.0.0.1",
		"failure root from 198.51.100.1 port 22 127.0.0.1", "failure x from 198.51.100.1 port 5 ssh2 127.0.0.1", "failure  127.0.0.1",
		"failure " + strings.Repeat("A", 64) + " 127.0.0.1", "failure alice 127.0.0.1", "failure alice 127.0.0.1",
		"failure evil 198.51.100.1 port 22 127.0.0.1",
		"failure root ", "failure alice ", // su
	}
	sudo := []string{"failure alice ", "failure alice ", "failure alice ", "failure alice ", "success alice "}
	for file, want := range map[string][]string{
		"sshd-journal": ssh,
		"sshd-authlog": ssh,
		"sudo-journal": sudo,
		// The run with three wrong passwords, and the one of the user who set the test up.
		"sudo-authlog": {"failure alice ", "success tester ", "failure alice ", "failure alice ", "success alice "},
	} {
		if got := replay(t, "testdata/vm/"+file+".txt"); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", file, got, want)
		}
	}
}

var (
	vmJournal = regexp.MustCompile(`^([a-z-]+)\[(\d+)\]: (.*)$`)
	vmAuthLog = regexp.MustCompile(`^(\S+) \S+ ([^ :\[]+)(?:\[(\d+)\])?: (.*)$`)
)

func replay(t *testing.T, file string) (got []string) {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a := NewAuth()
	s := bufio.NewScanner(f)
	for s.Scan() {
		var r *source.Record
		if m := vmJournal.FindStringSubmatch(s.Text()); m != nil {
			pid, _ := strconv.Atoi(m[2])
			r = record(m[1], pid, m[3])
			if m[1] == "sudo" || m[1] == "su" {
				r.Trust = source.TrustForgeable
			}
		} else if m := vmAuthLog.FindStringSubmatch(s.Text()); m != nil {
			pid, _ := strconv.Atoi(m[3])
			r = record(m[2], pid, m[4])
			r.Source, r.Trust = "/var/log/auth.log", source.TrustForgeable
			if r.Time, err = time.Parse(time.RFC3339Nano, m[1]); err != nil {
				t.Fatal(err)
			}
		} else {
			t.Fatalf("bad line %q", s.Text())
		}
		if e := a.Parse(r); e != nil {
			outcome := strings.ToLower(e.GetAuth().GetOutcome().String()[len("AUTH_OUTCOME_"):])
			got = append(got, outcome+" "+e.GetUser().GetName()+" "+e.GetSrc().GetIp())
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

// A forged line must not even make real state expire.
func TestAuthForgedTime(t *testing.T) {
	run(t, map[string][]step2{
		"late forged line": {
			{pid: 7, text: password("root", peer1), want: "FAIL " + peer1},
			{after: time.Hour, pid: 7, forged: true, text: closedBy("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: closedBy("root", peer1), want: "-"},
		},
	})
}

// The methods that sshd logs without text after "ssh2": with two addresses in
// the form of sshd, the last one is the peer's, and it cannot be wrong.
func TestAuthMethods(t *testing.T) {
	forged := "x from " + fake + " port 5 ssh2: y"
	for _, method := range []string{"password", "keyboard-interactive/pam", "none", "publickey", "hostbased", "gssapi-with-mic", "gssapi-keyex", "unknown"} {
		certain := method == "password" || method == "keyboard-interactive/pam" || method == "none"
		two := "FAIL ?"
		other := "FAIL ?"
		if certain {
			two, other = "FAIL "+peer1, "FAIL "+peer2
		}
		line := "Failed " + method + " for invalid user " + forged + " from " + peer1 + " port 4711 ssh2"
		one := "Failed " + method + " for invalid user a from "
		run(t, map[string][]step2{
			method + ", two addresses":       {{pid: 1, text: line, want: two}},
			method + ", end cut":             {{pid: 1, text: one + peer1 + " po", want: "FAIL ?"}},
			method + ", cut after the colon": {{pid: 1, text: one + peer1 + " port 1 ssh2:", want: "FAIL " + peer1}},
			method + ", reused PID": {
				{pid: 1, text: password("root", peer1), want: "FAIL " + peer1},
				{pid: 1, text: one + peer2 + " port 4711 ssh2", want: other},
			},
		})
	}
	run(t, map[string][]step2{
		// Nothing follows "ssh2" in a line of these methods: this one is not one.
		"text after the last address": {{pid: 1, text: "Failed password for x from " + fake + " port 5 ssh2: z from " + peer1 + " port 1 ssh2: y", want: "FAIL ?"}},
	})
}

func TestAuthPairTime(t *testing.T) {
	line := func(after time.Duration, module, want string) step2 {
		return step2{after: after, program: "sudo", pid: 3, text: pam(module, "sudo", "a"), want: want}
	}
	run(t, map[string][]step2{
		"2 minutes": {line(0, "unix", "FAIL ?"), line(2*time.Minute, "sss", "-")},
		"later":     {line(0, "unix", "FAIL ?"), line(2*time.Minute+time.Second, "sss", "FAIL ?")},
	})
}
