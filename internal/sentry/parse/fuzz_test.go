package parse

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// vis escapes a string as OpenSSH does before it logs it (log.c).
func vis(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < ' ' || c >= 0x7f:
			fmt.Fprintf(&b, `\%03o`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func head(s string, n int) string { return s[:min(len(s), n)] }

// escaped is a message as one process of sshd passes it on.
func escaped(msg string) string { return head(vis(head(msg, 1023)), 1023) }

// logged is a message as it arrives: syslog cuts it at 500 bytes, and journald
// removes the spaces at the end. A child of sshd writes through its parent,
// which escapes the message again and marks it.
func logged(msg string, child bool) (line string, whole bool) {
	if child {
		msg = escaped(msg) + " [preauth]"
	}
	line = escaped(msg)
	return strings.TrimRight(head(line, 500), " "), len(line) <= 500
}

type kind uint8

const (
	plain kind = iota // the address is certain, and last
	extra             // text of the client can follow the address
	child             // escaped twice, the address last
)

// formats are the messages of sshd with an address. {U} is the user name, {X}
// other text of the client, {A} the address.
var formats = []struct {
	message string
	kind    kind
}{
	{"Failed password for {U} from {A} port 4711 ssh2", plain},
	{"Failed password for invalid user {U} from {A} port 4711 ssh2", plain},
	{"Accepted password for {U} from {A} port 4711 ssh2", plain},
	{"Failed keyboard-interactive/pam for invalid user {U} from {A} port 4711 ssh2", plain},
	{"Failed none for invalid user {U} from {A} port 4711 ssh2", plain},
	{"Invalid user {U} from {A} port 4711", plain},
	{"Accepted publickey for {U} from {A} port 4711 ssh2: ED25519 SHA256:AbCd", extra},
	{"Failed publickey for {U} from {A} port 4711 ssh2: ECDSA-SK SHA256:AbCd, signature count = 3", extra},
	{"Failed publickey for {U} from {A} port 4711 ssh2: RSA-CERT SHA256:AbCd ID {X} (serial 0) CA RSA SHA256:EfGh", extra},
	{`Failed hostbased for {U} from {A} port 4711 ssh2: RSA SHA256:AbCd, client user "{X}", client host "h"`, extra},
	{`Failed hostbased for {U} from {A} port 4711 ssh2: RSA SHA256:AbCd, client user "c", client host "{X}"`, extra},
	{"Accepted gssapi-with-mic for {U} from {A} port 4711 ssh2: {X}", extra},
	{"Connection closed by invalid user {U} {A} port 4711", child},
	{"Connection reset by authenticating user {U} {A} port 4711", child},
	{"Disconnected from invalid user {U} {A} port 4711", child},
	{"Connection from authenticating user {U} {A} port 4711 timed out", child},
}

var (
	// The last address in the form in which sshd writes it.
	lastFrom  = regexp.MustCompile(`(?s)^.* from (\S+) port \d+ ssh2(?::.*| \[preauth\])?$`)
	anyFrom   = regexp.MustCompile(` from (\S+) port \d+ ssh2`)
	afterAddr = regexp.MustCompile(`^(?:$|:$|: | \[preauth\]$)`) // what can follow it
	endFrom   = regexp.MustCompile(` from (\S+) port \d+$`)
	beforeEnd = regexp.MustCompile(`(\S+) port \d+(?: timed out)?$`)
)

func FuzzAuth(f *testing.F) {
	const forged = "x from 198.51.100.1 port 5 ssh2"
	for _, name := range []string{"root", "", "has space", forged, forged + ": RSA SHA256:q", "a 198.51.100.1 port 22", "root\nFailed password for root", "invalid user x", "invalid user", "[preauth]", " [preauth]", strings.Repeat("\x80", 89) + " 198.51.100.1 port 22", strings.Repeat("\x80", 100), strings.Repeat("\\", 100), strings.Repeat("A", 2000)} {
		for i := range formats {
			f.Add(uint8(i), name, forged, false)
			f.Add(uint8(i), "root", name, true)
		}
	}
	f.Add(uint8(11), "0", "from 0 port 0 ssh2", false)
	for _, n := range []int{300, 400, 420, 900} {
		f.Add(uint8(8), "root", strings.Repeat("A", n)+" from 198.51.100.1 port 5 ssh2", false)
	}
	for _, line := range []string{
		"Failed password for invalid user root from 198.51.100.1 port 22 ssh2 from 203.0.113.9 port 4711 ssh2",
		"Failed publickey for root from 203.0.113.9 port 4711 ssh2: RSA-CERT SHA256:AbCd ID x from 198.51.100.1 port 5 ssh2",
		"Connection closed by invalid user a 198.51.100.1 port 22 203.0.113.9 port 4711 [preauth]",
	} {
		f.Add(uint8(0), line, "", false)
	}
	f.Add(uint8(0), "Failed 0 for a from 100.0.100.0 port 0 ssh2: from 0 port 0 ssh2", ":00", false)
	f.Fuzz(func(t *testing.T, i uint8, user, other string, v6 bool) {
		checkAnyLine(t, user+other)
		peer := "203.0.113.9"
		if v6 {
			peer = "2001:db8:1111:2222:3333:4444:5555:6666"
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
	var shaped []string
	for _, m := range anyFrom.FindAllStringSubmatchIndex(line, -1) {
		if afterAddr.MatchString(line[m[1]:]) {
			shaped = append(shaped, line[m[2]:m[3]])
		}
	}
	if len(shaped) == 1 {
		at = append(at, shaped[0])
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

// checkLineOfSSHD: of a line as it arrives from sshd, the address of the peer
// is reported, or none.
func checkLineOfSSHD(t *testing.T, i int, user, other, peer string) {
	format := formats[i]
	// The limits of the formats of sshd: %.100s, and %.200s of "invalid user …".
	name := head(user, 100)
	if format.kind == child {
		name = head(user, 200-len("authenticating user "))
	}
	other = head(other, 900)
	if strings.Contains(format.message, "client") {
		other = head(other, 100)
	}
	msg := strings.NewReplacer("{U}", name, "{X}", other, "{A}", peer).Replace(format.message)
	line, whole := logged(msg, format.kind == child)
	e := NewAuth().Parse(sshd(1, line))
	valid(t, e)
	got := e.GetSrc().GetIp()
	if got != "" && got != canonical(peer) {
		t.Errorf("%q: address %s, peer %s", line, got, peer)
	}
	if !whole {
		return
	}
	if e == nil {
		t.Errorf("%q: no event", line)
	}
	// sshd writes a space before the user name and before the other text.
	clientText := strings.Contains(" "+name+" "+other, " from ")
	switch {
	case got != "" || format.kind == extra && clientText, format.kind == child && len(line) > 300:
	default:
		t.Errorf("%q: no address", line)
	}
}

// canonical is the form in which an address is reported.
func canonical(s string) string {
	ip, _, _ := address(s, "1")
	return ip
}

// Where text of the client makes a line ambiguous, no address is reported.
func TestAuthAmbiguous(t *testing.T) {
	const forged = "x from 198.51.100.1 port 5 ssh2"
	for _, i := range []int{6, 7, 8, 9, 11} {
		msg := strings.NewReplacer("{U}", forged+": q", "{X}", forged+": ", "{A}", "203.0.113.9").Replace(formats[i].message)
		line, _ := logged(msg, false)
		e := NewAuth().Parse(sshd(1, line))
		if e == nil || e.Src != nil || e.Attrs["src_host"] != "" {
			t.Errorf("%q: %v", line, e)
		}
	}
}
