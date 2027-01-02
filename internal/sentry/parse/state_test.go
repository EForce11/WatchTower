package parse

import (
	"slices"
	"strings"
	"testing"
)

func tooMany(user, addr string) string {
	return "Disconnecting authenticating user " + user + " " + addr + " port 4711: Too many authentication failures [preauth]"
}

func connection(addr string) string {
	return "Connection from " + addr + ` port 4711 on 192.0.2.1 port 22 rdomain ""`
}

// A connection can end with sshd giving up: a client that offers more keys than
// MaxAuthTries leaves no other line.
func TestAuthTooMany(t *testing.T) {
	const reason = "Change of username or service not allowed: "
	run(t, map[string][]step2{
		"only line": {
			{pid: 1, text: "error: maximum authentication attempts exceeded for root from " + peer1 + " port 4711 ssh2 [preauth]", want: "-"},
			{pid: 1, text: tooMany("root", peer1), want: "FAIL " + peer1},
		},
		"after failures":      {{pid: 1, text: password("root", peer1), want: "FAIL " + peer1}, {pid: 1, text: tooMany("root", peer1), want: "-"}},
		"address in the name": {{pid: 1, text: tooMany("a "+fake+" port 5", peer1), want: "FAIL " + peer1}},
		// With an empty name and service, the client has room for an address and
		// the words at the end.
		"never for an unknown user": {{pid: 1, text: "Disconnecting invalid user  " + peer1 + " port 4711: " + reason + "(,) -> (x " + fake + " port 5: Too many authentication failures [preauth]", want: "-"}},
		"no other reason":           {{pid: 1, text: "Disconnecting authenticating user root " + peer1 + " port 4711: " + reason + "(root,ssh-connection) -> (a,b) [preauth]", want: "-"}},
		"long":                      {{pid: 1, text: tooMany(strings.Repeat("u", 300), peer1), want: "FAIL ?"}},
	})
}

func TestAuthConnectionFrom(t *testing.T) {
	run(t, map[string][]step2{
		"any user": {
			{pid: 7, text: connection(peer1), want: "-"},
			{pid: 7, text: cert("Failed", "root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: cert("Failed", "alice", peer1), want: "FAIL " + peer1},
			{pid: 7, text: closedBy("root", peer1), want: "-"},
		},
		"its close is the first failure": {{pid: 7, text: connection(peer1), want: "-"}, {pid: 7, text: closedBy("root", peer1), want: "FAIL " + peer1}},
		"a long close":                   {{pid: 7, text: connection(peer1), want: "-"}, {pid: 7, text: closedOfLength(301), want: "FAIL " + peer1}},
		"ends with a login": {
			{pid: 7, text: connection(peer1), want: "-"},
			{pid: 7, text: accepted("root", peer1), want: "SUCC " + peer1},
			{pid: 7, text: cert("Failed", "root", peer1), want: "FAIL ?"},
		},
	})
}

// An event without an address does not end the matter.
func TestAuthLateAddress(t *testing.T) {
	const none = "Failed none for invalid user a from " + peer1
	run(t, map[string][]step2{
		"one more": {
			{pid: 7, text: cert("Failed", "root", peer1), want: "FAIL ?"},
			{pid: 7, text: tooMany("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: tooMany("root", peer1), want: "FAIL " + peer1}, // another connection
		},
		"not if the close has none": {{pid: 7, text: cert("Failed", "root", peer1), want: "FAIL ?"}, {pid: 7, text: closedOfLength(301), want: "-"}},
		"not if an event had one": {
			{pid: 7, text: cert("Failed", "root", peer1), want: "FAIL ?"},
			{pid: 7, text: password("root", peer1), want: "FAIL " + peer1},
			{pid: 7, text: closedBy("root", peer1), want: "-"},
		},
		// The second line has an address but gives no event.
		"a line without event does not count": {
			{pid: 7, text: none + " po", want: "FAIL ?"},
			{pid: 7, text: password("invalid user a", peer1), want: "-"},
			{pid: 7, text: closedBy("a", peer1), want: "FAIL " + peer1},
		},
	})
}

// The PID of an ended connection is used again.
func TestAuthReusedPID(t *testing.T) {
	first := step2{pid: 7, text: password("root", peer1), want: "FAIL " + peer1}
	run(t, map[string][]step2{
		"after sshd gave up": {first, {pid: 7, text: tooMany("root", peer1), want: "-"}, {pid: 7, text: cert("Failed", "root", peer2), want: "FAIL ?"}},
		"after a close":      {first, {pid: 7, text: closedBy("root", peer1), want: "-"}, {pid: 7, text: cert("Failed", "root", peer2), want: "FAIL ?"}},
		// A short end line corrects what is remembered, and ends it.
		"seen at the end": {first, {pid: 7, text: tooMany("root", peer2), want: "FAIL " + peer2}, {pid: 7, text: cert("Failed", "root", peer2), want: "FAIL ?"}},
	})
}

// In auth.log, with rootpw or targetpw, PAM names root and the summary of sudo
// names the caller.
func TestAuthCallerWithoutPID(t *testing.T) {
	sudo := func(text, want string) step2 { return step2{program: "sudo", forged: true, text: text, want: want} }
	su := func(pid int, text, want string) step2 {
		return step2{program: "su", pid: pid, forged: true, text: text, want: want}
	}
	run(t, map[string][]step2{
		"rootpw":             {sudo(pam("unix", "sudo", "root"), "FAIL ?"), sudo(summary("a"), "-"), sudo(summary("a"), "FAIL ?")},
		"success clears":     {sudo(pam("unix", "sudo", "root"), "FAIL ?"), sudo("a : PWD=/ ; USER=root ; COMMAND=/bin/id", "SUCC ?"), sudo(summary("a"), "FAIL ?")},
		"su":                 {su(0, pam("unix", "su", "root"), "FAIL ?"), su(5, "FAILED SU (to root) a on pts/0", "-")},
		"su, success clears": {su(0, pam("unix", "su", "root"), "FAIL ?"), su(5, "(to root) a on pts/0", "SUCC ?"), su(6, "FAILED SU (to root) a on pts/0", "FAIL ?")},
		"su, other caller":   {su(0, pam("unix", "su", "root"), "FAIL ?"), su(5, "FAILED SU (to root) b on pts/0", "FAIL ?")},
		"no ruser": {
			sudo("pam_unix(sudo:auth): authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=  user=a", "FAIL ?"),
			sudo(summary("a"), "-"),
		},
	})
}

// Lines of sshd 10.0 under attack: certificates with an address in their ID,
// and more keys than MaxAuthTries.
func TestAuthE2E(t *testing.T) {
	const at1 = "failure alice 127.0.0.1"
	for file, want := range map[string][]string{
		"cert-verbose":  {at1, at1, at1, at1, at1, at1},
		"cert-maxauth1": {"failure alice ", at1},
		"keys":          {at1},
	} {
		if got := replay(t, "testdata/e2e/"+file+".txt"); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", file, got, want)
		}
	}
}
