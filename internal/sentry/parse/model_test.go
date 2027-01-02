package parse

import (
	"flag"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"
)

var connections = flag.Int("connections", 1000, "connections per setting of TestAuthModel")

// TestAuthModel plays whole connections to sshd, with the lines that it writes
// at LogLevel INFO or VERBOSE for a client that chooses its user name and the
// ID of its certificate. Every connection gives a failure with the address of
// the client, and no event has another address. With lost, 30 % of them end
// without the last line; then the PID keeps its state, and only a wrong address
// is an error.
func TestAuthModel(t *testing.T) {
	for _, cfg := range []struct {
		maxAuthTries int
		verbose      bool
		pids         int // how soon a PID is used again
		lost         bool
	}{
		{6, false, 60, false}, {6, true, 60, false}, {1, false, 60, false},
		{1, false, 1 << 30, false}, {6, false, 1 << 30, false}, {6, true, 1 << 30, false}, {1, true, 1 << 30, false},
		{6, false, 60, true}, {6, true, 60, true}, {1, false, 60, true},
	} {
		t.Run(fmt.Sprintf("%+v", cfg), func(t *testing.T) {
			rnd := rand.New(rand.NewSource(3)) //nolint:gosec // repeatable
			a := NewAuth()
			now := at
			for c := range *connections {
				lines, peer, fails := connectionLines(rnd, cfg.maxAuthTries, cfg.verbose)
				lost := cfg.lost && rnd.Intn(10) < 3
				if lost {
					lines = lines[:len(lines)-1]
				}
				events, addresses := 0, 0
				for _, line := range lines {
					r := sshd(c%cfg.pids+1, line)
					r.Time = now
					e := a.Parse(r)
					if e == nil {
						continue
					}
					events++
					switch ip := e.GetSrc().GetIp(); ip {
					case "":
					case peer:
						addresses++
					default:
						t.Fatalf("connection %d: address %s, peer %s\n%.200s", c, ip, peer, line)
					}
				}
				if addresses == 0 && !lost || events > fails+2 {
					t.Fatalf("connection %d: %d events for %d failures, %d with the address\n%s", c, events, fails, addresses, strings.Join(lines, "\n"))
				}
				now = now.Add(time.Millisecond)
				if cfg.pids < 1000 {
					now = now.Add(time.Second)
				}
			}
		})
	}
}

// connectionLines returns the lines of one connection that fails to log in, the
// address of its client and the number of its attempts.
func connectionLines(rnd *rand.Rand, maxAuthTries int, verbose bool) (lines []string, peer string, fails int) {
	peer = "203.0.113." + strconv.Itoa(1+rnd.Intn(200))
	port := strconv.Itoa(1024 + rnd.Intn(60000))
	from := " from " + peer + " port " + port
	user, known, unknown := "root", true, ""
	if rnd.Intn(2) == 0 {
		known, unknown = false, "invalid user "
		user = []string{
			"a from 198.51.100.1 port 5 ssh2", "b 198.51.100.1 port 22",
			strings.Repeat("\x80", 89) + " 198.51.100.1 port 22",
			strings.Repeat("\x80", 80) + " 198.51.100.1 port 22 [preauth]" + strings.Repeat(" ", 70),
		}[rnd.Intn(4)]
	}
	add := func(msg string, child bool) {
		line, _ := logged(msg, child)
		lines = append(lines, line)
	}
	if verbose {
		add("Connection"+from+" on 192.0.2.1 port 22 rdomain \"\"", false)
	}
	if !known {
		add("Invalid user "+head(user, 100)+from, false)
	}
	attempts, onlyCertificate := 0, rnd.Intn(2) == 0
	for range 1 + rnd.Intn(7) {
		if fails >= maxAuthTries {
			break
		}
		if onlyCertificate || rnd.Intn(2) == 0 {
			// sshd logs these at INFO only for unknown users and from half of
			// MaxAuthTries on.
			if known && (verbose || attempts >= maxAuthTries/2) {
				add("Failed publickey for root"+from+" ssh2: ED25519-CERT SHA256:k ID x from 198.51.100.1 port 5 ssh2: RSA SHA256:q (serial 0) CA", false)
			}
		} else {
			add("Failed password for "+unknown+head(user, 100)+from+" ssh2", false)
			attempts++
		}
		fails++
	}
	who := "invalid user "
	if known {
		who = "authenticating user "
	}
	end := head(who+user, 200) + " " + peer + " port " + port
	if fails >= maxAuthTries {
		add("error: maximum authentication attempts exceeded for "+unknown+head(user, 100)+from+" ssh2", true)
		add("Disconnecting "+end+": Too many authentication failures", true)
	} else {
		add([]string{"Connection closed by ", "Connection reset by ", "Disconnected from "}[rnd.Intn(3)]+end, true)
	}
	return lines, peer, fails
}
