package link

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/EForce11/WatchTower/internal/testenv/fakecore"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

func TestReconnectDelay(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.SetDown(true)
		f.run()
		time.Sleep(30 * time.Minute)
		dials := f.dialed()
		want := time.Second
		for i := range min(len(dials)-1, 12) {
			wantAbout(f.T, dials[i+1].Sub(dials[i]), want)
			want = min(2*want, 5*time.Minute)
		}
		if len(dials) < 10 || len(dials) > 16 {
			f.Fatalf("%d attempts in half an hour", len(dials))
		}
		if n := strings.Count(f.log.String(), "level=WARN"); n != 1 {
			f.Fatalf("%d warnings for one reason, want one", n)
		}
		f.core.SetDown(false)
		time.Sleep(10 * time.Minute)
		wantNext := func(want time.Duration) {
			f.Helper()
			n, cut := len(f.dialed()), time.Now()
			f.core.CloseConnections()
			f.until("another connection", func() bool { return len(f.dialed()) > n })
			wantAbout(f.T, f.dialed()[n].Sub(cut)-settle/2, want)
		}
		wantNext(time.Second) // it had worked for more than a minute
		time.Sleep(10 * time.Second)
		wantNext(2 * time.Second) // it had not
		time.Sleep(time.Minute)
		wantNext(time.Second)
	})
}

// Every part notices that the connection is gone, but it is one reason.
func TestLostConnectionIsLoggedOnce(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.run()
		time.Sleep(time.Minute)
		f.core.CloseConnections()
		time.Sleep(time.Minute)
		log := f.log.String()
		if n := strings.Count(log, "level=WARN"); n != 1 || !strings.Contains(log, "Unavailable") {
			f.Fatalf("%d warnings, want one with the reason", n)
		}
	})
}

func TestRefusedSensor(t *testing.T) {
	bubble(t, func(f *fixture) {
		no := func(context.Context) error { return status.Error(codes.PermissionDenied, "revoked") }
		for _, m := range []string{"Heartbeat", "StreamEvents", "CommandStream"} {
			f.core.Hook(m, no)
		}
		f.run()
		time.Sleep(3 * time.Minute)
		for _, m := range []string{"Heartbeat", "StreamEvents", "CommandStream"} {
			if n := f.calls(m); n != 1 {
				f.Fatalf("%d calls of %s in 3 minutes, want one", n, m)
			}
		}
		if !strings.Contains(f.log.String(), "enroll it again") {
			f.Fatal("the log does not say what to do")
		}
		// A new identity is tried at once.
		f.core.Hook("Heartbeat", nil)
		f.enroll(2, "agent-2")
		time.Sleep(6 * time.Second)
		if h := f.core.Heartbeats(); len(h) != 1 || h[0].GetAgentId() != "agent-2" {
			f.Fatalf("heartbeats %v", h)
		}
	})
}

func TestPartsAreIndependent(t *testing.T) {
	methods := []string{"Heartbeat", "StreamEvents", "CommandStream"}
	for _, broken := range methods {
		for _, how := range []string{"fails", "hangs", "refuses"} {
			t.Run(broken+" "+how, func(t *testing.T) {
				bubble(t, func(f *fixture) {
					f.core.Hook(broken, func(ctx context.Context) error {
						switch how {
						case "fails":
							return status.Error(codes.Unavailable, "the database is away")
						case "refuses":
							return status.Error(codes.PermissionDenied, "no")
						}
						<-ctx.Done()
						return ctx.Err()
					})
					f.run()
					f.add(3000)
					go f.core.SendCommand(command("c1"))
					time.Sleep(5 * time.Minute)
					if got := len(f.arrived()); broken != "StreamEvents" && got != 3000 {
						f.Errorf("%d events", got)
					}
					if got := len(f.core.Results()); broken != "CommandStream" && got != 1 {
						f.Errorf("%d results", got)
					}
					if got := len(f.core.Heartbeats()); broken != "Heartbeat" && got < 10 {
						f.Errorf("%d heartbeats", got)
					}
					if got := len(f.dialed()); got != 1 {
						f.Errorf("%d connections, want one", got)
					}
					// A command stream without a command looks like one that hangs.
					if broken+how != "CommandStreamhangs" && strings.Count(f.log.String(), "level=WARN") != 1 {
						f.Errorf("want one warning")
					}
					f.core.Hook(broken, nil)
					f.core.CloseConnections() // for what hangs
					f.until("the command", func() bool { return len(f.core.Results()) == 1 })
					f.wantAll()
				})
			})
		}
	}
}

func TestIdentityProblems(t *testing.T) {
	bubble(t, func(f *fixture) {
		link := filepath.Join(f.link.StateDir, "identity")
		f.must(os.Remove(link))
		f.run()
		f.add(10)
		time.Sleep(time.Hour)
		if n := strings.Count(f.log.String(), "not enrolled"); n != 1 || len(f.dialed()) != 0 {
			f.Fatalf("logged %d times, %d connections", n, len(f.dialed()))
		}
		f.enroll(2, "agent-2")
		f.must(os.WriteFile(filepath.Join(link, "agent.crt"), []byte("broken"), 0o600))
		time.Sleep(time.Hour)
		if n := strings.Count(f.log.String(), "agent.crt"); n != 1 || len(f.dialed()) != 0 {
			f.Fatalf("logged %d times, %d connections", n, len(f.dialed()))
		}
		f.enroll(3, "agent-3")
		time.Sleep(6 * time.Second)
		if h := f.core.Heartbeats(); len(h) == 0 || h[0].GetAgentId() != "agent-3" {
			f.Fatalf("heartbeats %v", h)
		}
		// The identity of a running connection is replaced.
		f.enroll(4, "agent-4")
		time.Sleep(6 * time.Second)
		h := f.core.Heartbeats()
		if h[len(h)-1].GetAgentId() != "agent-4" {
			f.Fatalf("heartbeats %v", h)
		}
		f.add(1)
		f.until("the event", func() bool { return len(f.arrived()) == 11 })
		if b := f.core.Batches(); b[len(b)-1].GetAgentId() != "agent-4" {
			f.Fatalf("batch of %q", b[len(b)-1].GetAgentId())
		}
		// Also while the next attempt is minutes away.
		f.core.SetDown(true)
		time.Sleep(time.Hour)
		f.core.SetDown(false)
		f.enroll(5, "agent-5")
		n := len(f.core.Heartbeats())
		time.Sleep(6 * time.Second)
		if h := f.core.Heartbeats(); len(h) == n || h[len(h)-1].GetAgentId() != "agent-5" {
			f.Fatal("the new identity waits for the old delay")
		}
		f.wantAll()
	})
}

func TestServerName(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.link.ServerName = "other.test"
		f.run()
		time.Sleep(time.Minute)
		if len(f.core.Calls()) != 0 || !strings.Contains(f.log.String(), "other.test") {
			f.Fatal("the name of the configuration was not checked")
		}
		f.stop()
		f.link.ServerName = "127.0.0.1" // also in the certificate
		f.run()
		f.until("a heartbeat", func() bool { return len(f.core.Heartbeats()) > 0 })
	})
}

func TestHeartbeat(t *testing.T) {
	bubble(t, func(f *fixture) {
		const reason = "permission denied"
		var broken atomic.Bool
		f.link.Sources = func() []*synapsev1.SourceState {
			if broken.Load() {
				return []*synapsev1.SourceState{{Name: "journald", Reason: reason}}
			}
			return []*synapsev1.SourceState{{Name: "journald", Ok: true}}
		}
		f.link.RuleVersion = func() uint64 { return 7 }
		f.run()
		time.Sleep(time.Second)
		if len(f.core.Heartbeats()) != 1 {
			f.Fatal("no heartbeat at once")
		}
		h := f.core.Heartbeats()[0]
		if h.GetAgentVersion() != "1.2.3" || h.GetRuleVersion() != 7 || !h.GetSources()[0].GetOk() ||
			h.GetCollectorTier() != synapsev1.CollectorTier_COLLECTOR_TIER_C || h.GetTimestamp() == nil {
			f.Fatalf("heartbeat %v", h)
		}
		time.Sleep(10 * time.Minute)
		if n := len(f.core.Heartbeats()); n != 21 {
			f.Fatalf("%d heartbeats in 10 minutes, want 21", n)
		}
		broken.Store(true)
		time.Sleep(6 * time.Second)
		hs := f.core.Heartbeats()
		if len(hs) != 22 || hs[21].GetSources()[0].GetReason() != reason {
			f.Fatalf("%d heartbeats after a change", len(hs))
		}
		for range 600 { // a source that comes and goes
			broken.Store(!broken.Load())
			time.Sleep(100 * time.Millisecond)
		}
		if n := len(f.core.Heartbeats()) - 22; n > 13 {
			f.Fatalf("%d heartbeats in a minute", n)
		}
	})
}

func TestRenewalIsLogged(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_CERT_RENEWAL_REQUIRED)
		f.add(10)
		f.run()
		time.Sleep(time.Hour)
		if n := strings.Count(f.log.String(), "expires soon"); n != 1 {
			f.Fatalf("logged %d times", n)
		}
		f.wantAll()
	})
}

func TestDeadConnection(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.run()
		time.Sleep(time.Hour)
		if n := len(f.dialed()); n != 1 {
			f.Fatalf("%d connections in an idle hour, want one", n)
		}
		f.unplug()
		f.plug() // for the next connection
		f.add(10)
		time.Sleep(65 * time.Second)
		if n := len(f.dialed()); n != 2 {
			f.Fatalf("%d connections after the first one died, want 2", n)
		}
		f.wantAll()
	})
}

// A Core that takes connections and never says anything.
func TestMuteCore(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.unplug()
		f.run()
		f.add(10)
		time.Sleep(10 * time.Minute)
		if n := len(f.dialed()); n < 3 || n > 20 {
			f.Fatalf("%d connections in 10 minutes", n)
		}
		f.plug()
		f.wantAll()
	})
}

func TestTextOfCoreIsQuotedAndCut(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.core.Hook("Heartbeat", func(context.Context) error {
			return status.Error(codes.Internal, "\x1b[31m\nlevel=ERROR forged "+strings.Repeat("x", 5000))
		})
		f.run()
		time.Sleep(time.Minute)
		log := f.log.String()
		if !strings.Contains(log, "forged") || strings.ContainsRune(log, '\x1b') || strings.Contains(log, "\nlevel=ERROR") || len(log) > 2000 {
			f.Fatalf("log: %.3000q", log)
		}
	})
}

func TestConfigurationIsNeeded(t *testing.T) {
	if err := (&Link{}).Run(t.Context()); err == nil {
		t.Fatal("a Link without an address ran")
	}
}

func TestExpiredCertificate(t *testing.T) {
	for _, mine := range []bool{true, false} { // whose clock says so
		bubble(t, func(f *fixture) {
			end := time.Now().Add(-24 * time.Hour)
			if !mine {
				end = time.Now().Add(time.Hour)
			}
			f.enrollWith(2, "agent-1", func(c *x509.Certificate) {
				c.NotBefore, c.NotAfter = end.Add(-48*time.Hour), end
			})
			if !mine {
				f.core.Clock(func() time.Time { return time.Now().Add(48 * time.Hour) })
			}
			f.run()
			time.Sleep(50 * time.Minute)
			most := 14 // one in 5 minutes
			if !mine {
				most = 24 // chance decides whether gRPC sees why it was refused, so the 5 minutes can begin later
			}
			if n := len(f.dialed()); n > most {
				f.Errorf("%d attempts in 50 minutes", n)
			}
			if f.logged("enroll it again") == 0 {
				f.Error("the log does not say what to do")
			}
			if got := f.logged("has expired") > 0; got != mine {
				f.Errorf("the own clock is blamed: %v", got)
			}
			f.core.Clock(nil)
			f.enroll(3, "agent-3")
			time.Sleep(6 * time.Second)
			if len(f.core.Heartbeats()) == 0 {
				f.Error("the new certificate is not used")
			}
		})
	}
}

// A path can have any bytes, but a heartbeat cannot.
func TestTextOfSources(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.link.Sources = func() []*synapsev1.SourceState {
			return []*synapsev1.SourceState{
				{Name: "docker", Reason: "open /var/log/\xff.log: permission denied"},
				{Name: strings.Repeat("ü", 100), Reason: strings.Repeat("ß", 1000), Ok: true},
			}
		}
		f.run()
		time.Sleep(65 * time.Second)
		h := f.core.Heartbeats()
		if len(h) != 3 {
			f.Fatalf("%d heartbeats in a minute", len(h))
		}
		src := h[0].GetSources()
		if src[0].GetReason() != "open /var/log/\uFFFD.log: permission denied" || src[0].GetOk() {
			f.Errorf("source %v", src[0])
		}
		if src[1].GetName() != strings.Repeat("ü", 32) || src[1].GetReason() != strings.Repeat("ß", 128) || !src[1].GetOk() {
			f.Errorf("source %v", src[1])
		}
	})
}

// gRPC waits without a word for a place for a stream.
func TestTooFewStreams(t *testing.T) {
	for n := range uint32(3) {
		synctest.Test(t, func(t *testing.T) {
			f := fixtureWith(t, fakecore.Options{MaxStreams: n + 1})
			f.add(100)
			f.run()
			time.Sleep(10 * time.Minute)
			waits := 0
			for _, part := range []string{"heartbeat", "events", "commands"} {
				if f.logged("trying again: "+part+`"`) > 0 && f.logged("too few streams") > 0 {
					waits++
				}
			}
			if want := 2 - int(n); waits < want {
				f.Errorf("%d streams: the log names %d parts that wait, want %d", n+1, waits, want)
			}
		})
	}
}

// realFixture uses sockets and the real clock.
func realFixture(t *testing.T) *fixture {
	f := newFixture(t)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	f.must(err)
	f.core = fakecore.Start(t, fakecore.Options{Listener: l})
	f.link.Address, f.link.dial = f.core.Address(), nil
	f.enroll(2, "agent-1")
	return f
}

func TestNoProxyFromTheEnvironment(t *testing.T) {
	var asked atomic.Int32
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer p.Close()
	t.Setenv("HTTPS_PROXY", p.URL)
	f := realFixture(t)
	// This is this host too, but not for the rule that it needs no proxy.
	f.link.Address = strings.Replace(f.core.Address(), "127.0.0.1", "0.0.0.0", 1)
	f.run()
	for end := time.Now().Add(10 * time.Second); len(f.core.Heartbeats()) == 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if asked.Load() != 0 || len(f.core.Heartbeats()) == 0 {
		t.Fatalf("the proxy was asked %d times, %d heartbeats", asked.Load(), len(f.core.Heartbeats()))
	}
}

// gRPC connects again at once if a call comes while the lost connection is not
// closed yet. That would go around the delay.
func TestNoConnectionWithoutDelay(t *testing.T) {
	bubble(t, func(f *fixture) {
		f.run()
		time.Sleep(10*time.Minute - 100*time.Millisecond) // the next heartbeat is due in 100 ms
		cut := time.Now()
		f.core.CloseConnections()
		f.until("another connection", func() bool { return len(f.dialed()) > 1 })
		wantAbout(f.T, f.dialed()[1].Sub(cut)-settle/2, time.Second)
	})
}
