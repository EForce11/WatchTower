// Package proc_test sends signed commands to the server and the engine with the
// real Kill and KillTempMalware.
package proc_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/testenv"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/engine"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/server"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	applied = synapsev1.TurretResult_TURRET_RESULT_APPLIED
	failed  = synapsev1.TurretResult_TURRET_RESULT_FAILED
)

// prompt is how fast a command must be answered that nothing may hold up. It is
// long because the machine may be busy, but far below maxKillTime.
const prompt = 5 * time.Second

// turret is a server with an engine and everything they need.
type turret struct {
	sock        string
	eng         *engine.Engine
	auto, admin ed25519.PrivateKey
	ids         atomic.Int64
}

// newKey writes a public key to path and returns the private one.
func newKey(t *testing.T, path string) ed25519.PrivateKey {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(key ed25519.PrivateKey, payload []byte) (sig []byte, keyID string) {
	return ed25519.Sign(key, payload), verify.KeyID(key.Public().(ed25519.PublicKey))
}

// newTurret returns an engine with a fake firewall that knows the hashes of this
// malware. Its server does not run yet.
func newTurret(t *testing.T, allowed []int, malware ...[32]byte) *turret {
	t.Helper()
	dir := testenv.KeyDir(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	admins := filepath.Join(dir, "admin")
	if err := os.Mkdir(admins, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := &turret{
		sock:  filepath.Join(dir, "s"),
		admin: newKey(t, filepath.Join(admins, "a.pub")),
		auto:  newKey(t, filepath.Join(dir, "automation.pub")),
	}
	keys, err := verify.LoadKeyring(filepath.Join(dir, "automation.pub"), admins)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		AgentID: "test", AllowedUIDs: allowed, StateDir: dir, CoreEndpoint: "10.0.0.1:50051",
		WireGuardCIDR: "10.8.0.0/24", IOCBundlePath: filepath.Join(dir, "ioc.bin"),
	}
	bundle := &synapsev1.IocBundle{Version: 1}
	for _, sum := range malware {
		bundle.Sha256 = append(bundle.Sha256, sum[:])
	}
	payload, err := proto.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	sig, keyID := sign(tr.auto, payload)
	raw, err := proto.Marshal(&synapsev1.SignedIocBundle{Payload: payload, Signature: sig, KeyId: keyID})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.IOCBundlePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	prot, err := safety.Discover(cfg, safety.Sources{
		InterfaceAddrs: func() ([]netip.Prefix, error) { return nil, nil },
		Gateways:       func() ([]netip.Addr, error) { return nil, nil }, ResolvConf: "/nonexistent", ResolvedConf: "/nonexistent",
	})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := replay.Open(filepath.Join(dir, "replay.json"), time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := panicflag.Open(filepath.Join(dir, "panic-flush"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = marker.Close() })
	ok := capability.Check{Status: capability.StatusOK}
	tr.eng, err = engine.New(engine.Deps{
		Cfg: cfg, Keys: keys, Replay: rc, Protected: prot, Log: log, FW: nft.NewFakeAt(time.Now),
		Caps:  capability.Report{NFTables: ok, FloodExprs: ok, Pidfd: ok, Isolation: ok, Procfs: ok, KillRights: ok},
		Panic: marker,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// serve lets the server run until the test ends. Files below dir count as being
// in a temp directory.
func (tr *turret) serve(t *testing.T, dir string) {
	t.Helper()
	old := proc.DefaultTempDirs
	proc.DefaultTempDirs = []string{dir}
	srv, err := server.New(tr.sock, -1, []int{os.Getuid()}, tr.eng.Handle, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := errors.Join(<-served, tr.eng.Close()); err != nil {
			t.Error(err)
		}
		proc.DefaultTempDirs = old
	})
}

// command signs a command with a new id.
func (tr *turret) command(t *testing.T, key ed25519.PrivateKey, p *synapsev1.CommandPayload) *synapsev1.TurretRequest {
	t.Helper()
	now := time.Now().Unix()
	p.CommandId, p.AgentId = fmt.Sprintf("c-%d", tr.ids.Add(1)), "test"
	p.IssuedAt, p.ExpiresAt = now, now+120
	payload, err := proto.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, keyID := sign(key, payload)
	return &synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: &synapsev1.SignedCommand{
		Payload: payload, Signature: sig, KeyId: keyID, Scheme: synapsev1.SignatureScheme_SIGNATURE_SCHEME_ED25519,
	}}}
}

func (tr *turret) killMalware(t *testing.T, pid int) *synapsev1.TurretRequest {
	t.Helper()
	return tr.command(t, tr.auto, &synapsev1.CommandPayload{Action: synapsev1.Action_ACTION_KILL_TEMP_MALWARE, Target: fmt.Sprintf("pid:%d", pid)})
}

func (tr *turret) killProcess(t *testing.T, pid int, exe string, start uint64) *synapsev1.TurretRequest {
	t.Helper()
	return tr.command(t, tr.admin, &synapsev1.CommandPayload{
		Action: synapsev1.Action_ACTION_KILL_PROCESS, Target: fmt.Sprintf("pid:%d", pid), TargetExec: exe, TargetStartTime: int64(start),
	})
}

// send uses a connection of its own, as every client may.
func (tr *turret) send(req *synapsev1.TurretRequest, timeout time.Duration) (*synapsev1.TurretResponse, error) {
	c, err := net.Dial("unix", tr.sock)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	resp := &synapsev1.TurretResponse{}
	return resp, errors.Join(synapsev1.WriteFrame(c, req), synapsev1.ReadFrame(c, resp))
}

func (tr *turret) expect(t *testing.T, req *synapsev1.TurretRequest, want synapsev1.TurretResult, detail string) {
	t.Helper()
	r, err := tr.send(req, prompt)
	if err != nil || r.GetResult() != want || !strings.Contains(r.GetDetail(), detail) {
		t.Errorf("answer = %v, %v, want %v with %q", r, err, want, detail)
	}
}

// expectOthersWork checks that the firewall and an administrator's KILL_PROCESS
// work, whatever hangs.
func (tr *turret) expectOthersWork(t *testing.T, bin string) {
	t.Helper()
	ban := &synapsev1.CommandPayload{Action: synapsev1.Action_ACTION_BAN_TEMP, Target: "203.0.113.5", TtlSeconds: 600}
	tr.expect(t, tr.command(t, tr.auto, ban), applied, "")
	tr.expect(t, tr.command(t, tr.auto, &synapsev1.CommandPayload{Action: synapsev1.Action_ACTION_UNBAN, Target: "203.0.113.5"}), applied, "")
	cmd, done := proc.Start(t, bin)
	i, err := proc.Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	tr.expect(t, tr.killProcess(t, i.PID, i.Exe, i.StartTime), applied, "")
	proc.AssertKilled(t, done)
}

// A user can keep the lock of the malware file for good, and then every chmod of
// it hangs.
func TestStuckChmodsAffectNothingElse(t *testing.T) {
	dir := t.TempDir()
	bin, sum := proc.CopyBin(t, dir)
	tr := newTurret(t, nil, sum)
	proc.LimitChmodTime(t, 100*time.Millisecond)
	release := make(chan struct{})
	proc.AtStep(t, "chmod", func() error { <-release; return nil })
	t.Cleanup(func() { close(release); proc.WaitIdle(t) })
	tr.serve(t, dir)
	const kills = 20 // more than any budget
	pids, ends := make([]int, kills), make([]chan error, kills)
	for n := range kills {
		cmd, done := proc.Start(t, bin)
		pids[n], ends[n] = cmd.Process.Pid, done
	}
	for n, pid := range pids {
		want := "the mode of the file may still change"
		if n >= proc.MaxChmods {
			want = "the mode of the file was not changed"
		}
		tr.expect(t, tr.killMalware(t, pid), applied, want)
		proc.AssertKilled(t, ends[n])
	}
	tr.expectOthersWork(t, bin)
}

// Hashing large files on a slow machine takes long, and on some file systems it
// may hang.
func TestSlowHashesLeaveRoomForOthers(t *testing.T) {
	dir := t.TempDir()
	bin, sum := proc.CopyBin(t, dir)
	tr := newTurret(t, nil, sum)
	release := make(chan struct{})
	hashing := make(chan struct{}, proc.MaxMalwareKills)
	proc.AtStep(t, "hashing", func() error {
		select {
		case hashing <- struct{}{}:
		case <-release:
		}
		<-release
		return nil
	})
	tr.serve(t, dir)
	const kills = 20 // more than the server has room for
	pids, ends := make([]int, kills), make([]chan error, kills)
	for n := range kills {
		cmd, done := proc.Start(t, bin)
		pids[n], ends[n] = cmd.Process.Pid, done
	}
	answers := make(chan error, kills)
	for _, pid := range pids[:proc.MaxMalwareKills] {
		req := tr.killMalware(t, pid)
		go func() {
			r, err := tr.send(req, 20*time.Second)
			if err == nil && r.GetResult() != applied {
				err = errors.New(r.String())
			}
			answers <- err
		}()
		<-hashing
	}
	busy := make([]*synapsev1.TurretRequest, 0, kills)
	for _, pid := range pids[proc.MaxMalwareKills:] {
		req := tr.killMalware(t, pid)
		busy = append(busy, req)
		tr.expect(t, req, failed, "busy")
	}
	tr.expectOthersWork(t, bin)

	close(release)
	for range proc.MaxMalwareKills {
		if err := <-answers; err != nil {
			t.Error(err)
		}
	}
	proc.WaitIdle(t)
	// The same signed command works now: an administrator need not sign again.
	for _, req := range busy {
		tr.expect(t, req, applied, "")
	}
	for _, done := range ends {
		proc.AssertKilled(t, done)
	}
}

// A kill that was given up in the hash still has its place as long as it hangs.
func TestHungHashesLeaveRoomForOthers(t *testing.T) {
	dir := t.TempDir()
	bin, sum := proc.CopyBin(t, dir)
	tr := newTurret(t, nil, sum)
	proc.LimitTime(t, 200*time.Millisecond)
	release := make(chan struct{})
	proc.AtStep(t, "hashing", func() error { <-release; return nil })
	t.Cleanup(func() { close(release); proc.WaitIdle(t) })
	tr.serve(t, dir)
	cmd, _ := proc.Start(t, bin)
	for range proc.MaxMalwareKills {
		tr.expect(t, tr.killMalware(t, cmd.Process.Pid), failed, proc.ErrTimeout.Error())
	}
	proc.LimitTime(t, prompt)
	tr.expect(t, tr.killMalware(t, cmd.Process.Pid), failed, "busy")
	tr.expectOthersWork(t, bin)
}

// Commands for the firewall need connections that no kill can hold.
func TestServerHasMoreConnectionsThanKills(t *testing.T) {
	if n := proc.MaxMalwareKills + proc.MaxProcessKills + proc.MaxChmods; server.MaxConns < n+4 {
		t.Errorf("%d connections for up to %d commands that wait for a kill", server.MaxConns, n)
	}
}
