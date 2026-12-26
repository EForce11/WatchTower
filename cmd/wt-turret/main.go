// Command wt-turret is the root enforcement daemon: it receives commands
// signed by Core or an administrator over a Unix socket and enforces them
// through its own nftables table.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/engine"
	"github.com/EForce11/WatchTower/internal/turret/flood"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/server"
	"github.com/EForce11/WatchTower/internal/turret/verify"
)

// Version is injected at build time via ldflags (-X main.Version=...).
var Version = "dev"

const (
	usage            = "usage: wt-turret serve --config <file> | panic-flush [--clear-state] [--state-dir DIR] | doctor | version"
	protectedRefresh = 60 * time.Second
	floodPoll        = time.Second // how often the Flood Guard offenders are listed
	floodEventsFile  = "flood-events.jsonl"
)

var errLocked = errors.New("another wt-turret is running")

// flush deletes the Turret firewall table; replaced in tests.
var flush = func() error {
	// Flush only deletes the table; the policy does not matter.
	fw, err := nft.NewNFT(nft.FloodPolicy{Mode: config.FloodOff}, slog.Default())
	if err != nil {
		return err
	}
	return fw.Flush()
}

// panicMarker is a variable only for tests, which also set it with -ldflags -X.
var panicMarker = panicflag.DefaultPath

// daemonSocket is where doctor, which reads no configuration, looks for a daemon.
var daemonSocket = "/run/watchtower/turret.sock"

// tableExists looks for the Turret firewall table; replaced in tests.
var tableExists = nft.TableExists

// newProber returns the capability checks; replaced in tests.
var newProber = capability.DefaultProber

// newFirewall opens the firewall for serve; replaced in tests.
var newFirewall = nft.NewNFT

// processStart returns when this process was started, as a time of
// panicflag.Now; replaced in tests.
var processStart = func() time.Duration { return startOf(os.Getpid()) }

// clockTick is the unit of proc.StartTime.
const clockTick = 10 * time.Millisecond

// startOf returns when a process was started, up to one tick too early. So a
// panic-flush that ended within a tick before the start counts as one during it:
// enforcement then stays off, which is logged. The other way round it would be
// ignored.
func startOf(pid int) time.Duration {
	ticks, err := proc.StartTime(pid)
	if err != nil {
		return panicflag.Now() // little is lost: the process has only just started
	}
	d, ok := sinceBoot(ticks)
	if !ok {
		return panicflag.Now()
	}
	return d
}

// sinceBoot converts a proc.StartTime. It returns false if that is centuries too
// long to be true, and for a time.Duration.
func sinceBoot(ticks uint64) (time.Duration, bool) {
	if ticks > math.MaxInt64/uint64(clockTick) {
		return 0, false
	}
	return time.Duration(ticks) * clockTick, true
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "serve":
		return serve(args[1:], stderr)
	case "panic-flush":
		return panicFlush(args[1:], stdout, stderr)
	case "doctor":
		return doctor(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "wt-turret %s\n", Version)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n%s\n", args[0], usage)
		return 2
	}
}

// doctor runs every capability check and prints one line per check. It needs
// no config, takes no lock and leaves the Turret table alone, so it can run
// beside the daemon and as any user (who then sees what is missing).
func doctor(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintf(stderr, "doctor: unexpected argument %q\n%s\n", args[0], usage)
		return 2
	}
	caps := newProber().Run()
	for _, c := range caps.Checks() {
		if c.OK() {
			fmt.Fprintf(stdout, "✔ %s\n", c.Name)
		} else {
			fmt.Fprintf(stdout, "✖ %s: %s\n", c.Name, c.Reason)
		}
	}
	if caps.NFTables.OK() && daemonRunning() {
		if note := disabledNote(); note != "" {
			fmt.Fprintf(stdout, "! wt-turret is running, but %s\n", note)
		}
	}
	switch caps.Level() {
	case capability.StatusOK:
		return 0
	case capability.StatusDegraded:
		return 1
	default:
		return 2
	}
}

// daemonRunning reports whether a process in this network namespace, which is the
// one whose firewall doctor sees, listens on the default socket.
func daemonRunning() bool {
	b, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return false
	}
	const listening = "00010000" // the flag __SO_ACCEPTCON
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) == 8 && f[3] == listening && f[7] == daemonSocket {
			return true
		}
	}
	return false
}

// disabledNote says why a running daemon enforces nothing, or returns "". The
// exit code of doctor is only about what the host supports.
func disabledNote() string {
	exists, err := tableExists()
	if err != nil {
		return ""
	}
	flushed, _ := panicflag.Present(panicMarker)
	switch {
	case !exists && flushed:
		return "enforcement is off because of panic-flush until it is restarted"
	case !exists:
		return "its firewall table is missing, so nothing is enforced; it restores the table within a minute, or its log says why not"
	case flushed:
		return "panic-flush did not remove its firewall table, or was started right now; the daemon does not restore the table if it disappears"
	}
	return ""
}

// defaultStateDir matches the config default; panic-flush loads no config.
const defaultStateDir = "/var/lib/watchtower/turret"

// panicFlush removes the firewall table and, with --clear-state, moves
// bans.json aside so the next start does not re-apply the bans that caused
// the lockout. It loads no config and no keys.
func panicFlush(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("panic-flush", flag.ContinueOnError)
	fs.SetOutput(stderr)
	clearState := fs.Bool("clear-state", false, "rename <state-dir>/bans.json to bans.json.flushed-<unix> after flushing")
	stateDir := fs.String("state-dir", defaultStateDir, "turret state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "panic-flush: unexpected argument %q\n%s\n", fs.Arg(0), usage)
		return 2
	}
	markErr, err := markAndFlush()
	if markErr != nil {
		fmt.Fprintf(stderr, "panic-flush: %v\npanic-flush: a running wt-turret may restore the table within a minute: stop it\n", markErr)
	}
	if err != nil {
		fmt.Fprintf(stderr, "panic-flush: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "watchtower firewall table removed")
	if markErr == nil {
		fmt.Fprintln(stdout, "a running wt-turret enforces nothing until it is restarted")
	}
	if !*clearState {
		return 0
	}
	if stateInUse(*stateDir) {
		fmt.Fprintf(stderr, "panic-flush: WARNING: wt-turret is running and will write its bans to %s again. "+
			"Stop it, then run panic-flush --clear-state once more\n", filepath.Join(*stateDir, "bans.json"))
	}
	src := filepath.Join(*stateDir, "bans.json")
	dst := fmt.Sprintf("%s.flushed-%d", src, time.Now().Unix())
	switch err := os.Rename(src, dst); {
	case err == nil:
		fmt.Fprintf(stdout, "ban state moved to %s\n", dst)
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintf(stdout, "no ban state at %s\n", src)
	default:
		fmt.Fprintf(stderr, "panic-flush: clear state: %v\n", err)
		return 1
	}
	return 0
}

// markAndFlush leaves the marker and removes the firewall table. The marker goes
// first: a running daemon restores a table that disappears. A daemon that starts
// at the same moment can take the marker for an old one and remove it, so if it
// is gone afterwards both are done again.
func markAndFlush() (markErr, err error) {
	for range 3 {
		markErr = panicflag.Set(panicMarker)
		if err = flush(); err != nil || markErr != nil {
			return markErr, err
		}
		if ok, _ := panicflag.Present(panicMarker); ok {
			return nil, nil
		}
	}
	return errors.New("panic-flush marker: something keeps removing it"), nil
}

// acquireLock takes an exclusive, non-blocking flock on <stateDir>/turret.lock,
// creating stateDir (0700) if needed. The caller holds the file open for the
// process lifetime; closing it releases the lock.
func acquireLock(stateDir string) (*os.File, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state dir: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(stateDir, "turret.lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // path under configured state dir
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // fd fits int
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errLocked
		}
		return nil, fmt.Errorf("lock: %w", err)
	}
	return f, nil
}

// stateInUse reports whether a daemon holds the lock of stateDir. It takes the
// lock for a moment if none does.
func stateInUse(stateDir string) bool {
	f, err := os.Open(filepath.Join(stateDir, "turret.lock")) //nolint:gosec // path under the given state dir
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return errors.Is(unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB), unix.EWOULDBLOCK) //nolint:gosec // fd fits int
}

// socketGroup resolves the socket group's gid. A missing group is tolerated
// only when not running as root (tests): the current gid is used then.
func socketGroup(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err == nil {
		return strconv.Atoi(g.Gid)
	}
	if os.Geteuid() != 0 {
		return os.Getgid(), nil
	}
	return 0, fmt.Errorf("socket group %q: %w", name, err)
}

// prepareSocketDir creates the socket's parent dir (0750, root:gid as root).
func prepareSocketDir(socketPath string, gid int) error {
	dir := filepath.Dir(socketPath)
	// A pre-existing directory is used as is: its mode and group are not modified.
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return os.Chown(dir, 0, gid)
	}
	return nil
}

type protectedSetter interface {
	SetProtected(*safety.Protected) error
	CheckTable() error // logs its errors
}

// refreshProtected re-runs discover every interval and installs the result
// when its prefixes changed. A discover error keeps the old set. Then it checks
// that the firewall table is still in place.
func refreshProtected(stop <-chan struct{}, interval time.Duration, cur *safety.Protected,
	discover func() (*safety.Protected, error), set protectedSetter, log *slog.Logger) {
	wait := interval
	retry := protectedRetryMin
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		wait = interval
		next, err := discover()
		switch {
		case err != nil:
			log.Error("protected set refresh failed; keeping previous set", "err", err)
		case slices.Equal(next.Prefixes(), cur.Prefixes()):
			retry = protectedRetryMin
		default:
			if err := set.SetProtected(next); err != nil {
				// The engine already uses the new (stricter) set for overlap
				// checks, but the kernel allow list is stale, so a newly
				// protected address may still hit an existing ban. Keep cur
				// and retry soon with backoff instead of waiting a full
				// interval.
				log.Error("applying protected set failed; retrying", "err", err, "in", retry)
				wait = retry
				retry = min(retry*2, interval)
				break
			}
			cur = next
			retry = protectedRetryMin
			log.Info("protected set updated", "prefixes", fmt.Sprint(next.Prefixes()))
		}
		_ = set.CheckTable()
		t.Reset(wait)
	}
}

// protectedRetryMin is the first retry delay after a failed allow-list
// update; it doubles up to the refresh interval. A variable for tests.
var protectedRetryMin = time.Second

func serve(args []string, stderr io.Writer) int {
	started := processStart() // under load that can be long ago
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/watchtower/turret.yaml", "path to turret.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config %s: %v\n", *cfgPath, err)
		return 2
	}
	if len(cfg.AllowedUIDs) == 0 {
		fmt.Fprintln(stderr, "no allowed socket peers: set allowed_uids or create the watchtower user")
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))

	lock, err := acquireLock(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		if errors.Is(err, errLocked) {
			return 2
		}
		return 1
	}
	defer lock.Close()

	if err := runDaemon(&cfg, started, log); err != nil {
		log.Error("wt-turret failed", "err", err)
		return 1
	}
	return 0
}

// applyCapabilities logs every check and turns off in cfg what the kernel
// cannot do. It must run before anything consumes cfg.
func applyCapabilities(cfg *config.Config, caps *capability.Report, log *slog.Logger) {
	for _, c := range caps.Checks() {
		if c.OK() {
			log.Info("capability", "check", c.Name, "status", c.Status)
		} else {
			log.Warn("capability", "check", c.Name, "status", c.Status, "reason", c.Reason)
		}
	}
	if !caps.NFTables.OK() {
		log.Warn("observe-only: this run installs or changes no firewall table and every network action fails; "+
			"a table from an earlier run may still be enforcing: wt-turret panic-flush, run with the needed privileges, removes it",
			"reason", caps.NFTables.Reason)
	}
	if caps.NFTables.OK() && !caps.FloodExprs.OK() {
		log.Warn("rate limiting unavailable: RATE_LIMIT fails and existing rate limits have no effect", "reason", caps.FloodExprs.Reason)
	}
	if !caps.FloodExprs.OK() && cfg.FloodGuard.Mode != config.FloodOff {
		log.Warn("flood guard forced off", "configured", cfg.FloodGuard.Mode, "reason", caps.FloodExprs.Reason)
		cfg.FloodGuard.Mode = config.FloodOff
	}
}

// runInBackground runs each job in a goroutine until ctx is done or stop is
// called. stop returns only after every job has returned, so that what they use
// can be closed then.
func runInBackground(ctx context.Context, jobs ...func(context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, job := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			job(ctx)
		}()
	}
	return func() {
		cancel()
		wg.Wait()
	}
}

// closeTimeout is how long the shutdown waits for the background jobs and the
// engine after the server has ended. Writing the largest ban sets on a slow
// machine takes less. Together with the time that the server waits it is far
// below the 90 seconds after which systemd kills a service by default. A variable
// for tests.
var closeTimeout = 30 * time.Second

var errNotClosed = errors.New("a command or background job still uses the engine; bans.json is as it was last saved")

// closeEngine runs the steps in this order, but for at most closeTimeout.
func closeEngine(stopJobs func(), closeEng func() error) error {
	done := make(chan error, 1)
	go func() {
		stopJobs()
		done <- closeEng()
	}()
	timer := time.NewTimer(closeTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return errNotClosed
	}
}

// newFloodWatcher returns the watcher that reports Flood Guard offenders, or
// nil if there is nothing to watch. Without the event file they are still
// logged: a full or broken disk must not keep the daemon from starting.
func newFloodWatcher(cfg *config.Config, caps *capability.Report, eng *engine.Engine, log *slog.Logger) *flood.Watcher {
	if !caps.NFTables.OK() || cfg.FloodGuard.Mode == config.FloodOff {
		return nil
	}
	var sinks []flood.Sink
	sink, err := flood.NewJSONLSink(filepath.Join(cfg.StateDir, floodEventsFile), flood.DefaultMaxEventFile)
	if err != nil {
		log.Error("flood guard: no event file; offenders are only logged", "err", err)
	} else {
		sinks = append(sinks, sink)
	}
	return flood.NewWatcher(eng.Offenders, cfg.FloodGuard.Mode, sinks, log, time.Now)
}

// runDaemon serves until a signal arrives. started is when this process was
// started.
func runDaemon(cfg *config.Config, started time.Duration, log *slog.Logger) error {
	// A panic-flush before this start ends with it. One since then counts: the
	// engine heeds its marker.
	if err := panicflag.Clear(panicMarker, started); err != nil {
		log.Error("removing the marker of an earlier panic-flush failed; nothing is enforced while it exists", "err", err)
	}
	caps := newProber().Run()
	applyCapabilities(cfg, &caps, log)
	keys, err := verify.LoadKeyring(cfg.AutomationKey, cfg.AdminKeysDir)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	rc, err := replay.Open(filepath.Join(cfg.StateDir, "replay.json"), time.Now, log)
	if err != nil {
		return fmt.Errorf("replay cache: %w", err)
	}
	var last *safety.Protected
	discover := func() (*safety.Protected, error) { // never called concurrently
		p, err := safety.Discover(*cfg, safety.Sources{Previous: last, Log: log})
		if err == nil {
			last = p
		}
		return p, err
	}
	prot, err := discover()
	if err != nil {
		return fmt.Errorf("discover protected set: %w", err)
	}
	var fw nft.Firewall // stays nil when observe-only
	if caps.NFTables.OK() {
		// After applyCapabilities, which may have turned the Flood Guard off.
		policy := nft.PolicyFrom(cfg.FloodGuard)
		policy.NoRateLimit = !caps.FloodExprs.OK()
		if fw, err = newFirewall(policy, log); err != nil {
			return fmt.Errorf("firewall: %w", err)
		}
	}
	eng, err := engine.New(engine.Deps{
		Cfg:       *cfg,
		Keys:      keys,
		Replay:    rc,
		Protected: prot,
		FW:        fw,
		Caps:      caps,
		Now:       time.Now,
		Log:       log,

		PanicMarker: panicMarker,
	})
	if err != nil {
		return fmt.Errorf("engine: %w", err)
	}
	gid, err := socketGroup(cfg.SocketGroup)
	if err != nil {
		_ = eng.Close()
		return err
	}
	if err := prepareSocketDir(cfg.SocketPath, gid); err != nil {
		_ = eng.Close()
		return fmt.Errorf("socket dir: %w", err)
	}
	// Before the socket exists: who sees it may already stop the daemon, which
	// must then end cleanly.
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	srv, err := server.New(cfg.SocketPath, gid, cfg.AllowedUIDs, eng.Handle, log)
	if err != nil {
		_ = eng.Close()
		return err
	}

	jobs := []func(context.Context){func(ctx context.Context) {
		refreshProtected(ctx.Done(), protectedRefresh, prot, discover, eng, log)
	}}
	if w := newFloodWatcher(cfg, &caps, eng, log); w != nil {
		jobs = append(jobs, func(ctx context.Context) { w.Run(ctx, floodPoll) })
	}
	stopJobs := runInBackground(ctx, jobs...)

	log.Info("wt-turret serving", "socket", cfg.SocketPath, "version", Version, "flood_mode", cfg.FloodGuard.Mode)
	serveErr := srv.Serve(ctx)
	// The jobs use the engine and the firewall: they must be gone before Close.
	// Shutdown never flushes the firewall: bans persist across restarts.
	if err := closeEngine(stopJobs, eng.Close); err != nil {
		log.Error("persisting ban state", "err", err)
		if serveErr == nil {
			serveErr = fmt.Errorf("persisting ban state: %w", err)
		}
	}
	return serveErr
}
