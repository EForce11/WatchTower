// Command wt-turret is the root enforcement daemon: it receives commands
// signed by Core or an administrator over a Unix socket and enforces them
// through its own nftables table.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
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

	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/engine"
	"github.com/EForce11/WatchTower/internal/turret/flood"
	"github.com/EForce11/WatchTower/internal/turret/logqueue"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	"github.com/EForce11/WatchTower/internal/turret/procfs"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/server"
	"github.com/EForce11/WatchTower/internal/turret/verify"
)

// Version is injected at build time via ldflags (-X main.Version=...).
var Version = "dev"

const (
	usage            = "usage: wt-turret serve --config <file> | panic-flush [--clear-state] [--state-dir DIR] | doctor [--socket PATH] | version"
	protectedRefresh = safety.Hold // an address that is gone is held for as long
	tableCheck       = 60 * time.Second
	floodPoll        = time.Second // how often the Flood Guard offenders are listed
	floodEventsFile  = "flood-events.jsonl"
)

// How long each step waits for the file system, which another process can make
// hang (docs/architecture.md §3.4). Variables for tests.
var (
	startTimeout  = 10 * time.Second
	markerTimeout = 2 * time.Second  // panic-flush must delete the table soon
	flushTimeout  = 30 * time.Second // deleting the largest table takes far less
	clearTimeout  = 5 * time.Second
)

var errLocked = errors.New("another wt-turret is running")

// flush deletes the Turret firewall table; replaced in tests.
var flush = func() error {
	// Nothing may wait for whoever reads the output before the table is gone.
	logs := logqueue.New(os.Stderr)
	defer logs.Close(logTimeout)
	// Flush only deletes the table; the policy does not matter.
	fw, err := nft.NewNFT(nft.FloodPolicy{Mode: config.FloodOff}, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		return err
	}
	return fw.Flush()
}

// panicMarker is a variable only for tests, which also set it with -ldflags -X.
var panicMarker = panicflag.DefaultPath

// daemonSocket is where doctor, which reads no configuration, looks for a daemon.
var daemonSocket = "/run/watchtower/turret.sock"

// renameNoReplace and removeFile are what moveAside uses; replaced in tests.
var (
	renameNoReplace = func(from, to string) error {
		return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	}
	removeFile = os.Remove
)

// doctorStateDir is the state directory that doctor, which reads no
// configuration, checks; replaced in tests.
var doctorStateDir = defaultStateDir

// stateOwner is the uid that the state directory and the one above it must belong
// to: root. Replaced in tests, which are not root.
var stateOwner uint32

// tableExists looks for the Turret firewall table; replaced in tests.
var tableExists = nft.TableExists

// watchNetwork listens for changes of the network; replaced in tests.
var watchNetwork = safety.WatchNetwork

var readProc = procfs.ReadFile // replaced in tests

// newProber returns the capability checks; replaced in tests.
var newProber = capability.DefaultProber

// newFirewall opens the firewall for serve; replaced in tests.
var newFirewall = nft.NewNFT

// protectedSources are where the protected addresses come from; replaced in tests.
var protectedSources = func() safety.Sources { return safety.Sources{} }

// processStart returns when this process was started, as a time of
// panicflag.Now; replaced in tests.
var processStart = func() time.Duration { return startOf(os.Getpid()) }

// clockTick is the unit of proc.StartTime.
const clockTick = 10 * time.Millisecond

// startOf returns when a process was started, up to one tick too early. So no
// panic-flush during the start is ignored. One before it does not count as one
// during it, because panic-flush ends only afterFlush after it wrote its marker.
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

// afterFlush must be more than a tick.
const afterFlush = 2 * clockTick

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
// beside the daemon and as any user (who then sees what is missing). --socket is
// for a daemon with another socket_path.
func doctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", daemonSocket, "socket_path of the running wt-turret to look for")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "doctor: unexpected argument %q\n%s\n", fs.Arg(0), usage)
		return 2
	}
	caps, err := checkCapabilities(bounded.NewShared("check what the kernel can do", startTimeout))
	if err != nil {
		fmt.Fprintf(stdout, "✖ %v\n", err)
		return 2
	}
	for _, c := range caps.Checks() {
		if c.OK() {
			fmt.Fprintf(stdout, "✔ %s\n", c.Name)
		} else {
			fmt.Fprintf(stdout, "✖ %s: %s\n", c.Name, c.Reason)
		}
	}
	failed := caps.NFTables.OK() && !reportDaemon(*socket, stdout)
	if !reportStateDir(stdout) {
		failed = true
	}
	switch caps.Level() {
	case capability.StatusOK:
		if failed {
			return 1
		}
		return 0
	case capability.StatusDegraded:
		return 1
	default:
		return 2
	}
}

// reportDaemon tells doctor why a daemon that listens on socket enforces nothing,
// if that is so. It returns false if the table or the marker cannot be read.
func reportDaemon(socket string, stdout io.Writer) (ok bool) {
	running, err := bounded.Do(bounded.NewShared("look for a running wt-turret", clearTimeout), func() (bool, error) { return daemonRunning(socket) })
	if err != nil {
		fmt.Fprintf(stdout, "! whether a running wt-turret enforces is unknown: %v\n", err)
		return true
	}
	if !running {
		return true
	}
	note, err := bounded.Do(bounded.NewShared("look at its firewall table and the panic-flush marker", clearTimeout), disabledNote)
	switch {
	case err != nil && note != "":
		fmt.Fprintf(stdout, "✖ wt-turret is running, but %s\n", note)
	case err != nil:
		fmt.Fprintf(stdout, "✖ whether a running wt-turret enforces is unknown: %v\n", err)
	case note != "":
		fmt.Fprintf(stdout, "! wt-turret is running, but %s\n", note)
	}
	return err == nil
}

// reportStateDir tells doctor what keeps serve from using the state directory. It
// returns false if serve would refuse to start because of it.
func reportStateDir(stdout io.Writer) (ok bool) {
	_, err := bounded.Do(bounded.NewShared("check the state directory", clearTimeout), func() (struct{}, error) {
		return struct{}{}, checkStateDir(doctorStateDir, stateOwner)
	})
	switch {
	case errors.Is(err, os.ErrPermission) || errors.Is(err, bounded.ErrNoAnswer):
		fmt.Fprintf(stdout, "! whether the state directory %s is safe cannot be told: %v\n", doctorStateDir, err)
	case err != nil:
		fmt.Fprintf(stdout, "✖ state directory: %v\n", err)
		return false
	}
	return true
}

// checkCapabilities runs the checks. The first use of nf_tables after a boot can
// load kernel modules, which waits for the lock of the network configuration
// (docs/architecture.md §9). No answer is not the same as a kernel without it.
func checkCapabilities(call *bounded.Call) (capability.Report, error) {
	p := newProber()
	return bounded.Do(call, func() (capability.Report, error) { return p.Run(), nil })
}

// daemonRunning reports whether a process in this network namespace, which is the
// one whose firewall doctor sees, listens on the socket.
func daemonRunning(socket string) (bool, error) {
	b, err := readProc("net/unix")
	if err != nil {
		return false, fmt.Errorf("list the sockets: %w", err)
	}
	const listening = "00010000" // the flag __SO_ACCEPTCON
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) == 8 && f[3] == listening && f[7] == socket {
			return true, nil
		}
	}
	return false, nil
}

// disabledNote says why a running daemon enforces nothing, or returns "". An error
// means that the table or the marker cannot be read; there can be a note all the
// same.
func disabledNote() (string, error) {
	exists, err := tableExists()
	if err != nil {
		return "", fmt.Errorf("look for its firewall table: %w", err)
	}
	flushed, err := panicflag.Present(panicMarker)
	switch {
	case !exists && err != nil:
		return fmt.Sprintf("its firewall table is missing, so nothing is enforced; whether because of panic-flush is unknown: %v", err), err
	case err != nil:
		return "", err
	case !exists && flushed:
		return "enforcement is off because of panic-flush until it is restarted", nil
	case !exists:
		return "its firewall table is missing, so nothing is enforced; it restores the table within a minute, or its log says why not", nil
	case flushed:
		return "panic-flush did not remove its firewall table, or was started right now; the daemon does not restore the table if it disappears", nil
	}
	return "", nil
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
	time.Sleep(afterFlush) // see startOf
	if !*clearState {
		return 0
	}
	src := filepath.Join(*stateDir, "bans.json")
	moved, err := bounded.Do(bounded.NewShared("clear state", clearTimeout), func() (m movedState, err error) {
		m.inUse = stateInUse(*stateDir)
		m.to, err = moveAside(src, fmt.Sprintf("%s.flushed-%d", src, time.Now().Unix()))
		return m, err
	})
	if moved.inUse {
		fmt.Fprintf(stderr, "panic-flush: WARNING: wt-turret is running and will write its bans to %s again. "+
			"Stop it, then run panic-flush --clear-state once more\n", src)
	}
	switch {
	case err == nil:
		fmt.Fprintf(stdout, "ban state moved to %s\n", moved.to)
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintf(stdout, "no ban state at %s\n", src)
	case errors.Is(err, bounded.ErrNoAnswer):
		fmt.Fprintf(stderr, "panic-flush: %v; %s may still be moved later\n", err, src)
		return 1
	default:
		fmt.Fprintf(stderr, "panic-flush: clear state: %v\n", err)
		return 1
	}
	return 0
}

// moveAside renames src to name, or to name with a number if that is taken: it
// never overwrites an earlier copy.
func moveAside(src, name string) (to string, err error) {
	to = name
	for n := 2; ; n++ {
		err = renameNoReplace(src, to)
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) { // the file system cannot
			if err = os.Link(src, to); err == nil {
				err = removeLinked(src, to)
			}
		}
		if !errors.Is(err, os.ErrExist) || n > 1000 {
			break
		}
		to = fmt.Sprintf("%s-%d", name, n)
	}
	if err != nil {
		return to, fmt.Errorf("move %s to %s: %w", src, to, err)
	}
	return to, nil
}

// removeLinked removes src, which has the name to as well. If that fails, to is
// removed again, but only while src is still the same file: otherwise to is the
// only name of the ban state, which is then moved, or an old copy worth keeping.
func removeLinked(src, to string) error {
	err := removeFile(src)
	if err == nil {
		return nil
	}
	from, errFrom := os.Lstat(src)
	if errors.Is(errFrom, os.ErrNotExist) {
		return nil
	}
	link, errLink := os.Lstat(to)
	if errFrom != nil || errLink != nil || !os.SameFile(from, link) {
		return fmt.Errorf("%w; %s is kept", err, to)
	}
	if errUndo := removeFile(to); errUndo != nil {
		return errors.Join(err, fmt.Errorf("%s is kept as well: %w", to, errUndo))
	}
	return err
}

type movedState struct {
	to    string
	inUse bool // by a running daemon
}

// markAndFlush leaves the marker and removes the firewall table. The marker goes
// first: a running daemon restores a table that disappears. A daemon that starts
// at the same moment can take the marker for an old one and remove it, so if it
// is gone afterwards both are done again.
//
// Nothing may keep the table from being deleted: this is how an administrator who
// is locked out gets in again. So the marker has a time limit. If it comes about
// later, in the moment before this process ends, a running daemon heeds it.
func markAndFlush() (markErr, err error) {
	path := panicMarker
	call := bounded.NewShared("panic-flush marker", markerTimeout)
	del, remove := bounded.NewShared("remove the firewall table", flushTimeout), flush
	for range 3 {
		_, markErr = bounded.Do(call, func() (struct{}, error) { return struct{}{}, panicflag.Set(path) })
		if _, err = bounded.Do(del, func() (struct{}, error) { return struct{}{}, remove() }); err != nil || markErr != nil {
			return markErr, err
		}
		ok, err := bounded.Do(call, func() (bool, error) { return panicflag.Present(path) })
		if ok {
			return nil, nil
		}
		if errors.Is(err, bounded.ErrNoAnswer) {
			return err, nil
		}
	}
	return errors.New("panic-flush marker: something keeps removing it"), nil
}

// acquireLock takes an exclusive, non-blocking flock on <stateDir>/turret.lock,
// creating stateDir (0700) if needed. The caller holds the file open for the
// process lifetime; closing it releases the lock.
func acquireLock(stateDir string) (*os.File, error) {
	if err := checkStateDir(stateDir, stateOwner); err != nil {
		return nil, fmt.Errorf("state dir: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state dir: %w", err)
	}
	if err := closeStateDir(stateDir); err != nil {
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

// checkStateDir makes sure that only owner can put another bans.json or replay
// record in place (docs/architecture.md §3.4): the state directory and the one
// above it belong to owner and nobody else can write to them. Symbolic links are
// followed to the directory that is really used. If that does not exist yet, the
// nearest one above it that does is checked. It changes nothing.
func checkStateDir(dir string, owner uint32) error {
	dir = filepath.Clean(dir)
	used, err := filepath.EvalSymlinks(dir)
	check := []string{used, filepath.Dir(used)}
	for p := dir; errors.Is(err, os.ErrNotExist) && p != filepath.Dir(p); {
		p = filepath.Dir(p)
		used, err = filepath.EvalSymlinks(p)
		check = []string{used}
	}
	if err != nil {
		return err
	}
	for _, d := range check {
		if err := checkOwner(d, owner); err != nil {
			return err
		}
	}
	return nil
}

// checkOwner is checkStateDir for one directory. The error names the remedy.
func checkOwner(dir string, owner uint32) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: its owner is unknown", dir)
	}
	const other = "set state_dir to a directory such as " + defaultStateDir
	var wrong, remedy []string
	if st.Uid != owner {
		wrong = append(wrong, fmt.Sprintf("belongs to uid %d, not %d", st.Uid, owner))
		remedy = append(remedy, fmt.Sprintf("`chown %d %s`", owner, dir))
	}
	if fi.Mode().Perm()&0o022 != 0 {
		// Changing the mode of a directory like /tmp would break other programs.
		if fi.Mode()&os.ModeSticky != 0 {
			return fmt.Errorf("%s is a shared directory like /tmp, where everybody can create entries; %s", dir, other)
		}
		wrong = append(wrong, fmt.Sprintf("has mode %04o, writable by others than its owner", fi.Mode().Perm()))
		remedy = append(remedy, fmt.Sprintf("`chmod go-w %s`", dir))
	}
	if len(wrong) == 0 {
		return nil
	}
	return fmt.Errorf("%s %s, so others can lift bans and replay commands; run %s, or %s",
		dir, strings.Join(wrong, " and "), strings.Join(remedy, " and "), other)
}

// closeStateDir makes sure that only its owner can read the state directory:
// whoever can do that can keep it locked (docs/architecture.md §3.4). It changes
// only a directory that Turret has used before or that is empty. Another one may
// be there for something else.
func closeStateDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm()&0o077 == 0 {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "turret.lock")); err != nil {
		if names, err := os.ReadDir(dir); err != nil || len(names) > 0 {
			return fmt.Errorf("%s has mode %v, but only its owner may have access; "+
				"use a directory for wt-turret alone, or change the mode to 0700", dir, fi.Mode().Perm())
		}
	}
	return os.Chmod(dir, 0o700) //nolint:gosec // a directory needs x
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

// openRuntimeDirs prepares the directories of the marker and of the socket, and
// opens the file for the marker.
func openRuntimeDirs(socketPath string, gid int) (*panicflag.Flag, error) {
	run, sock := filepath.Dir(panicMarker), filepath.Dir(socketPath)
	if err := prepareRuntimeDir(run, gid); err != nil {
		return nil, err
	}
	if sock != run {
		// One that exists can be there for something else, so it stays as it is.
		if _, err := os.Stat(sock); errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil { //nolint:gosec // others must get to the socket
				return nil, err
			}
			if err := prepareRuntimeDir(sock, gid); err != nil {
				return nil, err
			}
		}
	}
	return panicflag.Open(panicMarker)
}

// prepareRuntimeDir creates a directory for the marker or the socket, or corrects
// it: only its owner may read it, because whoever can do that can keep it locked
// (docs/architecture.md §3.4). The group may pass through to the socket.
func prepareRuntimeDir(dir string, gid int) error {
	open := func(how int) (int, error) {
		return unix.Open(dir, how|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	// If all is well, nothing here needs the lock of a directory. Creating one needs
	// that of the directory above, changing it its own, and on btrfs even opening it
	// for reading does.
	fd, err := open(unix.O_PATH)
	if errors.Is(err, unix.ENOENT) {
		if err := os.Mkdir(dir, 0o710); err != nil && !errors.Is(err, os.ErrExist) { //nolint:gosec // see above
			return err
		}
		fd, err = open(unix.O_PATH)
	}
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	_ = unix.Close(fd)
	if err != nil {
		return err
	}
	owner := os.Geteuid() == 0 && (st.Uid != 0 || int(st.Gid) != gid)
	if !owner && st.Mode&0o7777 == 0o710 {
		return nil
	}
	if fd, err = open(unix.O_RDONLY); err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer unix.Close(fd)
	if owner {
		if err := unix.Fchown(fd, 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", dir, err)
		}
	}
	if err := unix.Fchmod(fd, 0o710); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return nil
}

type protectedSetter interface {
	SetProtected(*safety.Protected) error
}

// refreshProtected re-runs discover every interval, and soon after a value from
// changed, and installs the result when it is another one. A discover error keeps
// the old set. Without a default gateway it looks for one more often. While the set
// is not complete, or could not be installed, it tries again with a growing delay.
func refreshProtected(stop <-chan struct{}, interval time.Duration, changed <-chan struct{}, cur *safety.Protected,
	discover func() (*safety.Protected, error), set protectedSetter, log *slog.Logger) {
	r := refresher{
		interval: interval, discover: discover, set: set, log: log,
		seen: cur, sent: cur, retry: protectedRetryMin, ended: time.Now(),
	}
	r.planRetry(false)
	t := time.NewTimer(time.Until(r.next(false)))
	defer t.Stop()
	events := changed
	for {
		select {
		case <-stop:
			return
		case <-events:
			events = nil // the refresh that is due now sees all changes until it begins
			t.Reset(time.Until(r.next(true)))
			continue
		case <-t.C:
		}
		select {
		case <-changed:
		default:
		}
		events = changed // a change from here on causes another refresh
		r.refresh()
		t.Reset(time.Until(r.next(false)))
	}
}

// Variables for tests.
var (
	// protectedRetryMin is the first delay before trying again; it doubles up to the
	// refresh interval.
	protectedRetryMin = time.Second
	// changeGap is the least time between a refresh and the next one that a change
	// of the network causes. See also slowFactor.
	changeGap = time.Second
	// noGatewayRefresh is the interval while there is no default gateway.
	noGatewayRefresh = 5 * time.Second
)

// slowFactor is how many times longer than the last refresh Turret waits for the next
// one, if it is due to a change or to the missing gateway: with very many routes one
// takes long, and a CPU core must not be busy with that all the time. Not after one
// in which a source did not answer: waiting for it took the time.
const slowFactor = 10

// refresher is the state of refreshProtected.
type refresher struct {
	interval time.Duration
	discover func() (*safety.Protected, error)
	set      protectedSetter
	log      *slog.Logger

	seen *safety.Protected // what discover returned last
	sent *safety.Protected // the last set given to SetProtected: the engine has it
	// due says that sent was not applied: the kernel lacks an update.
	due bool

	retry   time.Duration // the delay after the next retry
	retryAt time.Time     // zero if there is nothing to try again
	ended   time.Time     // when the last refresh did
	took    time.Duration // and how long it took
	// unanswered says that a source did not answer in it, see next.
	unanswered bool
}

// next returns when the next refresh is due; change says that one is waiting.
func (r *refresher) next(change bool) time.Time {
	wait, least := r.interval, slowFactor*r.took
	if r.unanswered {
		least = 0
	}
	if !r.seen.HasGateway() {
		wait = min(wait, max(noGatewayRefresh, least))
	}
	if change {
		wait = min(wait, max(changeGap, least))
	}
	at := r.ended.Add(wait)
	if !r.retryAt.IsZero() && r.retryAt.Before(at) {
		at = r.retryAt
	}
	return at
}

func (r *refresher) refresh() {
	// Other refreshes in between neither count as a retry nor put it off.
	began := time.Now()
	retrying := !r.retryAt.IsZero() && !began.Before(r.retryAt)
	var notApplied error
	r.unanswered = false
	if next, err := r.discover(); err != nil {
		r.log.Error("protected set refresh failed; keeping previous set", "err", err)
	} else {
		r.warnRemoved(next)
		r.seen, r.unanswered = next, next.Unanswered()
		notApplied = r.install(next, retrying)
	}
	r.ended = time.Now()
	r.took = r.ended.Sub(began)
	r.planRetry(retrying)
	if notApplied != nil {
		r.log.Error("applying protected set failed; retrying", "err", notApplied, "in", r.retryAt.Sub(r.ended))
	}
}

// install gives next to the engine if that has another set, or if it is time to
// try the same one again.
func (r *refresher) install(next *safety.Protected, retrying bool) error {
	same := samePrefixes(next.Prefixes(), r.sent.Prefixes()) && slices.Equal(next.Missing(), r.sent.Missing())
	if same && (!r.due || !retrying) {
		return nil
	}
	r.sent = next
	if err := r.set.SetProtected(next); err != nil {
		// The engine already uses the new (stricter) set for overlap checks, but the
		// kernel allow list is stale, so a newly protected address may still hit an
		// existing ban. So this is tried again soon, not after a full interval.
		r.due = true
		return err
	}
	r.due = false
	r.retry, r.retryAt = protectedRetryMin, time.Time{}
	r.log.Info("protected set updated", "count", len(next.Prefixes()), "prefixes", listed(next.Prefixes(), maxLogPrefixes), "no_answer_from", next.Missing())
	return nil
}

// samePrefixes reports whether a and b, neither of which has an entry twice, have
// the same entries. Resolvers that are only listed in another order are no reason
// for an update. It sorts a and b.
func samePrefixes(a, b []netip.Prefix) bool {
	order := func(p, q netip.Prefix) int { return cmp.Or(p.Addr().Compare(q.Addr()), p.Bits()-q.Bits()) }
	slices.SortFunc(a, order)
	slices.SortFunc(b, order)
	return slices.Equal(a, b)
}

// planRetry sets when to try again, if something is left to do. retrying says that
// the time for it had come.
func (r *refresher) planRetry(retrying bool) {
	switch {
	case !r.due && len(r.sent.Missing()) == 0:
		r.retry, r.retryAt = protectedRetryMin, time.Time{}
	case retrying || r.retryAt.IsZero():
		r.retryAt = r.ended.Add(r.retry)
		r.retry = min(r.retry*2, r.interval)
	}
}

// warnRemoved logs which addresses are not protected any more because the whitelist
// file lost them. It compares with the refresh before, applied or not, so that each
// change is reported once.
func (r *refresher) warnRemoved(next *safety.Protected) {
	if gone := next.WhitelistRemoved(r.seen); len(gone) > 0 {
		r.log.Warn("entries were removed from the whitelist file and are not protected any more; bans on them can take effect",
			"count", len(gone), "prefixes", listed(gone, maxLogRemoved))
	}
}

// How many prefixes a log entry names: a whitelist file can have any number.
const (
	maxLogPrefixes = 100
	maxLogRemoved  = 20
)

// listed returns the first n of ps as text, and how many more there are.
func listed(ps []netip.Prefix, n int) string {
	if len(ps) <= n {
		return fmt.Sprint(ps)
	}
	return fmt.Sprintf("%v and %d more", ps[:n], len(ps)-n)
}

// checkTable calls check, which logs its errors, every interval. It does not wait
// for the protected set: finding that needs the file system.
func checkTable(stop <-chan struct{}, interval time.Duration, check func() error) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			_ = check()
		}
	}
}

// logTimeout is how long the end of serve waits for the log.
const logTimeout = 2 * time.Second

// logOutput returns where the log of serve goes. If that is the standard error of
// the process and a pipe or a socket, like the one to journald, the descriptor is
// set not to block: the runtime of Go writes there itself when the process
// crashes, and would hang, with the lock of the state directory, if nobody reads.
// What does not fit into the buffer of the kernel is lost then. The log goes
// through a copy, for which Go waits by itself.
func logOutput(stderr io.Writer) io.Writer {
	if stderr != io.Writer(os.Stderr) { // in tests
		return stderr
	}
	var st unix.Stat_t
	if err := unix.Fstat(unix.Stderr, &st); err != nil ||
		(st.Mode&unix.S_IFMT != unix.S_IFIFO && st.Mode&unix.S_IFMT != unix.S_IFSOCK) {
		return stderr // others may use a terminal as well
	}
	fd, err := unix.FcntlInt(uintptr(unix.Stderr), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return stderr
	}
	if err := unix.SetNonblock(unix.Stderr, true); err != nil {
		_ = unix.Close(fd)
		return stderr
	}
	return os.NewFile(uintptr(fd), "log") //nolint:gosec // a valid descriptor
}

func serve(args []string, stderr io.Writer) int {
	// Everything goes through the queue, so that no output can hold up anything.
	// It is also written if serve panics.
	logs := logqueue.New(logOutput(stderr))
	closeLogs := sync.OnceFunc(func() { logs.Close(logTimeout) })
	defer closeLogs()
	log := slog.New(slog.NewTextHandler(logs, nil))
	if stderr == io.Writer(os.Stderr) {
		slog.SetDefault(log) // for packages without a logger of their own
	}
	return serveLogged(args, logs, log, closeLogs)
}

func serveLogged(args []string, stderr *logqueue.Queue, log *slog.Logger, closeLogs func()) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/watchtower/turret.yaml", "path to turret.yaml")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "serve: unexpected argument %q\n%s\n", fs.Arg(0), usage)
		return 2
	}
	// The process has no lock and no socket yet, so if one of these calls hangs and
	// it ends, nothing keeps the next start from working. The limit counts for each.
	start := bounded.NewShared("start", startTimeout)
	started, err := bounded.Do(start, func() (time.Duration, error) { return processStart(), nil }) // can be long ago under load
	if err != nil {
		fmt.Fprintf(stderr, "look up the start of this process: %v\n", err)
		return 1
	}
	cfg, err := bounded.Do(start, func() (config.Config, error) {
		_ = time.Now().Local().String() // reads /etc/localtime, which the first log entry would do
		return config.Load(*cfgPath)
	})
	if err != nil {
		fmt.Fprintf(stderr, "config %s: %v\n", *cfgPath, err)
		return 2
	}
	if len(cfg.AllowedUIDs) == 0 {
		fmt.Fprintln(stderr, "no allowed socket peers: set allowed_uids or create the watchtower user")
		return 2
	}
	fail := func(err error) int {
		log.Error("wt-turret failed", "err", err)
		return 1
	}
	gid, err := bounded.Do(start, func() (int, error) { return socketGroup(cfg.SocketGroup) })
	if err != nil {
		return fail(err)
	}
	marker, err := bounded.Do(start, func() (*panicflag.Flag, error) { return openRuntimeDirs(cfg.SocketPath, gid) })
	if err != nil {
		// Without the marker nobody knows whether panic-flush was used, so the
		// firewall stays as it is: a table that is there goes on enforcing.
		return fail(fmt.Errorf("runtime directory: %w; the firewall was not changed", err))
	}
	defer func() { _ = marker.Close() }()
	lock, err := bounded.Do(start, func() (*os.File, error) { return acquireLock(cfg.StateDir) })
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		if errors.Is(err, errLocked) {
			return 2
		}
		return 1
	}
	defer lock.Close()
	// Wait for the log while turret.lock is still held: a background job that
	// hangs must not wake up and write bans.json over that of a next daemon.
	defer closeLogs()

	// A panic-flush before this start ends with it. One since then counts: the
	// engine heeds its marker. Only the daemon with the lock may do this.
	if err := marker.Clear(started); err != nil {
		log.Error("removing the marker of an earlier panic-flush failed; nothing is enforced while it exists", "err", err)
	}
	if err := runDaemon(&cfg, gid, marker, log, stderr); err != nil {
		return fail(err)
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

// withLastWords returns the jobs, but one that panics, which ends the process,
// writes the log first.
func withLastWords(logs *logqueue.Queue, jobs []func(context.Context)) []func(context.Context) {
	out := make([]func(context.Context), 0, len(jobs))
	for _, job := range jobs {
		out = append(out, func(ctx context.Context) {
			returned := false
			defer func() {
				if !returned {
					logs.Flush(logTimeout)
				}
			}()
			job(ctx)
			returned = true
		})
	}
	return out
}

// notAwaited returns a job that ends with ctx, also if the given one hangs then.
func notAwaited(job func(context.Context)) func(context.Context) {
	return func(ctx context.Context) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			job(ctx)
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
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

// runDaemon serves until a signal arrives. The process holds the lock now, so
// what can hang runs on threads without its files.
func runDaemon(cfg *config.Config, gid int, marker *panicflag.Flag, log *slog.Logger, logs *logqueue.Queue) error {
	if err := bounded.LimitFiles(); err != nil {
		return err
	}
	caps, err := checkCapabilities(bounded.New("check what the kernel can do", startTimeout))
	if err != nil {
		return err // a table from an earlier run goes on enforcing
	}
	applyCapabilities(cfg, &caps, log)
	keys, err := bounded.Do(bounded.New("read the keys", startTimeout), func() (*verify.Keyring, error) {
		return verify.LoadKeyring(cfg.AutomationKey, cfg.AdminKeysDir)
	})
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	rc, err := replay.Open(filepath.Join(cfg.StateDir, "replay.json"), time.Now, log)
	if err != nil {
		return fmt.Errorf("replay cache: %w", err)
	}
	var last *safety.Protected
	discover := func() (*safety.Protected, error) { // never called concurrently
		src := protectedSources()
		src.Previous, src.Log = last, log
		p, err := safety.Discover(*cfg, src)
		if err == nil {
			last = p
		}
		return p, err
	}
	prot, err := discover()
	if err != nil {
		return fmt.Errorf("discover protected set: %w", err)
	}
	if missing := prot.Missing(); len(missing) > 0 {
		log.Error("not all protected addresses are known: new bans are refused until they are; recorded bans are enforced", "no_answer_from", missing)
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
		Panic:     marker,
	})
	if err != nil {
		return fmt.Errorf("engine: %w", err)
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

	changed := make(chan struct{}, 1)
	jobs := []func(context.Context){func(ctx context.Context) {
		watchNetwork(ctx, log, changed)
	}, func(ctx context.Context) {
		refreshProtected(ctx.Done(), protectedRefresh, changed, prot, discover, eng, log)
	}, func(ctx context.Context) {
		checkTable(ctx.Done(), tableCheck, eng.CheckTable)
	}}
	if w := newFloodWatcher(cfg, &caps, eng, log); w != nil {
		jobs = append(jobs, func(ctx context.Context) { w.Run(ctx, floodPoll) })
	}
	jobs = withLastWords(logs, jobs)
	jobs[0] = notAwaited(jobs[0]) // it uses nothing that is closed at the end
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
