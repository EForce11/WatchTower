// Package engine ties verification, the safety layer, the firewall and
// process killing together behind one request handler.
package engine

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/EForce11/WatchTower/internal/turret/bounded"
	"github.com/EForce11/WatchTower/internal/turret/capability"
	"github.com/EForce11/WatchTower/internal/turret/config"
	"github.com/EForce11/WatchTower/internal/turret/fewlogs"
	"github.com/EForce11/WatchTower/internal/turret/ioc"
	"github.com/EForce11/WatchTower/internal/turret/nft"
	"github.com/EForce11/WatchTower/internal/turret/panicflag"
	"github.com/EForce11/WatchTower/internal/turret/proc"
	"github.com/EForce11/WatchTower/internal/turret/replay"
	"github.com/EForce11/WatchTower/internal/turret/safety"
	"github.com/EForce11/WatchTower/internal/turret/verify"
	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// maxTTL clamps client-supplied TTLs so converting seconds to a Duration
// cannot overflow (the limit is ~292 years). Policy limits are far below it.
const maxTTL = 100 * 365 * 24 * time.Hour

const stateFile = "bans.json"

// syncRetry is how often the engine tries to enforce all recorded bans while
// the firewall does not hold them. A variable for tests.
var syncRetry = time.Minute

// Deps are the engine's collaborators. Keys, Replay, Protected and Caps are
// required, and FW is too unless Caps says nf_tables is unavailable: then the
// engine is observe-only and never uses FW. The rest default to the production
// implementations.
type Deps struct {
	Cfg       config.Config
	Keys      *verify.Keyring
	Replay    *replay.Cache // opened with the same clock as Now
	Protected *safety.Protected
	FW        nft.Firewall
	Caps      capability.Report
	IOC       func() (*ioc.Set, error)
	// Kill and KillTemp call begin before they do anything, unless they refuse
	// because of too many other kills, and return its error.
	Kill     func(pid int, exe string, start uint64, begin func() error) error
	KillTemp func(pid int, s *ioc.Set, begin func() error) (exe, note string, err error)
	Now      func() time.Time
	Log      *slog.Logger
	// Panic is where panic-flush leaves its marker. It is required with FW.
	Panic *panicflag.Flag
}

// Engine handles Turret requests. It is safe for concurrent use.
type Engine struct {
	d Deps
	// Log entries that whoever may use the socket can cause as often as they want:
	// all that is not about a command whose id was recorded. None of these can use
	// up the entries of another one.
	unsigned *fewlogs.Logger // no valid signature
	invalid  *fewlogs.Logger // signed, but not a valid command, or not any more
	replays  *fewlogs.Logger
	refusals *fewlogs.Logger // refused, and nothing recorded
	failures *fewlogs.Logger // failed, and nothing recorded
	panics   *fewlogs.Logger
	lateIOC  *fewlogs.Logger // the IOC bundle did not answer
	prot     atomic.Pointer[safety.Protected]

	// closed is set by Close, with mu held.
	closed atomic.Bool
	// beginning is held while a kill records its command, and while closed is set,
	// so that none is recorded after Close. Close takes it after mu.
	beginning sync.Mutex

	mu         sync.Mutex // guards the fields below and orders firewall + persist
	store      *banStore  // nil when observe-only
	unsaved    bool       // the last save failed
	retry      *time.Timer
	retryEvery time.Duration
	syncErr    string // why the firewall does not hold exactly the store; "" if it does
	allowStale bool   // the firewall may not have the current allow list

	// See checkTable.
	tableDown      bool      // the table is not ours, and that was logged
	tableFailed    time.Time // of the last check that did not end with our table in place
	tableFailedLog time.Time // when that was last logged
	panicLogged    bool      // that enforcement is off because of panic-flush
	mustFlush      bool      // a table was put back during a panic-flush and is still there

	iocCall  *bounded.Call
	iocMu    sync.Mutex // guards the verified IOC set cache
	iocSet   *ioc.Set
	iocStamp fileStamp
}

// fileStamp identifies a file version cheaply (mtime, size, inode).
type fileStamp struct {
	mtime int64
	size  int64
	ino   uint64
}

func stampOf(path string) (fileStamp, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, false
	}
	st := fileStamp{mtime: fi.ModTime().UnixNano(), size: fi.Size()}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		st.ino = sys.Ino
	}
	return st, true
}

// iocSetCached returns the verified IOC set, re-loading (and re-verifying)
// only when the bundle file changed, so a flood of KILL_TEMP_MALWARE requests
// cannot force a signature check per request. If the file system does not answer
// in time, the last verified set counts.
func (e *Engine) iocSetCached() (*ioc.Set, error) {
	e.iocMu.Lock()
	defer e.iocMu.Unlock()
	type loaded struct {
		set   *ioc.Set
		stamp fileStamp
		known bool // the stamp
	}
	have := loaded{e.iocSet, e.iocStamp, e.iocSet != nil}
	l, err := bounded.Do(e.iocCall, func() (l loaded, err error) {
		l.stamp, l.known = stampOf(e.d.Cfg.IOCBundlePath)
		if l.known && have.known && l.stamp == have.stamp {
			return have, nil
		}
		l.set, err = e.d.IOC()
		return l, err
	})
	if errors.Is(err, bounded.ErrNoAnswer) && have.known {
		e.lateIOC.Warn("using the IOC bundle as it was last read", "err", err)
		return have.set, nil
	}
	e.iocSet = nil
	if err != nil {
		return nil, err
	}
	if l.known {
		e.iocSet, e.iocStamp = l.set, l.stamp
	}
	return l.set, nil
}

// iocTimeout is how long a kill waits for the IOC bundle.
const iocTimeout = 2 * time.Second

// maxReplayLogs is how many different commands can be logged per minute as already
// processed. For each of them there was a decision before, so these entries are
// not many more than those.
const maxReplayLogs = 1000

// maxRefusalLogs is how many different commands can be logged per minute as
// refused, and as many as failed, if nothing of them was recorded.
const maxRefusalLogs = 100

// New validates deps, loads persisted bans, prepares the firewall, installs
// the allow list and re-applies unexpired bans. When observe-only it only
// validates deps: bans.json is neither read nor written, so it is intact for
// the next start with a working firewall.
//
//nolint:gocritic // passed by value on purpose; called once
func New(d Deps) (*Engine, error) {
	if d.Keys == nil || d.Replay == nil || d.Protected == nil {
		return nil, errors.New("engine: Keys, Replay and Protected are required")
	}
	if !d.Caps.Complete() {
		return nil, errors.New("engine: Caps is required: run the capability checks first")
	}
	if d.Caps.NFTables.OK() && d.FW == nil {
		return nil, errors.New("engine: FW is required when nf_tables is available")
	}
	if d.Caps.NFTables.OK() && d.Panic == nil {
		return nil, errors.New("engine: Panic is required when nf_tables is available")
	}
	if d.Cfg.StateDir == "" {
		return nil, errors.New("engine: state_dir is required")
	}
	fillDefaults(&d)
	if err := os.MkdirAll(d.Cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("engine: state dir: %w", err)
	}
	e := &Engine{d: d, retryEvery: syncRetry, iocCall: bounded.New("read the IOC bundle", iocTimeout)}
	e.unsigned = fewlogs.New(d.Log, "requests without a valid signature", fewlogs.Burst)
	e.invalid = fewlogs.New(d.Log, "signed commands that are not valid", fewlogs.Burst)
	e.replays = fewlogs.New(d.Log, "commands that were already processed", maxReplayLogs)
	e.refusals = fewlogs.New(d.Log, "refused commands of which nothing was recorded", maxRefusalLogs)
	e.failures = fewlogs.New(d.Log, "failed commands of which nothing was recorded", maxRefusalLogs)
	e.panics = fewlogs.New(d.Log, "requests that made the handler panic", fewlogs.Burst)
	e.lateIOC = fewlogs.New(d.Log, "the IOC bundle not answering", 1)
	e.prot.Store(d.Protected)
	if e.observeOnly() {
		return e, nil
	}
	if err := e.initFirewall(); err != nil {
		return nil, err
	}
	return e, nil
}

// observeOnly reports whether network enforcement is unavailable. Neither the
// firewall nor the ban store may be used then.
func (e *Engine) observeOnly() bool { return !e.d.Caps.NFTables.OK() }

// initFirewall loads the ban state and brings the firewall in line with it.
func (e *Engine) initFirewall() error {
	now := e.d.Now()
	statePath := filepath.Join(e.d.Cfg.StateDir, stateFile)
	_, statErr := os.Stat(statePath)
	haveState := statErr == nil
	store, err := loadStore(statePath, now, e.d.Log)
	if err != nil {
		return err
	}
	e.store = store
	e.warnProtectedBans(nil, e.d.Protected)
	e.mu.Lock() // the firewall may report trouble once OnExpiry is set
	defer e.mu.Unlock()
	e.d.FW.OnExpiry(e.expiryTrouble)
	if e.flushedDuringStart() {
		return nil
	}
	err = e.installFirewall(haveState)
	// panic-flush writes its marker before it deletes the table. If it did both
	// before the last step above, the table is there again, or that step failed.
	// Ending with an error would not help: a supervisor would start the daemon
	// again, which would enforce again.
	if e.flushedDuringStart() {
		if err != nil && !errors.Is(err, errPanicFlushed) {
			e.d.Log.Warn("setting up the firewall ended early because of panic-flush", "err", err)
		}
		e.stopSync()
		return nil
	}
	return err
}

// flushedDuringStart reports whether panic-flush was used since the start began,
// which is when the caller of New removed older markers, and removes the table
// then. If that fails CheckTable tries again.
func (e *Engine) flushedDuringStart() bool {
	e.mustFlush = true // until panicFlushed finds no marker or removes the table
	return e.panicFlushed() != nil
}

// installFirewall puts the table with the allow list and the recorded bans in
// place; e.mu is held.
func (e *Engine) installFirewall(haveState bool) error {
	if err := e.d.FW.Ensure(); errors.Is(err, nft.ErrStateLost) {
		// The firewall works; refusing to start would protect less.
		e.d.Log.Error("firewall table was replaced and lost entries", "err", err, "restored_from_bans_json", haveState)
	} else if err != nil {
		return fmt.Errorf("engine: firewall ensure: %w", err)
	}
	if err := e.d.FW.SetAllow(e.d.Protected.Prefixes()); err != nil {
		return fmt.Errorf("engine: set allow list: %w", err)
	}
	// bans.json is authoritative once it exists; without it (first run or
	// lost state) what Ensure found in the kernel becomes the state.
	if !haveState && !e.importKernel() {
		return nil
	}
	err := e.sync()
	if errors.Is(err, nft.ErrTooLarge) || errors.Is(err, nft.ErrOutcomeUnknown) || errors.Is(err, nft.ErrNotFilled) {
		return nil // sync logged it and tries again; not starting would protect even less
	}
	if err != nil {
		e.stopSync()
	}
	return err
}

// sync makes the firewall hold exactly the recorded bans. If that fails it is
// logged, once per reason, and tried again later; e.mu is held.
//
// The allow list goes first: a recorded ban that is not in the kernel yet may
// cover an address that became protected since. If that fails the firewall keeps
// such bans out, but still gets the recorded prefixes back, which UNBAN needs.
func (e *Engine) sync() error {
	var allowErr error
	if e.allowStale {
		if allowErr = e.setAllow(e.prot.Load()); allowErr != nil {
			allowErr = fmt.Errorf("engine: set allow list: %w", allowErr)
		}
	}
	err := errors.Join(allowErr, e.replaceFromStore(e.d.Now()))
	if tableTrouble(err) {
		restored, terr := e.checkTable()
		switch {
		case restored:
			return nil
		case errors.Is(terr, errPanicFlushed):
			e.stopSync()
			return terr
		case terr != nil: // logged there
			e.syncLater(terr)
			return terr
		}
	}
	if err != nil {
		e.notEnforced(err)
		if e.retry != nil {
			e.retry.Reset(e.retryEvery)
		}
		return err
	}
	if e.syncErr != "" {
		e.d.Log.Info("all bans are enforced again")
	}
	e.stopSync()
	return nil
}

// notEnforced logs err, once per reason, and arranges for a sync; e.mu is held.
// It leaves a sync that is already due alone, so that repeated trouble cannot
// postpone it forever.
func (e *Engine) notEnforced(err error) {
	if e.closed.Load() {
		return
	}
	if err.Error() != e.syncErr {
		e.d.Log.Error("not all bans are enforced; trying again", "err", err, "every", e.retryEvery, "saved_in_bans_json", !e.unsaved)
	}
	e.syncErr = err.Error()
	if e.retry == nil {
		e.retry = time.AfterFunc(e.retryEvery, e.syncAgain)
	}
}

// syncLater arranges for a sync after the full interval, without logging why.
func (e *Engine) syncLater(err error) {
	e.stopSync()
	if !e.closed.Load() {
		e.syncErr = err.Error()
		e.retry = time.AfterFunc(e.retryEvery, e.syncAgain)
	}
}

// expiryTrouble is called by the firewall when an expiry failed or left bans
// that do not fit.
func (e *Engine) expiryTrouble(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if tableTrouble(err) {
		if restored, terr := e.checkTable(); restored || terr != nil {
			return // CheckTable tries again
		}
	}
	if e.syncErr == "" {
		e.notEnforced(err)
	}
}

func (e *Engine) stopSync() {
	e.syncErr = ""
	if e.retry != nil {
		e.retry.Stop()
		e.retry = nil
	}
}

func (e *Engine) syncAgain() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed.Load() || e.syncErr == "" {
		return
	}
	e.saveAgain()
	_ = e.sync() // logged there
}

// saveAgain saves the bans if that failed the last time; e.mu is held. Whoever
// failed first has logged it.
func (e *Engine) saveAgain() {
	if e.unsaved && !e.closed.Load() { // after Close the file can belong to the next daemon
		_ = e.save()
	}
}

// importKernel records and saves the bans and rate limits Ensure found in the
// kernel, except on addresses that are protected now, and reports whether
// there were any. The firewall must be brought in line afterwards.
func (e *Engine) importKernel() bool {
	found := e.d.FW.Imported()
	if len(found) == 0 {
		return false
	}
	for _, ent := range found {
		var exp int64
		if ent.Kind != nft.KindPerm {
			exp = ceilUnix(ent.Deadline)
		}
		for _, p := range e.unprotected(ent.Prefix, ent.Kind) {
			e.store.put(recKey{p, ent.Kind}, exp)
		}
	}
	e.d.Log.Warn("no bans.json: imported the bans and rate limits found in the kernel", "found", len(found), "records", len(e.store.recs))
	if err := e.save(); err != nil {
		// The next start imports them again, but only what the kernel holds then.
		// If the sync after this fails too, some may exist only in this process
		// until a save succeeds.
		e.d.Log.Error("persist ban state: bans that are not enforced are lost if Turret stops before a save succeeds", "err", err)
	}
	return true
}

// unprotected returns the parts of p that overlap no protected range, and logs
// the others. The kernel merges neighboring bans, so dropping all of p could
// lift bans that have nothing to do with the protected address.
func (e *Engine) unprotected(p netip.Prefix, k nft.Kind) []netip.Prefix {
	hit, bad := e.prot.Load().Overlaps(p)
	if !bad {
		return []netip.Prefix{p}
	}
	if hit.Bits() <= p.Bits() { // all of p is protected
		e.d.Log.Warn("ban found in the kernel not imported: the address is protected", "kind", k.String(), "prefix", p.String(), "protected", hit.String())
		return nil
	}
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	upper, _ := netip.AddrFromSlice(b)
	return append(e.unprotected(netip.PrefixFrom(p.Addr(), p.Bits()+1), k),
		e.unprotected(netip.PrefixFrom(upper, p.Bits()+1), k)...)
}

// fillDefaults installs production implementations for unset optional deps.
func fillDefaults(d *Deps) {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.IOC == nil {
		path, keys := d.Cfg.IOCBundlePath, d.Keys
		d.IOC = func() (*ioc.Set, error) { return ioc.Load(path, keys) }
	}
	if d.Kill == nil {
		d.Kill = func(pid int, exe string, start uint64, begin func() error) error {
			return proc.Kill(pid, exe, start, d.Cfg.AllowedUIDs, begin)
		}
	}
	if d.KillTemp == nil {
		d.KillTemp = func(pid int, s *ioc.Set, begin func() error) (exe, note string, err error) {
			return proc.KillTempMalware(pid, s, proc.DefaultTempDirs, begin)
		}
	}
}

// entries returns the recorded bans that are not over.
func (e *Engine) entries(now time.Time) ([]nft.Entry, error) {
	recs := e.store.sorted()
	entries := make([]nft.Entry, 0, len(recs))
	for _, r := range recs {
		k, err := parseRecord(r)
		if err != nil {
			return nil, err
		}
		ent := nft.Entry{Kind: k.kind, Prefix: k.prefix}
		if k.kind != nft.KindPerm {
			ent.Deadline = time.Unix(r.ExpiresAt, 0)
			if !ent.Deadline.After(now) {
				continue
			}
		}
		entries = append(entries, ent)
	}
	return entries, nil
}

// replaceFromStore makes the firewall hold exactly the persisted records.
func (e *Engine) replaceFromStore(now time.Time) error {
	entries, err := e.entries(now)
	if err != nil {
		return err
	}
	if err := e.d.FW.Replace(entries); err != nil {
		return fmt.Errorf("engine: restore bans: %w", err)
	}
	return nil
}

// SetProtected swaps the protected set and refreshes the firewall allow
// list. The new set is used for overlap checks even if SetAllow fails. It
// holds e.mu like netAction, so a ban checked against the old set is
// applied before the new set is installed, never after.
func (e *Engine) SetProtected(p *safety.Protected) error {
	if p == nil {
		return errors.New("engine: nil protected set")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.prot.Swap(p)
	if e.observeOnly() {
		return nil
	}
	e.warnProtectedBans(old, p)
	err := e.setAllow(p)
	if tableTrouble(err) {
		// After a panic-flush there is no allow list to update; the next start
		// installs the current one. Trying again would not help before that.
		if restored, terr := e.checkTable(); restored || errors.Is(terr, errPanicFlushed) {
			return nil
		}
	}
	return err
}

// warnProtectedBans logs which recorded bans affect addresses that are protected
// in p, but were not in old, which can be nil: the allow list wins over them.
// Some protected addresses come from the network, so this can be an attack.
func (e *Engine) warnProtectedBans(old, p *safety.Protected) {
	known := map[netip.Prefix]bool{}
	if old != nil {
		for _, q := range old.Prefixes() {
			known[q] = true
		}
	}
	added := slices.DeleteFunc(p.Prefixes(), func(q netip.Prefix) bool { return known[q] })
	if len(added) == 0 {
		return
	}
	entries, err := e.entries(e.d.Now())
	if err != nil {
		return // reported when they are enforced
	}
	for _, q := range added {
		var first *nft.Entry
		n := 0
		for i := range entries {
			if !entries[i].Prefix.Overlaps(q) {
				continue
			}
			n++
			if n == 1 {
				first = &entries[i]
			}
		}
		if n > 0 {
			e.d.Log.Warn("a ban has no effect on an address that is protected now", "protected", q.String(), "ban", first.Prefix.String(), "kind", first.Kind.String(), "more", n-1)
		}
	}
}

func (e *Engine) setAllow(p *safety.Protected) error {
	err := e.d.FW.SetAllow(p.Prefixes())
	e.allowStale = err != nil
	return err
}

// cmd is a verified signed command.
type cmd struct {
	id      string
	origin  safety.Origin
	action  synapsev1.Action
	target  string
	ttl     time.Duration
	clamped bool // ttl was clamped to maxTTL
	exe     string
	start   int64
	record  func() error // replay recording
	// recorded means that record succeeded. The same command cannot get that far
	// again.
	recorded bool
}

func ttlOf(secs int64) (ttl time.Duration, clamped bool) {
	switch {
	case secs <= 0:
		return 0, false
	case secs >= int64(maxTTL/time.Second):
		return maxTTL, true
	default:
		return time.Duration(secs) * time.Second, false
	}
}

// Close flushes ban state that could not be persisted earlier and stops the
// firewall's background work (its kernel contents stay in place). Failing to
// write is an error only if there is such state. When observe-only there is
// nothing to flush or stop. A command that comes later, or waited meanwhile, is
// answered with FAILED and changes nothing; a kill that has already begun goes
// on, but uses neither the state nor the firewall.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.beginning.Lock()
	e.closed.Store(true)
	e.beginning.Unlock()
	if e.observeOnly() {
		return nil
	}
	e.stopSync()
	unsaved := e.unsaved
	err := e.save()
	if err != nil && !unsaved {
		e.d.Log.Warn("rewriting the ban state at the end failed; the file already holds every ban", "err", err)
		err = nil
	}
	return errors.Join(err, e.d.FW.Close())
}

// save persists the store (pruning expired records); e.mu is held. Every
// save writes the full state, so a failed one is repaired by the next, at the
// latest by the one of CheckTable.
func (e *Engine) save() error {
	err := e.store.persist(e.d.Now())
	if err == nil && e.unsaved {
		e.d.Log.Info("the ban state is saved again")
	}
	e.unsaved = err != nil
	return err
}

func originName(o safety.Origin) string {
	switch o {
	case safety.OriginAutomation:
		return "automation"
	case safety.OriginAdmin:
		return "admin"
	default:
		return "unknown"
	}
}

// Handle processes one request. Only signed commands are accepted; anything
// else is refused without side effects. It never panics.
func (e *Engine) Handle(req *synapsev1.TurretRequest) (resp *synapsev1.TurretResponse) {
	id := requestID(req)
	defer func() {
		if r := recover(); r != nil {
			e.panics.Error("turret handler panic", "panic", fmt.Sprint(r), "id", id)
			resp = reply(id, synapsev1.TurretResult_TURRET_RESULT_FAILED, "internal error")
		}
	}()
	sc := req.GetSigned()
	if sc == nil {
		const reason = "unsigned requests are not accepted"
		e.unsigned.Warn("turret decision", "origin", "unverified", "result", "REFUSED_SAFETY", "reason", reason)
		return reply("", synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY, reason)
	}
	return e.handleSigned(sc)
}

// requestID extracts the id without verifying anything; it is only used to
// label a panic response. Signed payloads are decoded best-effort.
func requestID(req *synapsev1.TurretRequest) string {
	if sc := req.GetSigned(); sc != nil {
		var p synapsev1.CommandPayload
		if proto.Unmarshal(sc.GetPayload(), &p) == nil && malformed(&p) == "" {
			return p.GetCommandId()
		}
	}
	return ""
}

// reply makes detail valid UTF-8, without which it cannot be sent: it can have
// the path of an executable in it, and that is any bytes.
func reply(id string, r synapsev1.TurretResult, detail string) *synapsev1.TurretResponse {
	return &synapsev1.TurretResponse{Id: id, Result: r, Detail: strings.ToValidUTF8(detail, "\uFFFD")}
}

func (e *Engine) handleSigned(sc *synapsev1.SignedCommand) *synapsev1.TurretResponse {
	v, err := e.d.Keys.Verify(sc, e.d.Cfg.AgentID, e.d.Now())
	if err != nil && v.Class == 0 {
		e.unsigned.Warn("turret decision", "origin", "unverified", "result", "REFUSED_SIGNATURE", "reason", err.Error())
		return reply("", synapsev1.TurretResult_TURRET_RESULT_REFUSED_SIGNATURE, err.Error())
	}
	p := v.Payload
	var reason string
	if err != nil {
		reason = err.Error()
	} else {
		reason = malformed(p)
	}
	if err != nil || reason != "" {
		sum := sha256.Sum256(sc.GetPayload())
		e.invalid.WarnOnce(string(sum[:]), "turret decision", "origin", originName(safety.OriginFor(v.Class)), "result", "REFUSED_SIGNATURE", "reason", reason)
		return reply("", synapsev1.TurretResult_TURRET_RESULT_REFUSED_SIGNATURE, reason)
	}
	id, exp := p.GetCommandId(), time.Unix(p.GetExpiresAt(), 0)
	ttl, clamped := ttlOf(p.GetTtlSeconds())
	c := &cmd{
		id:      id,
		origin:  safety.OriginFor(v.Class),
		action:  p.GetAction(),
		target:  p.GetTarget(),
		ttl:     ttl,
		clamped: clamped,
		exe:     p.GetTargetExec(),
		start:   p.GetTargetStartTime(),
		record:  func() error { return e.d.Replay.Record(id, exp) },
	}
	return e.finish(c, e.dispatch(c))
}

// maxField is the longest command_id and target in bytes. An id is a UUID, and
// the longest target is an IPv6 prefix. A signed command can have up to 64 KiB,
// and every id goes to the disk again with each command until it expires.
const maxField = 64

// malformed returns why a command is refused before anything of it is recorded,
// logged or sent back. The other strings in it are only compared.
func malformed(p *synapsev1.CommandPayload) string {
	switch {
	case p.GetCommandId() == "":
		return "missing command_id"
	case len(p.GetCommandId()) > maxField:
		return fmt.Sprintf("command_id longer than %d bytes", maxField)
	case len(p.GetTarget()) > maxField:
		return fmt.Sprintf("target longer than %d bytes", maxField)
	}
	return ""
}

type outcome struct {
	result synapsev1.TurretResult
	detail string
}

func refused(format string, args ...any) outcome {
	return outcome{synapsev1.TurretResult_TURRET_RESULT_REFUSED_SAFETY, fmt.Sprintf(format, args...)}
}

func failed(format string, args ...any) outcome {
	return outcome{synapsev1.TurretResult_TURRET_RESULT_FAILED, fmt.Sprintf(format, args...)}
}

func replayed() outcome {
	return outcome{synapsev1.TurretResult_TURRET_RESULT_REFUSED_REPLAY, "command already processed"}
}

func applied(format string, args ...any) outcome {
	return outcome{synapsev1.TurretResult_TURRET_RESULT_APPLIED, fmt.Sprintf(format, args...)}
}

func (e *Engine) finish(c *cmd, o outcome) *synapsev1.TurretResponse {
	const msg = "turret decision"
	args := []any{
		"origin", originName(c.origin), "action", c.action.String(), "target", c.target,
		"id", c.id, "result", o.result.String(), "reason", o.detail,
	}
	// Without the record the same command can come again, as often as whoever has
	// it wants. With it there is one entry for each command that was signed.
	switch {
	case o.result == synapsev1.TurretResult_TURRET_RESULT_APPLIED:
		e.d.Log.Info(msg, args...)
	case c.recorded:
		e.d.Log.Warn(msg, args...)
	case o.result == synapsev1.TurretResult_TURRET_RESULT_REFUSED_REPLAY:
		e.replays.WarnOnce(c.id, msg, args...)
	case o.result == synapsev1.TurretResult_TURRET_RESULT_REFUSED_SIGNATURE: // it expired meanwhile
		e.invalid.WarnOnce(c.id, msg, args...)
	case o.result == synapsev1.TurretResult_TURRET_RESULT_FAILED:
		e.failures.WarnOnce(c.id, msg, args...)
	default:
		e.refusals.WarnOnce(c.id, msg, args...)
	}
	return reply(c.id, o.result, o.detail)
}

// commit records the replay id. It runs before any side effect, so a crash can
// never replay an applied command, and after the safety checks of this package,
// so a command they refuse can be sent again. What package proc and the firewall
// check comes later: a kill or ban that fails there has used its id.
// It also refuses a command that has expired since its signature was checked,
// for example while it waited for e.mu, which network actions hold here.
func (e *Engine) commit(c *cmd) (outcome, bool) {
	err := c.record()
	switch {
	case err == nil:
		c.recorded = true
		return outcome{}, true
	case errors.Is(err, replay.ErrSeen):
		return replayed(), false
	case errors.Is(err, replay.ErrExpired):
		return outcome{synapsev1.TurretResult_TURRET_RESULT_REFUSED_SIGNATURE, err.Error()}, false
	default:
		return failed("replay cache: %v", err), false
	}
}

func (e *Engine) dispatch(c *cmd) outcome {
	if d := safety.Check(c.origin, c.action, c.ttl); !d.Allowed {
		return outcome{d.Result, d.Reason}
	}
	if o, ok := e.checkCapability(c); !ok {
		return o
	}
	switch c.action {
	case synapsev1.Action_ACTION_BAN_TEMP, synapsev1.Action_ACTION_BAN_PERM,
		synapsev1.Action_ACTION_RATE_LIMIT, synapsev1.Action_ACTION_UNBAN:
		return e.netAction(c)
	case synapsev1.Action_ACTION_KILL_PROCESS, synapsev1.Action_ACTION_KILL_TEMP_MALWARE:
		return e.killAction(c)
	default:
		return failed("not implemented")
	}
}

// checkCapability refuses actions this host cannot carry out. Like a safety
// refusal it has no side effect, so the command_id is not recorded; a command
// that was already processed is still reported as a replay.
func (e *Engine) checkCapability(c *cmd) (outcome, bool) {
	var o outcome
	switch c.action {
	case synapsev1.Action_ACTION_BAN_TEMP, synapsev1.Action_ACTION_BAN_PERM,
		synapsev1.Action_ACTION_RATE_LIMIT, synapsev1.Action_ACTION_UNBAN:
		switch {
		case e.observeOnly():
			o = failed("enforcement unavailable: %s", e.d.Caps.NFTables.Reason)
		case c.action == synapsev1.Action_ACTION_RATE_LIMIT && !e.d.Caps.FloodExprs.OK():
			o = failed("rate limiting unavailable: %s", e.d.Caps.FloodExprs.Reason)
		default:
			return outcome{}, true
		}
	case synapsev1.Action_ACTION_KILL_PROCESS, synapsev1.Action_ACTION_KILL_TEMP_MALWARE:
		if e.d.Caps.Pidfd.OK() {
			return outcome{}, true
		}
		// No fallback to kill(2): it would reintroduce PID reuse.
		o = refused("unsupported on this kernel")
	default:
		return outcome{}, true
	}
	if e.d.Replay.Seen(c.id) {
		return replayed(), false
	}
	return o, false
}

func isSingle(p netip.Prefix) bool { return p.Bits() == p.Addr().BitLen() }

func (e *Engine) netAction(c *cmd) outcome {
	parse := safety.ParseNetTarget
	if c.action == synapsev1.Action_ACTION_UNBAN {
		parse = safety.ParseUnbanTarget
	}
	prefix, err := parse(c.target)
	if err != nil {
		return refused("%v", err)
	}
	if c.action == synapsev1.Action_ACTION_RATE_LIMIT && !isSingle(prefix) {
		return refused("rate limit requires a single address")
	}
	// The protected check and firewall change form one critical
	// section with SetProtected, so a refresh cannot install a set covering
	// the target between the check and the ban.
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed.Load() { // the server does not wait for every handler
		return failed("%v", errClosed)
	}
	// A command that was processed stays that, whatever would refuse it now.
	if e.d.Replay.Seen(c.id) {
		return replayed()
	}
	// UNBAN is allowed to touch protected ranges so stale bans can be lifted.
	if c.action != synapsev1.Action_ACTION_UNBAN {
		prot := e.prot.Load()
		if hit, bad := prot.Overlaps(prefix); bad {
			return refused("target %s overlaps protected range %s", prefix, hit)
		}
		if missing := prot.Missing(); len(missing) > 0 {
			return refused("not all protected addresses are known yet, so %s may be one of them: no complete answer from %s", prefix, strings.Join(missing, ", "))
		}
	}
	if c.action == synapsev1.Action_ACTION_UNBAN {
		return e.unbanAction(c, prefix)
	}
	if o, ok := e.commit(c); !ok {
		return o
	}
	return e.ban(c, prefix)
}

func expiryUnix(now time.Time, ttl time.Duration) int64 {
	return ceilUnix(now.Add(ttl))
}

func ceilUnix(t time.Time) int64 {
	exp := t.Unix()
	if t.Nanosecond() > 0 {
		exp++ // round up: never shorten
	}
	return exp
}

// ban applies and persists a ban; e.mu is held.
func (e *Engine) ban(c *cmd, p netip.Prefix) outcome {
	var kind nft.Kind
	switch c.action {
	case synapsev1.Action_ACTION_BAN_PERM:
		kind = nft.KindPerm
	case synapsev1.Action_ACTION_RATE_LIMIT:
		kind = nft.KindRateLimit
	default:
		kind = nft.KindBan
	}
	ttl := c.ttl
	if kind == nft.KindPerm {
		ttl = 0
	}
	now := e.d.Now()
	err := e.d.FW.Add(kind, p, ttl)
	if tableTrouble(err) {
		if _, terr := e.checkTable(); terr != nil {
			err = terr
		} else {
			err = e.d.FW.Add(kind, p, ttl)
		}
	}
	if err != nil {
		if errors.Is(err, nft.ErrOutcomeUnknown) {
			e.notEnforced(err)
		}
		return failed("firewall: %v", err)
	}
	var exp int64
	if kind != nft.KindPerm {
		exp = expiryUnix(now, ttl)
	}
	e.store.put(recKey{p, kind}, exp)
	note := ""
	if c.clamped && kind != nft.KindPerm {
		note = " (ttl clamped to 100y)"
	}
	err = e.save()
	left := e.noteUnenforced()
	if err != nil {
		e.d.Log.Error("persist ban state", "err", err)
		return applied("%s %s%s applied; state not persisted: %v%s", kind, p, note, err, left)
	}
	return applied("%s %s%s%s", kind, p, note, left)
}

// unbanAction lifts the ban on p unless another one would go on blocking it;
// e.mu is held.
//
// Invariant: from any state, UNBAN commands with an admin key can lift every
// ban. The refusal names the widest ban around p. Nothing covers that one, so
// lifting it is never refused, and never fails for lack of room: the firewall
// enforces what fits of the bans it uncovers. Then the same holds for p.
func (e *Engine) unbanAction(c *cmd, p netip.Prefix) outcome {
	blocking, reason, err := e.blocking(p)
	if c.origin != safety.OriginAdmin && slices.ContainsFunc(blocking, func(b nft.Covering) bool { return b.Kind == nft.KindPerm }) {
		return refused("permanent ban requires admin to lift")
	}
	if o, ok := e.commit(c); !ok {
		return o
	}
	switch {
	case err != nil:
		return failed("firewall: %v", err)
	case reason != "":
		return failed("%s not lifted: %s", p, reason)
	}
	return e.unban(p)
}

// blocking returns every ban that covers p, recorded or only in the firewall,
// one for exactly p included. The reason is not empty if removing the one for
// exactly p would leave p blocked.
func (e *Engine) blocking(p netip.Prefix) (all []nft.Covering, reason string, err error) {
	recorded := e.store.overlap(p, e.d.Now())
	fw, err := e.d.FW.Overlap(p)
	if err == nil && fw.Merged {
		// Gives the firewall the recorded prefixes. If it fails that is logged there.
		if e.sync() != nil && errors.Is(e.d.FW.Verify(), nft.ErrNoTable) {
			err = nft.ErrNoTable // what the firewall read from it is history
		} else {
			fw, err = e.d.FW.Overlap(p)
		}
	}
	if errors.Is(err, nft.ErrNoTable) {
		fw, err = nft.Overlap{}, nil // the kernel blocks nothing; the records count
	}
	all = slices.Concat(recorded.Covering, fw.Covering)
	if err != nil {
		return all, "", err
	}
	if fw.Merged {
		return all, "the kernel's bans do not match the recorded ones yet; try again", nil
	}
	if w := widestOther(all, p); w != nil {
		return all, fmt.Sprintf("still blocked by %s; unban %s instead", describe(w), w.Prefixes[0]), nil
	}
	return all, "", nil
}

// widestOther returns the widest ban that is not for exactly p, a permanent one
// if there are two for that prefix. The prefixes must not be merged ones.
func widestOther(all []nft.Covering, p netip.Prefix) *nft.Covering {
	var widest *nft.Covering
	for i := range all {
		b := &all[i]
		if b.Prefixes[0] == p {
			continue
		}
		if widest == nil || b.Prefixes[0].Bits() < widest.Prefixes[0].Bits() ||
			(b.Prefixes[0] == widest.Prefixes[0] && b.Deadline.IsZero()) {
			widest = b
		}
	}
	return widest
}

func describe(b *nft.Covering) string {
	end := "never expires"
	if !b.Deadline.IsZero() {
		end = "expires " + b.Deadline.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("%s %s (%s)", b.Kind, b.Prefixes[0], end)
}

// unban removes p from the state and then from the firewall; e.mu is held.
// bans.json is authoritative on restart, so lifting a ban the state file still
// holds would let the next start re-apply it after the caller was told it was
// removed.
// Either step failing leaves the state as it was, and a sync makes the firewall
// follow if it did change something.
func (e *Engine) unban(p netip.Prefix) outcome {
	prev, unsaved := maps.Clone(e.store.recs), e.unsaved
	e.store.deletePrefix(p)
	if err := e.save(); err != nil {
		e.store.recs, e.unsaved = prev, unsaved // the file is as it was, too
		e.d.Log.Error("persist ban state", "err", err)
		return failed("unban %s not applied: state not persisted: %v", p, err)
	}
	off, err := e.removeFromFirewall(p)
	if err != nil {
		e.store.recs = prev
		if perr := e.save(); perr != nil {
			e.d.Log.Error("restore ban state after failed unban", "err", perr)
		}
		if !tableTrouble(err) { // checkTable takes care of that
			e.notEnforced(err)
		}
		return failed("firewall: %v", err)
	}
	detail := fmt.Sprintf("unban %s", p)
	if n := e.store.overlap(p, e.d.Now()).Inside; n > 0 {
		detail += fmt.Sprintf("; %d narrower ban(s) inside it stay recorded and enforced, or will be when there is room: unban them too to lift them", n)
	}
	if off != nil {
		return applied("%s; nothing is enforced now: %v", detail, off)
	}
	return applied("%s%s", detail, e.noteUnenforced())
}

// noteUnenforced arranges for a sync if the firewall leaves out recorded bans,
// and says so for the answer to a command; e.mu is held.
func (e *Engine) noteUnenforced() string {
	n, reason := e.d.FW.Unenforced()
	if n == 0 {
		return ""
	}
	e.notEnforced(fmt.Errorf("%w: %d bans and rate limits are not enforced", reason, n))
	return fmt.Sprintf("; %d recorded ban(s) are not enforced now", n)
}

// removeFromFirewall lifts p, which the store holds no more. Without a table
// nothing blocks p, so that is a success even if the table cannot be restored;
// off then says why.
func (e *Engine) removeFromFirewall(p netip.Prefix) (off, err error) {
	err = e.d.FW.Remove(p)
	if !tableTrouble(err) {
		return nil, err
	}
	restored, terr := e.checkTable()
	if restored { // from the store
		return nil, nil
	}
	// Again: another program may have put a table with p in it back by now.
	if err = e.d.FW.Remove(p); terr != nil && errors.Is(err, nft.ErrNoTable) {
		return terr, nil
	}
	return nil, err
}

func (e *Engine) killAction(c *cmd) outcome {
	pid, err := safety.ParsePIDTarget(c.target)
	if err != nil {
		return refused("%v", err)
	}
	if c.action == synapsev1.Action_ACTION_KILL_PROCESS && c.start < 0 {
		return refused("invalid target_start_time")
	}
	if e.closed.Load() {
		return failed("%v", errClosed)
	}
	// Before it costs a look at the IOC bundle or the place of another kill.
	if e.d.Replay.Seen(c.id) {
		return replayed()
	}
	// The command is recorded only once there is a place for its kill, so one that
	// is refused because Turret is busy can be sent again.
	var notBegun *outcome
	begin := func() error {
		// Not e.mu, for which a kill would wait as long as the firewall takes.
		e.beginning.Lock()
		defer e.beginning.Unlock()
		if e.closed.Load() {
			o := failed("%v", errClosed)
			notBegun = &o
			return errNotBegun
		}
		if o, ok := e.commit(c); !ok {
			notBegun = &o
			return errNotBegun
		}
		return nil
	}
	o := e.kill(c, pid, begin)
	if notBegun != nil {
		return *notBegun
	}
	return o
}

var errNotBegun = errors.New("the command was not recorded")

func (e *Engine) kill(c *cmd, pid int, begin func() error) outcome {
	if c.action == synapsev1.Action_ACTION_KILL_PROCESS {
		if err := e.d.Kill(pid, c.exe, uint64(c.start), begin); err != nil { //nolint:gosec // the caller checked that it is >= 0
			return e.killErr(c, err)
		}
		return applied("killed pid %d", pid)
	}
	set, err := e.iocSetCached()
	if e.closed.Load() {
		return failed("%v", errClosed)
	}
	if err != nil {
		if e.d.Replay.Seen(c.id) {
			return replayed()
		}
		return failed("ioc bundle: %v", err)
	}
	path, note, err := e.d.KillTemp(pid, set, begin)
	if err != nil {
		return e.killErr(c, err)
	}
	if note != "" {
		note = "; " + note
	}
	return applied("killed pid %d (%s)%s", pid, path, note)
}

func (e *Engine) killErr(c *cmd, err error) outcome {
	// Nobody has looked at the id then. "Try again" would be wrong for a used one.
	if errors.Is(err, proc.ErrBusy) && e.d.Replay.Seen(c.id) {
		return replayed()
	}
	for _, safe := range []error{proc.ErrImmune, proc.ErrNotTempPath, proc.ErrNotInIOC, proc.ErrMemfdOrDeleted, proc.ErrMismatch} {
		if errors.Is(err, safe) {
			return refused("%v", err)
		}
	}
	return failed("kill: %v", err)
}
