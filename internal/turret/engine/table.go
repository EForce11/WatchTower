package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/EForce11/WatchTower/internal/turret/nft"
)

var (
	errPanicFlushed = errors.New("enforcement is off because of panic-flush until wt-turret is restarted")
	errClosed       = errors.New("engine: shutting down")
)

// flagGone is errPanicFlushed for a marker that cannot be seen any more. Nobody
// knows then whether panic-flush was used, so a table that is there stays, and
// one that is gone is not restored.
type flagGone struct{ error }

func (flagGone) Is(target error) bool { return target == errPanicFlushed }
func (g flagGone) Unwrap() error      { return g.error }

// tableTrouble reports whether err means that another program removed or changed
// the firewall table.
func tableTrouble(err error) bool {
	return errors.Is(err, nft.ErrNoTable) || errors.Is(err, nft.ErrTableChanged)
}

// CheckTable makes sure that the firewall table is there and has its layout. If
// another program removed or changed it, for example a reload of
// nftables.service, it is reinstalled with everything that is recorded, unless
// panic-flush was used. It also saves the bans if that failed before. The daemon
// calls it at a fixed interval.
func (e *Engine) CheckTable() error {
	if e.observeOnly() {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err := e.checkTable()
	e.saveAgain()
	return err
}

// Offenders lists the Flood Guard offenders. It is polled often, so it is what
// usually finds a missing table first.
func (e *Engine) Offenders(ctx context.Context) ([]nft.Offender, error) {
	out, err := e.d.FW.Offenders(ctx) // without e.mu: it can take a second
	if !tableTrouble(err) || !e.restoreForPoll() {
		return out, err
	}
	return e.d.FW.Offenders(ctx)
}

// restoreForPoll is CheckTable for a frequent caller: after a failure it waits
// for the interval.
func (e *Engine) restoreForPoll() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.tableFailed.IsZero() && time.Since(e.tableFailed) < e.retryEvery {
		return false
	}
	_, err := e.checkTable()
	return err == nil
}

// checkTable verifies the table and reinstalls it if needed; e.mu is held, which
// keeps commands, expiry trouble, syncs, SetProtected and Close out. restored
// means that the firewall now holds what is recorded, or that what does not fit
// is taken care of. Without it a nil error means that the table was in order. An
// error means that it is not in place, and was logged, at most once per
// interval.
func (e *Engine) checkTable() (restored bool, err error) {
	if e.closed.Load() {
		return false, errClosed
	}
	defer func() {
		e.tableFailed = time.Time{}
		if err != nil {
			e.tableFailed = time.Now()
		}
	}()
	if err := e.panicFlushed(); err != nil {
		return false, err
	}
	err = e.d.FW.Verify()
	switch {
	case err == nil:
		e.tableDown = false
		return false, nil
	case !tableTrouble(err):
		e.tableFailure("checking the firewall table failed; trying again", err)
		return false, err
	case e.tableDown: // logged before
	case errors.Is(err, nft.ErrNoTable):
		e.d.Log.Error("another program removed the firewall table: nothing was enforced since then; reinstalling it", "err", err)
	default:
		e.d.Log.Error("another program changed the firewall table: bans and the flood guard may not have been enforced since then; reinstalling it", "err", err)
	}
	e.tableDown = true
	if err := e.reinstall(); err != nil {
		if !errors.Is(err, errPanicFlushed) {
			e.tableFailure("reinstalling the firewall table failed: bans and the flood guard may not be enforced; trying again", err)
		}
		return false, err
	}
	e.tableDown, e.tableFailedLog = false, time.Time{}
	return true, nil
}

// tableFailure logs a failure at most once per interval.
func (e *Engine) tableFailure(msg string, err error) {
	if !e.tableFailedLog.IsZero() && time.Since(e.tableFailedLog) < e.retryEvery {
		return
	}
	e.tableFailedLog = time.Now()
	e.d.Log.Error(msg, "err", err, "every", e.retryEvery)
}

// reinstall puts the table back with the current allow list and all recorded
// bans; e.mu is held.
func (e *Engine) reinstall() error {
	entries, err := e.entries(e.d.Now())
	if err != nil {
		return err
	}
	err = e.d.FW.Reinstall(e.prot.Load().Prefixes(), entries)
	unknown, notFilled := errors.Is(err, nft.ErrOutcomeUnknown), errors.Is(err, nft.ErrNotFilled)
	if err != nil && !unknown && !notFilled && !errors.Is(err, nft.ErrTooLarge) {
		return err // nothing has changed
	}
	// panic-flush writes its marker before it deletes the table. If it did both
	// after the check above, the table must go again.
	if off := e.panicFlushed(); off != nil {
		e.mustFlush = true
		e.flushAgain()
		return off
	}
	if unknown {
		e.allowStale = true // perhaps; the sync settles it
		e.notEnforced(err)
		return err
	}
	e.allowStale = false
	e.stopSync()
	if notFilled {
		e.notEnforced(err)
		return err
	}
	e.d.Log.Info("firewall table reinstalled", "bans", len(entries))
	if err != nil {
		e.notEnforced(err)
	}
	return nil
}

// panicFlushed returns why the table must not be restored, and logs it: that
// panic-flush was used since the start, or that nobody can tell. It looks only at
// an open file, because e.mu is held.
func (e *Engine) panicFlushed() error {
	flushed, err := e.d.Panic.Raised()
	if err != nil {
		err = flagGone{fmt.Errorf("a firewall table that disappears is not restored, because panic-flush may have removed it: %w", err)}
		e.tableFailure("panic-flush cannot be noticed", err)
		return err
	}
	if !flushed {
		e.panicLogged, e.mustFlush = false, false
		return nil
	}
	if !e.panicLogged {
		e.panicLogged = true
		e.d.Log.Warn(errPanicFlushed.Error())
	}
	e.flushAgain()
	return errPanicFlushed
}

// flushAgain removes a table that this process put back during a panic-flush.
func (e *Engine) flushAgain() {
	if !e.mustFlush {
		return
	}
	if err := e.d.FW.Flush(); err != nil {
		e.tableFailure("removing the firewall table after panic-flush failed; trying again", err)
		return
	}
	e.mustFlush = false
}
