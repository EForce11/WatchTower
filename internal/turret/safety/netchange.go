package safety

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// This file learns from the kernel that addresses or routes changed. It only
// receives: nothing here sends a request, so nothing waits for the lock of the
// network configuration (docs/architecture.md §9). What changed is not read from
// the messages, because Discover asks for everything anyway.

// networkGroups are the messages that can mean another own address or default
// gateway. If a link goes down, the kernel removes its IPv4 routes without a
// message about them, and about a nexthop object that gets another gateway it may
// send only the one of the last group. A kernel without that group ignores it.
const networkGroups = unix.RTMGRP_LINK |
	unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR |
	unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE |
	1<<(unix.RTNLGRP_NEXTHOP-1)

// The first and the longest delay before a socket that failed is opened again. One
// that lasts for the longest delay counts as good again. Variables for tests.
var watchRetryMin, watchRetryMax = time.Second, time.Minute

var openNetwork = systemNetwork // replaced in tests

// WatchNetwork returns a channel that gets a value when addresses, links or routes
// of the network namespace have changed, and when that may have been missed.
// Changes that nobody has received yet are merged into one value. It returns at
// once. Trouble is logged, and there are no values while it lasts. The channel is
// never closed; all ends with ctx, and nobody needs to wait for that.
func WatchNetwork(ctx context.Context, log *slog.Logger) <-chan struct{} {
	changed := make(chan struct{}, 1)
	go watchNetwork(ctx, log, func() { signal(changed) })
	return changed
}

// signal never blocks: a value that nobody has received yet stands for this one too.
func signal(changed chan<- struct{}) {
	select {
	case changed <- struct{}{}:
	default:
	}
}

// watchNetwork calls changed, which must not block, until ctx is done.
func watchNetwork(ctx context.Context, log *slog.Logger, changed func()) {
	delay, failing := watchRetryMin, false
	works := func() {
		if failing {
			log.Info("listening for network changes works again")
		}
		delay, failing = watchRetryMin, false
	}
	for {
		err := watchSocket(ctx, changed, works)
		if ctx.Err() != nil {
			return
		}
		if !failing {
			log.Error("listening for network changes failed; trying again, and until then new addresses are noticed only by the regular refresh", "err", err)
			failing = true
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		delay = min(delay*2, watchRetryMax)
	}
}

// watchSocket calls changed for each change until the socket fails or ctx is done.
// It calls works once if the socket lasts for watchRetryMax.
func watchSocket(ctx context.Context, changed, works func()) error {
	f, err := openNetwork()
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	if err := f.SetReadDeadline(time.Now().Add(watchRetryMax)); err != nil {
		return fmt.Errorf("the socket cannot be waited for: %w", err)
	}
	// From here on only this, or works below, moves the deadline.
	defer context.AfterFunc(ctx, func() { _ = f.SetReadDeadline(time.Now()) })()
	changed() // there is no message about what happened before
	for ctx.Err() == nil {
		isChange, err := receive(conn)
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			if err := f.SetReadDeadline(time.Time{}); err != nil {
				return err
			}
			// If ctx ended just before that, the loop sees it; if later, AfterFunc
			// sets the deadline again.
			if ctx.Err() == nil {
				works()
			}
		case err != nil:
			return err
		case isChange:
			changed()
		}
	}
	return ctx.Err()
}

// receive waits for one message and reports whether it means a change.
func receive(conn syscall.RawConn) (bool, error) {
	var (
		b    [1]byte // the kernel drops the rest of the message
		from unix.Sockaddr
		rerr error
	)
	err := conn.Read(func(fd uintptr) (done bool) {
		_, from, rerr = unix.Recvfrom(int(fd), b[:], 0) //nolint:gosec // a valid descriptor
		return !errors.Is(rerr, unix.EAGAIN)
	})
	if err != nil {
		return false, err
	}
	return isChange(from, rerr)
}

// isChange reports whether what Recvfrom returned means a change. Processes with
// the right privilege can send to the socket too; only the kernel counts.
func isChange(from unix.Sockaddr, err error) (bool, error) {
	switch {
	case err == nil:
		sender, ok := from.(*unix.SockaddrNetlink)
		return ok && sender.Pid == 0, nil
	case errors.Is(err, unix.ENOBUFS): // messages were lost
		return true, nil
	case errors.Is(err, unix.EINTR):
		return false, nil
	}
	return false, fmt.Errorf("receive from the kernel: %w", err)
}

// systemNetwork opens the socket, for which Go waits without a thread.
func systemNetwork() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a netlink socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: networkGroups}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("subscribe to network changes: %w", err)
	}
	return os.NewFile(uintptr(fd), "network changes"), nil //nolint:gosec // a valid descriptor
}
