package link

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	connectWait = 5 * time.Second
	// answerWait is longer than Turret needs at most: 30 s for a kill, 2 s each
	// for the IOC bundle and the chmod, 5 s to write the answer (§3.4.4).
	answerWait   = 45 * time.Second
	connectAgain = 200 * time.Millisecond
)

// courier gives commands to Turret. It has no opinion about them: Turret checks
// the signature and everything else.
type courier struct {
	path        string
	uid         int // of Turret
	connectWait time.Duration
	answerWait  time.Duration
	note        func(error) // hears whether Turret can be reached; may be nil
}

func newCourier(path string) *courier {
	return &courier{path: path, connectWait: connectWait, answerWait: answerWait}
}

func request(cmd *synapsev1.SignedCommand) *synapsev1.TurretRequest {
	return &synapsev1.TurretRequest{Kind: &synapsev1.TurretRequest_Signed{Signed: cmd}}
}

// carry gives cmd to Turret and returns its answer. It never sends a command
// again: if Turret may have it, the result says so.
func (c *courier) carry(ctx context.Context, cmd *synapsev1.SignedCommand) (result synapsev1.TurretResult, detail string) {
	answer, err := c.exchange(ctx, cmd)
	if c.note != nil {
		c.note(err)
	}
	if err != nil {
		return synapsev1.TurretResult_TURRET_RESULT_FAILED, err.Error()
	}
	return answer.GetResult(), answer.GetDetail()
}

func (c *courier) exchange(ctx context.Context, cmd *synapsev1.SignedCommand) (*synapsev1.TurretResponse, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("Turret cannot be reached, nothing was done: %w", err)
	}
	defer func() { _ = conn.Close() }()
	// Whoever else listens there would see the commands and could claim that they
	// were carried out.
	uid, err := peerUID(conn)
	if err != nil {
		return nil, fmt.Errorf("the command was not sent: who listens on Turret's socket is unknown: %w", err)
	}
	if uid != c.uid {
		return nil, fmt.Errorf("the command was not sent: user %d listens on Turret's socket, not %d", uid, c.uid)
	}
	if err := conn.SetDeadline(time.Now().Add(c.answerWait)); err != nil {
		return nil, fmt.Errorf("the command was not sent: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	// Turret does nothing with half a frame.
	if err := synapsev1.WriteFrame(conn, request(cmd)); err != nil {
		return nil, fmt.Errorf("the command could not be given to Turret, nothing was done: %w", err)
	}
	answer := &synapsev1.TurretResponse{}
	err = synapsev1.ReadFrame(conn, answer)
	if err == nil && answer.GetResult() == synapsev1.TurretResult_TURRET_RESULT_UNSPECIFIED {
		err = errors.New("the answer has no result")
	}
	if err != nil {
		return nil, fmt.Errorf("no answer of Turret, the action may have been taken: %w", err)
	}
	return answer, nil
}

// connect tries for connectWait, because Turret may be starting again.
func (c *courier) connect(ctx context.Context) (*net.UnixConn, error) {
	wait, cancel := context.WithTimeout(ctx, c.connectWait)
	defer cancel()
	for {
		conn, err := (&net.Dialer{}).DialContext(wait, "unix", c.path)
		if err == nil {
			if u, ok := conn.(*net.UnixConn); ok {
				return u, nil
			}
			_ = conn.Close()
			return nil, fmt.Errorf("unexpected %T", conn)
		}
		if !pause(wait, connectAgain) {
			return nil, err
		}
	}
}

// peerUID returns the user that listens on the socket.
func peerUID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) //nolint:gosec // a file descriptor
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return int(cred.Uid), nil
}
