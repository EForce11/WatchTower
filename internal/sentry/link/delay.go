package link

import (
	"context"
	"math/rand/v2"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	minDelay = time.Second
	maxDelay = 5 * time.Minute
	// After this time something counts as working, and the delay starts again.
	working = time.Minute
)

// delay says how long to wait after an error.
type delay struct{ last time.Duration }

func (d *delay) next(worked time.Duration, err error) time.Duration {
	if worked >= working {
		d.last = 0
	}
	switch {
	case refused(err): // only the administrator can change that
		d.last = maxDelay
	case d.last == 0:
		d.last = minDelay
	default:
		d.last = min(2*d.last, maxDelay)
	}
	// Jitter, so that the sensors do not all come at once when Core is back.
	return time.Duration(float64(d.last) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // nothing secret
}

// refused says whether Core does not accept this sensor.
func refused(err error) bool {
	code := status.Code(err)
	return code == codes.Unauthenticated || code == codes.PermissionDenied
}

// pause waits for d. It returns false if ctx ended.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}
