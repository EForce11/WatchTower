package link

import (
	"context"
	"math/rand/v2"
	"regexp"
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

// refusedCertificate is how the handshake ends if Core does not take the
// certificate of this sensor, for example because it expired or was revoked.
var refusedCertificate = regexp.MustCompile(`remote error: tls: .*(certificate|access denied)`)

// refused says whether Core does not accept this sensor.
func refused(err error) bool {
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied:
		return true
	case codes.Unavailable:
		return refusedCertificate.MatchString(err.Error())
	}
	return false
}

// final says whether Core will never take this message. Any other error can
// pass.
func final(err error) bool {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.InvalidArgument, codes.NotFound, codes.FailedPrecondition:
		return true
	}
	return false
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
