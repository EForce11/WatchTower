package link

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func wantAbout(t *testing.T, got, want time.Duration) {
	t.Helper()
	if got < want*8/10 || got > want*12/10 {
		t.Fatalf("delay %s, want %s ± 20 %%", got, want)
	}
}

func TestDelay(t *testing.T) {
	err := errors.New("broken")
	var d delay
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300} {
		wantAbout(t, d.next(59*time.Second, err), want*time.Second)
	}
	wantAbout(t, d.next(time.Minute, err), time.Second)
	wantAbout(t, d.next(0, err), 2*time.Second)
	for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied} {
		d = delay{}
		wantAbout(t, d.next(time.Hour, fmt.Errorf("call: %w", status.Error(code, "no"))), 5*time.Minute)
	}
}

func TestDelayJitter(t *testing.T) {
	low, high := time.Hour, time.Duration(0)
	for range 1000 {
		var d delay
		got := d.next(0, errors.New("broken"))
		wantAbout(t, got, time.Second)
		low, high = min(low, got), max(high, got)
	}
	if low > 850*time.Millisecond || high < 1150*time.Millisecond {
		t.Fatalf("delays between %s and %s: too little jitter", low, high)
	}
}
