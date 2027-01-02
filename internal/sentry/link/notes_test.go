package link

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Chance decides which of these texts a closed connection gives.
func TestClosedConnectionIsOneReason(t *testing.T) {
	const want = `Unavailable: "handshake failed: the connection was closed"`
	for _, text := range []string{
		"EOF", "unexpected EOF", "io: read/write on closed pipe",
		"read tcp 192.0.2.1:41234->192.0.2.2:50051: read: connection reset by peer",
		"write tcp 192.0.2.1:41236->192.0.2.2:50051: write: broken pipe",
	} {
		if got := explain(status.Error(codes.Unavailable, "handshake failed: "+text)); got != want {
			t.Errorf("%s: %s", text, got)
		}
	}
}
