//go:build !netns

package nft

import (
	"time"

	"github.com/google/nftables"
)

// These are the places where tests change what the kernel or the clock does.
// The build tag netns, which only tests set, replaces them with
// kernel_netns.go, so nothing of that is in the released binary.

func openConn() (*nftables.Conn, error) { return dialKernel() }

func sendLimit() (int, error) { return socketLimit() }

func flush(c *nftables.Conn) error { return c.Flush() }

func currentHandle() (uint64, error) { return tableHandle() }

func afterFunc(d time.Duration, f func()) *time.Timer { return time.AfterFunc(d, f) }
