//go:build netns

package main

import (
	"os"
	"strconv"
	"syscall"
)

// In the user namespace of these tests root of the machine is not mapped, so /
// and /tmp appear to belong to another user.
func init() {
	if fi, err := os.Stat("/"); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			hostRoot = strconv.FormatUint(uint64(st.Uid), 10)
		}
	}
}
