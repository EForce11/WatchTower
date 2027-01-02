package rules

import "encoding/hex"

// binaryID is a UUID without its text form, which is more than twice as long.
type binaryID [16]byte

// parseID returns zeros if s is not a UUID in its usual form.
func parseID(s string) (id binaryID) {
	if len(s) != 36 {
		return id
	}
	b, err := hex.DecodeString(s[:8] + s[9:13] + s[14:18] + s[19:23] + s[24:])
	if err != nil || len(b) != len(id) || binaryID(b).String() != s {
		return id
	}
	return binaryID(b)
}

func (id binaryID) String() string {
	h := hex.EncodeToString(id[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
