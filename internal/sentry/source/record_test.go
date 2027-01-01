package source

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanText(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"a\tb ü", "a\tb ü"},
		{"a\nb\x1b[31m\x00\x7f", "a\uFFFDb\uFFFD[31m\uFFFD\uFFFD"},
		{"a\xffb", "a\uFFFDb"},
		{"a\u0085b", "a\uFFFDb"},
	} {
		if got := cleanText([]byte(tc.in), 100); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := cleanText([]byte(strings.Repeat("\x01", 100)), 100); len(got) > 100 || !utf8.ValidString(got) {
		t.Errorf("replacing made it %d bytes", len(got))
	}
	if got := cleanText([]byte("aü"), 2); got != "a" {
		t.Errorf("cut inside a character: %q", got)
	}
}
