// Package source reads the logs that Sentry watches: the systemd journal and
// log files. Everything in a log was written by someone else, possibly an
// attacker. A Record therefore says who wrote it, as far as that is known.
package source

import (
	"context"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Trust says what is known about the writer of a record.
type Trust uint8

// Trust levels. The zero value is the lowest one.
const (
	TrustForgeable Trust = iota // any local user could have written it
	TrustContainer              // the container runtime wrote it; the text belongs to the container
	TrustSystem                 // a program of root on the host wrote it
)

// Record is one line of a log.
type Record struct {
	Time time.Time
	// Program is _COMM of the writer, or the syslog tag of a line in a file.
	// Text is valid UTF-8 without control characters except tab. Text of a log
	// goes to a terminal or log only quoted.
	Program, Text, Source string
	PID                   int // 0: unknown
	Trust                 Trust
	Container             *synapsev1.Container
	// Pos is the position after which reading goes on: the journal cursor, or
	// "inode:offset". Empty if the record has none.
	Pos string
	// Cut: the line went on, and the rest of it is not in Text, nor in another
	// record.
	Cut bool
	// Uncertain: Text may begin in the middle of a line, so what stands at its
	// beginning can be text of a client.
	Uncertain bool
}

// Gap says that records are missing. The zero time and a Lost of 0 mean that
// the value is not known.
type Gap struct {
	Source, Reason string
	From, To       time.Time
	Lost           uint64
}

// Sink takes what a source reads.
type Sink interface {
	// Record takes one record. It may block, and the source reads nothing
	// more meanwhile. It must return when ctx ends. After an error the record
	// counts as not delivered.
	Record(ctx context.Context, r Record) error
	// Gap reports missing records. It must not block, and can be called while
	// Record runs.
	Gap(g Gap)
}

const (
	maxText = 16 << 10 // bytes of Record.Text
	maxName = 256      // bytes of a program, container or image name
)

// cleanText turns bytes of a log into valid UTF-8 of at most limit bytes.
// Control characters except tab are replaced, so that the text can neither
// steer a terminal nor look like several lines.
func cleanText(b []byte, limit int) string {
	s := strings.Map(func(r rune) rune {
		if r != '\t' && unicode.IsControl(r) {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(string(b), string(utf8.RuneError)))
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}
