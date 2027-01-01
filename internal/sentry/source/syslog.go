package source

import (
	"regexp"
	"strconv"
	"time"
)

// syslogLine is "time host tag[pid]: message". The time is in RFC 3339, as
// rsyslog writes it since Debian 12, or "Jan  2 03:04:05".
var syslogLine = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT[0-9:.+\-Z]+|[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d) [^ ]+ ([^ :\[]+)(?:\[(\d+)\])?:(?: |$)`)

// syslogHeader splits a line of a syslog file. at is now if the time of the
// line is not a time, or is more than a day ahead. ok: the line has a header.
func syslogHeader(line []byte, now time.Time) (program string, pid int, at time.Time, message []byte, ok bool) {
	m := syslogLine.FindSubmatch(line)
	if m == nil {
		return "", 0, now, nil, false
	}
	if n, err := strconv.ParseInt(string(m[3]), 10, 32); err == nil {
		pid = int(n)
	}
	return cleanText(m[2], maxName), pid, syslogTime(string(m[1]), now), line[len(m[0]):], true
}

func syslogTime(s string, now time.Time) time.Time {
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		at = withoutYear(s, now)
	}
	if at.IsZero() || at.Sub(now) > 24*time.Hour {
		return now
	}
	return at
}

// withoutYear gives the time of "Jan  2 03:04:05" in the year that puts it
// closest to now, or the zero time.
func withoutYear(s string, now time.Time) time.Time {
	t, err := time.Parse(time.Stamp, s)
	if err != nil {
		return time.Time{}
	}
	var best time.Time
	for year := now.Year() - 1; year <= now.Year()+1; year++ {
		at := time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, now.Location())
		if at.Month() != t.Month() { // February 29 of another year
			continue
		}
		if best.IsZero() || at.Sub(now).Abs() < best.Sub(now).Abs() {
			best = at
		}
	}
	return best
}
