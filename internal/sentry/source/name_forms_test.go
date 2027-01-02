package source

import (
	"slices"
	"strings"
	"testing"
)

// The forms that rotating writers give their files, the oldest first.
func TestRotationForms(t *testing.T) {
	for _, c := range []struct {
		name  string
		base  string
		files []string // "name" or "name@time of change"
	}{
		{"logrotate", "access.log", []string{"access.log.3.gz@1", "access.log.2.gz@2", "access.log.1@3"}},
		{"dateext", "access.log", []string{"access.log-20261231.gz", "access.log-20270101.bz2", "access.log-20270102"}},
		{"dateext hourly", "access.log", []string{"access.log-2027010123", "access.log-2027010200"}},
		{"dateformat with time", "access.log", []string{"access.log-2027-01-02_09.xz", "access.log-2027-01-02_10"}},
		{"unix time", "access.log", []string{"access.log.1798800000@1", "access.log.1798900000@2"}},
		{"extension", "access.log", []string{"access.2.log.zst@1", "access.1.log@2"}},
		{"extension dateext", "access.log", []string{"access-20270101.log.gz", "access-20270102.log"}},
		{"caddy", "access.log", []string{"access-2027-01-02T10-15-40.456-size.log", "access-2027-01-02T11-00-00.000-time_1.log", "access-2027-01-03T00-00-00.000-size.log"}},
		{"caddy gz", "access.log", []string{"access-2027-01-02T10-15-40.456-size.log.gz", "access-2027-01-03T00-00-00.000-time.log.zst"}},
		{"lumberjack", "access.log", []string{"access-2027-01-02T10-15-40.456.log", "access-2027-01-02T10-15-40.457.log.gz"}},
		{"caddy after the extension", "access.log", []string{"access.log-2027-01-02T10-15-40.456-size", "access.log-2027-01-03T10-15-40.456-size"}},
		{"log4j2, ascending", "access.log", []string{"access.log.1@1", "access.log.2@2", "access.log.3@3"}},
		{"two prove nothing", "access.log", []string{"access.log.10@2", "access.log.9@1"}},
		{"logrotate, late line in the older one", "access.log", []string{"access.log.2@9", "access.log.1@7"}},
		{"one pair of three against it", "access.log", []string{"access.log.3@9", "access.log.2@8", "access.log.1@8"}},
		{"late line", "access.log", []string{"access.log.3@5", "access.log.2@9", "access.log.1@7"}},
		{"old", "messages", []string{"messages-old@1", "messages.old@2"}},
	} {
		files := make([]rotatedFile, 0, len(c.files))
		for i, spec := range c.files {
			name, at, _ := strings.Cut(spec, "@")
			form, ok := rotationOf(c.base, name)
			if !ok {
				t.Errorf("%s: %s is not a rotated file", c.name, name)
				continue
			}
			f := rotatedFile{name: name, form: form}
			f.st.Mtim.Sec = 1000 - int64(i) // against the order of the names
			if at != "" {
				f.st.Mtim.Sec = int64(at[0] - '0')
			}
			files = append(files, f)
		}
		got := slices.Clone(files)
		slices.Reverse(got)
		sortRotated(got)
		for i := range got {
			if got[i].name != files[i].name {
				t.Errorf("%s: %s at %d, want %s", c.name, got[i].name, i, files[i].name)
			}
		}
	}
}

func TestOtherFilesAreNotRotated(t *testing.T) {
	for _, name := range []string{
		"access-8080.log", "access_2.log", "access-1.log", "access.error.log", "error.log", "access.log.bak",
		"access.log.err", "access.log.1.bak", "access.log.gz", "access-02012027.log", "access-20271301.log",
		"access-20270132.log", "access-2027-01-02X10.log", "access.log.bak.1", "accessory-20270102.log",
		"access-2027-01-02T10-15-40.456-evil.log",
	} {
		if form, ok := rotationOf("access.log", name); ok {
			t.Errorf("%s is taken for a rotated file: %+v", name, form)
		}
	}
	// Not a date, but a rotated file; its time of change orders it.
	for _, name := range []string{"access.log-02012027", "access.log-20122027", "access.log-20270199"} {
		if form, ok := rotationOf("access.log", name); !ok || form.date != "" || form.number != 0 {
			t.Errorf("%s: %+v %v", name, form, ok)
		}
	}
}
