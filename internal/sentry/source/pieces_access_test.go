package source_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/sentry/parse"
	"github.com/EForce11/WatchTower/internal/sentry/source"
)

type collect struct {
	records chan source.Record
}

func (c collect) Record(_ context.Context, r source.Record) error { //nolint:gocritic // the interface wants a value
	c.records <- r
	return nil
}
func (c collect) Gap(source.Gap) {} //nolint:gocritic // the interface wants a value

// export writes entries in the journal export format, every field as binary.
func export(entries [][]string) []byte {
	b := make([]byte, 0, 64<<10)
	for n, e := range entries {
		e = append(e, "__CURSOR", fmt.Sprintf("s=1;i=%x;b=%032x;m=%x;t=%x;x=1", n+1, 1, n+1, 1_798_000_000_000_000+n),
			"__REALTIME_TIMESTAMP", fmt.Sprint(1_798_000_000_000_000+n))
		for i := 0; i < len(e); i += 2 {
			b = append(b, e[i]+"\n"...)
			b = binary.LittleEndian.AppendUint64(b, uint64(len(e[i+1])))
			b = append(append(b, e[i+1]...), '\n')
		}
		b = append(b, '\n')
	}
	return b
}

// events reads the entries as journalctl would give them, until the one that
// says "end", and returns what parse.Access makes of the records.
func events(t *testing.T, entries [][]string) []string {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "export")
	// The last entry is the one of another writer.
	entries = append(entries, []string{"_COMM", "x", "_UID", "0", "MESSAGE", "end"})
	if err := os.WriteFile(file, export(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	j := &source.Journald{
		Command:   []string{"/bin/sh", "-c", `cat "$0"; exec sleep 60`, file},
		Positions: &source.Positions{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	sink := collect{make(chan source.Record, 100)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = j.Run(ctx, sink)
	}()
	defer func() {
		cancel()
		<-done
	}()
	var out []string
	for {
		select {
		case r := <-sink.records:
			if r.Text == "end" {
				return out
			}
			q := parse.Access(&r)
			if q == nil {
				out = append(out, "-")
				continue
			}
			out = append(out, fmt.Sprintf("%s %d %s cut=%v", q.Event.GetSrc().GetIp(), q.Event.Http.Status,
				q.Event.Http.Path[:min(len(q.Event.Http.Path), 12)], r.Cut))
		case <-ctx.Done():
			t.Fatal("no end")
		}
	}
}

// A client fills a line so that the next piece of it begins with another
// address. That piece must give no event.
func TestNoAddressFromAPiece(t *testing.T) {
	const (
		stamp  = `[02/Jan/2027:03:04:05 +0000]`
		forged = `198.51.100.1 - - ` + stamp + ` "GET /wp-login.php HTTP/1.1" 404 146 "-" "-"`
		whole  = `203.0.113.7 - - ` + stamp + ` "GET /a HTTP/1.1" 200 1`
	)
	// A user name of 0xff bytes, as nginx writes it: four bytes each.
	first := "203.0.113.7 - " + strings.Repeat(`\xFF`, 4092) + "aa"
	if len(first) != 16<<10 {
		t.Fatalf("%d bytes", len(first))
	}
	id := strings.Repeat("a", 64)
	id2 := strings.Repeat("b", 64)
	cutLine := "203.0.113.7 0  cut=true"
	ok := "203.0.113.7 200 /a cut=false"
	// Uncertain records give no address.
	unsure, unsureForged := " 200 /a cut=false", " 404 /wp-login.ph cut=false"

	t.Run("dockerd", func(t *testing.T) {
		d := func(text string, more ...string) []string {
			return append([]string{"_COMM", "dockerd", "_UID", "0", "_SYSTEMD_UNIT", "docker.service",
				"_SYSTEMD_CGROUP", "/system.slice/docker.service", "CONTAINER_ID_FULL", id, "CONTAINER_NAME", "web", "MESSAGE", text}, more...)
		}
		got := events(t, [][]string{
			d(first, "CONTAINER_PARTIAL_MESSAGE", "true", "CONTAINER_PARTIAL_ID", "p", "CONTAINER_PARTIAL_ORDINAL", "1", "CONTAINER_PARTIAL_LAST", "false"),
			d(forged, "CONTAINER_PARTIAL_ID", "p", "CONTAINER_PARTIAL_ORDINAL", "2", "CONTAINER_PARTIAL_LAST", "true"),
			d(whole),
		})
		if want := []string{cutLine, ok}; !slices.Equal(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	})
	t.Run("conmon", func(t *testing.T) {
		c := func(id, text string, more ...string) []string {
			return append([]string{"_COMM", "conmon", "_UID", "0", "_SYSTEMD_CGROUP", "/system.slice/x.service",
				"CONTAINER_ID_FULL", id, "CONTAINER_NAME", "web", "PRIORITY", "6", "MESSAGE", text}, more...)
		}
		got := events(t, [][]string{
			c(id, whole+"\n"), // the first after a start is uncertain
			c(id, first, "CONTAINER_PARTIAL_MESSAGE", "true"),
			c(id, forged+"\n"),
			c(id, whole+"\n"),
			c(id2, forged+"\n"), // the first of another one
		})
		if want := []string{unsure, cutLine, unsureForged, ok, unsureForged}; !slices.Equal(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	})
	t.Run("stdout of a service", func(t *testing.T) {
		s := func(text string, more ...string) []string {
			return append([]string{"_COMM", "caddy", "_UID", "999", "_TRANSPORT", "stdout", "_STREAM_ID", strings.Repeat("c", 32),
				"_SYSTEMD_CGROUP", "/system.slice/caddy.service", "MESSAGE", text}, more...)
		}
		head := `{"logger":"http.log.access","request":{"remote_ip":"203.0.113.7","uri":"/`
		full := `{"logger":"http.log.access","status":200,"request":{"remote_ip":"203.0.113.7","method":"GET","uri":"/a"}}`
		got := events(t, [][]string{
			s(full), // the first of the stream is uncertain
			s(head+strings.Repeat("a", 20000), "_LINE_BREAK", "line-max"),
			s(`{"logger":"http.log.access","status":200,"request":{"remote_ip":"198.51.100.1","uri":"/"}}`),
			s(full),
		})
		if want := []string{unsure, "203.0.113.7 0 /aaaaaaaaaaa cut=true", " 200 / cut=false", ok}; !slices.Equal(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	})
}
