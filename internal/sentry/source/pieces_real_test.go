package source_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/EForce11/WatchTower/internal/sentry/parse"
	"github.com/EForce11/WatchTower/internal/sentry/source"
)

// testdata/web.export.gz is the journal of a virtual machine with Debian 13,
// in which nginx ran under Docker and under Podman, and Caddy, while they were
// attacked from the machine itself with lines that name other addresses. Only
// the fields that Sentry reads are kept, and the IDs are invented.
func TestRealAttackedWebServers(t *testing.T) {
	z, err := os.Open("testdata/web.export.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	r, err := gzip.NewReader(z)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	journal = append(journal, export([][]string{{"_COMM", "x", "_UID", "0", "MESSAGE", "end"}})...)
	file := filepath.Join(t.TempDir(), "export")
	if err := os.WriteFile(file, journal, 0o600); err != nil {
		t.Fatal(err)
	}
	j := &source.Journald{
		Command:   []string{"/bin/sh", "-c", `cat "$0"; exec sleep 60`, file},
		Positions: &source.Positions{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	sink := collect{make(chan source.Record, 1000)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = j.Run(ctx, sink)
	}()
	defer func() {
		cancel()
		<-done
	}()
	var records, events, withAddress, uncertain, cut int
	for {
		var rec source.Record
		select {
		case rec = <-sink.records:
		case <-ctx.Done():
			t.Fatal("no end")
		}
		if rec.Text == "end" {
			break
		}
		records++
		q := parse.Access(&rec)
		if q == nil {
			continue
		}
		events++
		if q.Event.Attrs["uncertain"] != "" {
			uncertain++
		}
		if q.Event.Attrs["cut"] != "" {
			cut++
		}
		if src := q.Event.Src; src != nil {
			withAddress++
			if src.Ip != "127.0.0.1" {
				t.Errorf("address %s from %q", src.Ip, rec.Text[:min(len(rec.Text), 80)])
			}
		}
		if ip := q.Event.Attrs["src_host"]; ip != "" {
			t.Errorf("src_host %q", ip)
		}
		if bytes.ContainsRune([]byte(q.ForwardedFor), '\n') {
			t.Errorf("forwarded for %q", q.ForwardedFor)
		}
	}
	// All but the four later pieces of dockerd are records. Most are what
	// Caddy says when it starts.
	got := [...]int{records, events, withAddress, uncertain, cut}
	if want := [...]int{92, 23, 18, 5, 10}; got != want {
		t.Errorf("records, events, with an address, uncertain, cut: %v, want %v", got, want)
	}
	if dropped, unsure := j.Pieces(); dropped != 4 || unsure != 13 {
		t.Errorf("%d pieces dropped, %d records uncertain", dropped, unsure)
	}
}
