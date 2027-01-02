package source_test

import (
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

// tally counts what parse.Access makes of records.
type tally struct{ records, events, withAddress, uncertain, cut int }

// add counts a record and checks that its event, if it has one, names no
// address but that of the only client.
func (n *tally) add(t *testing.T, rec *source.Record) {
	t.Helper()
	n.records++
	q := parse.Access(rec)
	if q == nil {
		return
	}
	n.events++
	if q.Event.Attrs["uncertain"] != "" {
		n.uncertain++
	}
	if q.Event.Attrs["cut"] != "" {
		n.cut++
	}
	if src := q.Event.Src; src != nil {
		n.withAddress++
		if src.Ip != "127.0.0.1" {
			t.Errorf("address %s from %q", src.Ip, rec.Text[:min(len(rec.Text), 80)])
		}
	}
	if host := q.Event.Attrs["src_host"]; host != "" {
		t.Errorf("src_host %q", host)
	}
}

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
	var got tally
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
		got.add(t, &rec)
	}
	// All but the four later pieces of dockerd are records. Most are what
	// Caddy says when it starts.
	if want := (tally{records: 92, events: 23, withAddress: 18, uncertain: 5, cut: 10}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if dropped, unsure := j.Pieces(); dropped != 4 || unsure != 13 {
		t.Errorf("%d pieces dropped, %d records uncertain", dropped, unsure)
	}
}
