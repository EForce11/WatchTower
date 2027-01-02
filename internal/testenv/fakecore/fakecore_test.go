package fakecore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// client connects as the agent id, or without a certificate if id is empty.
func client(t *testing.T, c *Core, id string) synapsev1.AgentServiceClient {
	t.Helper()
	roots := x509.NewCertPool()
	ca, err := x509.ParseCertificate(c.CA())
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(ca)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	if id != "" {
		key := newKey(t)
		der, err := c.Issue(&key.PublicKey, id, nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	}
	conn, err := grpc.NewClient(c.Address(), grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return synapsev1.NewAgentServiceClient(conn)
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("error %v, want code %v", err, want)
	}
}

func TestClientCertificate(t *testing.T) {
	c := Start(t, Options{})
	ctx := testContext(t)
	anonymous := client(t, c, "")
	_, err := anonymous.Heartbeat(ctx, &synapsev1.HeartbeatRequest{AgentId: "a"})
	wantCode(t, err, codes.Unauthenticated)
	_, err = anonymous.ReportCommandResult(ctx, &synapsev1.ReportCommandResultRequest{})
	wantCode(t, err, codes.Unauthenticated)
	stream, err := anonymous.StreamEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = stream.Recv()
	wantCode(t, err, codes.Unauthenticated)
	commands, err := anonymous.CommandStream(ctx, &synapsev1.CommandStreamRequest{AgentId: "a"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = commands.Recv()
	wantCode(t, err, codes.Unauthenticated)
	_, err = client(t, c, "a").Heartbeat(ctx, &synapsev1.HeartbeatRequest{AgentId: "b"})
	wantCode(t, err, codes.PermissionDenied)
	if len(c.Heartbeats()) != 0 || len(c.Batches()) != 0 {
		t.Fatal("a refused call was recorded as data")
	}
}

func TestTokenIsUsedOnce(t *testing.T) {
	c := Start(t, Options{})
	ctx := testContext(t)
	key := newKey(t)
	csr, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	req := &synapsev1.EnrollAgentRequest{Token: c.Token(), CsrDer: csr}
	anonymous := client(t, c, "")
	resp, err := anonymous.EnrollAgent(ctx, req)
	if err != nil || resp.GetAgentId() == "" {
		t.Fatalf("enroll: %v %v", resp, err)
	}
	_, err = anonymous.EnrollAgent(ctx, req)
	wantCode(t, err, codes.PermissionDenied)
}

func TestHeartbeatStatusAndCommands(t *testing.T) {
	c := Start(t, Options{})
	ctx := testContext(t)
	a := client(t, c, "a")
	c.SetStatus(synapsev1.AgentStatus_AGENT_STATUS_DISABLED)
	resp, err := a.Heartbeat(ctx, &synapsev1.HeartbeatRequest{AgentId: "a"})
	if err != nil || resp.GetStatus() != synapsev1.AgentStatus_AGENT_STATUS_DISABLED || len(c.Heartbeats()) != 1 {
		t.Fatalf("heartbeat: %v %v", resp, err)
	}
	c.SendCommand(&synapsev1.SignedCommand{KeyId: "k"})
	stream, err := a.CommandStream(ctx, &synapsev1.CommandStreamRequest{AgentId: "a"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := stream.Recv()
	if err != nil || got.GetCommand().GetKeyId() != "k" {
		t.Fatalf("command: %v %v", got, err)
	}
	if _, err := a.ReportCommandResult(ctx, &synapsev1.ReportCommandResultRequest{CommandId: "c"}); err != nil || len(c.Results()) != 1 {
		t.Fatalf("result: %v", err)
	}
}

func TestAcknowledgements(t *testing.T) {
	c := Start(t, Options{})
	stream, err := client(t, c, "a").StreamEvents(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	acks := make(chan uint64, 8)
	go func() {
		for {
			r, err := stream.Recv()
			if err != nil {
				close(acks)
				return
			}
			acks <- r.GetLastBatchSeq()
		}
	}()
	send := func(seq uint64) {
		t.Helper()
		batch := &synapsev1.EventBatch{AgentId: "a", BatchSeq: seq, Events: []*synapsev1.Event{{}}}
		if err := stream.Send(&synapsev1.StreamEventsRequest{Batch: batch}); err != nil {
			t.Fatal(err)
		}
	}
	send(1)
	if got := <-acks; got != 1 {
		t.Fatalf("ack %d, want 1", got)
	}
	c.Acknowledge(false)
	send(2)
	send(3)
	select {
	case got := <-acks:
		t.Fatalf("ack %d while switched off", got)
	case <-time.After(100 * time.Millisecond):
	}
	c.Acknowledge(true)
	if got := <-acks; got != 3 {
		t.Fatalf("ack %d, want 3", got)
	}
	if len(c.Events()) != 3 {
		t.Fatalf("%d events, want 3", len(c.Events()))
	}
	c.CloseConnections()
	if _, open := <-acks; open {
		t.Fatal("the stream survived")
	}
}

func TestDown(t *testing.T) {
	c := Start(t, Options{})
	ctx := testContext(t)
	a := client(t, c, "a")
	c.SetDown(true)
	_, err := a.Heartbeat(ctx, &synapsev1.HeartbeatRequest{AgentId: "a"})
	wantCode(t, err, codes.Unavailable)
	c.SetDown(false)
	if _, err := a.Heartbeat(ctx, &synapsev1.HeartbeatRequest{AgentId: "a"}, grpc.WaitForReady(true)); err != nil {
		t.Fatal(err)
	}
}

func TestHookAndGaps(t *testing.T) {
	c := Start(t, Options{})
	ctx := testContext(t)
	a := client(t, c, "a")
	gap := &synapsev1.ReportGapsRequest{AgentId: "a", Events: []*synapsev1.Event{{EventId: "1"}}}
	c.Hook("ReportGaps", func(context.Context) error { return status.Error(codes.Internal, "no") })
	_, err := a.ReportGaps(ctx, gap)
	wantCode(t, err, codes.Internal)
	c.Hook("ReportGaps", nil)
	if _, err := a.ReportGaps(ctx, gap); err != nil || len(c.Gaps()) != 1 {
		t.Fatalf("gaps %v, error %v", c.Gaps(), err)
	}
}
