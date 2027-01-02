package fakecore

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

type service struct {
	synapsev1.UnimplementedAgentServiceServer
	c *Core
}

func (s service) EnrollAgent(_ context.Context, r *synapsev1.EnrollAgentRequest) (*synapsev1.EnrollAgentResponse, error) {
	c := s.c
	c.mu.Lock()
	c.enrollments = append(c.enrollments, r)
	unused := c.tokens[r.GetToken()]
	delete(c.tokens, r.GetToken())
	c.agents++
	id := fmt.Sprintf("agent-%d", c.agents)
	c.mu.Unlock()
	if !unused {
		return nil, status.Error(codes.PermissionDenied, "the token is unknown or was used")
	}
	csr, err := x509.ParseCertificateRequest(r.GetCsrDer())
	if err == nil {
		err = csr.CheckSignature()
	}
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "csr: %v", err)
	}
	der, err := c.Issue(csr.PublicKey, id, nil)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "sign: %v", err)
	}
	resp := &synapsev1.EnrollAgentResponse{AgentId: id, CertificateDer: der, CaChainDer: c.ca.cert.Raw}
	if c.o.Answer != nil {
		if err := c.o.Answer(r, resp); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func (s service) Heartbeat(ctx context.Context, r *synapsev1.HeartbeatRequest) (*synapsev1.HeartbeatResponse, error) {
	if err := checkAgent(ctx, r.GetAgentId()); err != nil {
		return nil, err
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.heartbeats = append(s.c.heartbeats, r)
	return &synapsev1.HeartbeatResponse{Status: s.c.status, ServerTime: timestamppb.Now()}, nil
}

func (s service) StreamEvents(stream grpc.BidiStreamingServer[synapsev1.StreamEventsRequest, synapsev1.StreamEventsResponse]) error {
	ctx := stream.Context()
	batches := make(chan *synapsev1.EventBatch)
	failed := make(chan error, 1)
	go func() {
		for {
			r, err := stream.Recv()
			if err != nil {
				failed <- err
				return
			}
			select {
			case batches <- r.GetBatch():
			case <-ctx.Done():
				return
			}
		}
	}()
	var last uint64
	due := false // an acknowledgement is owed
	for {
		s.c.mu.Lock()
		noAck, changed, acks := s.c.noAck, s.c.changed, s.c.acks
		s.c.mu.Unlock()
		if due && !noAck {
			if err := acknowledge(stream, last, acks); err != nil {
				return err
			}
			due = false
		}
		select {
		case b := <-batches:
			if err := checkAgent(ctx, b.GetAgentId()); err != nil {
				return err
			}
			s.c.mu.Lock()
			s.c.batches = append(s.c.batches, b)
			s.c.mu.Unlock()
			last, due = max(last, b.GetBatchSeq()), true
		case err := <-failed:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func acknowledge(stream grpc.ServerStreamingServer[synapsev1.StreamEventsResponse], last uint64, acks func(uint64) []uint64) error {
	answers := []uint64{last}
	if acks != nil {
		answers = acks(last)
	}
	for _, seq := range answers {
		if err := stream.Send(&synapsev1.StreamEventsResponse{LastBatchSeq: seq}); err != nil {
			return err
		}
	}
	return nil
}

func (s service) ReportGaps(ctx context.Context, r *synapsev1.ReportGapsRequest) (*synapsev1.ReportGapsResponse, error) {
	if err := checkAgent(ctx, r.GetAgentId()); err != nil {
		return nil, err
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.gaps = append(s.c.gaps, r)
	return &synapsev1.ReportGapsResponse{}, nil
}

func (s service) CommandStream(r *synapsev1.CommandStreamRequest, stream grpc.ServerStreamingServer[synapsev1.CommandStreamResponse]) error {
	ctx := stream.Context()
	if err := checkAgent(ctx, r.GetAgentId()); err != nil {
		return err
	}
	for {
		select {
		case cmd := <-s.c.commands:
			if err := stream.Send(&synapsev1.CommandStreamResponse{Command: cmd}); err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s service) ReportCommandResult(_ context.Context, r *synapsev1.ReportCommandResultRequest) (*synapsev1.ReportCommandResultResponse, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.results = append(s.c.results, r)
	return &synapsev1.ReportCommandResultResponse{}, nil
}
