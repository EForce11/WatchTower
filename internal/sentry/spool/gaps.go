package spool

import (
	"cmp"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

// Why events are missing. A gap has one of these, so there are few gaps.
const (
	reasonFull     = "the spool was full"
	reasonDisk     = "the disk was full, and the space was needed for events of a higher severity"
	reasonWrite    = "the event could not be written to disk"
	reasonTooLarge = "the event was too large"
	reasonInvalid  = "the event could not be encoded"
	reasonDamaged  = "stored events were damaged or unreadable"
	// The number is not known for these, so they must not share a gap with
	// losses that were counted.
	reasonCut   = "the end of a stored file was damaged; the number of lost events is unknown"
	reasonPower = "the host stopped suddenly; events of about the last second, or of several on a slow disk, may be missing, and what a full spool removed then is not counted"
	reasonState = "the state of the spool was lost; earlier gaps are not known, and recent events may be missing"
)

// gap counts the lost events of one class and reason. Lost is 0 if the number
// is not known.
type gap struct {
	Reason string               `json:"reason"`
	Class  synapsev1.EventClass `json:"class"`
	Lost   uint64               `json:"lost"`
	From   time.Time            `json:"from"`
	To     time.Time            `json:"to"`
}

func (g *gap) health() *synapsev1.Health {
	return &synapsev1.Health{
		Source: "spool", Reason: g.Reason, LostClass: g.Class, Lost: g.Lost,
		From: timestamppb.New(g.From), To: timestamppb.New(g.To),
	}
}

// span widens from and to, so that they include the time at.
func span(from, to *time.Time, at time.Time) {
	if from.IsZero() || at.Before(*from) {
		*from = at
	}
	if to.IsZero() || at.After(*to) {
		*to = at
	}
}

// add merges g into gaps.
func add(gaps []gap, g *gap) []gap {
	if _, known := synapsev1.EventClass_name[int32(g.Class)]; !known {
		g.Class = synapsev1.EventClass_EVENT_CLASS_UNSPECIFIED // keeps the number of gaps small
	}
	for i := range gaps {
		old := &gaps[i]
		if old.Reason == g.Reason && old.Class == g.Class {
			old.Lost += g.Lost
			span(&old.From, &old.To, g.From)
			span(&old.From, &old.To, g.To)
			return gaps
		}
	}
	return append(gaps, *g)
}

// lose counts lost events. s.mu is held.
func (s *Spool) lose(gaps ...gap) {
	for i := range gaps {
		s.gaps = add(s.gaps, &gaps[i])
	}
	s.save()
}

// ReportGaps gives every gap to send and forgets it if send returned nil. It
// stops at the first error. send can take long and may use the spool, but must
// not call ReportGaps. After a crash a gap can be reported twice.
func (s *Spool) ReportGaps(send func(*synapsev1.Health) error) error {
	s.reporting.Lock()
	defer s.reporting.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	// Events that are lost from now on make new gaps.
	s.sending, s.gaps = s.gaps, nil
	slices.SortFunc(s.sending, func(a, b gap) int { //nolint:gocritic // few and small
		return cmp.Or(cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Class, b.Class))
	})
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i := range s.sending {
			s.gaps = add(s.gaps, &s.sending[i])
		}
		s.sending = nil
	}()
	for len(s.sending) > 0 { // only this function changes it
		if err := send(s.sending[0].health()); err != nil {
			return err
		}
		s.reported()
	}
	return nil
}

// reported forgets the gap that was just sent.
func (s *Spool) reported() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sending = s.sending[1:]
	s.save()
}
