package synapsev1

import (
	"errors"
	"fmt"
	"strings"
)

// Event size limits, enforced identically by every producer and the Core ingest.
// All lengths are in bytes, not runes.
const (
	MaxAttrs           = 16
	MaxAttrKeyBytes    = 64
	MaxAttrValueBytes  = 256
	MaxRawExcerptBytes = 512
	// MaxInventoryEntries applies to each list of a HostInventory.
	MaxInventoryEntries = 1000
	containerIDLen      = 64
)

var (
	ErrMissingField      = errors.New("missing required field")
	ErrAttrsTooMany      = errors.New("too many attrs")
	ErrAttrKeyTooLong    = errors.New("attr key too long")
	ErrAttrValueTooLong  = errors.New("attr value too long")
	ErrRawExcerptTooLong = errors.New("raw_excerpt too long")
	ErrInventoryTooLong  = errors.New("inventory list too long")
	ErrContainerID       = errors.New("invalid container id")
)

// ValidateEvent checks required fields and size limits. Returned errors wrap
// the exported sentinels; use errors.Is.
func ValidateEvent(e *Event) error {
	if e == nil {
		return fmt.Errorf("%w: event", ErrMissingField)
	}
	if e.GetEventId() == "" {
		return fmt.Errorf("%w: event_id", ErrMissingField)
	}
	if e.GetTime() == nil {
		return fmt.Errorf("%w: time", ErrMissingField)
	}
	if e.GetAgentId() == "" {
		return fmt.Errorf("%w: agent_id", ErrMissingField)
	}
	if e.GetClass() == EventClass_EVENT_CLASS_UNSPECIFIED {
		return fmt.Errorf("%w: class", ErrMissingField)
	}
	if n := len(e.GetAttrs()); n > MaxAttrs {
		return fmt.Errorf("%w: %d > %d", ErrAttrsTooMany, n, MaxAttrs)
	}
	for k, v := range e.GetAttrs() {
		if len(k) > MaxAttrKeyBytes {
			return fmt.Errorf("%w: key is %d bytes > %d", ErrAttrKeyTooLong, len(k), MaxAttrKeyBytes)
		}
		if len(v) > MaxAttrValueBytes {
			return fmt.Errorf("%w: attrs[%q] is %d bytes > %d", ErrAttrValueTooLong, k, len(v), MaxAttrValueBytes)
		}
	}
	if n := len(e.GetRawExcerpt()); n > MaxRawExcerptBytes {
		return fmt.Errorf("%w: %d bytes > %d", ErrRawExcerptTooLong, n, MaxRawExcerptBytes)
	}
	if err := validateContainer(e.GetContainer()); err != nil {
		return err
	}
	return validateInventory(e.GetHost())
}

func validateInventory(h *HostInventory) error {
	for _, l := range []struct {
		name string
		n    int
	}{
		{"listeners", len(h.GetListeners())},
		{"services", len(h.GetServices())},
		{"containers", len(h.GetContainers())},
	} {
		if l.n > MaxInventoryEntries {
			return fmt.Errorf("%w: %d %s > %d", ErrInventoryTooLong, l.n, l.name, MaxInventoryEntries)
		}
	}
	for _, c := range h.GetContainers() {
		if err := validateContainer(c); err != nil {
			return err
		}
	}
	return nil
}

// validateContainer accepts an empty ID: a container known only by its name,
// as with a shared log folder.
func validateContainer(c *Container) error {
	id := c.GetId()
	if id == "" {
		return nil
	}
	if len(id) != containerIDLen || strings.Trim(id, "0123456789abcdef") != "" {
		return fmt.Errorf("%w: want %d lowercase hex characters", ErrContainerID, containerIDLen)
	}
	return nil
}
