package intake

import (
	"errors"
	"fmt"
)

// State is an intake's lifecycle state (docs/intake.md, "Lifecycle"):
//
//	— ──intake.open──▶ open ──upload──▶ uploaded ──seal──▶ sealed
//	                    │                  │                 │
//	                    └──────────────── close ─────────────┴──▶ closed
//
// close is 10 minutes since open, intake.cancel, five wrong codes, a vault
// lock, or a restart, which drops every intake since they live in memory only.
type State uint8

const (
	Open State = iota
	Uploaded
	Sealed
	Closed
)

func (s State) String() string {
	switch s {
	case Open:
		return "open"
	case Uploaded:
		return "uploaded"
	case Sealed:
		return "sealed"
	case Closed:
		return "closed"
	}
	return fmt.Sprintf("State(%d)", uint8(s))
}

// Event moves an intake between states. intake.open is not an event: it
// creates an intake in Open, and only while no intake is in another state but
// Closed.
type Event uint8

const (
	// EventUpload is the first valid upload.
	EventUpload Event = iota
	// EventSeal is a credential.put_many naming the intake committing.
	EventSeal
	// EventClose is expiry, intake.cancel, five wrong codes or a vault lock.
	EventClose
)

func (e Event) String() string {
	switch e {
	case EventUpload:
		return "upload"
	case EventSeal:
		return "seal"
	case EventClose:
		return "close"
	}
	return fmt.Sprintf("Event(%d)", uint8(e))
}

// ErrIllegalTransition is a move the lifecycle refuses.
var ErrIllegalTransition = errors.New("illegal intake transition")

// Transition returns the state after e in s. Every pair not listed is illegal.
func Transition(s State, e Event) (State, error) {
	switch {
	case s == Open && e == EventUpload:
		return Uploaded, nil
	case s == Uploaded && e == EventSeal:
		return Sealed, nil
	case (s == Open || s == Uploaded || s == Sealed) && e == EventClose:
		return Closed, nil
	}
	return s, fmt.Errorf("%w: %s in %s", ErrIllegalTransition, e, s)
}
