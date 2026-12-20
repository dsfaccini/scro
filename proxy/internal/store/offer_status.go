package store

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	OfferOffered         = "offered"
	OfferWaiting         = "waiting"
	OfferAdmitted        = "admitted"
	OfferEnded           = "ended"
	OfferReceiptLifetime = 24 * time.Hour
)

// PasskeyOfferStatus binds verified possession to one offer and credential.
// ExpiresAt is the open deadline or a terminal receipt's cutoff. A waiting
// binding takes its deadlines from the exact security change it names.
type PasskeyOfferStatus struct {
	ID           []byte    `json:"id"`
	CredentialID []byte    `json:"credential_id"`
	Origin       string    `json:"origin"`
	KeySHA256    []byte    `json:"status_key_sha256"`
	State        string    `json:"state"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
	WindowEndsAt time.Time `json:"window_ends_at,omitzero"`
	ChangeID     []byte    `json:"change_id,omitempty"`
	SignCount    uint32    `json:"sign_count,omitempty"`
}

func (o PasskeyOfferStatus) clone() PasskeyOfferStatus {
	o.ID = bytes.Clone(o.ID)
	o.CredentialID = bytes.Clone(o.CredentialID)
	o.KeySHA256 = bytes.Clone(o.KeySHA256)
	o.ChangeID = bytes.Clone(o.ChangeID)
	return o
}

func (st State) validatePasskeyOfferStatuses() error {
	seen := make(map[string]bool)
	for _, o := range st.PasskeyOfferStatuses {
		if len(o.ID) != webauthn.OfferIDSize || len(o.CredentialID) == 0 || o.Origin == "" || len(o.KeySHA256) != sha256.Size || seen[string(o.ID)] {
			return fmt.Errorf("invalid passkey offer binding")
		}
		seen[string(o.ID)] = true
		switch o.State {
		case OfferWaiting:
			if len(o.ChangeID) != 16 || !o.ExpiresAt.IsZero() || !o.WindowEndsAt.IsZero() || !slices.ContainsFunc(st.SecurityChanges, func(c SecurityChange) bool {
				return c.Kind == "passkey.add" && c.CancelledAt == nil && bytes.Equal(c.ID, o.ChangeID) && bytes.Equal(c.Target, o.CredentialID)
			}) {
				return fmt.Errorf("invalid waiting passkey offer binding")
			}
		case OfferOffered, OfferAdmitted, OfferEnded:
			if o.ExpiresAt.IsZero() || len(o.ChangeID) != 0 || (o.State == OfferOffered) == o.WindowEndsAt.IsZero() {
				return fmt.Errorf("invalid passkey offer deadline")
			}
		default:
			return fmt.Errorf("invalid passkey offer status")
		}
	}
	return nil
}

// OpenDeadline is the first of the offer expiry and its sealed vault window.
func (o PasskeyOfferStatus) OpenDeadline() time.Time {
	if o.WindowEndsAt.Before(o.ExpiresAt) {
		return o.WindowEndsAt
	}
	return o.ExpiresAt
}

// OfferStatus authorizes one binding by offer ID and the submitted key digest.
func (st State) OfferStatus(id []byte, digest [sha256.Size]byte) (PasskeyOfferStatus, bool) {
	for _, o := range st.PasskeyOfferStatuses {
		if bytes.Equal(o.ID, id) && subtle.ConstantTimeCompare(o.KeySHA256, digest[:]) == 1 {
			return o, true
		}
	}
	return PasskeyOfferStatus{}, false
}

// TransferPasskeyOffer moves the activated binding in the same state update
// that stores the new passkey or the security change that will add it.
func (st *State) TransferPasskeyOffer(id, credentialID, changeID []byte, now time.Time) bool {
	for i := range st.PasskeyOfferStatuses {
		o := &st.PasskeyOfferStatuses[i]
		if o.State != OfferOffered || !bytes.Equal(o.ID, id) || !bytes.Equal(o.CredentialID, credentialID) || !now.Before(o.OpenDeadline()) {
			continue
		}
		if len(changeID) == 0 {
			o.finish(OfferAdmitted, now)
		} else {
			o.State, o.ExpiresAt, o.ChangeID, o.SignCount = OfferWaiting, time.Time{}, changeID, 0
			o.WindowEndsAt = time.Time{}
		}
		return true
	}
	return false
}

func (o *PasskeyOfferStatus) finish(state string, at time.Time) {
	o.State, o.ExpiresAt, o.ChangeID, o.SignCount = state, at.Add(OfferReceiptLifetime), nil, 0
	o.WindowEndsAt = time.Time{}
}

// FinishPasskeyOfferChange keeps the terminal result before the matching
// security change is removed or marked cancelled.
func (st *State) FinishPasskeyOfferChange(id, target []byte, outcome string, at time.Time) {
	for i := range st.PasskeyOfferStatuses {
		o := &st.PasskeyOfferStatuses[i]
		if o.State == OfferWaiting && bytes.Equal(o.ChangeID, id) && bytes.Equal(o.CredentialID, target) {
			o.finish(outcome, at)
		}
	}
}

// CloseOpenPasskeyOffers ends all open bindings when their vault window closes.
func (st *State) CloseOpenPasskeyOffers(at time.Time) {
	for i := range st.PasskeyOfferStatuses {
		o := &st.PasskeyOfferStatuses[i]
		if o.State == OfferOffered {
			if deadline := o.OpenDeadline(); deadline.Before(at) {
				o.finish(OfferEnded, deadline)
			} else {
				o.finish(OfferEnded, at)
			}
		}
	}
}

// ExtendPasskeyOfferWindow records a signed change to the current window.
// It can extend an open offer only up to the offer's own expiry.
func (st *State) ExtendPasskeyOfferWindow(now, windowEndsAt time.Time) {
	for i := range st.PasskeyOfferStatuses {
		o := &st.PasskeyOfferStatuses[i]
		if o.State == OfferOffered && now.Before(o.OpenDeadline()) {
			o.WindowEndsAt = windowEndsAt
		}
	}
}

func (st *State) PrunePasskeyOfferStatuses(now time.Time) {
	for i := range st.PasskeyOfferStatuses {
		o := &st.PasskeyOfferStatuses[i]
		if o.State == OfferOffered && !now.Before(o.OpenDeadline()) {
			o.finish(OfferEnded, o.OpenDeadline())
		}
	}
	st.PasskeyOfferStatuses = slices.DeleteFunc(st.PasskeyOfferStatuses, func(o PasskeyOfferStatus) bool {
		return (o.State == OfferAdmitted || o.State == OfferEnded) && !now.Before(o.ExpiresAt)
	})
}
