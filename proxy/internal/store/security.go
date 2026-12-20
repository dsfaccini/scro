package store

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"
)

// Security changes (C289, docs/design/recovery.md §6.2): a passkey.add or
// passkey.remove that one passkey started while another passkey unlocks. It
// waits the security delay, any passkey on the list may cancel it, even while
// the vault is locked (SignedWhileLocked), and only
// its signer finishes it, within the finish window.
const (
	// SecurityDelay is how long a security change waits before its signer may finish it.
	SecurityDelay = 24 * time.Hour
	// SecurityFinishWindow is how long after the delay the signer may finish it; then it lapses.
	SecurityFinishWindow = 7 * 24 * time.Hour
	// SecurityCooldown is how long a passkey whose change was cancelled starts no other.
	SecurityCooldown = 24 * time.Hour
)

// SecurityChange is a pending security change, or a cancelled one kept for
// its signer's cooldown. state.json holds it in plaintext under the state MAC.
type SecurityChange struct {
	// ID is SecurityChangeID of the start's nonce.
	ID []byte `json:"id"`
	// Kind is a passkey add, removal or recovery role change.
	Kind string `json:"kind"`
	// Signer is the credential id of the passkey that started it.
	Signer []byte `json:"signer"`
	// Target is the credential id of the passkey it adds or removes.
	Target []byte `json:"target"`
	// Passkey is the passkey an add adds, with no record MAC yet: the finish
	// computes it. Absent for a remove.
	Passkey          *Passkey  `json:"passkey,omitempty"`
	StartedAt        time.Time `json:"started_at"`
	EarliestFinishAt time.Time `json:"earliest_finish_at"`
	LatestFinishAt   time.Time `json:"latest_finish_at"`
	// CancelledAt is when a passkey cancelled it; absent while it waits.
	CancelledAt *time.Time `json:"cancelled_at,omitempty"`
}

// SecurityChangeID is a security change's id: the first 16 bytes of the
// SHA-256 of the nonce its start redeemed, which its audit record holds.
func SecurityChangeID(nonce []byte) []byte {
	sum := sha256.Sum256(nonce)
	return sum[:16]
}

// Pending reports whether c waits for its finish at now: not cancelled and
// not past its latest finish.
func (c SecurityChange) Pending(now time.Time) bool {
	return c.CancelledAt == nil && !now.After(c.LatestFinishAt)
}

// PendingSecurityChanges returns the changes that wait at now: neither
// cancelled, nor cancelled while locked, nor lapsed.
func (st State) PendingSecurityChanges(now time.Time) []SecurityChange {
	var out []SecurityChange
	for _, c := range st.SecurityChanges {
		if st.Waits(c, now) {
			out = append(out, c.clone())
		}
	}
	return out
}

// Waits reports whether c waits for its finish at now: Pending, and no
// cancel signed while locked names it.
func (st State) Waits(c SecurityChange, now time.Time) bool {
	return c.Pending(now) && !slices.ContainsFunc(st.SignedWhileLocked, func(x SignedWhileLocked) bool {
		return x.Kind == kindSecurityCancel && bytes.Equal(x.ID, c.ID)
	})
}

// RemovedWhileLocked reports whether a removal signed while locked names the
// passkey with credentialID and that passkey approves only: from then on it
// signs nothing. A passkey that unlocks always signs, so an entry written
// without the vault key never keeps the vault from its next unlock.
func (st State) RemovedWhileLocked(credentialID []byte) bool {
	i := slices.IndexFunc(st.Passkeys, func(p Passkey) bool { return bytes.Equal(p.CredentialID, credentialID) })
	return i >= 0 && !st.Passkeys[i].Unlocks() && slices.ContainsFunc(st.SignedWhileLocked, func(x SignedWhileLocked) bool {
		return x.Kind == kindPasskeyRemove && bytes.Equal(x.Target, credentialID)
	})
}

const (
	kindSecurityCancel  = "security.cancel"
	kindPasskeyRemove   = "passkey.remove"
	KindRecoveryEnable  = "passkey.recovery_enable"
	KindRecoveryDisable = "passkey.recovery_disable"
)

// DropRecoveryChangesFor drops pending changes to a passkey that leaves the list.
func (st *State) DropRecoveryChangesFor(target []byte) {
	st.SecurityChanges = slices.DeleteFunc(st.SecurityChanges, func(c SecurityChange) bool {
		return c.CancelledAt == nil && (c.Kind == KindRecoveryEnable || c.Kind == KindRecoveryDisable) && bytes.Equal(c.Target, target)
	})
}

// SignedWhileLocked is a security.cancel, or a passkey.remove of a passkey
// that approves only by one that unlocks, signed while the vault was locked
// (C-cancel-while-locked). It holds the signed action and its assertion,
// which the next unlock verifies again against the signer's record once it
// verified every record under the vault key (FoldSignedWhileLocked).
type SignedWhileLocked struct {
	// Kind is "security.cancel" or "passkey.remove".
	Kind string `json:"kind"`
	// ID is the security change a cancel cancels; absent for a removal.
	ID []byte `json:"id,omitempty"`
	// Target is the credential id of the passkey a removal removes; absent
	// for a cancel.
	Target []byte `json:"target,omitempty"`
	// Signer is the credential id of the passkey that signed it.
	Signer []byte `json:"signer"`
	// At is when the proxy process took it: a cancel's cancelled_at once
	// applied, so the cooldown counts from its signing.
	At time.Time `json:"at"`
	// Action is the signed action in canonical JSON, and Nonce the nonce its
	// challenge redeemed.
	Action []byte `json:"action"`
	Nonce  []byte `json:"nonce"`
	// ClientDataJSON, AuthenticatorData and Signature are the signer's
	// assertion over that challenge.
	ClientDataJSON    []byte `json:"client_data_json"`
	AuthenticatorData []byte `json:"authenticator_data"`
	Signature         []byte `json:"signature"`
}

// FoldSignedWhileLocked applies the cancels and removals signed while locked,
// in order, to a state verified under the vault key, then empties the list.
// It applies one only when verify accepts it under its signer's verified
// record, returning the assertion's sign count: verify checks that the action
// is the one x names and that the assertion verifies, so nothing written to
// state.json without the signer's passkey applies. A cancel also needs its
// change, uncancelled; a removal a signer that unlocks and a target that
// approves only, as verified now. A cancel sets its change's cancelled_at to
// its own time, and each applied one sets its signer's sign count. It returns
// the ones it dropped.
func (st *State) FoldSignedWhileLocked(verify func(x SignedWhileLocked, signer Passkey) (uint32, bool), verifiedAt time.Time) (dropped []SignedWhileLocked) {
	for _, x := range st.SignedWhileLocked {
		signer := slices.IndexFunc(st.Passkeys, func(p Passkey) bool { return bytes.Equal(p.CredentialID, x.Signer) })
		if signer < 0 {
			dropped = append(dropped, x)
			continue
		}
		count, ok := verify(x, st.Passkeys[signer])
		if !ok {
			dropped = append(dropped, x)
			continue
		}
		switch x.Kind {
		case kindSecurityCancel:
			change := slices.IndexFunc(st.SecurityChanges, func(c SecurityChange) bool { return bytes.Equal(c.ID, x.ID) && c.CancelledAt == nil })
			if change < 0 {
				dropped = append(dropped, x)
				continue
			}
			at := x.At
			// The signed action authorizes the cancellation, not the queue's timestamp.
			st.FinishPasskeyOfferChange(x.ID, st.SecurityChanges[change].Target, OfferEnded, verifiedAt)
			st.SecurityChanges[change].CancelledAt = &at
		case kindPasskeyRemove:
			target := slices.IndexFunc(st.Passkeys, func(p Passkey) bool { return bytes.Equal(p.CredentialID, x.Target) })
			if !st.Passkeys[signer].Unlocks() || target < 0 || st.Passkeys[target].Unlocks() {
				dropped = append(dropped, x)
				continue
			}
		}
		st.Passkeys[signer].SignCount = count
		if x.Kind == kindPasskeyRemove {
			st.Passkeys = slices.DeleteFunc(st.Passkeys, func(p Passkey) bool { return bytes.Equal(p.CredentialID, x.Target) })
			st.DropSecurityChangesBy(x.Target, verifiedAt)
		}
	}
	st.SignedWhileLocked = nil
	return dropped
}

func (x SignedWhileLocked) clone() SignedWhileLocked {
	x.ID = bytes.Clone(x.ID)
	x.Target = bytes.Clone(x.Target)
	x.Signer = bytes.Clone(x.Signer)
	x.Action = bytes.Clone(x.Action)
	x.Nonce = bytes.Clone(x.Nonce)
	x.ClientDataJSON = bytes.Clone(x.ClientDataJSON)
	x.AuthenticatorData = bytes.Clone(x.AuthenticatorData)
	x.Signature = bytes.Clone(x.Signature)
	return x
}

// validateSignedWhileLocked checks what each cancel or removal signed while
// locked holds without state: its kind with a change id or a target, at most
// one per change or target, a signer, its key and a time.
func validateSignedWhileLocked(list []SignedWhileLocked) error {
	seen := map[string]bool{}
	for i, x := range list {
		var key string
		switch x.Kind {
		case kindSecurityCancel:
			if len(x.ID) != 16 || x.Target != nil {
				return fmt.Errorf("cancel signed while locked %d has no change id, or a target", i)
			}
			key = "c" + string(x.ID)
		case kindPasskeyRemove:
			if len(x.Target) == 0 || x.ID != nil {
				return fmt.Errorf("removal signed while locked %d has no target, or a change id", i)
			}
			key = "r" + string(x.Target)
		default:
			return fmt.Errorf("signed while locked %d has kind %q", i, x.Kind)
		}
		if seen[key] {
			return fmt.Errorf("signed while locked %d repeats a change or target", i)
		}
		seen[key] = true
		if len(x.Signer) == 0 || x.At.IsZero() || len(x.Action) == 0 || len(x.Nonce) == 0 || len(x.ClientDataJSON) == 0 || len(x.AuthenticatorData) == 0 || len(x.Signature) == 0 {
			return fmt.Errorf("signed while locked %d has no signer, time, action, nonce or assertion", i)
		}
	}
	return nil
}

// PruneSecurityChanges drops the changes that at now neither wait nor hold
// their signer's cooldown.
func (st *State) PruneSecurityChanges(now time.Time) {
	st.SecurityChanges = slices.DeleteFunc(st.SecurityChanges, func(c SecurityChange) bool {
		if c.CancelledAt != nil {
			return now.Sub(*c.CancelledAt) >= SecurityCooldown
		}
		if now.After(c.LatestFinishAt) {
			st.FinishPasskeyOfferChange(c.ID, c.Target, OfferEnded, c.LatestFinishAt)
			return true
		}
		return false
	})
	if len(st.SecurityChanges) == 0 {
		st.SecurityChanges = nil
	}
}

// DropSecurityChangesBy drops the changes signer started: a passkey that
// leaves the list takes its changes with it.
func (st *State) DropSecurityChangesBy(signer []byte, at time.Time) {
	st.SecurityChanges = slices.DeleteFunc(st.SecurityChanges, func(c SecurityChange) bool {
		if !bytes.Equal(c.Signer, signer) {
			return false
		}
		if c.LatestFinishAt.Before(at) {
			st.FinishPasskeyOfferChange(c.ID, c.Target, OfferEnded, c.LatestFinishAt)
		} else {
			st.FinishPasskeyOfferChange(c.ID, c.Target, OfferEnded, at)
		}
		return true
	})
	if len(st.SecurityChanges) == 0 {
		st.SecurityChanges = nil
	}
}

func (c SecurityChange) clone() SecurityChange {
	c.ID = bytes.Clone(c.ID)
	c.Signer = bytes.Clone(c.Signer)
	c.Target = bytes.Clone(c.Target)
	if c.Passkey != nil {
		p := c.Passkey.clone()
		c.Passkey = &p
	}
	if c.CancelledAt != nil {
		at := *c.CancelledAt
		c.CancelledAt = &at
	}
	return c
}

// validateSecurityChanges checks what a security change holds without state:
// its id, kind and members, and the order of its times.
func validateSecurityChanges(changes []SecurityChange) error {
	seen := map[string]bool{}
	for i, c := range changes {
		if len(c.ID) != 16 || seen[string(c.ID)] {
			return fmt.Errorf("security change %d has a missing or duplicate id", i)
		}
		seen[string(c.ID)] = true
		if len(c.Signer) == 0 || len(c.Target) == 0 {
			return fmt.Errorf("security change %d has no signer or target", i)
		}
		switch c.Kind {
		case "passkey.add":
			if c.Passkey == nil || !bytes.Equal(c.Passkey.CredentialID, c.Target) || len(c.Passkey.PublicKey) == 0 || c.Passkey.MAC != nil {
				return fmt.Errorf("security change %d adds no passkey, another than its target, or one with a record MAC", i)
			}
		case "passkey.remove", KindRecoveryEnable, KindRecoveryDisable:
			if c.Passkey != nil {
				return fmt.Errorf("security change %d holds an unexpected passkey", i)
			}
		default:
			return fmt.Errorf("security change %d has kind %q", i, c.Kind)
		}
		if !c.StartedAt.Before(c.EarliestFinishAt) || !c.EarliestFinishAt.Before(c.LatestFinishAt) {
			return fmt.Errorf("security change %d has its times out of order", i)
		}
	}
	return nil
}

// SecurityChangeView is a pending security change as the vault page and the
// gate process show it: the passkeys by credential id and by name.
type SecurityChangeView struct {
	ID               []byte
	Kind             string
	Target, Signer   []byte
	TargetName       string
	SignerName       string
	StartedAt        time.Time
	EarliestFinishAt time.Time
	LatestFinishAt   time.Time
}

// SecurityChangeViews returns the changes that wait at now, with the names
// of the passkeys they name: an add's from the passkey it holds, any other
// from the list, "" for one no longer on it.
func (st State) SecurityChangeViews(now time.Time) []SecurityChangeView {
	name := func(id []byte) string {
		i := slices.IndexFunc(st.Passkeys, func(p Passkey) bool { return bytes.Equal(p.CredentialID, id) })
		if i < 0 {
			return ""
		}
		return st.Passkeys[i].Name
	}
	out := []SecurityChangeView{}
	for _, c := range st.PendingSecurityChanges(now) {
		v := SecurityChangeView{ID: c.ID, Kind: c.Kind, Target: c.Target, Signer: c.Signer, TargetName: name(c.Target), SignerName: name(c.Signer),
			StartedAt: c.StartedAt, EarliestFinishAt: c.EarliestFinishAt, LatestFinishAt: c.LatestFinishAt}
		if c.Passkey != nil {
			v.TargetName = c.Passkey.Name
		}
		out = append(out, v)
	}
	return out
}
