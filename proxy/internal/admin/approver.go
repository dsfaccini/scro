package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/sshbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// decidingRoles are the roles that may approve a request, as the gate
// process's approval.decide. A passkey without roles may.
var decidingRoles = []string{"owner", "approver", "developer"}

var errNotApproved = errors.New("the assertion is not an approval by a passkey on the list")

// VerifyApproval checks that a passkey on the verified list that may approve
// requests made assertion, WebAuthn AuthenticationResponseJSON, over
// challenge. It implements sshbroker.Approvers.
func (h *Handler) VerifyApproval(challenge []byte, assertion json.RawMessage) (sshbroker.Approver, error) {
	var in gateAssertion
	if err := json.Unmarshal(assertion, &in); err != nil {
		return sshbroker.Approver{}, errNotApproved
	}
	a, ok := in.assertion()
	if !ok {
		return sshbroker.Approver{}, errNotApproved
	}
	list, ok := h.VerifiedPasskeys()
	if !ok {
		return sshbroker.Approver{}, errNotApproved
	}
	i := slices.IndexFunc(list, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, a.CredentialID) })
	if i < 0 {
		return sshbroker.Approver{}, errNotApproved
	}
	p := list[i]
	if len(p.Roles) > 0 && !slices.ContainsFunc(p.Roles, func(r string) bool { return slices.Contains(decidingRoles, r) }) {
		return sshbroker.Approver{}, errNotApproved
	}
	key := webauthn.Passkey{CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, BackupEligible: p.BackupEligible}
	if err := h.o.RelyingParty.CheckAssertion(challenge, key, a); err != nil {
		return sshbroker.Approver{}, errNotApproved
	}
	return sshbroker.Approver{CredentialID: bytes.Clone(p.CredentialID), Phone: p.IsApp() || h.IOSDeviceEnrolled(p.CredentialID)}, nil
}

// PhonePaired reports whether a phone's passkey is on the verified list. It
// implements sshbroker.Approvers.
func (h *Handler) PhonePaired() bool {
	list, _ := h.VerifiedPasskeys()
	return slices.ContainsFunc(list, func(p store.Passkey) bool { return p.IsApp() || h.IOSDeviceEnrolled(p.CredentialID) })
}

// IOSDeviceEnrolled reports whether a known iPhone is paired with the passkey,
// or was the first device and set the vault up with it.
func (h *Handler) IOSDeviceEnrolled(credentialID []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev == nil || h.dev.state == nil {
		return false
	}
	id := devices.EncodeB64u(credentialID)
	return slices.ContainsFunc(h.dev.state.Projection.KnownDevices, func(d devices.KnownDevice) bool {
		return d.DeviceKind == devices.DeviceKindIOS && d.Status == devices.DeviceStatusKnown &&
			(d.PairedPasskeyID != nil && *d.PairedPasskeyID == id || d.PairedPasskeyID == nil && d.EnrolledByPasskey == id)
	})
}
