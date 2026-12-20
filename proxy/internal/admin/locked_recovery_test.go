package admin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// recoveryProofScope comes from a server-side pending enrollment. The installation
// thumbprint binds the tap to the same installation whose possession the caller checks.
// This prototype runs only in tests while the enrollment ceremony and restore fence are pending.
type recoveryProofScope struct {
	VaultID      string             `json:"vault_id"`
	AttemptID    webauthn.Base64URL `json:"attempt_id"`
	Installation [sha256.Size]byte  `json:"installation"`
	StartedAt    time.Time          `json:"-"`
}

const recoveryProofKind = "device.enrollment.recover"

func (s recoveryProofScope) action() ([]byte, error) {
	return json.Marshal(struct {
		Kind string `json:"kind"`
		recoveryProofScope
	}{Kind: recoveryProofKind, recoveryProofScope: s})
}

// verifyLockedRecovery requires the caller to hold h.mu through attempt consumption
// and enrollment. currentStateMAC must come from the trusted freshness fence outside
// the restorable vault state. No HTTP action issues or accepts this proof on its own.
func (h *Handler) verifyLockedRecovery(scope recoveryProofScope, currentStateMAC, nonce, vaultKey []byte, assertion webauthn.Assertion) error {
	defer clear(vaultKey)
	st, err := h.o.Store.DurableSnapshot()
	if err != nil {
		return err
	}
	refused := &apiError{http.StatusForbidden, "recovery_proof_refused", "current recovery authority could not be verified"}
	vaultID := sha256.Sum256(st.VaultCheck)
	if h.o.Vault.State() != vault.Locked || scope.VaultID != hex.EncodeToString(vaultID[:]) ||
		len(scope.AttemptID) == 0 || scope.Installation == [sha256.Size]byte{} || scope.StartedAt.IsZero() ||
		len(currentStateMAC) != recordMACLen || !bytes.Equal(currentStateMAC, st.StateMAC) {
		return refused
	}
	issuedAt, err := h.challenges.IssuedAt(recoveryProofKind, nonce)
	if err != nil || issuedAt.Before(scope.StartedAt.Add(store.SecurityDelay)) {
		return refused
	}
	action, err := scope.action()
	if err != nil {
		return err
	}
	return h.challenges.Redeem(action, nonce, func(challenge []byte) error {
		if h.o.Vault.CheckKey(vaultKey) != nil {
			return refused
		}
		macKey, err := vault.NewMACKey(vaultKey)
		if err != nil {
			return refused
		}
		defer macKey.Clear()
		if st.CheckRecords(macKey) != nil {
			return refused
		}
		i := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, assertion.CredentialID) })
		if i < 0 {
			return refused
		}
		p := st.Passkeys[i]
		if !p.RecoveryEligible() || p.Recovery == nil || !p.Recovery.Before(scope.StartedAt) {
			return refused
		}
		if _, err := h.o.RelyingParty.VerifyAssertion(challenge, webauthn.Passkey{
			CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, SignCount: p.SignCount, BackupEligible: p.BackupEligible,
		}, assertion); err != nil {
			return refused
		}
		return nil
	})
}
