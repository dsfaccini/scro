//go:build scrodemo

package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// KindReviewDemoPasskeyAdd is the record kind of an app passkey the review
// demo's proxy process added itself, with no passkey's tap, under
// SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS (docs/design/native-app.md §8.3). The
// record is the app passkey's own: its passkey id, the offer id as its nonce
// and the offer's possession as its assertion, as a vault.setup record
// carries the setup passkey's possession. Only the scrodemo build writes or
// accepts one.
const KindReviewDemoPasskeyAdd = "review_demo.passkey_add"

// ReviewDemoPasskeyAddAction is the action of a review_demo.passkey_add
// record: the passkey.add the vault page would sign for the offer, and the
// older app passkeys the add removes.
type ReviewDemoPasskeyAddAction struct {
	Alg             int                  `json:"alg"`
	CredentialID    webauthn.Base64URL   `json:"credential_id"`
	Kind            string               `json:"kind"`
	Name            string               `json:"name"`
	Offer           webauthn.Base64URL   `json:"offer"`
	PublicKey       webauthn.Base64URL   `json:"public_key"`
	Removes         []webauthn.Base64URL `json:"removes"`
	StatusKeySHA256 webauthn.Base64URL   `json:"status_key_sha256,omitempty"`
	UnwrapKey       webauthn.Base64URL   `json:"unwrap_key"`
	WrappedVaultKey webauthn.Base64URL   `json:"wrapped_vault_key"`
}

// The sizes of an app passkey's unwrap key, an uncompressed P-256 point,
// and of the vault key sealed to it, enc ‖ ct ("Vault crypto" in
// docs/formats.md).
const (
	appUnwrapKeySize       = 65
	appWrappedVaultKeySize = 113
)

type reviewDemoVerifier struct {
	used bool
}

// CheckReviewDemoState verifies the audit log and compares its unlocking
// passkeys and their demo provenance with the saved vault. Passkeys that
// approve only may have a signed removal that waits for the next unlock.
func CheckReviewDemoState(path string, st store.State) error {
	_, v, err := verifyRecords(path)
	if err != nil {
		return fmt.Errorf("review demo audit history does not verify: %w", err)
	}
	mismatch := errors.New("review demo audit history does not match the saved vault passkeys")
	if st.ReviewDemo != v.demo.used {
		return mismatch
	}
	for _, p := range st.Passkeys {
		if !p.Unlocks() {
			continue
		}
		id := string(p.CredentialID)
		logged, ok := v.keys[id]
		if !ok || !logged.Unlocks || logged.reviewDemo != p.ReviewDemo || logged.Alg != p.Alg || !bytes.Equal(logged.PublicKey, p.PublicKey) {
			return mismatch
		}
		delete(v.keys, id)
	}
	for _, p := range v.keys {
		if p.Unlocks {
			return mismatch
		}
	}
	return nil
}

// reviewDemoRecord checks a review_demo.passkey_add record: exactly its
// action's members, after the vault.setup record, a possession by the passkey
// it adds over the offer's challenge, and removals of passkeys the log
// trusts that an earlier such record added. It trusts the added passkey from
// then on and drops the removed ones.
//
// No passkey the log already trusts signs the record: the passkey it adds
// signs for itself, so whoever can write the log can append one. The
// scrodemo build's audit verify proves less than a release build's.
func (v *verifier) reviewDemoRecord(r record) (bool, error) {
	if r.Kind != KindReviewDemoPasskeyAdd {
		return false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a ReviewDemoPasskeyAddAction
	if err := dec.Decode(&a); err != nil {
		return true, fmt.Errorf("%s action: %w", r.Kind, err)
	}
	if a.Kind != r.Kind || len(a.CredentialID) == 0 || len(a.Offer) != webauthn.OfferIDSize || len(a.UnwrapKey) != appUnwrapKeySize || len(a.WrappedVaultKey) != appWrappedVaultKeySize {
		return true, fmt.Errorf("a %s action needs its kind, a credential id, a 16-byte offer id, a 65-byte unwrap key and a 113-byte wrapped vault key", r.Kind)
	}
	if r.DurationS != 0 {
		return true, fmt.Errorf("a %s record carries a duration", r.Kind)
	}
	if v.rp == nil {
		return true, errors.New("signed record before the vault.setup record")
	}
	if r.PasskeyID != base64.RawURLEncoding.EncodeToString(a.CredentialID) || !bytes.Equal(r.Nonce, a.Offer) || r.Assertion == nil {
		return true, fmt.Errorf("a %s record is the added passkey's, with the offer id as its nonce and the possession as its assertion", r.Kind)
	}
	if _, ok := v.keys[string(a.CredentialID)]; ok {
		return true, fmt.Errorf("a %s record of a passkey the log trusts already", r.Kind)
	}
	possession := webauthn.Assertion{
		ClientDataJSON:    r.Assertion.ClientDataJSON,
		AuthenticatorData: r.Assertion.AuthenticatorData,
		Signature:         r.Assertion.Signature,
	}
	challenge := webauthn.OfferChallenge(a.Offer, a.PublicKey, a.UnwrapKey)
	if a.StatusKeySHA256 != nil {
		if len(a.StatusKeySHA256) != sha256.Size {
			return true, fmt.Errorf("a %s status key commitment must be 32 bytes", r.Kind)
		}
		challenge = webauthn.OfferStatusChallenge(challenge, a.StatusKeySHA256)
	}
	if err := v.rp.VerifyRecorded(challenge, a.PublicKey, a.Alg, possession); err != nil {
		return true, err
	}
	for _, id := range a.Removes {
		if !v.keys[string(id)].reviewDemo {
			return true, fmt.Errorf("a %s record removes a passkey the log does not trust, or one no %s record added", r.Kind, r.Kind)
		}
		delete(v.keys, string(id))
	}
	v.keys[string(a.CredentialID)] = Passkey{CredentialID: a.CredentialID, PublicKey: a.PublicKey, Alg: a.Alg, Unlocks: true, reviewDemo: true}
	v.demo.used = true
	return true, nil
}
