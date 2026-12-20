package admin

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// gateAssertion is an assertion in the WebAuthn JSON the gate process stores
// with a policy version (AuthenticationResponseJSON, docs/vault-relay.md §2).
type gateAssertion struct {
	ID       webauthn.Base64URL `json:"id"`
	RawID    webauthn.Base64URL `json:"rawId"`
	Type     string             `json:"type"`
	Response *struct {
		ClientDataJSON    webauthn.Base64URL  `json:"clientDataJSON"`
		AuthenticatorData webauthn.Base64URL  `json:"authenticatorData"`
		Signature         webauthn.Base64URL  `json:"signature"`
		UserHandle        *webauthn.Base64URL `json:"userHandle"`
	} `json:"response"`
	ClientExtensionResults  *map[string]json.RawMessage `json:"clientExtensionResults"`
	AuthenticatorAttachment *string                     `json:"authenticatorAttachment"`
}

// assertion returns a in the proxy process's own shape, or false when a is
// not the shape the vault page sends: id equal to rawId, type public-key, the
// three response members, empty clientExtensionResults.
func (a gateAssertion) assertion() (webauthn.Assertion, bool) {
	r := a.Response
	if r == nil || len(a.RawID) == 0 || !bytes.Equal(a.ID, a.RawID) || a.Type != "public-key" ||
		len(r.ClientDataJSON) == 0 || len(r.AuthenticatorData) == 0 || len(r.Signature) == 0 ||
		a.ClientExtensionResults == nil || len(*a.ClientExtensionResults) != 0 {
		return webauthn.Assertion{}, false
	}
	if at := a.AuthenticatorAttachment; at != nil && *at != "platform" && *at != "cross-platform" {
		return webauthn.Assertion{}, false
	}
	return webauthn.Assertion{
		CredentialID: a.RawID, ClientDataJSON: r.ClientDataJSON,
		AuthenticatorData: r.AuthenticatorData, Signature: r.Signature,
	}, true
}

type verifyAssertionView struct {
	Verified     bool                `json:"verified"`
	CredentialID *webauthn.Base64URL `json:"credential_id"`
	// Kind is the signer's passkey kind, "unlocks" or "approves only"; null
	// when the assertion does not verify.
	Kind *string `json:"kind"`
}

// assertionCheck serves POST /v1/verify-assertion {challenge, assertion}:
// whether a passkey on the current list, as last verified under the vault
// key, made assertion over challenge, the SHA-256 the vault page computed
// from a base policy version's canonical change (docs/seam.md §5). It checks
// type, challenge, the vault origin, RP ID hash, UP, UV and the signature, and
// no sign count, since a stored assertion carries an old one. It stores
// nothing and changes nothing, so it takes no assertion of its own. A passkey
// since removed does not verify.
func (h *Handler) assertionCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge webauthn.Base64URL `json:"challenge"`
		Assertion *gateAssertion     `json:"assertion"`
	}
	if _, err := decodeBody(w, r, &req, MaxBodyBytes); err != nil {
		h.writeError(w, err)
		return
	}
	if len(req.Challenge) != sha256.Size {
		h.writeError(w, badRequest("challenge is the base64url SHA-256 of the change, 32 bytes"))
		return
	}
	if req.Assertion == nil {
		h.writeError(w, badRequest("assertion is missing"))
		return
	}
	a, ok := req.Assertion.assertion()
	if !ok {
		h.writeError(w, badRequest("assertion is not WebAuthn AuthenticationResponseJSON with id equal to rawId, type public-key and empty clientExtensionResults"))
		return
	}
	list, ok := h.VerifiedPasskeys()
	if !ok {
		h.writeError(w, &apiError{http.StatusServiceUnavailable, "passkeys_unverified", "passkey list not verified since the proxy process started; unlock the vault"})
		return
	}
	out := verifyAssertionView{}
	for _, p := range list {
		if !bytes.Equal(p.CredentialID, a.CredentialID) {
			continue
		}
		if h.o.RelyingParty.CheckAssertion(req.Challenge, webauthn.Passkey{CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, BackupEligible: p.BackupEligible}, a) == nil {
			id, kind := webauthn.Base64URL(bytes.Clone(p.CredentialID)), p.Kind()
			out = verifyAssertionView{Verified: true, CredentialID: &id, Kind: &kind}
		}
		break
	}
	h.o.Logger.Info("assertion check", "verified", out.Verified)
	writeJSON(w, http.StatusOK, out)
}
