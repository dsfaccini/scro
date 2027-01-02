package admin

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/llm"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// actionRequest is the body of POST /v1/actions. Which members besides action
// and nonce must be present depends on the kind (members).
type actionRequest struct {
	Action       json.RawMessage        `json:"action"`
	Nonce        webauthn.Base64URL     `json:"nonce"`
	Assertion    *webauthn.Assertion    `json:"assertion"`
	Registration *webauthn.Registration `json:"registration"`
	Possession   *webauthn.Assertion    `json:"possession"`
	SetupCode    *string                `json:"setup_code"`
	VaultKey     webauthn.Base64URL     `json:"vault_key"`
	Ciphertext   webauthn.Base64URL     `json:"ciphertext"`
	PasskeyMAC   webauthn.Base64URL     `json:"passkey_mac"`
	// Ciphertexts are credential.put_many's, in the order of its credentials.
	Ciphertexts []webauthn.Base64URL `json:"ciphertexts"`
	// Sealed is the secret the vault page sealed to the seal key, for a
	// credential.add that names no offer.
	Sealed *sealedSecret `json:"sealed"`
	// Request is the credential request a credential.delete or credential.add
	// answers, so a request the person rejected meanwhile stops it. Unsigned:
	// it can only refuse.
	Request webauthn.Base64URL `json:"request"`
	// R21 optional request members (§3–§5).
	DeviceProof *devices.DeviceProofBody `json:"device_proof"`
	MatchNumber *string                  `json:"match_number"`
	ResetCode   *string                  `json:"reset_code"`
}

// members reports whether req carries exactly the members a's kind needs.
func (req *actionRequest) members(a parsedAction) error {
	type set struct{ assertion, registration, possession, setupCode, vaultKey, ciphertext, passkeyMAC, ciphertexts, sealed, matchNumber, resetCode bool }
	want := set{assertion: true}
	requireDeviceProof := false
	forbidDeviceProof := false
	allowOptionalVaultKey := false
	switch a.kind {
	case KindVaultSetup:
		want = set{registration: true, possession: true, setupCode: true, passkeyMAC: true}
	case KindVaultUnlock:
		want.vaultKey = true
	case KindCredentialPut:
		want.ciphertext = true
	case KindCredentialPutMany:
		want.ciphertexts = true
	case KindCredentialAdd:
		// An add that names an offer carries no sealed secret: the offer holds it.
		if add, ok := a.body.(*credentialAddAction); !ok || len(add.Offer) == 0 {
			want.sealed = true
		}
	case KindCredentialReplace:
		// A replace that names an offer carries no sealed secret: the offer holds it.
		if rep, ok := a.body.(*credentialReplaceAction); !ok || len(rep.Offer) == 0 {
			want.sealed = true
		}
	case KindPasskeyAdd:
		// A passkey.add that names an offer carries neither: the offer took
		// the registration and its possession (docs/formats.md, "Passkey offers").
		if add, ok := a.body.(*passkeyAddAction); !ok || len(add.Offer) == 0 {
			want.registration, want.possession = true, true
		}
	case KindDeviceEnrollInitialStart, KindDeviceEnrollStart, KindDeviceAttemptRefresh, KindDeviceUIKeyRebind:
		requireDeviceProof = true
	case KindDeviceEnrollConfirm:
		want.matchNumber = true
		requireDeviceProof = true
	case KindDeviceEnrollRecover:
		requireDeviceProof = true
		allowOptionalVaultKey = true
	case KindDeviceReviewRead, KindDeviceEnrollStop, KindDeviceForget, KindSessionEndAll:
		forbidDeviceProof = true
	case KindVaultResetEnroll:
		want.vaultKey = true
		want.resetCode = true
		requireDeviceProof = true
	}
	got := set{req.Assertion != nil, req.Registration != nil, req.Possession != nil, req.SetupCode != nil, req.VaultKey != nil, req.Ciphertext != nil, req.PasskeyMAC != nil, req.Ciphertexts != nil, req.Sealed != nil, req.MatchNumber != nil, req.ResetCode != nil}
	if allowOptionalVaultKey && req.VaultKey != nil {
		want.vaultKey = true
	}
	if got != want {
		return badRequest("request members do not match the action kind (docs/ARCHITECTURE.md, Admin API)")
	}
	if requireDeviceProof && req.DeviceProof == nil {
		return unauthorized("device_proof_required", "device_proof is required for this action")
	}
	if forbidDeviceProof && req.DeviceProof != nil {
		return badRequest("device_proof is not permitted for this action")
	}
	if req.Request != nil && a.kind != KindCredentialDelete && a.kind != KindCredentialAdd {
		return badRequest("request members do not match the action kind (docs/ARCHITECTURE.md, Admin API)")
	}
	if len(req.Nonce) == 0 {
		return badRequest("request has no nonce")
	}
	if want.vaultKey && len(req.VaultKey) != vault.KeySize {
		return badRequest("vault_key must be 32 bytes")
	}
	if want.ciphertext && len(req.Ciphertext) == 0 {
		return badRequest("ciphertext must not be empty")
	}
	if want.passkeyMAC && len(req.PasskeyMAC) != recordMACLen {
		return badRequest("passkey_mac must be 32 bytes")
	}
	if want.sealed && vault.CheckSealedSize(req.Sealed.Enc, req.Sealed.Ciphertext) != nil {
		return badRequest("sealed must hold enc (65-byte P-256 point or 1120-byte MLKEM768-X25519 encapsulation) and a ciphertext of 17 bytes to 8 KiB and 16")
	}
	return nil
}

// act serves POST /v1/actions: one passkey-signed action per request.
func (h *Handler) act(w http.ResponseWriter, r *http.Request) {
	if h.dev != nil {
		w.Header().Set("Cache-Control", "no-store")
	}
	var req actionRequest
	n, err := decodeBody(w, r, &req, MaxPutManyBodyBytes)
	defer clear(req.VaultKey)
	if err != nil {
		h.writeError(w, err)
		return
	}
	reader := h.canRead(r)
	a, err := parseAction(req.Action, h.actionLimits(reader))
	if err == nil {
		err = checkBodySize(a.kind, n)
	}
	if err == nil {
		err = req.members(a)
	}
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.mu.Lock()
	resp, passkeyID, cookieDevID, cookieVaultBindingID, setCookie, err := h.apply(r, a, &req, reader)
	if err == nil && setCookie {
		if passkey, ok := h.listed(passkeyID); ok {
			if h.dev != nil && h.dev.isEnforced() && cookieDevID != "" && cookieVaultBindingID != "" && h.dev.state != nil {
				if kd, _ := findKnownDevice(&h.dev.state.Projection, cookieDevID); kd != nil && kd.Status == devices.DeviceStatusKnown {
					_ = h.setReadCookieV3(w, passkey, kd.DeviceID, h.dev.state.Projection.EnforcementGeneration, kd.DeviceRevocationVersion, h.dev.state.Projection.GlobalSignoutEpoch, cookieVaultBindingID)
				}
			} else if h.dev == nil || !h.dev.isEnforced() {
				h.setReadCookie(w, passkey)
			}
		}
	}
	h.mu.Unlock()
	result := "ok"
	var ae *apiError
	var re *richAPIError
	switch {
	case errors.As(err, &re):
		result = re.Error()
	case errors.As(err, &ae):
		result = ae.code
	case err != nil:
		result = "internal"
	}
	h.o.Logger.Info("admin action", "kind", a.kind, "passkey", passkeyIDString(passkeyID), "result", result)
	if err != nil {
		h.writeError(w, err)
		return
	}
	if a.kind == KindDeviceEnrollStart || a.kind == KindDeviceEnrollInitialStart {
		if m, ok := resp.(map[string]any); ok {
			m["has_security_destination"] = h.hasSecurityDestination(r.Context())
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

var okResponse = map[string]bool{"ok": true}

// apply verifies and applies one action. It returns the response, the id of
// the passkey that signed it, optional v3 cookie bindings, and whether to set a read cookie.
func (h *Handler) apply(r *http.Request, a parsedAction, req *actionRequest, reader bool) (any, []byte, string, string, bool, error) {
	if body, ok := a.body.(*setupAction); ok {
		if h.dev != nil {
			resp, pkID, devID, vb, err := h.r21VaultSetup(a, body, req)
			return resp, pkID, devID, vb, err == nil, err
		}
		resp, pkID, err := h.vaultSetup(a, body, req)
		return resp, pkID, "", "", true, err
	}
	// R21 actions with custom verification & fenced/reset_pending rules (§2.2, §4.3, §4.4, §5.4):
	switch body := a.body.(type) {
	case *deviceEnrollConfirmAction:
		resp, pkID, err := h.deviceEnrollConfirm(a, body, req)
		return resp, pkID, "", "", false, err
	case *deviceEnrollRecoverAction:
		resp, pkID, allowCookie, err := h.deviceEnrollRecover(a, body, req)
		return resp, pkID, "", "", allowCookie, err
	case *deviceReviewReadAction:
		resp, pkID, err := h.deviceReviewRead(a, body, req)
		return resp, pkID, "", "", false, err
	case *deviceEnrollStopAction:
		resp, pkID, err := h.deviceEnrollStop(a, body, req)
		return resp, pkID, "", "", false, err
	case *deviceForgetAction:
		resp, pkID, err := h.deviceForget(a, body, req)
		return resp, pkID, "", "", false, err
	case *sessionEndAllAction:
		resp, pkID, err := h.sessionEndAll(a, body, req)
		return resp, pkID, "", "", false, err
	case *vaultResetEnrollAction:
		resp, pkID, devID, vb, err := h.vaultResetEnroll(a, body, req)
		return resp, pkID, devID, vb, err == nil, err
	}
	// Fenced / reset_pending handling for legacy defensive actions (§2.2 #3):
	if h.dev != nil && h.dev.isFencedOrResetPending() {
		switch body := a.body.(type) {
		case *lockAction:
			pkID, err := h.appendFencedDefenseLocked(a, req, "", nil, "")
			return map[string]any{"ok": true, "persisted_in": "fenced_journal"}, pkID, "", "", false, err
		case *securityChangeAction:
			if a.kind == KindSecurityCancel {
				pkID, err := h.appendFencedDefenseLocked(a, req, devices.EncodeB64u(body.ID), nil, "")
				return map[string]any{"ok": true, "persisted_in": "fenced_journal"}, pkID, "", "", false, err
			}
		case *passkeyRemoveAction:
			st := h.o.Store.Snapshot()
			idx := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, body.CredentialID) })
			if idx >= 0 && st.Passkeys[idx].Unlocks() {
				return nil, req.Assertion.CredentialID, "", "", false, conflict("fence_mismatch", "removing an unlocking passkey is not allowed while fenced")
			}
			pkID, err := h.appendFencedDefenseLocked(a, req, devices.EncodeB64u(body.CredentialID), nil, "")
			return map[string]any{"ok": true, "persisted_in": "fenced_journal"}, pkID, "", "", false, err
		}
		return nil, nil, "", "", false, conflict("fence_mismatch", "vault is fenced; only defensive actions are permitted")
	}

	challenge, signer, err := h.verifyAssertion(a, req, reader)
	if err != nil {
		return nil, req.Assertion.CredentialID, "", "", false, err
	}
	if !reader {
		if err := a.body.check(h.limits); err != nil {
			return nil, signer.CredentialID, "", "", false, badRequest(err.Error())
		}
	}
	if err := h.checkActionAllowed(a); err != nil {
		return nil, signer.CredentialID, "", "", false, err
	}

	// R21 device-enrollment / UI-rebind actions that use standard passkey assertion + their own device_proof
	switch body := a.body.(type) {
	case *deviceEnrollInitialStartAction:
		resp, err := h.deviceEnrollInitialStart(a, body, req, signer, challenge)
		return resp, signer.CredentialID, "", "", false, err
	case *deviceEnrollStartAction:
		resp, err := h.deviceEnrollStart(a, body, req, signer, challenge)
		return resp, signer.CredentialID, "", "", false, err
	case *deviceAttemptRefreshAction:
		resp, err := h.deviceAttemptRefreshNumber(a, body, req, signer, challenge)
		return resp, signer.CredentialID, "", "", false, err
	case *deviceUIKeyRebindAction:
		resp, err := h.deviceUIKeyRebind(a, body, req, signer, challenge)
		return resp, signer.CredentialID, "", "", false, err
	}

	// In R21 enforced mode, require known-device proof for vault.unlock, vault.read, and non-defensive Vault actions!
	var knownDev *devices.KnownDevice
	if h.dev != nil && h.dev.isEnforced() && a.kind != KindVaultLock && a.kind != KindSecurityCancel && a.kind != KindPasskeyRemove {
		knownDev, err = h.verifyEnforcedActionDeviceProofLocked(r, a, req, challenge)
		if err != nil {
			return nil, signer.CredentialID, "", "", false, err
		}
	}

	// Verify live external Fence against pre-mutation state BEFORE any legacy action mutates state.json,
	// and stage write-ahead mutation-intent.json right before state.json persists (§2.2 #1).
	var preMutationFence *devices.FenceRecord
	var stagedLegacy *stagedLegacyFenceCommit
	if h.dev != nil && h.dev.state != nil && !h.dev.isFencedOrResetPending() && a.kind != KindVaultRead {
		preMutationFence, _, err = h.verifyLiveFenceUnfencedLocked()
		if err != nil {
			return nil, signer.CredentialID, "", "", false, err
		}
		if bps, ok := h.o.Store.(interface{ SetBeforePersist(func(store.State) error) }); ok {
			bps.SetBeforePersist(func(nextState store.State) error {
				staged, serr := h.prepareLegacyStateFenceCommitLocked(preMutationFence, a.kind, nextState)
				if serr != nil {
					return serr
				}
				stagedLegacy = staged
				return nil
			})
			defer bps.SetBeforePersist(nil)
		}
	}

	var resp any = okResponse
	switch body := a.body.(type) {
	case *unlockAction:
		err = h.vaultUnlock(a, body, req, signer)
	case *extendAction:
		err = h.vaultExtend(a, body, req, signer)
	case *lockAction:
		err = h.vaultLock(a, req, signer)
	case *readAction:
		// No record, no write, not even the sign count: a read changes nothing.
		h.o.Counters.ReadTap()
	case *caReplaceAction:
		resp, err = h.caReplace(a, req, signer)
	case *credentialPutAction:
		err = h.credentialPut(a, body, req, signer)
	case *credentialPutManyAction:
		err = h.credentialPutMany(a, body, req, signer)
	case *credentialDeleteAction:
		err = h.credentialDelete(a, body, req, signer)
	case *tokenMintAction:
		resp, err = h.tokenMint(a, body, "", req, signer)
	case *tokenRevokeAction:
		err = h.tokenRevoke(a, body, req, signer)
	case *tokenReplaceAction:
		resp, err = h.tokenMint(a, &body.tokenMintAction, body.Revokes, req, signer)
	case *tokenRenewAction:
		resp, err = h.tokenRenew(a, body, req, signer)
	case *tokenSetCredentialsAction:
		resp, err = h.tokenSetCredentials(a, body, req, signer)
	case *credentialSetFolderAction:
		err = h.credentialSetFolder(a, body, req, signer)
	case *tokenSetLabelAction:
		resp, err = h.tokenSetLabel(a, body, req, signer)
	case *tokenSetAlertsAction:
		resp, err = h.tokenSetAlerts(a, body, req, signer)
	case *tokenSetCanaryPolicyAction:
		resp, err = h.tokenSetCanaryPolicy(a, body, req, signer)
	case *canaryAckIncidentAction:
		resp, err = h.canaryAckIncident(a, body, req, signer)
	case *canaryRotateRemoteAction:
		resp, err = h.canaryRotateRemote(a, body, req, signer)
	case *tokenSetCIDRsAction:
		resp, err = h.tokenSetCIDRs(a, body, req, signer)
	case *credentialSetLabelAction:
		resp, err = h.credentialSetLabel(a, body, req, signer)
	case *credentialSetRulesAction:
		err = h.credentialSetRules(a, body, req, signer)
	case *credentialSetEnvAction:
		err = h.credentialSetEnv(a, body, req, signer)
	case *credentialSetTokensAction:
		err = h.credentialSetTokens(a, body, req, signer)
	case *credentialAddAction:
		resp, err = h.credentialAdd(a, body, req, signer)
	case *credentialAddManyAction:
		resp, err = h.credentialAddMany(a, body, req, signer)
	case *credentialReplaceAction:
		resp, err = h.credentialReplace(a, body, req, signer)
	case *passkeyAddAction:
		resp, err = h.passkeyAdd(a, body, req, signer, challenge)
	case *passkeyRemoveAction:
		resp, err = h.passkeyRemove(a, body, req, signer)
	case *recoveryRoleAction:
		resp, err = h.changeRecoveryRole(a, body.CredentialID, req, signer)
	case *securityChangeAction:
		if a.kind == KindSecurityCancel {
			err = h.securityCancel(a, body, req, signer)
		} else {
			err = h.securityFinish(a, body, req, signer)
		}
	case *intakeOpenAction:
		resp, err = h.intakeOpen(body, signer)
	case *intakeCancelAction:
		err = h.intakeCancel(body, signer)
	case *jwtTrustPutAction:
		resp, err = h.jwtTrustPut(a, body, req, signer)
	case *jwtTrustRemoveAction:
		err = h.jwtTrustRemove(a, body, req, signer)
	case *pgTargetPutAction:
		resp, err = h.pgTargetPut(a, body, req, signer)
	case *pgTargetRemoveAction:
		err = h.pgTargetRemove(a, body, req, signer)
	case *sshKeyGenerateAction:
		resp, err = h.sshKeyGenerate(a, body, req, signer)
	case *sshTargetPutAction:
		resp, err = h.sshTargetPut(a, body, req, signer)
	case *sshTargetDeleteAction:
		err = h.sshTargetDelete(a, body, req, signer)
	case *blockLiftAction:
		err = h.blockLift(a, body, req, signer)
	default:
		err = badRequest("unknown action kind")
	}
	if err != nil {
		h.reconcileLegacyStateFenceOnErrorLocked(preMutationFence, stagedLegacy)
		return nil, signer.CredentialID, "", "", false, err
	}
	// Finish external Fence CAS after state.json persisted (including locked signed_while_locked!).
	if h.dev != nil && stagedLegacy != nil {
		if serr := h.finishLegacyStateFenceCommitLocked(preMutationFence, stagedLegacy); serr != nil {
			return nil, signer.CredentialID, "", "", false, serr
		}
	}
	cookieDevID, cookieVB := "", ""
	setCookie := true
	if h.dev != nil && h.dev.isEnforced() {
		if knownDev != nil {
			cookieDevID = knownDev.DeviceID
			if a.kind == KindVaultRead || a.kind == KindVaultUnlock {
				cookieVB = devices.RandomB16()
				resp = map[string]any{
					"ok":                        true,
					"vault_binding_id":          cookieVB,
					"device_id":                 knownDev.DeviceID,
					"ui_key_bound":              knownDev.UIDeviceID != nil,
					"enforcement_generation":    h.dev.state.Projection.EnforcementGeneration,
					"device_revocation_version": knownDev.DeviceRevocationVersion,
					"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
				}
			} else if c, ok := h.parseReadCookieV3(r); ok && c.DeviceID == knownDev.DeviceID {
				cookieVB = c.VaultBindingID
			} else {
				setCookie = false
			}
		} else {
			setCookie = false
		}
	}
	return resp, signer.CredentialID, cookieDevID, cookieVB, setCookie, nil
}

// redeem redeems the nonce for the exact action about to be applied and runs
// verify over its challenge. The nonce is used up only when verify passes (D77).
func (h *Handler) redeem(a parsedAction, req *actionRequest, verify func(challenge []byte) error) error {
	err := h.challenges.Redeem(a.canonical, req.Nonce, verify)
	if errors.Is(err, webauthn.ErrUnknownNonce) || errors.Is(err, webauthn.ErrNonceExpired) {
		return unauthorized("bad_nonce", "nonce unknown, used or expired; request a new challenge")
	}
	return err
}

// verifyAssertion redeems the nonce and verifies the assertion against the
// stored passkey. It returns the challenge and the signer with its new sign
// count. While unlocked the signer's record MAC and the state must verify;
// while locked no record can be verified, so only vault.unlock, vault.lock,
// vault.read, security.cancel and passkey.remove are accepted (D76): a read
// tap reads what a state.json writer reads already (C302), and a cancel or
// the removal of a passkey that approves only waits for the next unlock,
// which applies it once it verified the signer's record under the vault key
// (C-cancel-while-locked). A passkey removed while locked signs nothing. A signer that approves only cannot sign vault.unlock,
// vault.extend, passkey.add or passkey.remove (C2), nor a kind that widens
// what a token can do with the stored credentials (C275).
func (h *Handler) verifyAssertion(a parsedAction, req *actionRequest, reader bool) ([]byte, store.Passkey, error) {
	var challenge []byte
	var signer store.Passkey
	err := h.redeem(a, req, func(ch []byte) error {
		st := h.o.Store.Snapshot()
		if st.VaultCheck == nil {
			return conflict("not_set_up", "the vault is not set up")
		}
		i := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool {
			return bytes.Equal(p.CredentialID, req.Assertion.CredentialID)
		})
		if i < 0 {
			if reader {
				return unauthorized("unknown_passkey", "the assertion is not from a registered passkey")
			}
			return unauthorized("assertion_failed", "the assertion does not verify for this action")
		}
		p := st.Passkeys[i]
		count, err := h.o.RelyingParty.VerifyAssertion(ch, webauthn.Passkey{
			CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, SignCount: p.SignCount, BackupEligible: p.BackupEligible,
		}, *req.Assertion)
		if errors.Is(err, webauthn.ErrBackupEligibility) {
			return &apiError{http.StatusForbidden, "backup_eligibility", "this passkey now says it can sync, or no longer can, which a passkey's backup eligibility never changes; remove it with another passkey that unlocks and add it again"}
		}
		if err != nil {
			return unauthorized("assertion_failed", "the assertion does not verify for this action")
		}
		if st.RemovedWhileLocked(p.CredentialID) {
			return unauthorized("passkey_removed", "this passkey was removed while the vault was locked, so it signs nothing; sign with another passkey")
		}
		if h.o.Vault.State() == vault.Unlocked {
			if err := h.checkPasskeyMAC(p); err != nil {
				return err
			}
			if err := h.checkState(st, h.o.Vault); err != nil {
				return err
			}
		} else if a.kind != KindVaultUnlock && a.kind != KindVaultLock && a.kind != KindVaultRead && a.kind != KindSecurityCancel && a.kind != KindPasskeyRemove &&
			a.kind != KindCanaryAckIncident &&
			a.kind != KindDeviceEnrollInitialStart && a.kind != KindDeviceEnrollStart && a.kind != KindDeviceAttemptRefresh && a.kind != KindDeviceUIKeyRebind {
			return conflict("vault_locked", "this action needs an unlocked vault")
		}
		if err := checkActionSigner(a, st, p); err != nil {
			return err
		}
		// Refuses nothing in every build but the scrodemo one (reviewdemo_off.go).
		if err := h.checkReviewDemoSigner(a.kind, p); err != nil {
			return err
		}
		p.SignCount = count
		challenge, signer = ch, p
		return nil
	})
	return challenge, signer, err
}

// isSubset reports whether every id in want appears in have.
func isSubset(want, have []string) bool {
	for _, id := range want {
		if !slices.Contains(have, id) {
			return false
		}
	}
	return true
}

// isSetCredentialsNarrowing reports whether body only removes credentials from
// its stored token (docs/design/credential-prompts.md Q5): an approves-only
// passkey may sign a narrowing token.set_credentials.
func isSetCredentialsNarrowing(st store.State, body *tokenSetCredentialsAction) bool {
	i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID })
	return i >= 0 && isSubset(body.Credentials, st.Tokens[i].Credentials)
}

func checkActionSigner(a parsedAction, st store.State, signer store.Passkey) error {
	if a.kind == KindTokenSetCredentials {
		if body, ok := a.body.(*tokenSetCredentialsAction); ok && isSetCredentialsNarrowing(st, body) {
			return nil
		}
	}
	// One that only takes the credential from tokens narrows them too.
	if body, ok := a.body.(*credentialSetTokensAction); ok && len(body.Add) == 0 {
		return nil
	}
	return checkSignerKind(a.kind, signer)
}

// checkSignerKind refuses a signer that approves only for the kinds that
// need a passkey that unlocks (C2): vault.unlock, which needs the wrapped
// vault key the signer lacks, vault.extend, which keeps the vault key in
// memory longer as an unlock does, passkey.add and passkey.remove, and the
// kinds in widening (C275). While locked the signer's record is unverified;
// the unlock checks every record MAC before the window opens, so a record
// changed to look like one that unlocks is refused there.
func checkSignerKind(kind string, signer store.Passkey) error {
	if signer.Unlocks() {
		return nil
	}
	switch kind {
	case KindVaultUnlock:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only: it holds no wrapped vault key, so it cannot unlock the vault; unlock with a passkey that unlocks"}
	case KindVaultExtend:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; extending the window needs a passkey that unlocks"}
	case KindPasskeyAdd, KindPasskeyRemove:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; adding or removing a passkey needs a passkey that unlocks"}
	case KindRecoveryEnable, KindRecoveryDisable:
		return &apiError{http.StatusForbidden, "approves_only", "changing the recovery role needs a passkey that unlocks"}
	case KindCAReplace:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; replacing the proxy CA needs a passkey that unlocks"}
	case KindJWTTrustPut, KindJWTTrustRemove:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; managing cloud jobs needs a passkey that unlocks"}
	case KindPGTargetPut, KindPGTargetRemove:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; managing PostgreSQL targets needs a passkey that unlocks"}
	case KindSSHTargetPut, KindSSHTargetDelete:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; managing SSH targets needs a passkey that unlocks"}
	case KindBlockLift:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; lifting a block needs a passkey that unlocks"}
	case KindTokenSetCanaryPolicy:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; changing breach-detection policy needs a passkey that unlocks"}
	case KindCanaryRotateRemote:
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; rotating breach canaries needs a passkey that unlocks"}
	}
	if what, ok := widening[kind]; ok {
		return &apiError{http.StatusForbidden, "approves_only", "this passkey approves only; " + what + " needs a passkey that unlocks, since it widens what an agent can do with the stored credentials"}
	}
	return nil
}

// widening names, by kind, the changes that give a token a credential, a
// longer life or more addresses, or a credential more reach: only a passkey
// that unlocks signs them (C275), so a stolen passkey that approves only
// gains no standing access. A narrowing change, such as token.revoke, and a
// label, folder or alerts change stay open to either kind.
var widening = map[string]string{
	KindTokenMint:           "minting a token",
	KindTokenReplace:        "minting a token",
	KindTokenRenew:          "renewing a token",
	KindTokenSetCredentials: "changing a token's credentials",
	KindTokenSetCIDRs:       "changing a token's addresses",
	KindCredentialPut:       "storing a credential",
	KindCredentialPutMany:   "storing credentials",
	KindCredentialAdd:       "storing a credential",
	KindCredentialAddMany:   "storing credentials",
	KindCredentialReplace:   "replacing a credential",
	KindCredentialSetRules:  "changing a credential's rules",
	KindCredentialSetTokens: "giving a credential to a machine",
	KindPGTargetPut:         "adding or changing a PostgreSQL target",
	KindPGTargetRemove:      "removing a PostgreSQL target",
	KindSSHKeyGenerate:      "making an SSH key",
	KindSSHTargetPut:        "adding or changing an SSH target",
	KindSSHTargetDelete:     "deleting an SSH target",
}

// checkPasskeyMAC refuses a signer whose record MAC fails (D76).
func (h *Handler) checkPasskeyMAC(p store.Passkey) error {
	msg, err := p.MACMessage()
	if err != nil {
		return err
	}
	switch err := h.o.Vault.CheckRecordMAC(msg, p.MAC); {
	case errors.Is(err, vault.ErrRecordMAC):
		h.o.Logger.Error("a passkey record fails its record MAC; state.json was changed outside the admin API", "passkey", passkeyIDString(p.CredentialID))
		return &apiError{http.StatusForbidden, "passkey_mac", "the signing passkey's record does not verify; state.json was changed outside the admin API"}
	case errors.Is(err, vault.ErrLocked):
		return conflict("vault_locked", "this action needs an unlocked vault")
	default:
		return err
	}
}

// checkState verifies every record MAC and the state MAC of st under m (D76,
// D82): the in-memory vault while unlocked, or the key an unlock brings.
func (h *Handler) checkState(st store.State, m store.RecordMACer) error {
	err := st.CheckRecords(m)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, vault.ErrLocked):
		return conflict("vault_locked", "this action needs an unlocked vault")
	case errors.Is(err, vault.ErrRecordMAC) || errors.Is(err, store.ErrNoStateMAC):
		h.o.Logger.Error("state.json does not verify under the vault key", "err", err)
		return &apiError{http.StatusForbidden, "state_mac", "state.json does not verify under the vault key: a record or the state was changed or rolled back outside the admin API"}
	default:
		return err
	}
}

// commit applies f to the state, counts the change and computes the state MAC
// (D82). It needs an unlocked vault. Every commit follows a check of every
// record MAC and the state MAC under the vault key, and adds only records the
// proxy process MACs itself, so the passkey list it writes is verified: it
// becomes the list the passkey read serves (C2). It first applies the
// cancels and removals signed while locked, so the unlock's own commit
// applies them before the vault takes any other change, a finish included
// (C-cancel-while-locked).
func (h *Handler) commit(f func(*store.State) error) error {
	err := h.o.Store.Update(func(st *store.State) error {
		now := h.o.Now()
		for _, x := range st.FoldSignedWhileLocked(h.verifySignedWhileLocked, now) {
			h.o.Logger.Error("dropped a "+x.Kind+" signed while locked: its assertion does not verify against the signer's record, or its change or target no longer matches", "passkey", passkeyIDString(x.Signer))
		}
		st.PruneSecurityChanges(now)
		if err := f(st); err != nil {
			return err
		}
		st.PrunePasskeyOfferStatuses(h.o.Now())
		return st.Seal(h.o.Vault)
	})
	if errors.Is(err, vault.ErrLocked) {
		return conflict("vault_locked", "this action needs an unlocked vault")
	}
	if err == nil {
		h.verified.set(h.o.Store.Snapshot().Passkeys)
	}
	return err
}

// verifyNewPasskey checks the registration, that it names the passkey the
// action names, and the new passkey's proof-of-possession assertion over the
// action's challenge (D49). The registration's own challenge is the page's
// choice: the action names the new public key, so it cannot exist before create().
func (h *Handler) verifyNewPasskey(challenge, credentialID, publicKey []byte, alg int, req *actionRequest) (webauthn.Passkey, error) {
	pk, err := h.o.RelyingParty.VerifyCreation(*req.Registration)
	if err != nil {
		return webauthn.Passkey{}, unauthorized("registration_failed", "the registration does not verify for this action")
	}
	if !bytes.Equal(pk.CredentialID, credentialID) || !bytes.Equal(pk.PublicKey, publicKey) || pk.Alg != alg {
		return webauthn.Passkey{}, badRequest("the registration names a different passkey than the action")
	}
	count, err := h.o.RelyingParty.VerifyAssertion(challenge, pk, *req.Possession)
	if err != nil {
		return webauthn.Passkey{}, unauthorized("possession_failed", "the new passkey's assertion does not verify for this action")
	}
	pk.SignCount = count
	return pk, nil
}

// record appends the audit record before the change applies. If the append
// fails the change is rejected and the vault is locked (D52).
func (h *Handler) record(a parsedAction, signer []byte, req *actionRequest, assertion *webauthn.Assertion, d time.Duration) error {
	return h.recordEntry(a, signer, req, audit.Entry{Assertion: assertion, Duration: d})
}

// recordEntry is record with the entry's own members, such as
// credential.add's ciphertext_sha256; the assertion is req's unless e names
// one, and the time is Now unless e supplies the mutation's time.
func (h *Handler) recordEntry(a parsedAction, signer []byte, req *actionRequest, e audit.Entry) error {
	if e.Time.IsZero() {
		e.Time = h.o.Now()
	}
	e.PasskeyID, e.Kind, e.Action, e.Nonce = signer, a.kind, a.canonical, req.Nonce
	if e.Assertion == nil {
		e.Assertion = req.Assertion
	}
	err := h.o.Audit.Append(e)
	if err == nil {
		return nil
	}
	if lockErr := h.o.Vault.Lock(vault.EventErrorLock); lockErr == nil {
		h.o.Logger.Error("audit append failed; vault locked", "err", err)
	} else {
		h.o.Logger.Error("audit append failed", "err", err)
	}
	return &apiError{http.StatusInternalServerError, "audit_failed", "the audit record could not be written; the change was not applied and the vault is locked"}
}

func setSignCount(st *store.State, p store.Passkey) {
	for i := range st.Passkeys {
		if bytes.Equal(st.Passkeys[i].CredentialID, p.CredentialID) {
			st.Passkeys[i].SignCount = p.SignCount
		}
	}
}

func (h *Handler) requireUnlocked() error {
	if h.o.Vault.State() != vault.Unlocked {
		return conflict("vault_locked", "this action needs an unlocked vault")
	}
	return nil
}

func (h *Handler) vaultSetup(a parsedAction, body *setupAction, req *actionRequest) (any, []byte, error) {
	var pk webauthn.Passkey
	var claimExpiry time.Time
	err := h.redeem(a, req, func(challenge []byte) error {
		if h.o.Vault.State() != vault.Uninitialized {
			return conflict("already_set_up", "the vault is already set up")
		}
		if h.o.HostedClaim == nil {
			if err := h.checkSetupCodeLocked(*req.SetupCode); err != nil {
				return err
			}
		} else {
			var err error
			claimExpiry, err = h.claimExpiryLocked(*req.SetupCode)
			if err != nil {
				return err
			}
		}
		var err error
		pk, err = h.verifyNewPasskey(challenge, body.CredentialID, body.PublicKey, body.Alg, req)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	admittedAt := h.o.Now()
	if !claimExpiry.IsZero() && !admittedAt.Before(claimExpiry) {
		return nil, nil, claimRefused()
	}
	// A failed setup write after the audit append leaves the outcome
	// uncertain. No other hosted setup or rotation may pass that fence.
	h.hostedSetupUncertain = h.o.HostedClaim != nil
	if err := h.recordEntry(a, pk.CredentialID, req, audit.Entry{Time: admittedAt, Assertion: req.Possession}); err != nil {
		return nil, pk.CredentialID, err
	}
	// The proxy process cannot check the page's passkey MAC without the vault key; the
	// first unlock checks it before the window opens (D76).
	stored := newStoredPasskey(pk, body.Name, body.PRFSalt, body.WrappedVaultKey, nil, admittedAt)
	stored.MAC = req.PasskeyMAC
	err = h.o.Store.Update(func(st *store.State) error {
		if st.VaultCheck != nil {
			return conflict("already_set_up", "the vault is already set up")
		}
		st.VaultCheck = body.VaultCheck
		st.Passkeys = []store.Passkey{stored}
		st.StateSeq = 1
		return nil
	})
	if err != nil {
		return nil, pk.CredentialID, err
	}
	if err := h.o.Vault.Setup(body.VaultCheck); err != nil {
		return nil, pk.CredentialID, err
	}
	h.setup = setupCode{}
	h.hostedSetupUncertain = false
	return okResponse, pk.CredentialID, nil
}

func newStoredPasskey(pk webauthn.Passkey, name string, salt, wrapped, unwrap []byte, now time.Time) store.Passkey {
	return store.Passkey{
		CredentialID:    pk.CredentialID,
		Name:            name,
		PublicKey:       pk.PublicKey,
		Alg:             pk.Alg,
		SignCount:       pk.SignCount,
		PRFSalt:         salt,
		WrappedVaultKey: wrapped,
		UnwrapKey:       unwrap,
		BackupEligible:  pk.BackupEligible,
		CreatedAt:       now,
	}
}

func (h *Handler) vaultUnlock(a parsedAction, body *unlockAction, req *actionRequest, signer store.Passkey) error {
	locked := h.o.Vault.Status()
	if locked.State != vault.Locked {
		return conflict("not_locked", "the vault is not locked")
	}
	if err := h.o.Vault.CheckKey(req.VaultKey); err != nil {
		return &apiError{http.StatusForbidden, "wrong_vault_key", "the vault key does not open the vault check"}
	}
	// Every record and the state must verify before the window opens: a
	// passkey added or a state rolled back outside the admin API is refused here (D76, D82).
	macKey, err := vault.NewMACKey(req.VaultKey)
	if err != nil {
		return err
	}
	defer macKey.Clear()
	if err := h.checkState(h.o.Store.Snapshot(), macKey); err != nil {
		return err
	}
	// body.DurationS is at most the configured window (checked as an integer), so this cannot overflow.
	d := time.Duration(body.DurationS) * time.Second
	if err := h.record(a, signer.CredentialID, req, req.Assertion, d); err != nil {
		return err
	}
	if err := h.o.Vault.Unlock(req.VaultKey, d); err != nil {
		if errors.Is(err, vault.ErrIllegalTransition) {
			return conflict("not_locked", "the vault is not locked")
		}
		return err
	}
	// An offer and an intake open only while unlocked and live in that one
	// window, which ended before this unlock (docs/design/ui-merge.md §8,
	// docs/intake.md).
	h.closeOffer("vault locked")
	h.closeIntake("vault locked")
	h.closeKeys()
	h.machineOffers.closeWaiting(h.o.Now())
	if err := h.commit(func(st *store.State) error {
		st.CloseOpenPasskeyOffers(locked.Since)
		setSignCount(st, signer)
		return nil
	}); err != nil {
		_ = h.o.Vault.Lock(vault.EventErrorLock)
		return err
	}
	return nil
}

// vaultExtend sets the open window to end duration_s from now. The vault key
// stays in memory, so requests in flight go on; offers and intakes keep their
// own ends.
func (h *Handler) vaultExtend(a parsedAction, body *extendAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	// body.DurationS is at most the configured window (checked as an integer), so this cannot overflow.
	d := time.Duration(body.DurationS) * time.Second
	if err := h.record(a, signer.CredentialID, req, req.Assertion, d); err != nil {
		return err
	}
	extendingAt := h.o.Now()
	if err := h.o.Vault.Extend(d); err != nil {
		if errors.Is(err, vault.ErrIllegalTransition) {
			return conflict("vault_locked", "the window ended before the extension applied; unlock again")
		}
		return err
	}
	windowEndsAt := h.o.Vault.Status().WindowEndsAt
	return h.commit(func(st *store.State) error {
		st.ExtendPasskeyOfferWindow(extendingAt, windowEndsAt)
		setSignCount(st, signer)
		return nil
	})
}

func (h *Handler) vaultLock(a parsedAction, req *actionRequest, signer store.Passkey) error {
	if h.o.Vault.State() != vault.Unlocked {
		return conflict("not_unlocked", "the vault is not unlocked")
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	// The state is sealed while the key is still in memory; the lock applies
	// even when that write fails.
	err := h.commit(func(st *store.State) error {
		st.CloseOpenPasskeyOffers(h.o.Now())
		setSignCount(st, signer)
		return nil
	})
	if lockErr := h.o.Vault.Lock(vault.EventLock); lockErr != nil && !errors.Is(lockErr, vault.ErrIllegalTransition) {
		return lockErr
	}
	h.closeIntake("vault locked")
	h.closeKeys()
	h.machineOffers.closeWaiting(h.o.Now())
	return err
}

// caReplace generates a new ECDSA P-384 proxy CA, writes ca.key and ca.pem,
// clears the leaf cache so new TLS handshakes chain to the new CA without a
// restart, and appends an audit record.
func (h *Handler) caReplace(a parsedAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	if h.o.CA == nil {
		return nil, conflict("ca_unavailable", "this proxy process cannot replace its proxy CA")
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	if err := h.o.CA.Rotate(); err != nil {
		return nil, err
	}
	if err := h.commit(func(st *store.State) error { setSignCount(st, signer); return nil }); err != nil {
		return nil, err
	}
	caHash, caCurve, caSHA256 := h.caInfo()
	return map[string]any{
		"ok":        true,
		"ca_hash":   caHash,
		"ca_curve":  caCurve,
		"ca_sha256": caSHA256,
	}, nil
}

func (h *Handler) credentialPut(a parsedAction, body *credentialPutAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	st := h.o.Store.Snapshot()
	if err := checkReplaces(st, body.ID, body.Replaces); err != nil {
		return err
	}
	cred, err := h.newCredential(body.credentialFields, req.Ciphertext, time.Now().Add(hintReadTimeout))
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == cred.ID }); i >= 0 {
		if err := checkSameAccount(st.Credentials[i], cred.GoogleGrant); err != nil {
			return err
		}
	}
	cred.Label = keptLabel(st, body.ID, body.Label)
	if err := checkStored(putCredentials(st.Credentials, cred)); err != nil {
		return err
	}
	if err := checkPGTargetCreds(st.PGTargets, putCredentials(st.Credentials, cred)); err != nil {
		return err
	}
	if err := checkNamesOnce(st.Tokens, putCredentials(st.Credentials, cred), cred.ID); err != nil {
		return err
	}
	if err := h.seal(&cred.MAC, cred.MACMessage); err != nil {
		return err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	err = h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.Credentials = putCredentials(st.Credentials, cred)
		return nil
	})
	if err == nil && body.Replaces && h.o.OnCredentialEvict != nil {
		h.o.OnCredentialEvict(cred.ID)
	}
	return err
}

// newCredential checks that ciphertext is what f names and opens with the
// vault key for f's id, for a sigv4 credential to an AWS key pair
// (sigv4.ParseSecret), and returns the credential to store, without its MAC,
// with its key hint, whose provider reads end by readBy (C472), and for the
// gate googleworkspace with its Google grant.
func (h *Handler) newCredential(f credentialFields, ciphertext []byte, readBy time.Time) (store.Credential, error) {
	sum := sha256.Sum256(ciphertext)
	if hex.EncodeToString(sum[:]) != f.CiphertextSHA256 {
		return store.Credential{}, badRequest("ciphertext does not match ciphertext_sha256")
	}
	cred := f.credential()
	var secretErr error
	var grantErr error
	check, want := secretCheck(cred, &secretErr)
	withHint := func(secret []byte) error {
		if check != nil {
			if err := check(secret); err != nil {
				return err
			}
		}
		if cred.GoogleGrant, grantErr = h.googleGrant(cred.Gate, secret, readBy); grantErr != nil {
			return grantErr
		}
		cred.Hint = h.keyHint(cred, secret, readBy)
		cred.Azure = azureIdentity(cred.Inject, secret)
		return nil
	}
	switch err := h.o.Vault.CheckCiphertext(f.ID, ciphertext, withHint); {
	case errors.Is(err, vault.ErrLocked):
		return store.Credential{}, conflict("vault_locked", "this action needs an unlocked vault")
	case errors.Is(err, vault.ErrEmptySecret):
		return store.Credential{}, badRequest("ciphertext opens to an empty secret")
	case secretErr != nil:
		return store.Credential{}, badRequest("ciphertext opens to a secret that is not " + want + ": " + secretErr.Error())
	case grantErr != nil:
		return store.Credential{}, badRequest(grantErr.Error())
	case err != nil:
		return store.Credential{}, badRequest("ciphertext does not open with the vault key for this credential id")
	}
	cred.Ciphertext = ciphertext
	cred.UpdatedAt = h.o.Now()
	return cred, nil
}

// checkStored checks the credentials a put would leave stored: the group
// invariant (D106), and no placeholder held twice.
func checkStored(creds []store.Credential) error {
	if err := store.CheckGroups(creds); err != nil {
		return badRequest(err.Error())
	}
	if err := store.CheckPlaceholders(creds); err != nil {
		return conflict("placeholder_taken", err.Error()+"; give each credential its own placeholder")
	}
	return nil
}

// checkPGTargetCreds refuses a credential change that breaks any enrolled
// PostgreSQL target's Gate or PGPrincipal reference.
func checkPGTargetCreds(targets []store.PGTarget, creds []store.Credential) error {
	for _, t := range targets {
		if err := store.CheckPGTargets([]store.PGTarget{t}, creds); err != nil {
			return conflict("credential_in_use", fmt.Sprintf("credential is used by PostgreSQL target %s; remove or update the target first", t.TargetID))
		}
	}
	return nil
}

// checkNamesOnce refuses a change that gives a placeholder name of a
// changed credential to a token whose other credential already holds that
// name: the setup lines give a name the first holder's placeholder, so
// the other key would never be read, unless the gate picks between them
// (presets.GatePicks). It checks each token of tokens that lists a changed
// credential; a name two unchanged credentials share, stored before this
// check, stays until a change touches one of them.
func checkNamesOnce(tokens []store.Token, creds []store.Credential, changed ...string) error {
	byID := map[string]store.Credential{}
	for _, c := range creds {
		byID[c.ID] = c
	}
	for _, tok := range tokens {
		holder := map[string]string{}
		for _, id := range tok.Credentials {
			for _, name := range byID[id].Env {
				first, held := holder[name]
				switch {
				case !held:
					holder[name] = id
				case presets.GatePicks(byID[first], byID[id]):
				case slices.Contains(changed, id) || slices.Contains(changed, first):
					return conflict("name_taken", fmt.Sprintf("%s is a placeholder name of both %s and %s on the machine token %s, and the setup lines give it only %s's placeholder; give one of them another name with Edit placeholders", name, first, id, tok.CanonicalAgentID(), first))
				}
			}
		}
	}
	return nil
}

// addedCredentials are the ids of listed that the stored token tokenID does
// not list: every one for a new token, whose tokenID is "".
func addedCredentials(st store.State, tokenID string, listed []string) []string {
	var had []string
	if i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == tokenID }); i >= 0 {
		had = st.Tokens[i].Credentials
	}
	return slices.DeleteFunc(slices.Clone(listed), func(id string) bool { return slices.Contains(had, id) })
}

// putCredentials returns creds with each of puts replacing the credential with
// its id in place, or appended when the id is new. creds is not modified.
func putCredentials(creds []store.Credential, puts ...store.Credential) []store.Credential {
	out := slices.Clone(creds)
	for _, cred := range puts {
		i := slices.IndexFunc(out, func(c store.Credential) bool { return c.ID == cred.ID })
		if i < 0 {
			out = append(out, cred)
		} else {
			out[i] = cred
		}
	}
	return out
}

// credentialPutMany stores every item of body or none. Each item is checked as
// credential.put checks it, the item's replaces must match whether its id is
// stored, a stored credential with a gate is never replaced (D134), and the
// group invariant is checked once over the result. One audit record, then one
// state.json write: one state_seq step and one state MAC. An action that
// names an intake needs it uploaded, and seals it on commit (docs/intake.md §4).
func (h *Handler) credentialPutMany(a parsedAction, body *credentialPutManyAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	if err := h.checkIntakeAllowed(a); err != nil {
		return err
	}
	if len(req.Ciphertexts) != len(body.Credentials) {
		return badRequest("ciphertexts must hold one ciphertext per credential, in the same order")
	}
	st := h.o.Store.Snapshot()
	creds := make([]store.Credential, len(body.Credentials))
	readBy := time.Now().Add(hintReadTimeout)
	for i, item := range body.Credentials {
		if err := checkReplaces(st, item.ID, item.Replaces); err != nil {
			return prefixError(i, err)
		}
		if err := checkGatedReplace(st.Credentials, item.ID); err != nil {
			return prefixError(i, err)
		}
		cred, err := h.newCredential(item.credentialFields, req.Ciphertexts[i], readBy)
		if err != nil {
			return prefixError(i, err)
		}
		cred.Label = keptLabel(st, item.ID, item.Label)
		creds[i] = cred
	}
	if err := checkStored(putCredentials(st.Credentials, creds...)); err != nil {
		return err
	}
	ids := make([]string, len(creds))
	for i, c := range creds {
		ids[i] = c.ID
	}
	if err := checkNamesOnce(st.Tokens, putCredentials(st.Credentials, creds...), ids...); err != nil {
		return err
	}
	for i := range creds {
		if err := h.seal(&creds[i].MAC, creds[i].MACMessage); err != nil {
			return err
		}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.Credentials = putCredentials(st.Credentials, creds...)
		return nil
	})
	if err == nil && body.Intake != nil {
		h.sealIntake(body)
	}
	if err == nil && h.o.OnCredentialEvict != nil {
		for _, item := range body.Credentials {
			if item.Replaces {
				h.o.OnCredentialEvict(item.ID)
			}
		}
	}
	return err
}

// checkReplaces requires replaces to say whether id is stored, and refuses a
// new credential an id that a deleted credential had (C149): an id is never
// reused, so a policy, token or audit record that names it keeps meaning the
// secret it named. Replacing a stored credential's secret keeps its id.
func checkReplaces(st store.State, id string, replaces bool) error {
	stored, retired := st.CredentialIDTaken(id)
	switch {
	case !stored && replaces:
		return &apiError{http.StatusNotFound, "not_found", "replaces is true but no credential with this id is stored"}
	case stored && !replaces:
		return conflict("credential_exists", "a credential with this id is stored; replaces must be true to replace it")
	case retired:
		return conflict("credential_id_retired", "a deleted credential had this id, and an id is never used again; store the credential under a new id")
	case stored:
		return checkNotSSH(st, id, "no put replaces")
	}
	return nil
}

// checkGatedReplace refuses a credential.put_many item that replaces a stored
// credential that carries a gate (D134).
func checkGatedReplace(stored []store.Credential, id string) error {
	if slices.ContainsFunc(stored, func(c store.Credential) bool { return c.ID == id && c.Gate != "" }) {
		return badRequest("the stored credential with this id carries a gate; replace it with credential.put (D134)")
	}
	return nil
}

// keptLabel is the display label a put leaves on the credential with id: the
// stored one when the put replaces it, else the put's own (C149).
func keptLabel(st store.State, id, label string) string {
	for _, c := range st.Credentials {
		if c.ID == id {
			return c.Label
		}
	}
	return label
}

// prefixError names the credential.put_many item an API error is about by its index.
func prefixError(i int, err error) error {
	var ae *apiError
	if !errors.As(err, &ae) {
		return err
	}
	return &apiError{ae.status, ae.code, fmt.Sprintf("credentials[%d]: %s", i, ae.message)}
}

// seal computes a record MAC (D48) into mac.
func (h *Handler) seal(mac *[]byte, message func() ([]byte, error)) error {
	msg, err := message()
	if err != nil {
		return err
	}
	*mac, err = h.o.Vault.RecordMAC(msg)
	if errors.Is(err, vault.ErrLocked) {
		return conflict("vault_locked", "this action needs an unlocked vault")
	}
	return err
}

// credentialDelete retires a credential and drops its id from every token
// that lists it, each sealed again (C463), so no token names a deleted id.
func (h *Handler) credentialDelete(a parsedAction, body *credentialDeleteAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	if err := h.checkDeleteRequest(req.Request, body.ID); err != nil {
		return err
	}
	st := h.o.Store.Snapshot()
	idx := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == body.ID })
	if idx < 0 {
		return &apiError{http.StatusNotFound, "not_found", "no credential with this id"}
	}
	for _, t := range st.PGTargets {
		if t.Principals.ReadCredentialID == body.ID || t.Principals.ExecCredentialID == body.ID {
			return conflict("credential_in_use", fmt.Sprintf("credential is used by PostgreSQL target %s; remove or update the target first", t.TargetID))
		}
	}
	if err := checkSSHTargetCreds(st.SSHTargets, body.ID); err != nil {
		return err
	}
	deleted := st.Credentials[idx]
	var toks []store.Token
	for _, tok := range st.Tokens {
		if !slices.Contains(tok.Credentials, body.ID) {
			continue
		}
		tok.Credentials = slices.DeleteFunc(slices.Clone(tok.Credentials), func(id string) bool { return id == body.ID })
		if err := h.seal(&tok.MAC, tok.MACMessage); err != nil {
			return err
		}
		toks = append(toks, tok)
	}
	var trusts []store.JWTTrust
	for _, jt := range st.JWTTrusts {
		if !slices.Contains(jt.Credentials, body.ID) {
			continue
		}
		jt.Credentials = slices.DeleteFunc(slices.Clone(jt.Credentials), func(id string) bool { return id == body.ID })
		jt.UpdatedAt = h.o.Now().UTC()
		if err := h.seal(&jt.MAC, jt.MACMessage); err != nil {
			return err
		}
		trusts = append(trusts, jt)
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		for _, tok := range toks {
			if i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == tok.ID }); i >= 0 {
				st.Tokens[i] = tok
			}
		}
		for _, jt := range trusts {
			if i := slices.IndexFunc(st.JWTTrusts, func(t store.JWTTrust) bool { return t.ID == jt.ID }); i >= 0 {
				st.JWTTrusts[i] = jt
			}
		}
		st.Retire(body.ID)
		return nil
	})
	if err == nil && h.o.OnJWTTrustChanged != nil {
		for _, jt := range trusts {
			h.o.OnJWTTrustChanged(jt.ID)
		}
	}
	if err == nil && deleted.MCPOAuth != nil && h.o.OnMCPOAuthEvict != nil {
		h.o.OnMCPOAuthEvict(body.ID)
	}
	if err == nil && h.o.OnCredentialEvict != nil {
		h.o.OnCredentialEvict(body.ID)
	}
	if err == nil && deleted.SSH != nil && h.o.OnSSHCredentialChanged != nil {
		h.o.OnSSHCredentialChanged(body.ID)
	}
	if err == nil && h.o.Keys != nil {
		h.o.Keys.DecideDeleteRequests(body.ID)
	}
	return err
}

type setCredentialLabelResponse struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// credentialSetLabel replaces a stored credential's display label and keeps
// its record: the label is not part of it (C149), so the record MAC, the
// sealed secret, its credential stamp and updated_at stay. The state MAC
// covers the label.
func (h *Handler) credentialSetLabel(a parsedAction, body *credentialSetLabelAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	notFound := &apiError{http.StatusNotFound, "not_found", "no credential with this id"}
	if stored, _ := h.o.Store.Snapshot().CredentialIDTaken(body.ID); !stored {
		return nil, notFound
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		i := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == body.ID })
		if i < 0 {
			return notFound
		}
		st.Credentials[i].Label = body.Label
		return nil
	})
	if err != nil {
		return nil, err
	}
	return setCredentialLabelResponse{ID: body.ID, Label: body.Label}, nil
}

// setRules returns the stored credential with body's id holding body's rules,
// or why the change is refused: no credential has the id, or credential.put
// would refuse these rules with the gate the credential carries (C205). A
// credential stored with no gate may gain one: the gate its new allow or ask rules'
// hosts carry, or the opt-in llm gate when checkLlmGate passes, with a group
// by the group invariant (C366); one with a gate keeps it, since an absent
// gate keeps the stored one.
func setRules(st store.State, body *credentialSetRulesAction) (store.Credential, error) {
	i := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == body.ID })
	if i < 0 {
		return store.Credential{}, &apiError{http.StatusNotFound, "not_found", "no credential with this id"}
	}
	c := st.Credentials[i]
	if err := checkNotSSH(st, body.ID, "has no rules"); err != nil {
		return store.Credential{}, err
	}
	if body.Gate != "" {
		if c.Gate != "" {
			return store.Credential{}, badRequest(fmt.Sprintf("the credential carries gate %s, which credential.set_rules never changes; leave gate out to keep it (C366)", c.Gate))
		}
		if body.Gate == llm.Gate {
			if err := checkLlmGate(slices.Concat(body.Allow, body.Ask), llm.Gate); err != nil {
				return store.Credential{}, badRequest(err.Error())
			}
		} else if _, need, _ := presetGates.gatedHost(slices.Concat(body.Allow, body.Ask)); need != body.Gate {
			return store.Credential{}, badRequest(fmt.Sprintf("credential.set_rules adds only the gate its allow or ask rules' hosts carry, and they carry %s (C366)", cmp.Or(need, "none")))
		}
		c.Gate, c.Group = body.Gate, body.Group
	}
	if err := checkRules(body.Allow, body.Ask, body.Deny, body.Inject, c.Gate); err != nil {
		return store.Credential{}, badRequest(err.Error())
	}
	if err := presets.CheckPlaceholderFormatEligibility(store.CredentialPlaceholderFormat(c), c.Gate, body.Allow, body.Ask, body.Deny, body.Inject, c.Fields); err != nil {
		return store.Credential{}, badRequest(err.Error())
	}
	c.Allow, c.Ask, c.Deny, c.Inject = body.Allow, body.Ask, body.Deny, body.Inject
	if err := store.ValidateFields(c); err != nil {
		return store.Credential{}, badRequest(err.Error())
	}
	if err := store.ValidatePlacementBounds(c); err != nil {
		return store.Credential{}, badRequest(err.Error())
	}
	if body.Gate != "" {
		if err := store.CheckGroups(putCredentials(st.Credentials, c)); err != nil {
			return store.Credential{}, badRequest(err.Error())
		}
	}
	return c, nil
}

func (h *Handler) checkFieldsSecret(cred store.Credential) error {
	if len(cred.Fields) == 0 {
		return nil
	}
	var fieldErr error
	err := h.o.Vault.CheckCiphertext(cred.ID, cred.Ciphertext, func(secret []byte) error {
		_, fieldErr = store.FieldValues(cred, secret)
		return fieldErr
	})
	switch {
	case errors.Is(err, vault.ErrLocked):
		return conflict("vault_locked", "this action needs an unlocked vault")
	case fieldErr != nil:
		return badRequest(fieldErr.Error())
	case err != nil:
		return badRequest("ciphertext does not open with the vault key for this credential id")
	}
	return nil
}

// credentialSetRules replaces a stored credential's allow rules, deny rules
// and injections and keeps the rest of its record: the sealed secret, and so
// its credential stamp, the gate, group, placeholder names, placeholder,
// folder and label (C205), but for the gate and group it adds to a
// credential stored with none (C366). It recomputes the record MAC and moves
// updated_at, since the rules decide which requests get the secret.
func (h *Handler) credentialSetRules(a parsedAction, body *credentialSetRulesAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	st := h.o.Store.Snapshot()
	cred, err := setRules(st, body)
	if err != nil {
		return err
	}
	if err := h.checkFieldsSecret(cred); err != nil {
		return err
	}
	cred.UpdatedAt = h.o.Now()
	if err := h.seal(&cred.MAC, cred.MACMessage); err != nil {
		return err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	if err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		if !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == cred.ID }) {
			return &apiError{http.StatusNotFound, "not_found", "no credential with this id"}
		}
		st.Credentials = putCredentials(st.Credentials, cred)
		return nil
	}); err != nil {
		return err
	}
	if h.o.OnCredentialEvict != nil {
		h.o.OnCredentialEvict(cred.ID)
	}
	if h.o.Keys != nil {
		h.o.Keys.DecideRulesRequests(cred.ID, cred.Allow, cred.Ask, cred.Deny, cred.Inject)
	}
	return nil
}

// setEnv returns the stored credential with body's id holding body's
// placeholder names, or 404 when no credential has the id (C209).
func setEnv(st store.State, body *credentialSetEnvAction) (store.Credential, error) {
	i := slices.IndexFunc(st.Credentials, func(c store.Credential) bool { return c.ID == body.ID })
	if i < 0 {
		return store.Credential{}, &apiError{http.StatusNotFound, "not_found", "no credential with this id"}
	}
	c := st.Credentials[i]
	if err := checkNotSSH(st, body.ID, "has no placeholder names"); err != nil {
		return store.Credential{}, err
	}
	if len(c.Fields) > 0 {
		return store.Credential{}, badRequest("each placeholder name of this credential belongs to one of its fields; store the credential again to change them")
	}
	c.Env = slices.Clone(body.Env)
	if err := checkNamesOnce(st.Tokens, putCredentials(st.Credentials, c), c.ID); err != nil {
		return store.Credential{}, err
	}
	return c, nil
}

// credentialSetEnv replaces a stored credential's placeholder names and keeps
// the rest of its record: the sealed secret, and so its credential stamp, the
// rules, gate, group, placeholder, folder, label and updated_at, since the
// names decide no request, only the setup lines (C209). It recomputes the
// record MAC, which covers env.
func (h *Handler) credentialSetEnv(a parsedAction, body *credentialSetEnvAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	cred, err := setEnv(h.o.Store.Snapshot(), body)
	if err != nil {
		return err
	}
	if err := h.seal(&cred.MAC, cred.MACMessage); err != nil {
		return err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	return h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		if !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == cred.ID }) {
			return &apiError{http.StatusNotFound, "not_found", "no credential with this id"}
		}
		st.Credentials = putCredentials(st.Credentials, cred)
		return nil
	})
}

// checkCredentialsNoProxy refuses assigning any stored credential whose hosts
// overlap presets.ReleaseAssetsHost (for example a credential stored before
// the bypass check existed), so a previously written NO_PROXY cannot silently
// bypass a credentialed route.
func checkCredentialsNoProxy(creds []store.Credential, ids []string) error {
	for _, id := range ids {
		i := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == id })
		if i < 0 {
			continue
		}
		if host, ok := presets.CredentialOverlapsReleaseAssets(creds[i]); ok {
			return badRequest(fmt.Sprintf("credential %s names %s, which overlaps %s in NO_PROXY; remove that host before assigning it to a machine token", creds[i].ID, host, presets.ReleaseAssetsHost))
		}
	}
	return nil
}

// setTokens returns the tokens of st that body changes, each with its new
// credential list, or refuses the whole change: the credential is stored;
// each token is stored with the stamp the person read, so it did not change,
// expire or get revoked since; each in Add lacks the credential and each in
// Remove has it; and each in Add passes the check token.set_credentials
// makes (checkNamesOnce).
func setTokens(st store.State, body *credentialSetTokensAction, now time.Time) ([]store.Token, error) {
	if !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == body.ID }) {
		return nil, &apiError{http.StatusNotFound, "not_found", "no credential with this id"}
	}
	if len(body.Add) > 0 {
		if err := checkCredentialsNoProxy(st.Credentials, []string{body.ID}); err != nil {
			return nil, err
		}
	}
	stored := func(r readToken) (store.Token, error) {
		i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == r.ID })
		if i < 0 {
			return store.Token{}, conflict("token_changed", fmt.Sprintf("the machine token %s was revoked since the page read it; no machine changed", r.ID))
		}
		stamp, err := st.Tokens[i].Stamp(now)
		if err != nil {
			return store.Token{}, err
		}
		if stamp != r.Stamp {
			return store.Token{}, conflict("token_changed", fmt.Sprintf("the machine token of %s changed or expired since the page read it; no machine changed", st.Tokens[i].CanonicalAgentID()))
		}
		return st.Tokens[i], nil
	}
	var gain, lose []store.Token
	for _, r := range body.Add {
		tok, err := stored(r)
		if err != nil {
			return nil, err
		}
		if tok.MayUse(body.ID) {
			return nil, badRequest("add names a machine that already uses the credential")
		}
		tok.Credentials = append(slices.Clone(tok.Credentials), body.ID)
		gain = append(gain, tok)
	}
	for _, r := range body.Remove {
		tok, err := stored(r)
		if err != nil {
			return nil, err
		}
		if !tok.MayUse(body.ID) {
			return nil, badRequest("remove names a machine that does not use the credential")
		}
		tok.Credentials = slices.DeleteFunc(slices.Clone(tok.Credentials), func(id string) bool { return id == body.ID })
		lose = append(lose, tok)
	}
	if err := checkNamesOnce(gain, st.Credentials, body.ID); err != nil {
		return nil, err
	}
	return append(gain, lose...), nil
}

// credentialSetTokens gives a stored credential to some tokens and takes it
// from others, and keeps the rest of each token's record, its secret hash and
// expiry included. It checks, records and changes the state in one store
// update, so no bind or release of a token comes between its check and its
// change.
func (h *Handler) credentialSetTokens(a parsedAction, body *credentialSetTokensAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	var isSSH bool
	err := h.commit(func(st *store.State) error {
		toks, err := setTokens(*st, body, h.o.Now())
		if err != nil {
			return err
		}
		isSSH = slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == body.ID && c.SSH != nil })
		for i := range toks {
			if err := h.seal(&toks[i].MAC, toks[i].MACMessage); err != nil {
				return err
			}
		}
		if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
			return err
		}
		setSignCount(st, signer)
		for _, tok := range toks {
			i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == tok.ID })
			st.Tokens[i] = tok
		}
		return nil
	})
	if err == nil && isSSH && len(body.Remove) > 0 && h.o.OnSSHCredentialChanged != nil {
		h.o.OnSSHCredentialChanged(body.ID)
	}
	return err
}

type mintResponse struct {
	Token     string    `json:"token,omitempty"`
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	ExpiresAt time.Time `json:"expires_at"`
	// Revoked is the token a token.replace revoked, absent for token.mint.
	Revoked string `json:"revoked,omitempty"`
	KeyTier string `json:"key_tier,omitempty"`
}

// tokenMint mints the token body describes. With revokes, a token.replace,
// the same commit removes that stored token, so both happen or neither: an
// unknown one refuses the whole change before the audit record (C176).
func (h *Handler) tokenMint(a parsedAction, body *tokenMintAction, revokes string, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	if len(body.Offer) > 0 {
		if err := h.checkMachineOffer(body, revokes); err != nil {
			return nil, err
		}
	}
	st := h.o.Store.Snapshot()
	wantAgent := strings.ToLower(body.AgentID)
	if slices.ContainsFunc(st.JWTTrusts, func(t store.JWTTrust) bool { return t.CanonicalAgentID() == wantAgent }) {
		return nil, conflict("agent_id_conflict", "a cloud job has this name already; choose another name for this machine")
	}
	if revokes != "" {
		revIdx := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == revokes })
		if revIdx < 0 {
			return nil, &apiError{http.StatusNotFound, "not_found", "revokes names no stored token"}
		}
		if len(body.Offer) > 0 && st.Tokens[revIdx].CanonicalAgentID() != wantAgent {
			return nil, badRequest("machine offer replacement must target the same machine name as the revoked token")
		}
	}
	for _, id := range body.Credentials {
		if !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == id }) {
			return nil, badRequest("credentials names a credential that does not exist")
		}
	}
	if err := checkCredentialsNoProxy(st.Credentials, body.Credentials); err != nil {
		return nil, err
	}
	if err := checkNamesOnce([]store.Token{{AgentID: body.AgentID, Credentials: body.Credentials}}, st.Credentials, addedCredentials(st, revokes, body.Credentials)...); err != nil {
		return nil, err
	}
	var cidrs []netip.Prefix
	var err error
	if len(body.PublicKey) > 0 {
		if body.BindFirstUse {
			return nil, badRequest("key-bound machine tokens do not use bind_first_use")
		}
		cidrs, err = parseCIDRs(body.SourceCIDRs)
	} else {
		cidrs, err = checkCIDRs(body.SourceCIDRs, body.BindFirstUse)
	}
	if err != nil {
		return nil, badRequest(err.Error())
	}
	id, secret, err := store.NewTokenSecret()
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	secretHash := store.HashSecret(secret)
	var rawToken string
	if len(body.SecretSHA256) > 0 {
		secretHash = bytes.Clone(body.SecretSHA256)
	} else {
		rawToken = store.FormatToken(id, secret)
	}
	now := h.o.Now()
	tok := store.Token{
		ID:           id,
		AgentID:      body.AgentID,
		SecretHash:   secretHash,
		Credentials:  body.Credentials,
		SourceCIDRs:  cidrs,
		BindFirstUse: body.BindFirstUse,
		Label:        body.Label,
		Alerts:       body.Alerts,
		PublicKey:    bytes.Clone(body.PublicKey),
		KeyTier:      body.KeyTier,
		CreatedAt:    now,
		// ttl_s is at most the configured maximum (checked as an integer).
		ExpiresAt: now.Add(time.Duration(body.TTLS) * time.Second),
	}
	if err := h.seal(&tok.MAC, tok.MACMessage); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	err = h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.Tokens = append(slices.DeleteFunc(st.Tokens, func(t store.Token) bool { return t.ID == revokes }), tok)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(body.Offer) > 0 {
		h.admitMachineOffer(body.Offer, tok)
	}
	return mintResponse{Token: rawToken, ID: id, AgentID: tok.AgentID, ExpiresAt: tok.ExpiresAt, Revoked: revokes, KeyTier: tok.KeyTier}, nil
}

func (h *Handler) tokenRevoke(a parsedAction, body *tokenRevokeAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	st := h.o.Store.Snapshot()
	if !slices.ContainsFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID }) {
		return &apiError{http.StatusNotFound, "not_found", "no token with this id"}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	return h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.Tokens = slices.DeleteFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID })
		return nil
	})
}

type renewResponse struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// tokenRenew moves a stored token's expiry to now + ttl_s and keeps the rest of
// the record, its secret hash included, so the agent machine changes nothing.
// An expired token may be renewed; a revoked one is no longer stored (D122).
func (h *Handler) tokenRenew(a parsedAction, body *tokenRenewAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	notFound := &apiError{http.StatusNotFound, "not_found", "no token with this id"}
	st := h.o.Store.Snapshot()
	i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID })
	if i < 0 {
		return nil, notFound
	}
	tok := st.Tokens[i]
	// ttl_s is at most the configured maximum (checked as an integer).
	tok.ExpiresAt = h.o.Now().Add(time.Duration(body.TTLS) * time.Second)
	if err := h.seal(&tok.MAC, tok.MACMessage); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == tok.ID })
		if i < 0 {
			return notFound
		}
		st.Tokens[i] = tok
		return nil
	})
	if err != nil {
		return nil, err
	}
	return renewResponse{ID: tok.ID, AgentID: tok.CanonicalAgentID(), ExpiresAt: tok.ExpiresAt}, nil
}

type setCredentialsResponse struct {
	ID          string   `json:"id"`
	AgentID     string   `json:"agent_id"`
	Credentials []string `json:"credentials"`
}

// tokenSetCredentials replaces a stored token's credential list and keeps the
// rest of the record, its secret hash and expiry included, so the agent
// machine keeps its token and adds only placeholder lines (D135). Like renew,
// it applies to an expired token; every named credential must be stored.
func (h *Handler) tokenSetCredentials(a parsedAction, body *tokenSetCredentialsAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	if len(body.Request) > 0 {
		if h.o.Keys == nil {
			return nil, keysOff()
		}
		if body.Stamp == "" {
			return nil, badRequest("a change that answers a credential request names the token stamp the page read")
		}
		err := h.o.Keys.CheckRequest(body.Request, body.ID)
		if errors.Is(err, keybox.ErrRequestDecided) {
			return nil, conflict("request_decided", "this credential request was already decided")
		}
		if err != nil {
			return nil, noCredentialRequest()
		}
	}
	notFound := &apiError{http.StatusNotFound, "not_found", "no token with this id"}
	st := h.o.Store.Snapshot()
	i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID })
	if i < 0 {
		return nil, notFound
	}
	for _, id := range body.Credentials {
		if !slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == id }) {
			return nil, badRequest("credentials names a credential that does not exist")
		}
	}
	if body.Stamp != "" {
		stamp, err := st.Tokens[i].Stamp(h.o.Now())
		if err != nil {
			return nil, err
		}
		if stamp != body.Stamp {
			return nil, conflict("token_changed", fmt.Sprintf("the machine token of %s changed or expired since the page read it; nothing changed", st.Tokens[i].CanonicalAgentID()))
		}
	}
	added := addedCredentials(st, body.ID, body.Credentials)
	if err := checkCredentialsNoProxy(st.Credentials, added); err != nil {
		return nil, err
	}
	tok := st.Tokens[i]
	tok.Credentials = slices.Clone(body.Credentials)
	if err := checkNamesOnce([]store.Token{tok}, st.Credentials, added...); err != nil {
		return nil, err
	}
	if err := h.seal(&tok.MAC, tok.MACMessage); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	var removedSSH []string
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == tok.ID })
		if i < 0 {
			return notFound
		}
		if !signer.Unlocks() && !isSubset(body.Credentials, st.Tokens[i].Credentials) {
			return checkSignerKind(KindTokenSetCredentials, signer)
		}
		removedSSH = nil
		for _, prevID := range st.Tokens[i].Credentials {
			if !slices.Contains(body.Credentials, prevID) &&
				slices.ContainsFunc(st.Credentials, func(c store.Credential) bool { return c.ID == prevID && c.SSH != nil }) {
				removedSSH = append(removedSSH, prevID)
			}
		}
		st.Tokens[i] = tok
		return nil
	})
	if err == nil && h.o.OnSSHCredentialChanged != nil {
		for _, id := range removedSSH {
			h.o.OnSSHCredentialChanged(id)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(body.Request) > 0 && h.o.Keys != nil {
		_ = h.o.Keys.DecideRequest(body.Request, tok.ID, tok.Credentials)
	}
	return setCredentialsResponse{ID: tok.ID, AgentID: tok.CanonicalAgentID(), Credentials: tok.Credentials}, nil
}

// credentialSetFolder moves the named credentials into body.Folder, or out of
// every folder for "", and keeps the rest of each record, updated_at
// included. Every named credential must be stored. A folder is display only:
// the proxy process never reads it.
func (h *Handler) credentialSetFolder(a parsedAction, body *credentialSetFolderAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	var moved []store.Credential
	for _, c := range h.o.Store.Snapshot().Credentials {
		if slices.Contains(body.IDs, c.ID) {
			c.Folder = body.Folder
			if err := h.seal(&c.MAC, c.MACMessage); err != nil {
				return err
			}
			moved = append(moved, c)
		}
	}
	if len(moved) != len(body.IDs) {
		return badRequest("ids names a credential that does not exist")
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	return h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.Credentials = putCredentials(st.Credentials, moved...)
		return nil
	})
}

// updateToken applies edit to the stored token with id, recomputes its record
// MAC, records a and commits. Like renew, it applies to an expired token.
func (h *Handler) updateToken(a parsedAction, id string, edit func(*store.Token), req *actionRequest, signer store.Passkey) (store.Token, error) {
	if err := h.requireUnlocked(); err != nil {
		return store.Token{}, err
	}
	notFound := &apiError{http.StatusNotFound, "not_found", "no token with this id"}
	st := h.o.Store.Snapshot()
	i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == id })
	if i < 0 {
		return store.Token{}, notFound
	}
	tok := st.Tokens[i]
	edit(&tok)
	if err := h.seal(&tok.MAC, tok.MACMessage); err != nil {
		return store.Token{}, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return store.Token{}, err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == tok.ID })
		if i < 0 {
			return notFound
		}
		st.Tokens[i] = tok
		return nil
	})
	return tok, err
}

type setLabelResponse struct {
	ID      string `json:"id"`
	AgentID string `json:"agent_id"`
	Label   string `json:"label"`
}

// tokenSetLabel replaces a stored token's label and keeps the rest of the
// record; the agent id stays its identity.
func (h *Handler) tokenSetLabel(a parsedAction, body *tokenSetLabelAction, req *actionRequest, signer store.Passkey) (any, error) {
	tok, err := h.updateToken(a, body.ID, func(t *store.Token) { t.Label = body.Label }, req, signer)
	if err != nil {
		return nil, err
	}
	return setLabelResponse{ID: tok.ID, AgentID: tok.CanonicalAgentID(), Label: tok.Label}, nil
}

type setAlertsResponse struct {
	ID      string  `json:"id"`
	AgentID string  `json:"agent_id"`
	Alerts  []int64 `json:"alerts_s"`
}

// tokenSetAlerts replaces a stored token's expiry alerts and keeps the rest of
// the record. The alerts grant nothing; the gate process reads them for its
// notices (C179).
func (h *Handler) tokenSetAlerts(a parsedAction, body *tokenSetAlertsAction, req *actionRequest, signer store.Passkey) (any, error) {
	tok, err := h.updateToken(a, body.ID, func(t *store.Token) { t.Alerts = body.Alerts }, req, signer)
	if err != nil {
		return nil, err
	}
	return setAlertsResponse{ID: tok.ID, AgentID: tok.CanonicalAgentID(), Alerts: nonNilAlerts(tok.Alerts)}, nil
}

type setCIDRsResponse struct {
	ID           string   `json:"id"`
	AgentID      string   `json:"agent_id"`
	SourceCIDRs  []string `json:"source_cidrs"`
	BindFirstUse bool     `json:"bind_first_use"`
}

// tokenSetCIDRs replaces a stored token's source CIDRs and keeps the rest of
// the record, its secret hash included. The proxy listener checks them on
// every request, so a narrower list applies to the next one. With
// bind_first_use the token waits for its next first use (C159).
func (h *Handler) tokenSetCIDRs(a parsedAction, body *tokenSetCIDRsAction, req *actionRequest, signer store.Passkey) (any, error) {
	st := h.o.Store.Snapshot()
	idx := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == body.ID })
	var cidrs []netip.Prefix
	var err error
	if idx >= 0 && len(st.Tokens[idx].PublicKey) > 0 {
		if body.BindFirstUse {
			return nil, badRequest("key-bound machine tokens do not use bind_first_use")
		}
		cidrs, err = parseCIDRs(body.SourceCIDRs)
	} else {
		cidrs, err = checkCIDRs(body.SourceCIDRs, body.BindFirstUse)
	}
	if err != nil {
		return nil, badRequest(err.Error())
	}
	tok, err := h.updateToken(a, body.ID, func(t *store.Token) {
		t.SourceCIDRs, t.BindFirstUse, t.BoundAt = cidrs, body.BindFirstUse, time.Time{}
	}, req, signer)
	if err != nil {
		return nil, err
	}
	return setCIDRsResponse{ID: tok.ID, AgentID: tok.CanonicalAgentID(), SourceCIDRs: body.SourceCIDRs, BindFirstUse: tok.BindFirstUse}, nil
}

// errNotWaiting stops a first-use bind of a token that no longer waits:
// another connection bound it first, or the person changed its source CIDRs.
var errNotWaiting = errors.New("the token does not wait for its first use")

// reconcileLegacyStateFenceOnErrorLocked resolves a staged write-ahead Fence
// intent when an action returned an error: if state.json did not change, it
// removes the unused intent; if state.json already committed the staged state
// (e.g. blockLift failed writing blocks.json after h.commit), it finishes the
// Fence CAS so state.json and external Fence stay coherent; otherwise it marks
// Fence durability uncertain so subsequent reads/writes fail closed.
func (h *Handler) reconcileLegacyStateFenceOnErrorLocked(preFence *devices.FenceRecord, staged *stagedLegacyFenceCommit) {
	if h.dev == nil || staged == nil || preFence == nil {
		return
	}
	curSt, derr := h.o.Store.DurableSnapshot()
	if derr != nil {
		h.dev.fenceUncertain = true
		return
	}
	_, stH, herr := devices.VaultStateProjectionSHA256(curSt.VaultStateProjection())
	_, ldH, lerr := devices.LockedDefensesProjectionSHA256(curSt.LockedDefensesProjection())
	switch {
	case herr == nil && lerr == nil && stH == preFence.VaultStateSHA256 && ldH == preFence.LockedDefensesSHA256:
		_ = devices.RemoveIntentFile(h.dev.dataDir, devices.MutationIntent)
	case herr == nil && lerr == nil && stH == staged.nextFence.VaultStateSHA256 && ldH == staged.nextFence.LockedDefensesSHA256:
		_ = h.finishLegacyStateFenceCommitLocked(preFence, staged)
	default:
		h.dev.fenceUncertain = true
	}
}

// withLegacyFenceCommitLocked wraps a Store.Update writer (caller holds h.mu)
// with R21 live-Fence verification, write-ahead mutation-intent staging before
// state.json persists, and post-persist external Fence CAS.
func (h *Handler) withLegacyFenceCommitLocked(opKind string, fn func() error) error {
	var preFence *devices.FenceRecord
	var staged *stagedLegacyFenceCommit
	if h.dev != nil {
		var err error
		preFence, _, err = h.verifyLiveFenceUnfencedLocked()
		if err != nil {
			return err
		}
		if bps, ok := h.o.Store.(interface{ SetBeforePersist(func(store.State) error) }); ok {
			bps.SetBeforePersist(func(nextState store.State) error {
				s, serr := h.prepareLegacyStateFenceCommitLocked(preFence, opKind, nextState)
				if serr != nil {
					return serr
				}
				staged = s
				return nil
			})
			defer bps.SetBeforePersist(nil)
		}
	}
	if err := fn(); err != nil {
		h.reconcileLegacyStateFenceOnErrorLocked(preFence, staged)
		return err
	}
	if h.dev != nil && staged != nil {
		return h.finishLegacyStateFenceCommitLocked(preFence, staged)
	}
	return nil
}

// BindFirstUse binds the stored token id, which waits for its first use, to
// the prefix of addr, the peer of that use (C159): /32 for IPv4, /64 for IPv6.
// The vault must be unlocked and the record must verify. It appends a
// token.bind audit record before the change and writes the record MAC and the
// state MAC again. A token that no longer waits is returned as it is stored,
// so the caller checks the address against what won.
func (h *Handler) BindFirstUse(id string, addr netip.Addr) (store.Token, error) {
	prefix, err := store.FirstUsePrefix(addr)
	if err != nil {
		return store.Token{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var bound store.Token
	err = h.withLegacyFenceCommitLocked("token.bind", func() error {
		return h.o.Store.Update(func(st *store.State) error {
			i := slices.IndexFunc(st.Tokens, func(t store.Token) bool { return t.ID == id })
			if i < 0 {
				return errors.New("no token with this id")
			}
			tok := st.Tokens[i]
			if !tok.BindFirstUse {
				bound = tok
				return errNotWaiting
			}
			msg, err := tok.MACMessage()
			if err != nil {
				return err
			}
			if err := h.o.Vault.CheckRecordMAC(msg, tok.MAC); err != nil {
				return err
			}
			tok.BindFirstUse, tok.SourceCIDRs, tok.BoundAt = false, []netip.Prefix{prefix}, h.o.Now()
			if err := h.seal(&tok.MAC, tok.MACMessage); err != nil {
				return err
			}
			entry, err := audit.TokenBind(tok.BoundAt, tok.ID, prefix)
			if err != nil {
				return err
			}
			if err := h.o.Audit.Append(entry); err != nil {
				if lockErr := h.o.Vault.Lock(vault.EventErrorLock); lockErr == nil {
					h.o.Logger.Error("audit append failed; vault locked", "err", err)
				}
				return err
			}
			st.Tokens[i] = tok
			bound = tok
			return st.Seal(h.o.Vault)
		})
	})
	if errors.Is(err, errNotWaiting) {
		return bound, nil
	}
	if err != nil {
		return store.Token{}, err
	}
	h.o.Logger.Info("token bound at its first use", "token", bound.ID, "agent", bound.CanonicalAgentID(), "source_cidr", prefix.String())
	return bound, nil
}

// passkeyAdd stores a passkey that wraps the same vault key, or one that
// approves only and wraps none (C2). The proxy process cannot check that
// wrapped_vault_key unwraps to the vault key without the new passkey's PRF
// output; it requires an unlocked vault and trusts the content the existing
// passkey, one that unlocks, signed (D30).
// passkeyAdd adds the passkey at once, or starts a security change that
// adds it after the security delay (atOnce, C289).
func (h *Handler) passkeyAdd(a parsedAction, body *passkeyAddAction, req *actionRequest, signer store.Passkey, challenge []byte) (any, error) {
	if len(body.Offer) > 0 {
		return h.offerAdd(a, body, req, signer)
	}
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	if slices.ContainsFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, body.CredentialID) }) {
		return nil, conflict("passkey_exists", "this passkey is already registered")
	}
	if pendingAdd(st, body.CredentialID, h.o.Now()) {
		return nil, conflict("passkey_pending", "a passkey change that waits already adds this passkey")
	}
	pk, err := h.verifyNewPasskey(challenge, body.CredentialID, body.PublicKey, body.Alg, req)
	if err != nil {
		return nil, err
	}
	stored := newStoredPasskey(pk, body.Name, body.PRFSalt, body.WrappedVaultKey, nil, h.o.Now())
	if !atOnce(st, a.kind, signer, body.CredentialID) {
		return h.startSecurityChange(a, req, signer, body.CredentialID, &stored, nil)
	}
	if err := h.seal(&stored.MAC, stored.MACMessage); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	return okResponse, h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.Passkeys = append(st.Passkeys, stored)
		return nil
	})
}

// passkeyRemove removes the passkey at once, or starts a security change
// that removes it after the security delay (atOnce, C289).
func (h *Handler) passkeyRemove(a parsedAction, body *passkeyRemoveAction, req *actionRequest, signer store.Passkey) (any, error) {
	if h.o.Vault.State() != vault.Unlocked {
		return okResponse, h.removeWhileLocked(a, body, req, signer)
	}
	st := h.o.Store.Snapshot()
	if err := checkRemove(st, body.CredentialID); err != nil {
		return nil, err
	}
	if !atOnce(st, a.kind, signer, body.CredentialID) {
		return h.startSecurityChange(a, req, signer, body.CredentialID, nil, nil)
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	return okResponse, h.commit(func(st *store.State) error {
		st.Passkeys = slices.DeleteFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, body.CredentialID) })
		// A passkey that leaves the list takes its pending change with it.
		st.DropSecurityChangesBy(body.CredentialID, h.o.Now())
		st.DropRecoveryChangesFor(body.CredentialID)
		setSignCount(st, signer)
		return checkRemove(*st, nil)
	})
}
