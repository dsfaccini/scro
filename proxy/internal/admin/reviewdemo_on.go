//go:build scrodemo

package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// ReviewDemoAppPasskeys is how many passkeys that joined through the
	// switch the review demo keeps: an add past it removes those that joined
	// the list first, never another passkey.
	ReviewDemoAppPasskeys = 20
	// ReviewDemoKeepFor is how long the switch keeps a passkey that joined
	// through it before an add may remove it.
	ReviewDemoKeepFor = time.Hour
	// ReviewDemoAcceptGap and ReviewDemoAcceptsPerHour bound how often the
	// switch adds: at most one add a minute and 10 an hour.
	ReviewDemoAcceptGap      = time.Minute
	ReviewDemoAcceptsPerHour = 10
)

// reviewDemoSwitch is SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS, only in the scrodemo
// build (docs/design/native-app.md §8.3). Handler.mu guards it.
type reviewDemoSwitch struct {
	// sealVaultKey seals the vault key to an app passkey's unwrap key; nil
	// while the switch is off.
	sealVaultKey func(unwrapKey, credentialID []byte) ([]byte, error)
	// accepted holds when the switch added a passkey, within the last hour.
	accepted []time.Time
}

// AcceptAppOffersForReviewDemo turns on SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS:
// from then on the proxy process adds each scro app offer once possessed,
// itself (acceptForReviewDemo). host is SCRO_PROXY_DEMO_HOST and rpID the
// vault origin's host, which every offer's registration is verified for; the
// switch turns on only when they are equal. Call before h serves and after
// checking the audit history against the saved state.
func (h *Handler) AcceptAppOffersForReviewDemo(host, rpID string, seal func(unwrapKey, credentialID []byte) ([]byte, error)) error {
	if host == "" || host != rpID || seal == nil {
		return errors.New("SCRO_PROXY_DEMO_HOST: the demo switch turns on only on the demo host, which must be the host of SCRO_PROXY_VAULT_ORIGIN")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.demo.sealVaultKey = seal
	return nil
}

// checkReviewDemoSigner refuses a passkey that joined through the switch
// every kind but vault.unlock and vault.read: no passkey's tap let it in, so
// it changes nothing on the vault, and the publisher's passkey can always
// remove it. checkReviewDemoRelay limits its gate ceremonies.
func (h *Handler) checkReviewDemoSigner(kind string, signer store.Passkey) error {
	if !signer.ReviewDemo || kind == KindVaultUnlock || kind == KindVaultRead {
		return nil
	}
	return &apiError{http.StatusForbidden, "review_demo_passkey", "this app passkey joined the review demo's vault without a tap, so here it only unlocks and reads the vault and approves on the gate; the vault's own passkey signs every other change"}
}

// reviewDemoFinishes are the gate ceremonies a passkey that joined through
// the switch may finish: the app's review path signs in to the gate and
// approves.
var reviewDemoFinishes = []string{"signin.finish", "approval.finish", "approvals.finish"}

// checkReviewDemoRelay refuses, before the gate process sees it, the finish
// of any other gate ceremony unless the verified signer is a vault passkey
// that unlocks and did not join through the switch.
func (h *Handler) checkReviewDemoRelay(name string, body []byte) error {
	if !strings.HasSuffix(name, ".finish") || slices.Contains(reviewDemoFinishes, name) {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.demo.sealVaultKey == nil {
		return nil
	}
	signer, ok := reviewDemoFinishSigner(body)
	if !ok {
		return badRequest("a finish call names the same passkey in assertion.id and assertion.rawId, as base64url")
	}
	list, verified := h.VerifiedPasskeys()
	if verified && slices.ContainsFunc(list, func(p store.Passkey) bool {
		return p.Unlocks() && !p.ReviewDemo && bytes.Equal(p.CredentialID, signer)
	}) {
		return nil
	}
	return &apiError{http.StatusForbidden, "review_demo_passkey", "the review demo requires a verified publisher passkey that unlocks the vault to finish this step"}
}

// reviewDemoFinishSigner reads a finish body's assertion IDs as the gate
// process's JSON.parse does: exact member names, and the last of a repeated
// one. finishSigner's struct decode also takes a name in another case.
func reviewDemoFinishSigner(body []byte) ([]byte, bool) {
	var finish, assertion map[string]json.RawMessage
	if json.Unmarshal(body, &finish) != nil || json.Unmarshal(finish["assertion"], &assertion) != nil {
		return nil, false
	}
	var id, rawID webauthn.Base64URL
	if json.Unmarshal(assertion["id"], &id) != nil || json.Unmarshal(assertion["rawId"], &rawID) != nil || len(id) == 0 || !bytes.Equal(id, rawID) {
		return nil, false
	}
	return id, true
}

// acceptForReviewDemo adds the app passkey whose offer just proved
// possession, as the vault page's passkey.add of the offer would
// with one difference: no passkey signs it, so it never waits the security
// delay (C289). It seals the vault key to the offer's unwrap key as the vault
// page does, checks and seals every record as the normal path does, and
// keeps the ReviewDemoAppPasskeys newest app passkeys. The audit record is
// review_demo.passkey_add, the app passkey's own. Nothing happens while the
// switch is off or for the testkit's offer, which approves only. The caller
// holds h.mu and h.offers.mu through possession and enrollment.
func (h *Handler) acceptForReviewDemo(o *passkeyOffer, possession *webauthn.Assertion) (err error) {
	if h.demo.sealVaultKey == nil || len(o.unwrapKey) == 0 {
		return nil
	}
	if h.openOfferLocked() == nil {
		return noOffer()
	}
	var wait time.Time
	defer func() {
		if err != nil && wait.IsZero() {
			h.closeOfferLocked("demo enrollment failed")
			if h.o.Vault.State() == vault.Unlocked {
				if closeErr := h.withLegacyFenceCommitLocked("review_demo.offer_close", func() error {
					return h.commit(func(st *store.State) error {
						st.CloseOpenPasskeyOffers(h.o.Now())
						return nil
					})
				}); closeErr != nil {
					h.o.Logger.Error("could not seal the closed review demo offer")
				}
			}
		}
	}()
	st := h.o.Store.Snapshot()
	if slices.ContainsFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, o.passkey.CredentialID) }) {
		return conflict("passkey_exists", "this passkey is already registered")
	}
	if pendingAdd(st, o.passkey.CredentialID, h.o.Now()) {
		return conflict("passkey_pending", "a passkey change that waits already adds this passkey")
	}
	removes, wait := h.demo.room(st.Passkeys, h.o.Now())
	if !wait.IsZero() {
		return reviewDemoBusy(wait, o.expiresAt)
	}
	// The normal path checks every record MAC and the state MAC when it
	// verifies the signer (verifyAssertion); with no signer, it happens here.
	if err := h.checkState(st, h.o.Vault); err != nil {
		return err
	}
	sealed, err := h.demo.sealVaultKey(o.unwrapKey, o.passkey.CredentialID)
	if errors.Is(err, vault.ErrLocked) {
		return conflict("vault_locked", "this action needs an unlocked vault")
	}
	if err != nil {
		return err
	}
	raw, err := json.Marshal(audit.ReviewDemoPasskeyAddAction{
		Alg: o.passkey.Alg, CredentialID: o.passkey.CredentialID, Kind: audit.KindReviewDemoPasskeyAdd, Name: o.name,
		Offer: o.id, PublicKey: o.passkey.PublicKey, Removes: removes, UnwrapKey: o.unwrapKey, WrappedVaultKey: sealed,
		StatusKeySHA256: o.statusKeySHA256,
	})
	if err != nil {
		return err
	}
	canonical, err := webauthn.CanonicalAction(raw)
	if err != nil {
		return err
	}
	a := parsedAction{kind: audit.KindReviewDemoPasskeyAdd, canonical: canonical}
	var admittedAt time.Time
	if h.dev != nil {
		if _, ok := h.o.Store.(interface{ SetBeforePersist(func(store.State) error) }); !ok {
			return &apiError{http.StatusServiceUnavailable, "fence_unavailable", "vault store cannot stage the external witness fence"}
		}
	}
	err = h.withLegacyFenceCommitLocked(audit.KindReviewDemoPasskeyAdd, func() error {
		return h.commit(func(st *store.State) error {
			admittedAt = h.o.Now()
			if !st.TransferPasskeyOffer(o.id, o.passkey.CredentialID, nil, admittedAt) {
				return noOffer()
			}
			stored := newStoredPasskey(o.passkey, o.name, nil, sealed, o.unwrapKey, admittedAt)
			stored.ReviewDemo = true
			if err := h.seal(&stored.MAC, stored.MACMessage); err != nil {
				return err
			}
			st.ReviewDemo = true
			for _, r := range removes {
				st.Passkeys = slices.DeleteFunc(st.Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, r) })
				// A passkey that leaves the list takes its pending change with it.
				st.DropSecurityChangesBy(r, admittedAt)
			}
			st.Passkeys = append(st.Passkeys, stored)
			if err := checkRemove(*st, nil); err != nil {
				return err
			}
			return h.recordEntry(a, o.passkey.CredentialID, &actionRequest{Nonce: o.id}, audit.Entry{Time: admittedAt, Assertion: possession})
		})
	})
	if err != nil {
		return err
	}
	o.state, _ = offerTransition(o.state, offerAdd)
	h.demo.accepted = append(h.demo.accepted, admittedAt)
	h.o.Logger.Warn("review demo: the proxy process added an offered app passkey itself", "passkey", passkeyIDString(o.passkey.CredentialID), "removed", len(removes))
	return nil
}

// room returns the credential ids an add at now removes: the passkeys that
// joined through the switch first, by their order on list, past
// ReviewDemoAppPasskeys with the new one. When the add must wait, a minute
// after the last add, an hour after the tenth last, or until each passkey it
// removes has been on the list for ReviewDemoKeepFor, it returns instead the
// time from which the add may happen. A passkey's created_at, which no MAC
// covers, dates it: whoever can write state.json holds the VM already.
func (d *reviewDemoSwitch) room(list []store.Passkey, now time.Time) ([]webauthn.Base64URL, time.Time) {
	d.accepted = slices.DeleteFunc(d.accepted, func(t time.Time) bool { return !now.Before(t.Add(time.Hour)) })
	var wait time.Time
	if n := len(d.accepted); n > 0 {
		wait = later(wait, d.accepted[n-1].Add(ReviewDemoAcceptGap))
		if n >= ReviewDemoAcceptsPerHour {
			wait = later(wait, d.accepted[n-ReviewDemoAcceptsPerHour].Add(time.Hour))
		}
	}
	var joined []store.Passkey
	for _, p := range list {
		if p.ReviewDemo {
			joined = append(joined, p)
		}
	}
	removes := []webauthn.Base64URL{}
	for _, p := range joined[:max(len(joined)-(ReviewDemoAppPasskeys-1), 0)] {
		removes = append(removes, p.CredentialID)
		wait = later(wait, p.CreatedAt.Add(ReviewDemoKeepFor))
	}
	if wait.After(now) {
		return nil, wait
	}
	return removes, time.Time{}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// reviewDemoBusy refuses an add that must wait until wait. The offer stays
// possessed, on the vault page, until it closes at offerEnds.
func reviewDemoBusy(wait, offerEnds time.Time) error {
	return &apiError{http.StatusTooManyRequests, "review_demo_busy", fmt.Sprintf(
		"the review demo's vault adds at most one app a minute and %d an hour, and keeps each app it added for an hour before another may replace it; this offer waits on the vault page until %s; offer again after %s",
		ReviewDemoAcceptsPerHour, offerEnds.UTC().Format(time.RFC3339), later(wait, offerEnds).UTC().Format(time.RFC3339))}
}
