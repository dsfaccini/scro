package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// OfferTTL is how long a passkey offer stays open (docs/design/ui-merge.md §8).
const OfferTTL = 10 * time.Minute

// offerState is a passkey offer's lifecycle state:
//
//	pending ──possess──▶ possessed ──add──▶ added
//	   │                     │
//	   └────── close ────────┴──▶ closed
//
// close is expiry, a vault lock, or a possession that does not verify. A
// restart closes every offer, since offers live in memory only.
type offerState uint8

const (
	offerPending offerState = iota
	offerPossessed
	offerAdded
	offerClosed
)

func (s offerState) String() string {
	switch s {
	case offerPending:
		return "pending"
	case offerPossessed:
		return "possessed"
	case offerAdded:
		return "added"
	case offerClosed:
		return "closed"
	}
	return fmt.Sprintf("offerState(%d)", uint8(s))
}

// open reports whether an offer in s holds the one offer slot.
func (s offerState) open() bool { return s == offerPending || s == offerPossessed }

// offerEvent moves a passkey offer between states.
type offerEvent uint8

const (
	offerPossess offerEvent = iota
	offerAdd
	offerClose
)

func (e offerEvent) String() string {
	switch e {
	case offerPossess:
		return "possess"
	case offerAdd:
		return "add"
	case offerClose:
		return "close"
	}
	return fmt.Sprintf("offerEvent(%d)", uint8(e))
}

var errIllegalOfferTransition = errors.New("illegal passkey offer transition")

// offerTransition returns the state after e in s. Every pair not listed is illegal.
func offerTransition(s offerState, e offerEvent) (offerState, error) {
	switch {
	case s == offerPending && e == offerPossess:
		return offerPossessed, nil
	case s == offerPossessed && e == offerAdd:
		return offerAdded, nil
	case s.open() && e == offerClose:
		return offerClosed, nil
	}
	return s, fmt.Errorf("%w: %s in %s", errIllegalOfferTransition, e, s)
}

// passkeyOffer is one passkey offer: a registration whose possession, over
// the offer's own challenge, a passkey.add naming the offer takes in place of
// possession over the action's challenge.
type passkeyOffer struct {
	id   []byte
	name string
	// passkey is the registration's passkey; once possessed, its SignCount is
	// the possession's.
	passkey webauthn.Passkey
	// unwrapKey is the scro app's key-agreement point; empty for the
	// testkit's offer, whose passkey approves only.
	unwrapKey       []byte
	statusKeySHA256 []byte
	challenge       []byte
	expiresAt       time.Time
	state           offerState
}

// offerSlot holds the one passkey offer. Its mutex is taken after Handler.mu,
// never before it.
type offerSlot struct {
	mu    sync.Mutex
	offer *passkeyOffer // the last offer, open or not; nil before the first
}

func offersOff() error {
	return &apiError{http.StatusNotFound, "offers_off", "passkey offers are off on this proxy process (SCRO_PROXY_PASSKEY_OFFERS)"}
}

func noOffer() error {
	return &apiError{http.StatusNotFound, "no_offer", "no open passkey offer has this id; it was added, expired, or closed when the vault locked"}
}

// openOfferLocked returns the open offer, or nil. It first closes an offer
// that expired or whose vault window ended: an offer opens only while the
// vault is unlocked, and lives in that one window. The caller holds
// h.offers.mu.
func (h *Handler) openOfferLocked() *passkeyOffer {
	o := h.offers.offer
	if o == nil || !o.state.open() {
		return nil
	}
	switch {
	case !h.o.Now().Before(o.expiresAt):
		h.closeOfferLocked("expired")
		return nil
	case h.o.Vault.State() != vault.Unlocked:
		h.closeOfferLocked("vault locked")
		return nil
	}
	return o
}

// closeOfferLocked closes the open offer, if any. The caller holds h.offers.mu.
func (h *Handler) closeOfferLocked(reason string) {
	o := h.offers.offer
	if o == nil || !o.state.open() {
		return
	}
	o.state, _ = offerTransition(o.state, offerClose)
	h.o.Logger.Info("passkey offer closed", "reason", reason)
}

// closeOffer closes the open offer: a vault.unlock opens a new window, and an
// offer opened before it outlived its own window's lock.
func (h *Handler) closeOffer(reason string) {
	h.offers.mu.Lock()
	defer h.offers.mu.Unlock()
	h.closeOfferLocked(reason)
}

type offerOpened struct {
	OfferID   webauthn.Base64URL `json:"offer_id"`
	Challenge webauthn.Base64URL `json:"challenge"`
	Code      string             `json:"code"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
}

// openOffer checks the registration as passkey.add does, without its
// challenge. Native offers carry a status commitment; the canary offers
// without an unwrap key still require SCRO_PROXY_PASSKEY_OFFERS=on.
func (h *Handler) openOffer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            *string                `json:"name"`
		Registration    *webauthn.Registration `json:"registration"`
		UnwrapKey       webauthn.Base64URL     `json:"unwrap_key"`
		StatusKeySHA256 *webauthn.Base64URL    `json:"status_key_sha256"`
	}
	_, err := decodeBody(w, r, &req, MaxBodyBytes)
	switch {
	case err != nil:
	case len(req.UnwrapKey) == 0 && !h.o.PasskeyOffers:
		err = offersOff()
	case len(req.UnwrapKey) > 0 && h.o.RelyingPartyOrigin() == "":
		err = offersOff()
	case len(req.UnwrapKey) > 0 && req.StatusKeySHA256 == nil:
		err = conflict("scoped_offer_required", "Native passkey offers need a status key commitment.")
	case req.StatusKeySHA256 != nil && (len(req.UnwrapKey) == 0 || len(*req.StatusKeySHA256) != sha256.Size):
		err = badRequest("status_key_sha256 needs a native offer and a 32-byte commitment")
	case len(req.UnwrapKey) > 0:
		if cerr := checkUnwrapKey(req.UnwrapKey); cerr != nil {
			err = badRequest(cerr.Error())
		}
	}
	var resp offerOpened
	if err == nil {
		var commitment []byte
		if req.StatusKeySHA256 != nil {
			commitment = *req.StatusKeySHA256
		}
		resp, err = h.newOffer(req.Name, req.Registration, req.UnwrapKey, commitment)
	}
	h.logOffer("open", err)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) newOffer(name *string, reg *webauthn.Registration, unwrapKey, commitment []byte) (offerOpened, error) {
	if name == nil || reg == nil {
		return offerOpened{}, badRequest("request needs name and registration")
	}
	if err := checkName(*name); err != nil {
		return offerOpened{}, badRequest(err.Error())
	}
	pk, err := h.o.RelyingParty.VerifyCreation(*reg)
	if err != nil {
		return offerOpened{}, unauthorized("registration_failed", "the registration does not verify for this vault")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.offers.mu.Lock()
	defer h.offers.mu.Unlock()
	if h.o.Vault.State() != vault.Unlocked {
		return offerOpened{}, conflict("vault_locked", "a passkey offer needs an unlocked vault: unlock it on the vault page, then offer again")
	}
	if h.openOfferLocked() != nil {
		return offerOpened{}, conflict("offer_open", "a passkey offer is open already; it closes when it is added, after 10 minutes, or when the vault locks. If you did not open it, lock the vault, unlock it and offer again")
	}
	if slices.ContainsFunc(h.o.Store.Snapshot().Passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, pk.CredentialID) }) {
		return offerOpened{}, conflict("passkey_exists", "this passkey is already registered")
	}
	id := make([]byte, webauthn.OfferIDSize)
	if _, err := rand.Read(id); err != nil {
		return offerOpened{}, err
	}
	o := &passkeyOffer{
		id:              id,
		name:            *name,
		passkey:         pk,
		unwrapKey:       unwrapKey,
		statusKeySHA256: commitment,
		challenge:       webauthn.OfferChallenge(id, pk.PublicKey, unwrapKey),
		expiresAt:       h.o.Now().Add(OfferTTL),
		state:           offerPending,
	}
	h.offers.offer = o
	opened := offerOpened{OfferID: id, Challenge: o.challenge, Code: webauthn.OfferCode(o.challenge)}
	if commitment != nil {
		expires := o.expiresAt.UTC().Truncate(time.Second)
		o.expiresAt = expires
		opened.ExpiresAt = &expires
	}
	return opened, nil
}

// possessOffer serves POST /v1/passkey-offers/{offer_id}/possession
// {possession}: the offered passkey's assertion over the offer's challenge.
// One that does not verify closes the offer. Only an offer openOffer let
// open can be possessed, so the route needs no check of its own.
func (h *Handler) possessOffer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Possession *webauthn.Assertion `json:"possession"`
	}
	_, err := decodeBody(w, r, &req, MaxBodyBytes)
	if err == nil {
		err = h.possess(r.PathValue("offer_id"), req.Possession)
	}
	h.logOffer("possession", err)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, okResponse)
}

func (h *Handler) possess(rawID string, possession *webauthn.Assertion) error {
	if possession == nil {
		return badRequest("request needs possession")
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(rawID)
	if err != nil || len(id) != webauthn.OfferIDSize {
		return noOffer()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.offers.mu.Lock()
	defer h.offers.mu.Unlock()
	o := h.openOfferLocked()
	if o == nil || subtle.ConstantTimeCompare(o.id, id) != 1 {
		return noOffer()
	}
	if o.state != offerPending {
		return conflict("offer_not_pending", "this passkey offer's possession is verified already")
	}
	challenge := o.challenge
	if o.statusKeySHA256 != nil {
		challenge = webauthn.OfferStatusChallenge(challenge, o.statusKeySHA256)
	}
	count, err := h.o.RelyingParty.VerifyAssertion(challenge, o.passkey, *possession)
	if err != nil {
		h.closeOfferLocked("possession failed")
		return unauthorized("possession_failed", "the offered passkey's assertion does not verify over the offer's challenge; the offer is closed")
	}
	next, err := offerTransition(o.state, offerPossess)
	if err != nil {
		return err
	}
	if o.statusKeySHA256 != nil {
		if h.dev != nil {
			// The Fence wrapper supports legacy stores without an intent hook.
			if _, ok := h.o.Store.(interface{ SetBeforePersist(func(store.State) error) }); !ok {
				return &apiError{http.StatusServiceUnavailable, "fence_unavailable", "vault store cannot stage the external witness fence"}
			}
		}
		if err := h.withLegacyFenceCommitLocked("passkey.offer.possession", func() error {
			return h.commit(func(st *store.State) error {
				window := h.o.Vault.Status()
				if window.State != vault.Unlocked {
					return conflict("vault_locked", "A passkey offer needs an unlocked vault.")
				}
				if !h.o.Now().Before(o.expiresAt) {
					return noOffer()
				}
				st.PasskeyOfferStatuses = append(st.PasskeyOfferStatuses, store.PasskeyOfferStatus{
					ID: o.id, CredentialID: o.passkey.CredentialID, KeySHA256: o.statusKeySHA256,
					Origin: h.o.RelyingPartyOrigin(), State: store.OfferOffered, ExpiresAt: o.expiresAt, SignCount: count,
					WindowEndsAt: window.WindowEndsAt,
				})
				return nil
			})
		}); err != nil {
			return err
		}
	}
	o.state = next
	o.passkey.SignCount = count
	// A no-op in every build but the scrodemo one (reviewdemo_off.go).
	return h.acceptForReviewDemo(o, possession)
}

type offerView struct {
	OfferID      webauthn.Base64URL `json:"offer_id"`
	CredentialID webauthn.Base64URL `json:"credential_id"`
	Name         string             `json:"name"`
	PublicKey    webauthn.Base64URL `json:"public_key"`
	Alg          int                `json:"alg"`
	UnwrapKey    webauthn.Base64URL `json:"unwrap_key,omitempty"`
	ExpiresAt    time.Time          `json:"expires_at"`
}

// offerList serves GET /v1/passkey-offers: the open offer once possessed,
// which the vault page shows and adds. It holds no key material but the
// public key and, for the scro app's offer, its unwrap key.
func (h *Handler) offerList(w http.ResponseWriter, _ *http.Request) {
	views := []offerView{}
	h.offers.mu.Lock()
	if o := h.openOfferLocked(); o != nil && o.state == offerPossessed {
		views = append(views, offerView{o.id, o.passkey.CredentialID, o.name, o.passkey.PublicKey, o.passkey.Alg, o.unwrapKey, o.expiresAt})
	}
	h.offers.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"offers": views})
}

// ShownPasskeyOffer returns the offer the vault page shows, the open one once
// possessed: its id, its code and when it closes, for the notice read
// (docs/seam.md §10). ok is false for none.
func (h *Handler) ShownPasskeyOffer() (id []byte, code string, expiresAt time.Time, ok bool) {
	h.offers.mu.Lock()
	defer h.offers.mu.Unlock()
	o := h.openOfferLocked()
	if o == nil || o.state != offerPossessed {
		return nil, "", time.Time{}, false
	}
	return bytes.Clone(o.id), webauthn.OfferCode(o.challenge), o.expiresAt, true
}

// logOffer logs one offer route's result, never the key, the challenge or the id.
func (h *Handler) logOffer(step string, err error) {
	result := "ok"
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		result = ae.code
	case err != nil:
		result = "internal"
	}
	h.o.Logger.Info("passkey offer", "step", step, "result", result)
}

// offerAdd stores the passkey a possessed offer names: the scro app's, with
// its unwrap key and the vault key sealed to it, as one that unlocks; the
// testkit's as one that approves only. The offer's possession, over a challenge bound to the same public
// key, stands in for possession over the action's challenge; signer, a
// passkey that unlocks, signed the action's own challenge. The offer closes
// as added on commit.
func (h *Handler) offerAdd(a parsedAction, body *passkeyAddAction, req *actionRequest, signer store.Passkey) (any, error) {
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
	h.offers.mu.Lock()
	defer h.offers.mu.Unlock()
	o := h.openOfferLocked()
	if o == nil || subtle.ConstantTimeCompare(o.id, body.Offer) != 1 {
		return nil, noOffer()
	}
	if o.state != offerPossessed {
		return nil, conflict("offer_not_possessed", "the offered passkey has not proved possession yet")
	}
	if !bytes.Equal(o.passkey.CredentialID, body.CredentialID) || !bytes.Equal(o.passkey.PublicKey, body.PublicKey) ||
		o.passkey.Alg != body.Alg || o.name != body.Name || !bytes.Equal(o.unwrapKey, body.UnwrapKey) {
		return nil, badRequest("the action names a different passkey than the offer")
	}
	stored := newStoredPasskey(o.passkey, body.Name, nil, body.WrappedVaultKey, body.UnwrapKey, h.o.Now())
	var scopedOfferID []byte
	if o.statusKeySHA256 != nil {
		scopedOfferID = o.id
	}
	// With another passkey that unlocks, the add waits the security delay
	// (C289); the offer closes either way.
	if !atOnce(st, a.kind, signer, body.CredentialID) {
		resp, err := h.startSecurityChange(a, req, signer, body.CredentialID, &stored, scopedOfferID)
		if err == nil {
			o.state, _ = offerTransition(o.state, offerAdd)
		}
		return resp, err
	}
	if err := h.seal(&stored.MAC, stored.MACMessage); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	err := h.commit(func(st *store.State) error {
		if scopedOfferID != nil && !st.TransferPasskeyOffer(o.id, body.CredentialID, nil, h.o.Now()) {
			return noOffer()
		}
		setSignCount(st, signer)
		st.Passkeys = append(st.Passkeys, stored)
		return nil
	})
	if err != nil {
		return nil, err
	}
	o.state, _ = offerTransition(o.state, offerAdd)
	h.o.Logger.Info("passkey offer added")
	return okResponse, nil
}
