package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

const (
	// MaxPGTargetOffers bounds concurrent in-memory target enrollment offers.
	MaxPGTargetOffers = 16
	// PGTargetOfferTTL bounds how long a target offer waits for passkey review.
	PGTargetOfferTTL = 15 * time.Minute
	// PGTargetOfferIDSize is the raw byte length of a target offer id.
	PGTargetOfferIDSize = 16

	pgTargetOfferCodeDomain = "scro/v1/pg-target-offer-code\x00"
)

// PGTargetOfferCode derives the 8-digit confirmation code ("NNNN NNNN") from
// offerID and the target contract's SHA-256 hex digest.
func PGTargetOfferCode(offerID []byte, contractSHA256 string) string {
	h := sha256.New()
	h.Write([]byte(pgTargetOfferCodeDomain))
	h.Write(offerID)
	h.Write([]byte(contractSHA256))
	sum := h.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) % 100_000_000
	return fmt.Sprintf("%04d %04d", n/10_000, n%10_000)
}

// PGTargetOffer is one pending target enrollment offer awaiting passkey review.
type PGTargetOffer struct {
	OfferID        string            `json:"offer_id"`
	Code           string            `json:"code"`
	ContractSHA256 string            `json:"contract_sha256"`
	Target         store.PGTarget    `json:"target"`
	OpDigests      map[string]string `json:"op_digests"`
	CreatedAt      time.Time         `json:"created_at"`
	ExpiresAt      time.Time         `json:"expires_at"`
}

// PGTargetOfferBox stores bounded in-memory target enrollment offers, cleared on vault close.
type PGTargetOfferBox struct {
	mu     sync.Mutex
	now    func() time.Time
	offers map[string]PGTargetOffer
}

// NewPGTargetOfferBox creates an empty PGTargetOfferBox.
func NewPGTargetOfferBox(now func() time.Time) *PGTargetOfferBox {
	if now == nil {
		now = time.Now
	}
	return &PGTargetOfferBox{now: now, offers: map[string]PGTargetOffer{}}
}

// Clear drops every waiting target offer (called on Vault.OnClose).
func (b *PGTargetOfferBox) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.offers)
}

// ErrPGTargetOffersFull indicates MaxPGTargetOffers are already waiting.
var ErrPGTargetOffersFull = errors.New("too many pending pg target offers")

// ErrPGBrokerDisabled indicates SCRO_PROXY_PG_BROKER is off.
var ErrPGBrokerDisabled = errors.New("PostgreSQL broker is disabled (SCRO_PROXY_PG_BROKER=off)")

// Put validates and stores a new target offer in memory.
func (b *PGTargetOfferBox) Put(target store.PGTarget) (PGTargetOffer, error) {
	if err := store.ValidatePGTarget(target); err != nil {
		return PGTargetOffer{}, err
	}
	target.MAC = nil
	contractSHA, err := target.ContractSHA256()
	if err != nil {
		return PGTargetOffer{}, err
	}
	opDigests := make(map[string]string, len(target.Operations))
	for _, op := range target.Operations {
		sum, err := op.OpSHA256()
		if err != nil {
			return PGTargetOffer{}, err
		}
		opDigests[op.OperationID] = sum
	}
	rawID := make([]byte, PGTargetOfferIDSize)
	if _, err := rand.Read(rawID); err != nil {
		return PGTargetOffer{}, err
	}
	offerID := base64.RawURLEncoding.EncodeToString(rawID)
	now := b.now().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, o := range b.offers {
		if !now.Before(o.ExpiresAt) {
			delete(b.offers, id)
		}
	}
	if len(b.offers) >= MaxPGTargetOffers {
		return PGTargetOffer{}, ErrPGTargetOffersFull
	}
	offer := PGTargetOffer{
		OfferID:        offerID,
		Code:           PGTargetOfferCode(rawID, contractSHA),
		ContractSHA256: contractSHA,
		Target:         target.Clone(),
		OpDigests:      opDigests,
		CreatedAt:      now,
		ExpiresAt:      now.Add(PGTargetOfferTTL),
	}
	b.offers[offerID] = offer
	return offer, nil
}

// Get returns a non-expired offer by offerID.
func (b *PGTargetOfferBox) Get(offerID string) (PGTargetOffer, bool) {
	now := b.now().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.offers[offerID]
	if !ok {
		return PGTargetOffer{}, false
	}
	if !now.Before(o.ExpiresAt) {
		delete(b.offers, offerID)
		return PGTargetOffer{}, false
	}
	o.Target = o.Target.Clone()
	return o, true
}

// Delete removes offerID from the waiting set.
func (b *PGTargetOfferBox) Delete(offerID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.offers, offerID)
}

type pgTargetPutAction struct {
	kindField
	OfferID string         `json:"offer_id,omitempty"`
	Target  store.PGTarget `json:"target"`
}

func (a *pgTargetPutAction) check(limits) error {
	if len(a.Target.MAC) != 0 {
		return errors.New("target.mac must be empty")
	}
	return store.ValidatePGTarget(a.Target)
}

type pgTargetRemoveAction struct {
	kindField
	TargetID string `json:"target_id"`
}

func (a *pgTargetRemoveAction) check(limits) error {
	if a.TargetID == "" {
		return errors.New("target_id must be non-empty")
	}
	return nil
}

// OfferPGTarget validates and stores a target offer for the agent host.
func (h *Handler) OfferPGTarget(target store.PGTarget) (PGTargetOffer, error) {
	if h.pgTargetOffers == nil {
		return PGTargetOffer{}, ErrPGBrokerDisabled
	}
	if h.o.Vault.State() != vault.Unlocked {
		return PGTargetOffer{}, vault.ErrLocked
	}
	if len(target.MAC) != 0 {
		return PGTargetOffer{}, errors.New("target.mac must be empty")
	}
	return h.pgTargetOffers.Put(target)
}

// ClearPGTargetOffers purges all pending target offers (wired to Vault.OnClose).
func (h *Handler) ClearPGTargetOffers() {
	if h.pgTargetOffers != nil {
		h.pgTargetOffers.Clear()
	}
}

// pgTargetOfferRead serves GET /v1/pg-target-offers/{offer_id} (read-cookie gated).
func (h *Handler) pgTargetOfferRead(w http.ResponseWriter, r *http.Request) {
	if h.pgTargetOffers == nil {
		h.writeError(w, &apiError{http.StatusServiceUnavailable, "pg_broker_disabled", "PostgreSQL broker is disabled (SCRO_PROXY_PG_BROKER=off)"})
		return
	}
	offerID := r.PathValue("offer_id")
	offer, ok := h.pgTargetOffers.Get(offerID)
	if !ok {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "this target offer no longer waits"})
		return
	}
	writeJSON(w, http.StatusOK, offer)
}

// pgTargetsList serves GET /v1/pg-targets (read-cookie gated).
func (h *Handler) pgTargetsList(w http.ResponseWriter, _ *http.Request) {
	if err := h.requireUnlocked(); err != nil {
		h.writeError(w, err)
		return
	}
	st := h.o.Store.Snapshot()
	out := make([]store.PGTargetSummary, 0, len(st.PGTargets))
	for _, t := range st.PGTargets {
		s, err := t.Summary()
		if err != nil {
			h.writeError(w, err)
			return
		}
		out = append(out, s)
	}
	writeJSON(w, http.StatusOK, map[string]any{"pg_targets": out})
}

func (h *Handler) pgTargetPut(a parsedAction, body *pgTargetPutAction, req *actionRequest, signer store.Passkey) (any, error) {
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	target := body.Target.Clone()
	target.MAC = nil
	if err := h.seal(&target.MAC, target.MACMessage); err != nil {
		return nil, err
	}
	st := h.o.Store.Snapshot()
	if err := store.CheckPGTargets([]store.PGTarget{target}, st.Credentials); err != nil {
		return nil, badRequest(err.Error())
	}
	if i := slices.IndexFunc(st.PGTargets, func(t store.PGTarget) bool { return t.TargetID == target.TargetID }); i >= 0 {
		if target.TargetRevision <= st.PGTargets[i].TargetRevision {
			return nil, &apiError{http.StatusConflict, "stale_target_revision", fmt.Sprintf("target_revision %d must be greater than existing revision %d", target.TargetRevision, st.PGTargets[i].TargetRevision)}
		}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	err := h.commit(func(st *store.State) error {
		if err := store.CheckPGTargets([]store.PGTarget{target}, st.Credentials); err != nil {
			return badRequest(err.Error())
		}
		if i := slices.IndexFunc(st.PGTargets, func(t store.PGTarget) bool { return t.TargetID == target.TargetID }); i >= 0 {
			if target.TargetRevision <= st.PGTargets[i].TargetRevision {
				return &apiError{http.StatusConflict, "stale_target_revision", fmt.Sprintf("target_revision %d must be greater than existing revision %d", target.TargetRevision, st.PGTargets[i].TargetRevision)}
			}
			setSignCount(st, signer)
			st.PGTargets[i] = target
		} else {
			setSignCount(st, signer)
			st.PGTargets = append(st.PGTargets, target)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if body.OfferID != "" && h.pgTargetOffers != nil {
		h.pgTargetOffers.Delete(body.OfferID)
	}
	if h.o.OnPGTargetChanged != nil {
		h.o.OnPGTargetChanged(target.TargetID)
	}
	summary, err := target.Summary()
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "pg_target": summary}, nil
}

func (h *Handler) pgTargetRemove(a parsedAction, body *pgTargetRemoveAction, req *actionRequest, signer store.Passkey) error {
	if err := h.requireUnlocked(); err != nil {
		return err
	}
	st := h.o.Store.Snapshot()
	if !slices.ContainsFunc(st.PGTargets, func(t store.PGTarget) bool { return t.TargetID == body.TargetID }) {
		return &apiError{http.StatusNotFound, "not_found", "no pg target with this id"}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return err
	}
	err := h.commit(func(st *store.State) error {
		setSignCount(st, signer)
		st.PGTargets = slices.DeleteFunc(st.PGTargets, func(t store.PGTarget) bool { return t.TargetID == body.TargetID })
		return nil
	})
	if err == nil && h.o.OnPGTargetChanged != nil {
		h.o.OnPGTargetChanged(body.TargetID)
	}
	return err
}
