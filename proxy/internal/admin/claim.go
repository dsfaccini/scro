package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/claim"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func initHostedClaim(o Options) error {
	setup, links, err := o.Store.HostedSetup()
	if err != nil {
		return err
	}
	initial := o.HostedClaim
	if initial == nil {
		if len(links) != 0 {
			return errors.New("hosted vault requires hosted claim settings")
		}
		return nil
	}
	if !initial.Valid() {
		return errors.New("invalid hosted claim settings")
	}
	if len(links) != 0 {
		if initial.Hash != links[0].Hash || initial.OperationID != links[0].OperationID {
			return errors.New("hosted claim settings do not match the initial operation")
		}
		return nil
	}
	if setup {
		return errors.New("a set-up vault cannot switch to hosted claim setup")
	}
	return o.Store.Update(func(st *store.State) error {
		st.HostedClaims = []claim.Link{*initial}
		return nil
	})
}

func (h *Handler) claimExpiryLocked(given string) (time.Time, error) {
	setup, links, err := h.hostedSetupLocked()
	if err != nil {
		return time.Time{}, err
	}
	if setup {
		return time.Time{}, conflict("already_set_up", "the vault is already set up")
	}
	if len(links) != 0 {
		active := links[len(links)-1]
		sum := sha256.Sum256([]byte(given))
		if subtle.ConstantTimeCompare([]byte(active.Hash), []byte(hex.EncodeToString(sum[:]))) == 1 {
			return active.ExpiresAt, nil
		}
	}
	return time.Time{}, claimRefused()
}

func claimRefused() error {
	return &apiError{http.StatusForbidden, "claim_refused", "Open a current claim link to set up the vault."}
}

func (h *Handler) hostedSetupLocked() (bool, []claim.Link, error) {
	if h.hostedSetupStopped {
		return false, nil, &apiError{http.StatusServiceUnavailable, "shutting_down", "the vault is shutting down"}
	}
	if h.hostedSetupUncertain {
		return false, nil, errors.New("hosted setup outcome is uncertain")
	}
	return h.o.Store.HostedSetup()
}

// StopHostedSetup waits for an active setup or rotation and closes both
// mutation paths to requests that have yet to acquire the mutation lock.
func (h *Handler) StopHostedSetup() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hostedSetupStopped = true
}

// HostedClaimHandler serves the provisioner interface. Serve it only on the
// protected local socket, separate from every browser and machine listener.
func (h *Handler) HostedClaimHandler() http.Handler {
	mux := http.NewServeMux()
	if h.o.HostedClaim != nil {
		mux.HandleFunc("GET /v1/claim", h.claimStatus)
		mux.HandleFunc("POST /v1/claim/receipt", h.claimReceipt)
		mux.HandleFunc("POST /v1/claim/rotate", h.rotateClaim)
	}
	return mux
}

type claimReceipt struct {
	Status     string `json:"status"`
	Generation int    `json:"generation,omitempty"`
	Link       string `json:"link,omitempty"`
}

func receipt(setup bool, links []claim.Link, i int, hash string, now time.Time) claimReceipt {
	if i < 0 || i >= len(links) {
		return claimReceipt{Status: "none"}
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(links[i].Hash)) != 1 {
		return claimReceipt{Status: "mismatch"}
	}
	link := "active"
	switch {
	case i != len(links)-1:
		link = "superseded"
	case setup:
		link = "used"
	case !now.Before(links[i].ExpiresAt):
		link = "expired"
	}
	return claimReceipt{Status: "committed", Generation: i + 1, Link: link}
}

func (h *Handler) claimStatus(w http.ResponseWriter, _ *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	setup, links, err := h.hostedSetupLocked()
	if err != nil {
		h.writeError(w, err)
		return
	}
	state := "empty"
	ready := len(links) != 0 && h.o.Now().Before(links[len(links)-1].ExpiresAt)
	if setup {
		state, ready = "done", true
	}
	writeJSON(w, http.StatusOK, struct {
		Generation int    `json:"generation"`
		Ready      bool   `json:"ready"`
		Setup      string `json:"setup"`
	}{len(links), ready, state})
}

func (h *Handler) claimReceipt(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind        string `json:"kind"`
		OperationID string `json:"operation_id"`
		Hash        string `json:"claim_hash"`
	}
	if _, err := decodeBody(w, r, &req, 4096); err != nil {
		h.writeError(w, err)
		return
	}
	if (req.Kind != "create" && req.Kind != "rotate") || !claim.ValidOperationID(req.OperationID) || !claim.ValidHash(req.Hash) {
		h.writeError(w, badRequest("invalid claim receipt request"))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	setup, links, err := h.hostedSetupLocked()
	if err != nil {
		h.writeError(w, err)
		return
	}
	i := -1
	if len(links) != 0 {
		if req.Kind == "create" && links[0].OperationID == req.OperationID {
			i = 0
		}
		if req.Kind == "rotate" {
			i = rotationIndex(links, req.OperationID)
		}
	}
	writeJSON(w, http.StatusOK, receipt(setup, links, i, req.Hash, h.o.Now()))
}

func rotationIndex(links []claim.Link, operationID string) int {
	if len(links) == 0 {
		return -1
	}
	if i := slices.IndexFunc(links[1:], func(l claim.Link) bool { return l.OperationID == operationID }); i >= 0 {
		return i + 1
	}
	return -1
}

func (h *Handler) rotateClaim(w http.ResponseWriter, r *http.Request) {
	var req struct {
		claim.Link
		ExpectedGeneration int `json:"expected_generation"`
	}
	if _, err := decodeBody(w, r, &req, 4096); err != nil {
		h.writeError(w, err)
		return
	}
	if !req.Valid() || req.ExpectedGeneration < 1 {
		h.writeError(w, badRequest("invalid claim rotation request"))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	setup, links, err := h.hostedSetupLocked()
	if err != nil {
		h.writeError(w, err)
		return
	}
	if i := rotationIndex(links, req.OperationID); i >= 0 {
		prior := receipt(setup, links, i, req.Hash, h.o.Now())
		if prior.Status == "mismatch" {
			h.writeError(w, conflict("claim_mismatch", "the operation already installed a different claim"))
			return
		}
		writeJSON(w, http.StatusOK, prior)
		return
	}
	var admittedAt time.Time
	switch {
	case setup:
		err = conflict("setup_done", "the vault is already set up")
	case req.ExpectedGeneration != len(links):
		err = conflict("stale_state", "the claim generation changed")
	case slices.ContainsFunc(links, func(l claim.Link) bool { return l.Hash == req.Hash }):
		err = conflict("claim_reused", "the vault already had this claim")
	default:
		err = h.o.Store.Update(func(st *store.State) error {
			admittedAt = h.o.Now()
			if !admittedAt.Before(req.ExpiresAt) {
				return badRequest("the replacement claim already expired")
			}
			st.HostedClaims = append(st.HostedClaims, req.Link)
			return nil
		})
	}
	if err != nil {
		h.writeError(w, err)
		return
	}
	links = append(links, req.Link)
	writeJSON(w, http.StatusOK, receipt(setup, links, len(links)-1, req.Hash, admittedAt))
}
