package fetch

import (
	"net/http"

	"github.com/dsfaccini/scro/proxy/internal/canaries"
)

// CanaryEventsPath is the isolated coalesced breach-canary alert outbox read.
const CanaryEventsPath = "/v1/canary-events"

// CanaryEvents reads redacted breach-canary outbox events. *canaries.Manager implements it.
type CanaryEvents interface {
	ReadEvents(afterSeq uint64, limit int) []canaries.OutboxEvent
}

type canaryEventsResponse struct {
	Events []canaries.OutboxEvent `json:"events"`
}

func (h *Handler) serveCanaryEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.writeDeviceSeamJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.writeDeviceSeamJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "unauthorized"})
		return
	}
	if h.cfg.CanaryEvents == nil {
		h.writeDeviceSeamJSON(w, http.StatusOK, canaryEventsResponse{Events: []canaries.OutboxEvent{}})
		return
	}
	afterSeq, limit, err := parseAfterSeqLimit(r)
	if err != nil {
		h.writeDeviceSeamJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": err.Error()})
		return
	}
	events := h.cfg.CanaryEvents.ReadEvents(afterSeq, limit)
	if events == nil {
		events = []canaries.OutboxEvent{}
	}
	h.writeDeviceSeamJSON(w, http.StatusOK, canaryEventsResponse{Events: events})
}
