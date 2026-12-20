package fetch

import "net/http"

// SecurityEventsPath is the R21 recipient-facing security notice outbox read (§6.1).
const SecurityEventsPath = "/v1/security-events"

func (h *Handler) serveSecurityEvents(w http.ResponseWriter, r *http.Request) {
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
	if h.cfg.DevicesSeam == nil {
		h.writeDeviceSeamJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "message": "security events not configured"})
		return
	}
	afterSeq, limit, err := parseAfterSeqLimit(r)
	if err != nil {
		h.writeDeviceSeamJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": err.Error()})
		return
	}
	status, payload := h.cfg.DevicesSeam.SeamSecurityEvents(afterSeq, limit)
	h.writeDeviceSeamJSON(w, status, payload)
}
