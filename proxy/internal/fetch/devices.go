package fetch

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/dsfaccini/scro/proxy/internal/devices"
)

const (
	DeviceAuthorizeRequestPath  = "/v1/devices/authorize-request"
	DeviceCheckLivePath         = "/v1/devices/check-live"
	DeviceCheckLiveCommitPath   = "/v1/devices/check-live-commit"
	DeviceCheckOrdinaryNotify   = "/v1/devices/check-ordinary-notify"
	DeviceCommitAuthorizePath   = "/v1/devices/commit-authorize"
	DeviceCommitAuthScopedDeny  = "/v1/devices/commit-authorize-scoped-deny"
	DeviceCommitStatusPath      = "/v1/devices/commit-status"
	DeviceCommitAbortIfAbsent   = "/v1/devices/commit-abort-if-absent"
	DeviceCommitResolveSeq1Path = "/v1/devices/commit-resolve-seq1"
	DeviceCommitAckedPath       = "/v1/devices/commit-acked"
	DeviceCommitReconcilePath   = "/v1/devices/commit-reconcile"
	DeviceSessionEndPath        = "/v1/devices/session-end"
	DeviceSignoutEverywherePath = "/v1/devices/signout-everywhere"
	DeviceRevocationsPath       = "/v1/devices/revocations"
	maxDeviceSeamBodyBytes      = 128 << 10
)

// DevicesSeam serves the R21 Gate-to-Proxy seam endpoints on the fetch listener.
// *admin.Handler implements it.
type DevicesSeam interface {
	SeamAuthorizeRequest(rawBody []byte) (int, any)
	SeamCheckLive(rawBody []byte) (int, any)
	SeamCheckLiveCommit(rawBody []byte) (int, any)
	SeamCheckOrdinaryNotify(rawBody []byte) (int, any)
	SeamCommitAuthorize(rawBody []byte) (int, any)
	SeamCommitAuthorizeScopedDeny(rawBody []byte) (int, any)
	SeamCommitStatus(rawBody []byte) (int, any)
	SeamCommitAbortIfAbsent(rawBody []byte) (int, any)
	SeamCommitResolveSeq1(rawBody []byte) (int, any)
	SeamCommitAcked(rawBody []byte) (int, any)
	SeamCommitReconcile(rawBody []byte) (int, any)
	SeamSessionEnd(rawBody []byte) (int, any)
	SeamSignoutEverywhere(rawBody []byte) (int, any)
	SeamRevocations(afterSeq uint64, limit int) (int, any)
	SeamSecurityEvents(afterSeq uint64, limit int) (int, any)
}

func (h *Handler) serveDeviceSeamPOST(w http.ResponseWriter, r *http.Request, fn func(DevicesSeam, []byte) (int, any)) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.writeDeviceSeamJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.writeDeviceSeamJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "unauthorized"})
		return
	}
	if h.cfg.DevicesSeam == nil {
		h.writeDeviceSeamJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "message": "device seam not configured"})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDeviceSeamBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.writeDeviceSeamJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "too_large", "message": "request body too large"})
		} else {
			h.writeDeviceSeamJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "malformed request"})
		}
		return
	}
	status, payload := fn(h.cfg.DevicesSeam, raw)
	h.writeDeviceSeamJSON(w, status, payload)
}

func (h *Handler) serveDeviceRevocations(w http.ResponseWriter, r *http.Request) {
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
		h.writeDeviceSeamJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "message": "device seam not configured"})
		return
	}
	afterSeq, limit, err := parseAfterSeqLimit(r)
	if err != nil {
		h.writeDeviceSeamJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": err.Error()})
		return
	}
	status, payload := h.cfg.DevicesSeam.SeamRevocations(afterSeq, limit)
	h.writeDeviceSeamJSON(w, status, payload)
}

func parseAfterSeqLimit(r *http.Request) (uint64, int, error) {
	q := r.URL.Query()
	var afterSeq uint64
	if raw := q.Get("after_seq"); raw != "" {
		v, err := devices.ValidateD0(raw)
		if err != nil {
			return 0, 0, errors.New("after_seq must be a non-negative integer")
		}
		afterSeq = v
	}
	limit := 100
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 100 {
			return 0, 0, errors.New("limit must be between 1 and 100")
		}
		limit = v
	}
	return afterSeq, limit, nil
}

func (h *Handler) writeDeviceSeamJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		status = http.StatusInternalServerError
		body = []byte(`{"error":"internal","message":"encoding failed"}`)
	}
	writeJSON(w, status, body)
}
