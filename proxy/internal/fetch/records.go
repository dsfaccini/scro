package fetch

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/requests"
)

// RequestRecordsPath prefixes the request record read (docs/seam.md §11).
const RequestRecordsPath = "/v1/request-records/"

// RequestRecords tells whether the proxy process holds a request record;
// *requests.Table implements it.
type RequestRecords interface {
	Holds(requestID string) bool
}

// requestIDPattern is what the proxy process's request ids look like, as
// the vault listener's record read takes them.
var requestIDPattern = regexp.MustCompile(`^req_[A-Za-z0-9_-]{22}$`)

// serveRequestRecord answers GET /v1/request-records/{request_id}: whether
// the proxy process holds that request record, for the gate's restart check,
// and no member of the record. It serves only while unlocked, the only time
// the person can approve against a record. It spends no fetch budget and
// writes no audit record. The gate process reads it for every pending
// approval while it polls, so only a refused bearer, method or id is logged.
func (h *Handler) serveRequestRecord(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.requestRecordFail(w, http.StatusMethodNotAllowed, "method not allowed", true)
		return
	}
	if !h.authenticate(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scro"`)
		h.requestRecordFail(w, http.StatusUnauthorized, "unauthorized", true)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, RequestRecordsPath)
	if !requestIDPattern.MatchString(id) {
		h.requestRecordFail(w, http.StatusBadRequest, "not a request id", true)
		return
	}
	if h.cfg.VaultStates.VaultState().Vault != "unlocked" {
		h.requestRecordFail(w, http.StatusServiceUnavailable, "vault locked", false)
		return
	}
	type requestRecordReply struct {
		Kept   bool   `json:"kept"`
		Reason string `json:"reason,omitempty"`
	}
	var reply requestRecordReply
	if checker, ok := h.cfg.Requests.(interface {
		Check(string) requests.RecordStatus
	}); ok {
		switch checker.Check(id) {
		case requests.StatusKept:
			reply.Kept = true
		case requests.StatusExpired:
			reply.Reason = "expired"
		}
	} else {
		reply.Kept = h.cfg.Requests.Holds(id)
	}
	body, err := json.Marshal(reply)
	if err != nil {
		h.requestRecordFail(w, http.StatusInternalServerError, "internal error", true)
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) requestRecordFail(w http.ResponseWriter, status int, msg string, logged bool) {
	if logged {
		h.log.LogAttrs(context.Background(), slog.LevelInfo, "request record read refused", slog.Int("status", status), slog.String("reason", msg))
	}
	body, err := json.Marshal(errorBody{Error: msg})
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	writeJSON(w, status, body)
}
