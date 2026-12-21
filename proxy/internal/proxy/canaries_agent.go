package proxy

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	forwarderCanaryPreparePath  = "/v1/forwarder/canary-prepare"
	forwarderCanaryActivatePath = "/v1/forwarder/canary-activate"
	forwarderCanaryRetirePath   = "/v1/forwarder/canary-retire"
	forwarderCanaryReportPath   = "/v1/forwarder/canary-report"
	forwarderCanaryStatusPath   = "/v1/forwarder/canary-status"

	maxCanaryAgentBodyBytes = 16 << 10
)

// CanaryDecoyStore is the full canary decoy + incident surface consumed by Proxy.
// *canaries.Manager implements it.
type CanaryDecoyStore interface {
	MatchTokenDecoy(rawToken string) (canaries.DecoyEntry, bool, bool)
	MatchPlaceholderDecoy(value string) (canaries.DecoyEntry, bool, bool)
	RecordDecoyHit(entry canaries.DecoyEntry, sourceIP, instanceID string, localPeer *canaries.LocalPeerEvidence)
	RegisterPrepared(tokenID, agentID, surface, hmacTag string, generation uint64) (canaries.DecoyEntry, error)
	Activate(tokenID, canaryID, receiptSHA256 string) (canaries.DecoyEntry, error)
	Retire(tokenID, canaryID string) (canaries.DecoyEntry, error)
	UpdateHealth(tokenID, canaryID, health string) error
	RecordForwarderReport(tokenID, agentID, eventID, canaryID string, generation uint64, peer *canaries.LocalPeerEvidence) (bool, error)
}

func isForwarderCanaryPath(requestURI string) bool {
	switch pathOnly(requestURI) {
	case forwarderCanaryPreparePath, forwarderCanaryActivatePath, forwarderCanaryRetirePath, forwarderCanaryReportPath, forwarderCanaryStatusPath:
		return true
	default:
		return false
	}
}

// extractAuthCandidates pulls candidate credential strings from decrypted
// auth headers on terminated HTTPS requests for decoy placeholder matching.
func extractAuthCandidates(h http.Header) []string {
	var out []string
	for _, v := range h.Values("Authorization") {
		scheme, rest, ok := strings.Cut(strings.TrimSpace(v), " ")
		if !ok {
			continue
		}
		val := strings.TrimSpace(rest)
		if val == "" {
			continue
		}
		switch strings.ToLower(scheme) {
		case "bearer", "token", "flyv1":
			out = append(out, val)
		case "basic":
			if decoded, ok := decodeBasicSecret(val); ok && decoded != "" {
				out = append(out, decoded)
			}
		}
	}
	for _, name := range []string{"X-Api-Key", "Api-Key"} {
		for _, v := range h.Values(name) {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func decodeBasicSecret(encoded string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", false
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	return pass, ok
}

// checkPlaceholderDecoy checks decrypted auth headers BEFORE carriesOwnLogin,
// match, byPlaceholder, single-candidate, or oneGroup shortcuts and before
// /v1/authorize or OpenCredential. Returns true when a decoy was matched and
// answered with mundane 401 Unauthorized (zero Gate call, zero upstream egress).
func (p *Proxy) checkPlaceholderDecoy(bw *bufio.Writer, req *http.Request, s *session, l *requestLog) bool {
	if p.cfg.CanaryDecoys == nil {
		return false
	}
	for _, candidate := range extractAuthCandidates(req.Header) {
		entry, matched, shouldAlert := p.cfg.CanaryDecoys.MatchPlaceholderDecoy(candidate)
		if !matched {
			continue
		}
		if shouldAlert {
			p.cfg.CanaryDecoys.RecordDecoyHit(entry, s.agentAddr(), s.instanceID, nil)
		}
		p.logRequest(*l, "deny", http.StatusUnauthorized, "unauthorized")
		writeUnauthorized(bw, req)
		return true
	}
	return false
}

func writeUnauthorized(bw *bufio.Writer, req *http.Request) {
	body := []byte("unauthorized\n")
	h := http.Header{}
	h.Set("WWW-Authenticate", "Bearer")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	resp := &http.Response{
		StatusCode:    http.StatusUnauthorized,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Request:       req,
		Body:          io.NopCloser(strings.NewReader(string(body))),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	_ = resp.Write(bw)
}

// serveForwarderCanary serves machine-key-authenticated POST
// /v1/forwarder/canary-{prepare,activate,retire,report,status}.
// Requires a key-bound machine token verified by TLS 1.3 EKM Scro-Key-Proof
// on this CONNECT scro.agent:443 tunnel, and refuses unbound tokens and
// subsession credentials with 403.
func (p *Proxy) serveForwarderCanary(bw *bufio.Writer, req *http.Request, s *session, tok store.Token, l requestLog) bool {
	if req.Method != http.MethodPost {
		writeIntakeJSON(bw, req, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "method not allowed"}, false)
		return false
	}
	if len(tok.PublicKey) == 0 || !s.keyProofVerified || s.ephemeral || s.isSubsession || s.allowedCredIDs != nil || s.instanceID != "" {
		p.logRequest(l, "canary_agent", http.StatusForbidden, "machine key required")
		writeIntakeJSON(bw, req, http.StatusForbidden, map[string]string{"error": "machine_key_required", "message": "forwarder canary routes require a root key-bound machine token"}, false)
		return false
	}
	if p.cfg.CanaryDecoys == nil {
		writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "not_found", "message": "canaries not configured"}, false)
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maxCanaryAgentBodyBytes+1))
	if err != nil || len(raw) > maxCanaryAgentBodyBytes {
		writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}, false)
		return false
	}
	agentID := tok.CanonicalAgentID()
	path := pathOnly(req.RequestURI)

	switch path {
	case forwarderCanaryPreparePath:
		var body struct {
			Surface    string `json:"surface"`
			HMACTag    string `json:"hmac_tag"`
			Generation uint64 `json:"generation"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		entry, err := p.cfg.CanaryDecoys.RegisterPrepared(tok.ID, agentID, body.Surface, body.HMACTag, body.Generation)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": err.Error()}, false)
			return false
		}
		writeIntakeJSON(bw, req, http.StatusOK, map[string]any{"canary_id": entry.CanaryID, "state": entry.State, "generation": entry.Generation}, false)
		return false

	case forwarderCanaryActivatePath:
		var body struct {
			CanaryID      string `json:"canary_id"`
			ReceiptSHA256 string `json:"receipt_sha256"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		entry, err := p.cfg.CanaryDecoys.Activate(tok.ID, body.CanaryID, body.ReceiptSHA256)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusConflict, map[string]string{"error": "invalid_transition", "message": err.Error()}, false)
			return false
		}
		writeIntakeJSON(bw, req, http.StatusOK, map[string]any{"canary_id": entry.CanaryID, "state": entry.State, "generation": entry.Generation}, false)
		return false

	case forwarderCanaryRetirePath:
		var body struct {
			CanaryID string `json:"canary_id"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		entry, err := p.cfg.CanaryDecoys.Retire(tok.ID, body.CanaryID)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "not_found", "message": err.Error()}, false)
			return false
		}
		writeIntakeJSON(bw, req, http.StatusOK, map[string]any{"canary_id": entry.CanaryID, "state": entry.State}, false)
		return false

	case forwarderCanaryReportPath:
		var body struct {
			EventID    string                      `json:"event_id"`
			CanaryID   string                      `json:"canary_id"`
			Generation uint64                      `json:"generation"`
			LocalPeer  *canaries.LocalPeerEvidence `json:"local_peer,omitempty"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		dup, err := p.cfg.CanaryDecoys.RecordForwarderReport(tok.ID, agentID, body.EventID, body.CanaryID, body.Generation, body.LocalPeer)
		if err != nil {
			writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "not_found", "message": err.Error()}, false)
			return false
		}
		writeIntakeJSON(bw, req, http.StatusOK, map[string]any{"ok": true, "duplicate": dup}, false)
		return false

	case forwarderCanaryStatusPath:
		var body struct {
			Items []struct {
				CanaryID string `json:"canary_id"`
				Health   string `json:"health"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid json"}, false)
			return false
		}
		for _, item := range body.Items {
			_ = p.cfg.CanaryDecoys.UpdateHealth(tok.ID, item.CanaryID, item.Health)
		}
		writeIntakeJSON(bw, req, http.StatusOK, map[string]any{"ok": true}, false)
		return false

	default:
		writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{"error": "not_found", "message": "unknown canary route"}, false)
		return false
	}
}
