package admin

import (
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
)

// RequestRecords looks up the request record of an authorize call
// (docs/seam.md §5); *requests.Table implements it.
type RequestRecords interface {
	Lookup(requestID string) (requests.Entry, bool)
}

// requestIDPattern is what the proxy process's request ids look like: req_
// and 16 random bytes in base64url.
var requestIDPattern = regexp.MustCompile(`^req_[A-Za-z0-9_-]{22}$`)

// requestRecordView is GET /v1/requests/{request_id}: the authorize call's
// members but the body and the credential stamps, when it went out, whether it is still held, and the
// address this vault listener sees for the caller. A record a pending
// approval names reads held false, as an AWS ask's always does.
type requestRecordView struct {
	RequestID     string            `json:"request_id"`
	Gate          string            `json:"gate"`
	AgentID       string            `json:"agent_id"`
	InstanceID    string            `json:"instance_id,omitempty"`
	DisplayHint   string            `json:"display_hint,omitempty"`
	AgentAddr     string            `json:"agent_addr"`
	CredentialIDs []string          `json:"credential_ids"`
	Method        string            `json:"method"`
	URL           string            `json:"url"`
	Headers       map[string]string `json:"headers"`
	BodyHMAC      string            `json:"body_hmac"`
	BodyTruncated bool              `json:"body_truncated"`
	// Signing is the call's signing, null off the sigv4 host table.
	Signing   *sigv4.Signing `json:"signing"`
	ArrivedAt time.Time      `json:"arrived_at"`
	Held      bool           `json:"held"`
	// ViewerAddr is the client address of this read, or null when the vault
	// listener cannot tell it.
	ViewerAddr *string `json:"viewer_addr"`
}

// requestRecord serves the authorized read of one request record.
// A record that is gone, after an eviction, its
// hour or a restart, gets 404, and the vault page refuses the tap. Nothing
// here logs the record: it holds a query string and header values.
func (h *Handler) requestRecord(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("request_id")
	var e requests.Entry
	ok := h.o.Requests != nil && requestIDPattern.MatchString(id)
	if ok {
		e, ok = h.o.Requests.Lookup(id)
	}
	if !ok {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "the proxy process holds no record of this request: it keeps each for 1 h and none across a restart"})
		return
	}
	v := requestRecordView{
		RequestID: e.RequestID, Gate: e.Gate, AgentID: e.AgentID, InstanceID: e.InstanceID, DisplayHint: e.DisplayHint, AgentAddr: e.AgentAddr,
		CredentialIDs: nonNilStrings(e.CredentialIDs), Method: e.Method, URL: e.URL, Headers: e.Headers,
		BodyHMAC: e.BodyHMAC, BodyTruncated: e.BodyTruncated, Signing: e.Signing,
		ArrivedAt: e.ArrivedAt.UTC(), Held: e.State == requests.Held,
	}
	if v.Headers == nil {
		v.Headers = map[string]string{}
	}
	if a, ok := viewerAddr(r, h.o.TrustedProxy); ok {
		s := a.String()
		v.ViewerAddr = &s
	}
	writeJSON(w, http.StatusOK, v)
}

// viewerAddr is the client address of r as the vault listener sees it, in
// the authorize call's agent_addr form: unmapped, no port, no zone. From the
// trusted proxy, and only from it, it is the rightmost X-Forwarded-For entry,
// the one that proxy added; without a usable entry there is none. From any
// other peer it is the peer address, whatever X-Forwarded-For says. This
// mirrors the gate process (gate/apps/web/src/server/client-address.ts).
func viewerAddr(r *http.Request, trusted netip.Addr) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	peer := ap.Addr().Unmap().WithZone("")
	if !trusted.IsValid() || peer != trusted {
		return peer, true
	}
	var last string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		for entry := range strings.SplitSeq(line, ",") {
			if e := strings.TrimSpace(entry); e != "" {
				last = e
			}
		}
	}
	a, err := netip.ParseAddr(last)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}
