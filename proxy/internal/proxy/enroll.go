package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
)

const (
	enrollProxyUser     = "enroll"
	enrollProxyPassword = "offer"
	maxEnrollBodyBytes  = 64 << 10

	enrollChallengePath = "/v1/machine-offers/challenge"
	enrollCreatePath    = "/v1/machine-offers"
	enrollStatusPath    = "/v1/machine-offers/status"
)

// EnrollHandler serves the unauthenticated machine-offer enrollment endpoints
// when reached over the proxy listener's agent host (:8080) by machines that
// cannot reach the vault listener (:443), such as tailnet tag:agent hosts.
type EnrollHandler interface {
	ServeEnrollHTTP(w http.ResponseWriter, r *http.Request, peer netip.Addr)
}

// parseEnrollAuth reports whether Proxy-Authorization carries Basic enroll:offer.
func parseEnrollAuth(h http.Header) bool {
	vals := h.Values("Proxy-Authorization")
	if len(vals) != 1 {
		return false
	}
	scheme, rest, ok := strings.Cut(strings.TrimSpace(vals[0]), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	return ok && user == enrollProxyUser && pass == enrollProxyPassword
}

type enrollResponseWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (w *enrollResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *enrollResponseWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

func (w *enrollResponseWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.body.Write(p)
}

// serveEnroll handles one machine-offer enrollment call over a terminated
// CONNECT to the agent host. Only the three public enrollment routes are
// allowed; every other path or method is refused. Always closes the tunnel
// after answering one request.
func (p *Proxy) serveEnroll(ctx context.Context, bw *bufio.Writer, req *http.Request, s *session) bool {
	if p.cfg.EnrollHandler == nil {
		writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{
			"error":   "not_found",
			"message": "machine enrollment is not enabled on this proxy",
		}, false)
		return false
	}
	if req.URL.RawQuery != "" {
		writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{
			"error":   "bad_request",
			"message": "machine enrollment routes take no query string",
		}, false)
		return false
	}
	path := req.URL.Path
	allowedMethod := ""
	switch path {
	case enrollChallengePath:
		allowedMethod = http.MethodGet
	case enrollCreatePath, enrollStatusPath:
		allowedMethod = http.MethodPost
	default:
		writeIntakeJSON(bw, req, http.StatusNotFound, map[string]string{
			"error":   "not_found",
			"message": "only machine enrollment endpoints are reachable on this connection",
		}, false)
		return false
	}
	if req.Method != allowedMethod {
		writeIntakeJSON(bw, req, http.StatusMethodNotAllowed, map[string]string{
			"error":   "method_not_allowed",
			"message": "method not allowed for this enrollment route",
		}, false)
		return false
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(req.Body, maxEnrollBodyBytes+1))
	if err != nil {
		writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{
			"error":   "bad_request",
			"message": "failed to read enrollment request body",
		}, false)
		return false
	}
	if len(bodyBytes) > maxEnrollBodyBytes {
		writeIntakeJSON(bw, req, http.StatusRequestEntityTooLarge, map[string]string{
			"error":   "too_large",
			"message": "enrollment request body exceeds limit",
		}, false)
		return false
	}
	subReq, err := http.NewRequestWithContext(ctx, req.Method, "https://"+s.urlHost+path, bytes.NewReader(bodyBytes))
	if err != nil {
		writeIntakeJSON(bw, req, http.StatusBadRequest, map[string]string{
			"error":   "bad_request",
			"message": "invalid enrollment request",
		}, false)
		return false
	}
	subReq.Header.Set("Content-Type", req.Header.Get("Content-Type"))
	rw := &enrollResponseWriter{}
	p.cfg.EnrollHandler.ServeEnrollHTTP(rw, subReq, s.addr)
	code := rw.code
	if code == 0 {
		code = http.StatusOK
	}
	statusText := http.StatusText(code)
	if statusText == "" {
		statusText = "Status"
	}
	body := rw.body.Bytes()
	ct := rw.Header().Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nCache-Control: no-store\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", code, statusText, ct, len(body))
	_, _ = bw.Write(body)
	return false
}
