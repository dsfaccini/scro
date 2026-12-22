package gcp

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// DeclaredNames are the gate gcp's declared headers (C5,
// docs/design/google-cloud.md §3 item 3), sorted: Claude's betas, the quota
// project and a resumable upload's start. The proxy forwards and hashes them;
// every other x-goog- header is dropped, and x-goog-api-client never reaches
// the gate.
var DeclaredNames = []string{
	// The Anthropic Vertex client sends its betas here.
	"anthropic-beta",
	"x-goog-request-params",
	"x-goog-user-project",
	// A resumable upload's start names the object's type and size.
	"x-upload-content-length",
	"x-upload-content-type",
}

// Refusal is why the proxy process refuses a request on a host of the Google
// host table before it asks the gate.
type Refusal int

const (
	RefNone Refusal = iota
	// RefQueryAuth: the query carries a credential or an upload session.
	RefQueryAuth
	// RefGRPC: a gRPC or protobuf request, which the proxy process cannot read.
	RefGRPC
	// RefContentEncoding: a request body with a content-encoding.
	RefContentEncoding
	// RefEncryptionKey: a customer-supplied encryption key header, a secret the
	// proxy process never forwards.
	RefEncryptionKey
	// RefBearer: the request does not carry a scro placeholder as its bearer
	// token.
	RefBearer
	// RefQuery: a query url.ParseQuery refuses, a system parameter other than
	// $alt, or alt given twice, which Google and the gate could read apart.
	RefQuery
)

// queryAuth are the query parameters that carry a credential or an upload
// session on a Google API.
var queryAuth = []string{"access_token", "key", "oauth_token", "upload_id"}

// Check returns the refusal for a request to u with header h on a host of the
// Google host table or of Google Workspace, and
// the name it refuses, or RefNone. A pass route (internal/passroute), such as
// an upload session's continuation, is not checked.
func Check(u *url.URL, h http.Header) (Refusal, string) {
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return RefQuery, "a query url.ParseQuery refuses"
	}
	// Google reads $alt, $ct, $key and its other system parameters as their
	// plain names (https://docs.cloud.google.com/apis/docs/system-parameters).
	// Only $alt passes, which GAPIC REST clients send, read as alt (C338).
	for name := range q {
		if strings.HasPrefix(name, "$") && name != "$alt" {
			return RefQuery, name
		}
	}
	alt := append(slices.Clone(q["alt"]), q["$alt"]...)
	if len(alt) > 1 {
		return RefQuery, "alt given twice"
	}
	for _, name := range queryAuth {
		if q.Has(name) {
			return RefQueryAuth, name
		}
	}
	if len(alt) == 1 && strings.HasPrefix(alt[0], "proto") {
		return RefGRPC, "alt=proto"
	}
	if ct := h.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && (strings.HasPrefix(mt, "application/grpc") || mt == "application/x-protobuf") {
			return RefGRPC, mt
		}
	}
	if len(h.Values("Content-Encoding")) > 0 {
		return RefContentEncoding, "content-encoding"
	}
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "x-goog-encryption-") || strings.HasPrefix(strings.ToLower(name), "x-goog-copy-source-encryption-") {
			return RefEncryptionKey, strings.ToLower(name)
		}
	}
	return RefNone, ""
}

// Bearer returns the bearer token h carries in one Authorization header.
func Bearer(h http.Header) (string, bool) {
	v := h.Values("Authorization")
	if len(v) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(v[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}

// OAuthError is a refusal on Google's token host in OAuth's error shape,
// which google-auth reads (RFC 6749 §5.2): error temporarily_unavailable for a
// 5xx, invalid_request otherwise, and the message as error_description.
func OAuthError(status int, message string) []byte {
	code := "invalid_request"
	if status >= 500 {
		code = "temporarily_unavailable"
	}
	b, err := json.Marshal(struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}{code, message})
	if err != nil {
		return nil
	}
	return b
}

// RefreshPlaceholder returns the refresh token of a token endpoint request
// that google-auth sends for the placeholder ADC file: a form body whose
// grant_type is refresh_token and which names refresh_token once
// (docs/design/google-cloud.md §2.3).
func RefreshPlaceholder(h http.Header, body []byte) (string, bool) {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return "", false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form["grant_type"]) != 1 || form.Get("grant_type") != "refresh_token" || len(form["refresh_token"]) != 1 {
		return "", false
	}
	return form.Get("refresh_token"), true
}

// TokenAnswer is the token endpoint answer for placeholder: the placeholder
// itself as a bearer access token for 3599 s, with no scope, id token or
// refresh token.
func TokenAnswer(placeholder string) []byte {
	b, err := json.Marshal(struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}{placeholder, 3599, "Bearer"})
	if err != nil {
		return nil
	}
	return b
}

// ErrorBody is a refusal in Google's error shape with status code and the
// google.rpc.ErrorInfo reason, domain scro.dev: SCRO_DENIED, SCRO_LOCKED or
// SCRO_APPROVAL_PENDING (docs/design/google-cloud.md §3 item 7).
func ErrorBody(code int, status, reason, message string, metadata map[string]string) []byte {
	type info struct {
		Type     string            `json:"@type"`
		Reason   string            `json:"reason"`
		Domain   string            `json:"domain"`
		Metadata map[string]string `json:"metadata,omitempty"`
	}
	var e struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
			Details []info `json:"details"`
		} `json:"error"`
	}
	e.Error.Code, e.Error.Message, e.Error.Status = code, message, status
	e.Error.Details = []info{{"type.googleapis.com/google.rpc.ErrorInfo", reason, "scro.dev", metadata}}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// StatusName is the google.rpc.Code name Google's error shape gives an HTTP
// status the proxy process refuses with.
func StatusName(code int) string {
	switch code {
	case http.StatusBadRequest:
		return "INVALID_ARGUMENT"
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusRequestEntityTooLarge:
		return "OUT_OF_RANGE"
	case http.StatusTooManyRequests:
		return "RESOURCE_EXHAUSTED"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	case http.StatusGatewayTimeout:
		return "DEADLINE_EXCEEDED"
	}
	if code >= 500 {
		return "INTERNAL"
	}
	return "FAILED_PRECONDITION"
}
