package azure

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// DeclaredNames are the gate azure's declared headers (C5), sorted. `az` sends
// all three on each call; the proxy forwards and hashes them.
var DeclaredNames = []string{
	"commandname",
	"parametersetname",
	"x-ms-client-request-id",
}

// Refusal is why the proxy process refuses a request on a host of the Azure
// host table before it asks the gate.
type Refusal int

const (
	RefNone Refusal = iota
	// RefAuxiliary: a header with more bearer tokens, for other tenants.
	RefAuxiliary
	// RefQueryAuth: the query carries a credential, such as a SAS signature.
	RefQueryAuth
	// RefContentEncoding: a request body with a content-encoding.
	RefContentEncoding
	// RefQuery: a query url.ParseQuery refuses, or api-version given twice,
	// which Azure and the gate could read apart.
	RefQuery
)

// queryAuth are the query parameters that carry a credential: an access token,
// or the signature and the signed key of a shared access signature.
var queryAuth = []string{"access_token", "sig", "skoid", "sktid", "skt", "ske", "sks", "skv"}

// Check returns the refusal for a request to u with header h on a host of the
// Azure host table, and the name it refuses, or RefNone. It runs on a request
// with no credential too, so nothing it refuses is dropped in silence.
func Check(u *url.URL, h http.Header) (Refusal, string) {
	for name := range h {
		if l := strings.ToLower(name); strings.HasPrefix(l, "x-ms-authorization") {
			return RefAuxiliary, l
		}
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return RefQuery, "a query url.ParseQuery refuses"
	}
	versions := 0
	for name, values := range q {
		// Azure reads parameter names in any case.
		l := strings.ToLower(name)
		if slices.Contains(queryAuth, l) {
			return RefQueryAuth, l
		}
		if l == "api-version" {
			versions += len(values)
		}
	}
	if versions > 1 {
		return RefQuery, "api-version given twice"
	}
	if len(h.Values("Content-Encoding")) > 0 {
		return RefContentEncoding, "content-encoding"
	}
	return RefNone, ""
}

// Grant is a token endpoint request the proxy process answers itself.
type Grant struct {
	// ClientSecret is what the client sent as its client secret: a scro
	// placeholder, unless the client holds a real one.
	ClientSecret string
	// Scope is what the client asked for.
	Scope string
}

var tokenPath = regexp.MustCompile(`^/[A-Za-z0-9.-]{1,253}/oauth2/v2\.0/token$`)

// IsTokenRequest reports whether a request with method to u on TokenHost goes
// to a tenant's v2.0 token endpoint.
func IsTokenRequest(method string, u *url.URL) bool {
	return method == http.MethodPost && tokenPath.MatchString(u.EscapedPath()) && u.RawQuery == ""
}

// ParseGrant reads the client credentials grant of a token endpoint
// request: a form whose grant_type is client_credentials and which names
// client_secret and scope once.
func ParseGrant(h http.Header, body []byte) (Grant, bool) {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return Grant{}, false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form["grant_type"]) != 1 || form.Get("grant_type") != "client_credentials" ||
		len(form["client_secret"]) != 1 || len(form["scope"]) != 1 {
		return Grant{}, false
	}
	return Grant{ClientSecret: form.Get("client_secret"), Scope: form.Get("scope")}, true
}

// grantScopes are the scopes the token endpoint answers: `/.default` of each
// audience, and of Resource Manager's older name, which `az` asks for. A
// resource whose id ends in a slash gives a scope with two.
var grantScopes = []string{
	"https://management.azure.com/.default",
	"https://management.azure.com//.default",
	"https://management.core.windows.net/.default",
	"https://management.core.windows.net//.default",
	"https://vault.azure.net/.default",
	"https://vault.azure.net//.default",
}

// ScopeAllowed reports whether scope is for an audience of the audience table.
func ScopeAllowed(scope string) bool {
	return slices.Contains(grantScopes, strings.ToLower(scope))
}

// TokenAnswer is the token endpoint answer for placeholder: the placeholder
// itself as a bearer access token for 3599 s.
func TokenAnswer(placeholder string) []byte {
	b, err := json.Marshal(struct {
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		ExtExpiresIn int    `json:"ext_expires_in"`
		AccessToken  string `json:"access_token"`
	}{"Bearer", 3599, 3599, placeholder})
	if err != nil {
		return nil
	}
	return b
}

const (
	// OAuthInvalidScope is the OAuth error of a scope outside the audience table.
	OAuthInvalidScope = "invalid_scope"
	// OAuthInvalidClient is the OAuth error of a client secret scro does not take.
	OAuthInvalidClient = "invalid_client"
)

// OAuthError is a refusal on TokenHost in OAuth's error shape (RFC 6749
// §5.2), which MSAL reads. An empty code gives temporarily_unavailable for a
// 5xx and invalid_request otherwise.
func OAuthError(status int, code, message string) []byte {
	switch {
	case code != "":
	case status >= 500:
		code = "temporarily_unavailable"
	default:
		code = "invalid_request"
	}
	return encode(struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}{code, message})
}

const (
	// CodeDenied is the error code of every refusal but the two below.
	CodeDenied = "ScroDenied"
	// CodeLocked is the error code of an action the policy locks.
	CodeLocked = "ScroLocked"
	// CodeApprovalPending is the error code of a request that waits for an
	// approval.
	CodeApprovalPending = "ScroApprovalPending"
)

// ErrorBody is a refusal in the error shape Resource Manager and Key Vault
// share, whose message `az` and the Azure SDKs print.
func ErrorBody(code, message string) []byte {
	type detail struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	return encode(struct {
		Error detail `json:"error"`
	}{detail{code, message}})
}

func encode[T any](v T) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
