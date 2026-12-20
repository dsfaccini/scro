// Package fly is what the proxy process knows of Fly.io's API
// (docs/design/fly.md §5): its four hosts, the shape every refusal and every
// deny of the gate fly takes on each, the declared headers, and the form of a
// Fly token. Pure.
package fly

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

const (
	// APIHost serves GraphQL at GraphQLPath and flyctl's REST routes under
	// /api/v1.
	APIHost = "api.fly.io"
	// MachinesHost is the Machines API.
	MachinesHost = "api.machines.dev"
	// RegistryHost is Fly's Docker registry, which takes basic auth with the
	// user x and the token as the password on every request.
	RegistryHost = "registry.fly.io"
	// WebHost serves Fly.io's web-routed billing API under
	// /api/v1/organizations/{org}/billing.
	WebHost = "fly.io"
)

// Gate is the gate id of the gate fly, which the preset fly carries.
const Gate = "fly"

// GraphQLPath is the path of Fly's GraphQL API on APIHost.
const GraphQLPath = "/graphql"

// IsHost reports whether host, a canonical host name without port, is one of
// the gate fly's hosts.
func IsHost(host string) bool {
	return host == APIHost || host == MachinesHost || host == RegistryHost || host == WebHost
}

// Surface is which of Fly's error shapes a route takes.
type Surface int

const (
	// SurfaceREST: the Machines API and APIHost's REST routes, flaps'
	// errorResponse, {"error", "status"}.
	SurfaceREST Surface = iota
	// SurfaceGraphQL: GraphQLPath on APIHost, GraphQL's error envelope.
	SurfaceGraphQL
	// SurfaceRegistry: RegistryHost, the registry API's error envelope.
	SurfaceRegistry
)

// SurfaceOf returns the surface of a route on host, a Fly host, with path
// escaped and without query.
func SurfaceOf(host, path string) Surface {
	switch {
	case host == RegistryHost:
		return SurfaceRegistry
	case host == APIHost && strings.TrimSuffix(path, "/") == GraphQLPath:
		return SurfaceGraphQL
	}
	return SurfaceREST
}

const (
	// CodeDenied is the GraphQL extensions.code of every scro refusal and
	// deny but an ask refusal.
	CodeDenied = "SCRO_DENIED"
	// CodeApprovalPending is the GraphQL extensions.code of an ask refusal,
	// whose extensions name the approval.
	CodeApprovalPending = "SCRO_APPROVAL_PENDING"
	// StatusDenied is the REST status member of every scro refusal and deny
	// but an ask refusal.
	StatusDenied = "scro_denied"
	// StatusApprovalPending is the REST status member of an ask refusal,
	// beside which the approval stands.
	StatusApprovalPending = "scro_approval_pending"
	// RegistryCode is the code of the registry envelope's one error, the
	// registry API's code for a refused authorization.
	RegistryCode = "DENIED"
)

// GraphQLExtensions are a GraphQL error's extensions in a scro refusal: the
// code, and for an ask refusal the approval.
type GraphQLExtensions struct {
	Code     string `json:"code"`
	Approval string `json:"approval,omitempty"`
}

// GraphQLEntry is the one member of the GraphQL envelope's errors.
type GraphQLEntry struct {
	Message    string            `json:"message"`
	Extensions GraphQLExtensions `json:"extensions"`
}

// GraphQLErrorBody is GraphQL's error envelope (docs/formats.md "Deny
// shapes", Fly): data null and one error with message, its extensions code
// and, when approval is set, the approval. flyctl prints each error's
// message (fly-go client.go getErrorFromErrors), and only on status 200: its
// GraphQL client drops the body of any other status. HTML characters stay
// raw.
func GraphQLErrorBody(code, message, approval string) []byte {
	return encode(struct {
		Data   *struct{}      `json:"data"`
		Errors []GraphQLEntry `json:"errors"`
	}{nil, []GraphQLEntry{{message, GraphQLExtensions{code, approval}}}})
}

// RESTErrorBody is flaps' errorResponse: {"error": message, "status":
// status}, and for an ask refusal the approval beside them. flaps prints
// error; flyctl's other REST clients print the body.
func RESTErrorBody(status, message, approval string) []byte {
	return encode(struct {
		Error    string `json:"error"`
		Status   string `json:"status"`
		Approval string `json:"approval,omitempty"`
	}{message, status, approval})
}

// RegistryErrorBody is the registry API's error envelope, one error of code
// RegistryCode with message, and for an ask refusal the approval in its
// detail. Docker prints "denied: " and the message.
func RegistryErrorBody(message, approval string) []byte {
	type detail struct {
		Approval string `json:"approval"`
	}
	type entry struct {
		Code    string  `json:"code"`
		Message string  `json:"message"`
		Detail  *detail `json:"detail,omitempty"`
	}
	e := entry{Code: RegistryCode, Message: message}
	if approval != "" {
		e.Detail = &detail{approval}
	}
	return encode(struct {
		Errors []entry `json:"errors"`
	}{[]entry{e}})
}

// RefusalBody is a proxy process refusal with status and message on surface:
// its status and body. A GraphQL refusal answers 200, since flyctl reads a
// GraphQL error only from a 200 (D115 for gh, docs/design/fly.md §5.3).
func RefusalBody(surface Surface, status int, message string) (int, []byte) {
	switch surface {
	case SurfaceGraphQL:
		return http.StatusOK, GraphQLErrorBody(CodeDenied, message, "")
	case SurfaceRegistry:
		return status, RegistryErrorBody(message, "")
	}
	return status, RESTErrorBody(StatusDenied, message, "")
}

func encode(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// DeclaredNames are the headers the proxy process forwards on the gate fly's
// hosts besides the forwarded headers, for a credential with the gate fly,
// sorted (C5, docs/design/fly.md §5.4, docs/testdata/fly_headers.json). The
// authorize call carries them and the request hash covers them.
var DeclaredNames = []string{
	// A registry blob upload's chunk range.
	"content-range",
	// The API instance flaps pins a Machine's calls to (flaps.go).
	"fly-force-instance-id",
	// The lease a Machine change holds (flaps NonceHeader, the one header
	// parameter of the Machines OpenAPI): dropped, Fly refuses the change
	// while the lease stands.
	"fly-machine-lease-nonce",
}

// macaroonPrefixes are the prefixes fly-go's tokens.Parse reads as a
// macaroon; any other token it sends as a legacy bearer token.
var macaroonPrefixes = []string{"fm1r_", "fm1a_", "fm2_"}

// IsMacaroon reports whether tok carries a macaroon prefix.
func IsMacaroon(tok string) bool {
	for _, p := range macaroonPrefixes {
		if strings.HasPrefix(tok, p) {
			return true
		}
	}
	return false
}

// StripScheme removes every leading FlyV1 or Bearer scheme word, in any
// case, and the spaces around the token, as fly-go's
// tokens.StripAuthorizationScheme does: people paste the token as
// fly tokens create prints it, "FlyV1 fm2_…".
func StripScheme(token string) string {
	for {
		token = strings.TrimSpace(token)
		word, rest, found := strings.Cut(token, " ")
		if !found || !strings.EqualFold(word, "FlyV1") && !strings.EqualFold(word, "Bearer") {
			return token
		}
		token = rest
	}
}

// ErrToken is why CheckToken refuses a secret.
var ErrToken = errors.New("a Fly token is its macaroons without the FlyV1 scheme word: fm2_…, comma-separated with its discharge tokens")

// CheckToken checks a stored Fly token: comma-separated macaroons, the first
// with a macaroon prefix, with no scheme word, no space and no empty part.
// The credential form and the import strip the scheme word (StripScheme);
// the flyv1 injection writes it, and the registry's basic injection sends
// the token without it, as flyctl does.
func CheckToken(secret []byte) error {
	s := string(secret)
	parts := strings.Split(s, ",")
	if !IsMacaroon(parts[0]) || strings.ContainsAny(s, " \t") {
		return ErrToken
	}
	for _, p := range parts {
		if p == "" {
			return ErrToken
		}
	}
	return nil
}
