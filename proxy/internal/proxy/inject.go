package proxy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/llm"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/npm"
	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// forwardedHeaders is the fixed set of request header names the proxy sends
// upstream and to the gate (docs/ARCHITECTURE.md "Forwarded headers").
var forwardedHeaders = []string{
	"accept",
	"content-type",
	"content-encoding",
	"user-agent",
	"x-github-api-version",
	"graphql-features",
	"git-protocol",
	"if-match",
	"if-none-match",
	"if-modified-since",
	"range",
}

// providerHeaders are request header names a provider's API needs that are not
// forwarded headers. The proxy forwards them only when the attached
// credential carries no gate: the gate sees exactly the forwarded headers
// (D23), and with no gate there is none to differ from. None
// carries a credential; Inject drops any client credential header anyway.
var providerHeaders = []string{
	// Required on every call; the SDK sends "2023-06-01" (anthropic/_client.py
	// default_headers).
	// https://platform.claude.com/docs/en/api/overview
	"anthropic-version",
	// Beta features (betas= on every resources/beta method).
	"anthropic-beta",
	// Selects the workspace of a key that can act on several, and the user
	// profile a beta request acts for (workspace_id= and user_profile_id= on
	// anthropic resources/beta/messages/messages.py).
	"anthropic-workspace-id",
	"anthropic-user-profile-id",
	// Select the organization and project (OPENAI_ORG_ID, OPENAI_PROJECT_ID;
	// openai/_client.py default_headers).
	// https://developers.openai.com/api/reference/overview
	"openai-organization",
	"openai-project",
	// Picks the API version of a Polar credential with no gate, such as the
	// sandbox's, as polar.DeclaredNames does for one with the gate.
	"polar-version",
	// Assistants and other beta routes ("assistants=v2" in
	// openai/resources/beta/assistants.py).
	"openai-beta",
	// Gemini resumable upload (google/genai/_extra_utils.py, _api_client.py).
	// https://ai.google.dev/gemini-api/docs/files
	"x-goog-upload-protocol",
	"x-goog-upload-command",
	"x-goog-upload-offset",
	"x-goog-upload-header-content-length",
	"x-goog-upload-header-content-type",
	"x-goog-upload-file-name",
	// OpenRouter app attribution: pydantic-ai sends HTTP-Referer and X-Title
	// (providers/openrouter.py); the docs name X-OpenRouter-Title, which
	// replaces X-Title, and X-OpenRouter-Categories.
	// https://openrouter.ai/docs/app-attribution
	"http-referer",
	"x-title",
	"x-openrouter-title",
	"x-openrouter-categories",
	// Bills Hugging Face inference to an organization or resource group
	// (bill_to= on huggingface_hub InferenceClient, constants.py
	// HUGGINGFACE_HEADER_X_BILL_TO).
	// https://huggingface.co/docs/inference-providers/pricing
	"x-hf-bill-to",
	// Pinecone's date-based API version, which every spec marks required and
	// the SDK sends on every call (pinecone _internal/constants.py); without
	// it a request gets the oldest supported version.
	// https://docs.pinecone.io/reference/api/versioning
	"x-pinecone-api-version",
	// TypeSafe image input and Box questions opt in per request.
	// https://docs.typesafe.ai/images
	"typesafe-danger-zone-images",
}

// methodOverrideHeaders ask a server to treat a request as another method. The
// proxy refuses them instead of dropping them: dropped, a POST meant as a
// DELETE would reach upstream as a POST with a different effect (D129).
var methodOverrideHeaders = []string{"x-http-method-override", "x-http-method", "x-method-override"}

// errDuplicateHeader means a forwarded or declared header appeared more than once.
var errDuplicateHeader = errors.New("a forwarded or declared header appears more than once")

// errMethodOverride means the request carries a method override header.
var errMethodOverride = errors.New("a method override header is present")

// errHeaderName means a header under a declared prefix has a name that is not
// an HTTP token.
var errHeaderName = errors.New("a declared header's name is not an HTTP token")

// headerSet is a list of request header names and name prefixes, lowercase,
// that the proxy process sends besides the forwarded headers.
type headerSet struct {
	names    []string
	prefixes []string
}

// extraHeaders is what a credential with gate sends besides the forwarded
// headers: the provider headers without a gate, the gate's declared headers
// with one (C5). On api.cloudflare.com (onCloudflare) a credential with the
// gate cloudflare or none sends Cloudflare's declared headers instead, since
// dropping one changes what the request does (docs/design/cloudflare.md §7.6).
// On an R2 S3 host (onR2) it sends R2's declared headers (§7.8). On
// registry.npmjs.org (onNPM) one without a gate sends npm's.
func extraHeaders(gate string, onCloudflare, onR2, onNPM bool) headerSet {
	switch {
	case onR2:
		return headerSet{names: sigv4.R2DeclaredNames, prefixes: sigv4.R2DeclaredPrefixes}
	case onNPM && gate == "":
		return headerSet{names: npm.DeclaredNames}
	case onCloudflare && (gate == "" || gate == cloudflare.Gate):
		return headerSet{names: cloudflare.DeclaredNames}
	case gate == "":
		return headerSet{names: providerHeaders}
	case gate == sigv4.Gate:
		return headerSet{names: sigv4.DeclaredNames, prefixes: sigv4.DeclaredPrefixes}
	case gate == gcp.Gate:
		return headerSet{names: gcp.DeclaredNames}
	case gate == workspace.Gate:
		return headerSet{names: workspace.DeclaredNames}
	case gate == azure.Gate:
		return headerSet{names: azure.DeclaredNames}
	case gate == fly.Gate:
		return headerSet{names: fly.DeclaredNames}
	case gate == polar.Gate:
		return headerSet{names: polar.DeclaredNames}
	case gate == mcp.Gate:
		return headerSet{names: mcp.DeclaredNames}
	case gate == llm.Gate:
		return headerSet{names: llm.DeclaredNames}
	}
	return headerSet{}
}

// forwarded returns the forwarded headers of h plus those extra names, and
// every header under one of extra's prefixes, lowercase name to value. A name
// with more than one value is an error, but User-Agent's values are joined:
// Go's http.ReadRequest gives every case variant of a name one key, and a
// prefix match walks every key. A name under
// a prefix that is not an HTTP token is an error too: http.ReadRequest keeps a
// name with a space before the colon uncanonicalized (C65).
func forwarded(h http.Header, extra headerSet) (map[string]string, error) {
	for _, name := range methodOverrideHeaders {
		if _, ok := h[textproto.CanonicalMIMEHeaderKey(name)]; ok {
			return nil, errMethodOverride
		}
	}
	out := map[string]string{}
	for _, name := range slices.Concat(forwardedHeaders, extra.names) {
		vals := h.Values(name)
		switch {
		case len(vals) == 0:
		case len(vals) == 1:
			out[name] = vals[0]
		case name == "user-agent":
			// pydantic-ai's Gemini client sends two User-Agent lines. Product
			// tokens are space-separated (RFC 9110 §10.1.5), so one line holds
			// both, and no check reads the value.
			out[name] = strings.Join(vals, " ")
		default:
			return nil, errDuplicateHeader
		}
	}
	if len(extra.prefixes) == 0 {
		return out, nil
	}
	for key, vals := range h {
		name := strings.ToLower(key)
		if !slices.ContainsFunc(extra.prefixes, func(p string) bool { return len(name) > len(p) && strings.HasPrefix(name, p) }) {
			continue
		}
		if !sigv4.FieldName(name) {
			return nil, errHeaderName
		}
		if _, seen := out[name]; seen || len(vals) != 1 {
			return nil, errDuplicateHeader
		}
		out[name] = vals[0]
	}
	return out, nil
}

// headerRefusal is the refusal for an error from forwarded.
func headerRefusal(err error) refusal {
	switch {
	case errors.Is(err, errMethodOverride):
		return refMethodOverride
	case errors.Is(err, errHeaderName):
		return refHeaderName
	}
	return refDuplicateHeader
}

// headerFrom builds a request header holding exactly the forwarded headers.
// An absent User-Agent is set empty so the transport adds none.
func headerFrom(fwd map[string]string) http.Header {
	h := http.Header{}
	for name, v := range fwd {
		h[textproto.CanonicalMIMEHeaderKey(name)] = []string{v}
	}
	if _, ok := fwd["user-agent"]; !ok {
		h["User-Agent"] = []string{""}
	}
	return h
}

// InjectionFor returns the credential's injection for host ("name[:port]", port
// 443 implied). None or more than one is an error.
func InjectionFor(c store.Credential, host string) (store.Injection, error) {
	want, err := allowlist.CanonicalHost(host)
	if err != nil {
		return store.Injection{}, err
	}
	var found []store.Injection
	for _, inj := range c.Inject {
		if h, err := allowlist.CanonicalHost(inj.Host); err == nil && h == want {
			found = append(found, inj)
		}
	}
	switch len(found) {
	case 0:
		return store.Injection{}, errors.New("credential has no injection for this host")
	case 1:
		return found[0], nil
	}
	return store.Injection{}, errors.New("credential has more than one injection for this host")
}

// Inject removes every client credential from r (Authorization,
// Proxy-Authorization, Cookie and the injection's own header) and attaches
// secret per inj. For sigv4 it signs r as it will be sent, at now, and returns
// the signature, which WireForms takes; every other scheme returns "". It
// fails on an unknown scheme, a missing or invalid name, a secret that is
// empty or not a valid header value, and for sigv4 on a secret that is not a
// key pair or a request the signer refuses; r then carries no credential.
func Inject(r *http.Request, inj store.Injection, secret []byte, now time.Time) (string, error) {
	r.Header.Del("Authorization")
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Cookie")
	if inj.Name != "" {
		r.Header.Del(inj.Name)
	}
	if len(secret) == 0 {
		return "", errors.New("secret is empty")
	}
	if !validHeaderValue(secret) {
		return "", errors.New("secret is not a valid header value")
	}
	switch inj.Scheme {
	case store.SchemeBearer:
		r.Header.Set("Authorization", "Bearer "+string(secret))
	case store.SchemeToken:
		r.Header.Set("Authorization", "token "+string(secret))
	case store.SchemeKey:
		r.Header.Set("Authorization", "Key "+string(secret))
	case store.SchemeBasic:
		if inj.Name == "" {
			return "", errors.New("basic injection needs a user name")
		}
		pair := append([]byte(inj.Name+":"), secret...)
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(pair))
		clear(pair)
	case store.SchemeHeader:
		if !validHeaderName(inj.Name) {
			return "", errors.New("header injection needs a valid header name")
		}
		r.Header.Set(inj.Name, string(secret))
	case store.SchemeSigV4:
		return signSigV4(r, secret, now)
	case store.SchemeGoogleOAuth, store.SchemeAzureOAuth, store.SchemeMCPOAuth:
		// secret is the access token the proxy process got from the root or
		// oauth_sessions.json, never the root or refresh token.
		r.Header.Set("Authorization", "Bearer "+string(secret))
	case store.SchemeFlyV1:
		r.Header.Set("Authorization", "FlyV1 "+string(secret))
	default:
		return "", errors.New("unknown injection scheme")
	}
	return "", nil
}

// injectedHeader is the header Inject puts inj's secret in: the injection's
// own for header, the first a placement fills for fields, Authorization for
// every other scheme.
func injectedHeader(inj store.Injection) string {
	if names := inj.Headers(); inj.Scheme == store.SchemeFields && len(names) > 0 {
		return names[0]
	}
	if inj.Scheme == store.SchemeHeader {
		return inj.Name
	}
	return "Authorization"
}

// authSchemes are the scheme words Inject writes before a secret in Authorization.
var authSchemes = map[store.Scheme]string{store.SchemeBearer: "Bearer", store.SchemeToken: "token", store.SchemeKey: "Key", store.SchemeBasic: "Basic", store.SchemeGoogleOAuth: "Bearer", store.SchemeAzureOAuth: "Bearer", store.SchemeFlyV1: "FlyV1", store.SchemeMCPOAuth: "Bearer"}

// carried returns the value h carries where inj would put a secret: for
// bearer, token and key the one Authorization value after its scheme word, which
// must be inj's, compared ignoring case; for flyv1 after FlyV1 or Bearer,
// since flyctl sends a token that is no macaroon, such as a placeholder, as
// a bearer token (fly-go tokens.go); for basic the password of the one
// Authorization Basic value; for header the one value of inj's header. ok is
// false when h carries none, or more than one, there; sigv4 carries none.
func carried(h http.Header, inj store.Injection) (string, bool) {
	vals := h.Values(injectedHeader(inj))
	if len(vals) != 1 {
		return "", false
	}
	if inj.Scheme == store.SchemeHeader {
		return vals[0], true
	}
	scheme, ok := authSchemes[inj.Scheme]
	if !ok {
		return "", false
	}
	word, rest, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(word, scheme) && !(inj.Scheme == store.SchemeFlyV1 && strings.EqualFold(word, "Bearer")) {
		return "", false
	}
	rest = strings.TrimLeft(rest, " ")
	if inj.Scheme != store.SchemeBasic {
		return rest, true
	}
	pair, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return "", false
	}
	_, password, ok := strings.Cut(string(pair), ":")
	return password, ok
}

// sigV4Placeholder reads the access key ID from one SigV4 Authorization
// header. The proxy uses it for selection and signs the forwarded request
// itself (docs/design/aws-proxy.md §4).
func sigV4Placeholder(h http.Header) string {
	vals := h.Values("Authorization")
	if len(vals) != 1 {
		return ""
	}
	scheme, fields, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "AWS4-HMAC-SHA256") {
		return ""
	}
	params := make(map[string]string, 3)
	for field := range strings.SplitSeq(fields, ",") {
		name, value, ok := strings.Cut(strings.Trim(field, " \t"), "=")
		if !ok || value == "" || strings.ContainsAny(value, " \t\r\n=") || params[name] != "" {
			return ""
		}
		switch name {
		case "Credential", "SignedHeaders", "Signature":
			params[name] = value
		default:
			return ""
		}
	}
	if len(params) != 3 {
		return ""
	}
	parts := strings.Split(params["Credential"], "/")
	if len(parts) != 5 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" || parts[4] != "aws4_request" {
		return ""
	}
	return parts[0]
}

// signSigV4 signs r with the key pair in secret at now (docs/design/aws-proxy.md
// §4, §5): it drops the client's X-Amz-Date, X-Amz-Security-Token and
// X-Amz-Content-Sha256, signs every header r carries but User-Agent, its URL
// as sent and the SHA-256 of its body, then sets X-Amz-Date,
// X-Amz-Content-Sha256 on S3 and Authorization.
func signSigV4(r *http.Request, secret []byte, now time.Time) (string, error) {
	for _, name := range []string{"X-Amz-Date", "X-Amz-Security-Token", "X-Amz-Content-Sha256"} {
		r.Header.Del(name)
	}
	key, err := sigv4.ParseSecretOn(r.URL.Host, secret)
	if err != nil {
		return "", err
	}
	if r.Host != r.URL.Host {
		return "", errors.New("the request's Host differs from its URL's host")
	}
	header := map[string]string{}
	for name, vals := range r.Header {
		lower := strings.ToLower(name)
		if _, seen := header[lower]; seen || len(vals) != 1 {
			return "", errors.New("a header has more than one value")
		}
		header[lower] = vals[0]
	}
	sum, err := bodySHA256(r)
	if err != nil {
		return "", err
	}
	signed, err := sigv4.Sign(sigv4.Request{Method: r.Method, URL: r.URL, Header: header, BodySHA256: sum}, key, now)
	if err != nil {
		return "", err
	}
	r.Header.Set("X-Amz-Date", signed.AmzDate)
	if signed.ContentSHA256 != "" {
		r.Header.Set("X-Amz-Content-Sha256", signed.ContentSHA256)
	}
	r.Header.Set("Authorization", signed.Authorization)
	return signed.Signature, nil
}

// bodySHA256 is hex(SHA-256) of the body r sends, read through GetBody so r
// still sends all of it. A streamed body that checks its own digest is signed
// by that digest: it never ends upstream unless its bytes hash to it.
func bodySHA256(r *http.Request) (string, error) {
	if b, ok := r.Body.(*streamedBody); ok && b.digest != nil {
		return b.digest.sum, nil
	}
	h := sha256.New()
	if r.Body != nil && r.Body != http.NoBody {
		if r.GetBody == nil {
			return "", errors.New("the request body cannot be read twice")
		}
		b, err := r.GetBody()
		if err != nil {
			return "", err
		}
		defer b.Close()
		if _, err := io.Copy(h, b); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func validHeaderValue(v []byte) bool {
	for _, c := range v {
		if c < ' ' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

func validHeaderName(n string) bool {
	if n == "" {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	switch textproto.CanonicalMIMEHeaderKey(n) {
	case "Host", "Content-Length", "Transfer-Encoding", "Connection", "Te", "Trailer", "Upgrade":
		return false
	}
	return true
}
