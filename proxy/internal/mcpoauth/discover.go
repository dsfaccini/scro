package mcpoauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
)

const (
	// DefaultCIMDURL is the default Client ID Metadata Document URL for CIMD-capable ASes.
	DefaultCIMDURL = "https://scro.dev/oauth/client-metadata.json"
	// AntigravityCallbackURL is the one non-loopback harness redirect_uri Leg 1 accepts.
	AntigravityCallbackURL = "https://antigravity.google/oauth-callback"

	maxMetadataBytes = 64 << 10
	maxTokenResp     = 64 << 10
	maxTokenLen      = 8192
)

var (
	// ErrInvalidURL indicates a discovered metadata URL violated scheme or shape checks.
	ErrInvalidURL = errors.New("invalid oauth endpoint URL")
	// ErrIssuerMismatch indicates RFC 8414 / RFC 9207 issuer validation failed.
	ErrIssuerMismatch = errors.New("oauth issuer mismatch")
	// ErrInvalidRedirect indicates a DCR redirect_uri is outside the allowed set.
	ErrInvalidRedirect = errors.New("redirect_uri must be loopback (127.0.0.1, localhost, or ::1) or https://antigravity.google/oauth-callback")
	// ErrTokenRefused indicates the upstream AS returned 400 or 401.
	ErrTokenRefused = errors.New("upstream oauth token endpoint refused the grant")
	// ErrTokenExchange indicates any other upstream token exchange failure.
	ErrTokenExchange = errors.New("upstream oauth token exchange failed")
)

// ProtectedResourceMetadata is RFC 9728 metadata.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
}

// AuthServerMetadata is RFC 8414 metadata (plus CIMD support flag).
type AuthServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	JWKSURI                           string   `json:"jwks_uri,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitempty"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported,omitempty"`
	AuthorizationResponseIssParamSupp bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
}

// CheckEndpointURL enforces HTTPS (unless allowHTTP is true in tests), a
// non-empty host, no userinfo, and no fragment.
func CheckEndpointURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidURL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, fmt.Errorf("%w: scheme must be https", ErrInvalidURL)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported scheme", ErrInvalidURL)
	}
	return u, nil
}

// ValidateHarnessRedirectURI permits only loopback http/https URIs
// (127.0.0.1, localhost, ::1) or AntigravityCallbackURL.
func ValidateHarnessRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return ErrInvalidRedirect
	}
	if raw == AntigravityCallbackURL {
		return nil
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ErrInvalidRedirect
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
		return nil
	default:
		return ErrInvalidRedirect
	}
}

// GeneratePKCE returns a random 32-byte base64url code_verifier and its S256 code_challenge.
func GeneratePKCE() (verifier, challenge string, err error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// VerifyPKCES256 checks BASE64URL(SHA256(verifier)) == challenge in constant time.
func VerifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || len(challenge) == 0 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	if len(got) != len(challenge) {
		return false
	}
	var diff byte
	for i := range got {
		diff |= got[i] ^ challenge[i]
	}
	return diff == 0
}

// DiscoverPRM fetches RFC 9728 metadata from explicit prmURL (if non-empty) or
// from resourceURL's well-known endpoint, validating every discovered URL.
func DiscoverPRM(ctx context.Context, client *http.Client, resourceURL, prmURL string, allowHTTP bool) (ProtectedResourceMetadata, error) {
	target := prmURL
	if target == "" {
		ru, err := CheckEndpointURL(resourceURL, allowHTTP)
		if err != nil {
			return ProtectedResourceMetadata{}, err
		}
		path := strings.TrimRight(ru.Path, "/")
		if path != "" {
			target = ru.Scheme + "://" + ru.Host + "/.well-known/oauth-protected-resource" + path
		} else {
			target = ru.Scheme + "://" + ru.Host + "/.well-known/oauth-protected-resource"
		}
	}
	if _, err := CheckEndpointURL(target, allowHTTP); err != nil {
		return ProtectedResourceMetadata{}, err
	}
	var prm ProtectedResourceMetadata
	if err := getJSON(ctx, client, target, &prm); err != nil {
		return ProtectedResourceMetadata{}, err
	}
	if len(prm.AuthorizationServers) == 0 {
		return ProtectedResourceMetadata{}, fmt.Errorf("%w: no authorization_servers in PRM", ErrInvalidURL)
	}
	for _, as := range prm.AuthorizationServers {
		if _, err := CheckEndpointURL(as, allowHTTP); err != nil {
			return ProtectedResourceMetadata{}, fmt.Errorf("authorization_servers: %w", err)
		}
	}
	return prm, nil
}

// DiscoverAS fetches RFC 8414 metadata for issuer and verifies exact issuer
// match and URL safety for every discovered endpoint (including optional
// registration_endpoint and jwks_uri).
func DiscoverAS(ctx context.Context, client *http.Client, issuer string, allowHTTP bool) (AuthServerMetadata, error) {
	iu, err := CheckEndpointURL(issuer, allowHTTP)
	if err != nil {
		return AuthServerMetadata{}, err
	}
	wellKnown := iu.Scheme + "://" + iu.Host + "/.well-known/oauth-authorization-server" + strings.TrimRight(iu.Path, "/")
	var as AuthServerMetadata
	if err := getJSON(ctx, client, wellKnown, &as); err != nil {
		return AuthServerMetadata{}, err
	}
	if as.Issuer != issuer {
		return AuthServerMetadata{}, fmt.Errorf("%w: metadata issuer %q != %q", ErrIssuerMismatch, as.Issuer, issuer)
	}
	if _, err := CheckEndpointURL(as.AuthorizationEndpoint, allowHTTP); err != nil {
		return AuthServerMetadata{}, fmt.Errorf("authorization_endpoint: %w", err)
	}
	if _, err := CheckEndpointURL(as.TokenEndpoint, allowHTTP); err != nil {
		return AuthServerMetadata{}, fmt.Errorf("token_endpoint: %w", err)
	}
	if as.RegistrationEndpoint != "" {
		if _, err := CheckEndpointURL(as.RegistrationEndpoint, allowHTTP); err != nil {
			return AuthServerMetadata{}, fmt.Errorf("registration_endpoint: %w", err)
		}
	}
	if as.JWKSURI != "" {
		if _, err := CheckEndpointURL(as.JWKSURI, allowHTTP); err != nil {
			return AuthServerMetadata{}, fmt.Errorf("jwks_uri: %w", err)
		}
	}
	return as, nil
}

// DCRClient holds an upstream Dynamic Client Registration response.
type DCRClient struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
}

// RegisterUpstreamClient registers scro via CIMD if supported and cimdURL is
// set, otherwise via DCR at as.RegistrationEndpoint.
func RegisterUpstreamClient(ctx context.Context, client *http.Client, as AuthServerMetadata, cimdURL, redirectURI string, allowHTTP bool) (DCRClient, error) {
	if as.ClientIDMetadataDocumentSupported && cimdURL != "" {
		return DCRClient{ClientID: cimdURL}, nil
	}
	if as.RegistrationEndpoint == "" {
		return DCRClient{}, errors.New("upstream AS supports neither CIMD nor dynamic client registration")
	}
	if _, err := CheckEndpointURL(as.RegistrationEndpoint, allowHTTP); err != nil {
		return DCRClient{}, err
	}
	payload, err := json.Marshal(map[string]any{
		"client_name":                "scro",
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		return DCRClient{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, as.RegistrationEndpoint, bytes.NewReader(payload))
	if err != nil {
		return DCRClient{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return DCRClient{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil || len(data) > maxMetadataBytes {
		return DCRClient{}, errors.New("unreadable DCR response")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return DCRClient{}, fmt.Errorf("DCR returned status %d", resp.StatusCode)
	}
	var out DCRClient
	if err := json.Unmarshal(data, &out); err != nil || out.ClientID == "" {
		return DCRClient{}, errors.New("invalid DCR response")
	}
	return out, nil
}

// ExchangeCode exchanges an upstream authorization code + verifierP at tokenEndpoint.
// Tokens stay in byte slices and body buffers are zeroed before return.
func ExchangeCode(ctx context.Context, client *http.Client, tokenEndpoint, clientID, clientSecret, code, redirectURI, verifier, resource string, now time.Time, allowHTTP bool) (oauthcache.Result, error) {
	if _, err := CheckEndpointURL(tokenEndpoint, allowHTTP); err != nil {
		return oauthcache.Result{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	return postTokenForm(ctx, client, tokenEndpoint, form, now)
}

// RefreshUpstream exchanges a rotating refresh token at tokenEndpoint.
func RefreshUpstream(ctx context.Context, client *http.Client, tokenEndpoint, clientID, clientSecret string, refreshToken []byte, resource string, now time.Time, allowHTTP bool) (oauthcache.Result, error) {
	if _, err := CheckEndpointURL(tokenEndpoint, allowHTTP); err != nil {
		return oauthcache.Result{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", string(refreshToken))
	form.Set("client_id", clientID)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	return postTokenForm(ctx, client, tokenEndpoint, form, now)
}

func postTokenForm(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values, now time.Time) (oauthcache.Result, error) {
	encoded := []byte(form.Encode())
	defer clear(encoded)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, bytes.NewReader(encoded))
	if err != nil {
		return oauthcache.Result{}, fmt.Errorf("%w: %v", ErrTokenExchange, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return oauthcache.Result{}, fmt.Errorf("%w: %v", ErrTokenExchange, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResp+1))
	defer clear(data)
	if err != nil || len(data) > maxTokenResp {
		return oauthcache.Result{}, fmt.Errorf("%w: unreadable response", ErrTokenExchange)
	}
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		return oauthcache.Result{}, ErrTokenRefused
	}
	if resp.StatusCode != http.StatusOK {
		return oauthcache.Result{}, fmt.Errorf("%w: status %d", ErrTokenExchange, resp.StatusCode)
	}
	return parseTokenResponse(data, now)
}

func parseTokenResponse(data []byte, now time.Time) (oauthcache.Result, error) {
	var a struct {
		AccessToken  json.RawMessage `json:"access_token"`
		RefreshToken json.RawMessage `json:"refresh_token"`
		ExpiresIn    json.RawMessage `json:"expires_in"`
		TokenType    string          `json:"token_type"`
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return oauthcache.Result{}, fmt.Errorf("%w: invalid JSON", ErrTokenExchange)
	}
	defer clear(a.AccessToken)
	defer clear(a.RefreshToken)
	if !strings.EqualFold(a.TokenType, "Bearer") {
		return oauthcache.Result{}, fmt.Errorf("%w: token_type must be Bearer", ErrTokenExchange)
	}
	access, ok := unquoteTokenBytes(a.AccessToken)
	if !ok {
		return oauthcache.Result{}, fmt.Errorf("%w: invalid access_token", ErrTokenExchange)
	}
	var refresh []byte
	if len(bytes.TrimSpace(a.RefreshToken)) > 0 && string(bytes.TrimSpace(a.RefreshToken)) != "null" {
		refresh, ok = unquoteTokenBytes(a.RefreshToken)
		if !ok {
			clear(access)
			return oauthcache.Result{}, fmt.Errorf("%w: invalid refresh_token", ErrTokenExchange)
		}
	}
	life := time.Hour
	if s := strings.Trim(string(bytes.TrimSpace(a.ExpiresIn)), `"`); s != "" && s != "null" {
		secs, err := strconv.Atoi(s)
		if err != nil || secs < 60 || secs > 86400*30 {
			clear(access)
			clear(refresh)
			return oauthcache.Result{}, fmt.Errorf("%w: invalid expires_in", ErrTokenExchange)
		}
		life = time.Duration(secs) * time.Second
	}
	return oauthcache.Result{
		AccessToken:  access,
		RefreshToken: refresh,
		Expiry:       now.Add(life),
	}, nil
}

func unquoteTokenBytes(raw json.RawMessage) ([]byte, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) < 3 || len(t) > maxTokenLen+2 || t[0] != '"' || t[len(t)-1] != '"' {
		return nil, false
	}
	val := t[1 : len(t)-1]
	for _, c := range val {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return nil, false
		}
	}
	return bytes.Clone(val), true
}

func getJSON(ctx context.Context, client *http.Client, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("metadata GET returned status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil || len(data) > maxMetadataBytes {
		return errors.New("metadata response unreadable or too large")
	}
	return json.Unmarshal(data, out)
}

// ParseScopes splits a space-delimited scope string into unique sorted scopes.
func ParseScopes(scope string) []string {
	parts := strings.Fields(scope)
	if len(parts) == 0 {
		return nil
	}
	slices.Sort(parts)
	return slices.Compact(parts)
}
