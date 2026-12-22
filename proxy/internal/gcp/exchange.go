package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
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

// Scope is the one scope the proxy process asks for with a credential of the
// gate gcp. The gate and the identity's IAM roles narrow what a request can do
// (docs/design/google-cloud.md §2.2).
const Scope = "https://www.googleapis.com/auth/cloud-platform"

const (
	// refreshBefore and retryAfter match oauthcache defaults.
	refreshBefore = oauthcache.RefreshBefore
	retryAfter    = oauthcache.RetryAfter
	// maxAnswer bounds Google's token answer.
	maxAnswer = 64 << 10
	// maxToken bounds an access token.
	maxToken = 4096
	jwtGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

var (
	// ErrRootRefused is a 400 or 401 from Google's token endpoint: the root
	// is revoked, expired or needs a new sign-in.
	ErrRootRefused = errors.New("google refused the stored root")
	// ErrExchange is any other failed exchange.
	ErrExchange = errors.New("could not get a Google access token")
	// ErrCleared: the tokens were cleared, as the vault's window closed,
	// while the request held or fetched one.
	ErrCleared = oauthcache.ErrCleared
)

// Exchanger gets Google access tokens from roots and keeps them in memory, one
// per key, until five minutes before they expire or until Clear. It is safe
// for concurrent use; one exchange runs at a time per key.
type Exchanger struct {
	// Client sends the grants. Its transport reaches Google directly.
	Client *http.Client
	// URL is TokenURL; tests point it at a fake.
	URL string
	Now func() time.Time

	sf oauthcache.Singleflight
}

// NewExchanger returns an Exchanger that sends grants to TokenURL with client.
func NewExchanger(client *http.Client, now func() time.Time) *Exchanger {
	return &Exchanger{Client: client, URL: TokenURL, Now: now}
}

// Token returns a copy of the access token for key, which names one
// credential and its stamp, exchanging root for a new one when none is held or
// it is due. scopes are the scopes the credential's signed record holds, and a
// token Google answers with any other is refused; nil, for the gate gcp, asks
// for Scope with a service account and names none with an authorized_user. The
// caller clears the copy when the request is done.
func (x *Exchanger) Token(ctx context.Context, key string, root Root, scopes []string) ([]byte, error) {
	return x.sf.GetWithClock(ctx, key, x.Now, func(ctx context.Context, now time.Time) ([]byte, time.Duration, error) {
		token, ttl, g, err := x.exchange(ctx, root, scopes, now)
		if err != nil {
			return nil, 0, err
		}
		if scopes != nil && slices.ContainsFunc(g.Scopes, func(s string) bool { return !slices.Contains(scopes, s) }) {
			clear(token)
			return nil, 0, fmt.Errorf("%w: the answer grants a scope the credential's record does not hold", ErrExchange)
		}
		return token, ttl, nil
	})
}

// Grant is what Google's token answer says of a root beside its token.
type Grant struct {
	// Account is the verified email address of the account that signed in,
	// from the answer's id token; "" when the answer holds none.
	Account string
	// Scopes are the scopes granted, sorted and unique; nil when the answer
	// names none.
	Scopes []string
}

// Inspect exchanges root, an authorized_user, once and returns what Google
// granted it. It names no scope, so the answer lists every one the root
// holds, and it keeps no token.
func (x *Exchanger) Inspect(ctx context.Context, root Root) (Grant, error) {
	if root.Kind != KindAuthorizedUser {
		return Grant{}, fmt.Errorf("%w: root kind %q", ErrExchange, root.Kind)
	}
	token, _, g, err := x.exchange(ctx, root, nil, x.Now())
	clear(token)
	return g, err
}

// Clear zeroes and drops every held token. The proxy process calls it when the
// vault's window closes, under the vault's lock, so no token outlives the
// vault key. It never waits for an exchange in flight: an entry such an
// exchange holds is zeroed once the exchange returns, and the exchange's
// token is dropped (ErrCleared).
func (x *Exchanger) Clear() { x.sf.Clear() }

// Forget drops token if key still holds it, since Google refused it before it
// was due, so the next Token exchanges the root again.
func (x *Exchanger) Forget(key string, token []byte) { x.sf.Forget(key, token) }

func (x *Exchanger) exchange(ctx context.Context, root Root, scopes []string, now time.Time) ([]byte, time.Duration, Grant, error) {
	form := url.Values{}
	switch root.Kind {
	case KindAuthorizedUser:
		form.Set("grant_type", "refresh_token")
		form.Set("client_id", root.ClientID)
		form.Set("client_secret", root.ClientSecret)
		form.Set("refresh_token", root.RefreshToken)
		if len(scopes) > 0 {
			form.Set("scope", strings.Join(scopes, " "))
		}
	case KindServiceAccount:
		if len(scopes) == 0 {
			scopes = []string{Scope}
		}
		jwt, err := assertion(root, scopes, now)
		if err != nil {
			return nil, 0, Grant{}, fmt.Errorf("%w: %v", ErrExchange, err)
		}
		form.Set("grant_type", jwtGrant)
		form.Set("assertion", jwt)
	default:
		return nil, 0, Grant{}, fmt.Errorf("%w: root kind %q", ErrExchange, root.Kind)
	}
	// The form holds the root's secret members as Go strings, which cannot be
	// zeroed; they live until the collector takes them.
	body := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.URL, strings.NewReader(body))
	if err != nil {
		return nil, 0, Grant{}, fmt.Errorf("%w: %v", ErrExchange, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := x.Client.Do(req)
	if err != nil {
		// The error names the URL only; the form never enters it.
		return nil, 0, Grant{}, fmt.Errorf("%w: %v", ErrExchange, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	defer clear(data)
	if err != nil || len(data) > maxAnswer {
		return nil, 0, Grant{}, fmt.Errorf("%w: unreadable answer", ErrExchange)
	}
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		return nil, 0, Grant{}, ErrRootRefused
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, Grant{}, fmt.Errorf("%w: status %d", ErrExchange, resp.StatusCode)
	}
	token, ttl, err := parseAnswer(data)
	if err != nil {
		return nil, 0, Grant{}, err
	}
	return token, ttl, parseGrant(data, root.ClientID), nil
}

// parseAnswer reads Google's token answer: a bearer access token of printable
// ASCII and a lifetime of 60 s to 24 h, given as a number or a decimal string.
// The token stays in bytes, so the caller can zero it.
func parseAnswer(data []byte) ([]byte, time.Duration, error) {
	var a struct {
		AccessToken json.RawMessage `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		TokenType   string          `json:"token_type"`
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, 0, fmt.Errorf("%w: answer is not JSON", ErrExchange)
	}
	defer clear(a.AccessToken)
	t := a.AccessToken
	if !strings.EqualFold(a.TokenType, "Bearer") || len(t) < 3 || len(t) > maxToken+2 || t[0] != '"' || t[len(t)-1] != '"' || !printable(t[1:len(t)-1]) {
		return nil, 0, fmt.Errorf("%w: answer holds no bearer token", ErrExchange)
	}
	s := strings.Trim(string(a.ExpiresIn), `"`)
	secs, err := strconv.Atoi(s)
	if err != nil || secs < 60 || secs > 86400 {
		return nil, 0, fmt.Errorf("%w: expires_in is not 60 to 86400", ErrExchange)
	}
	return bytes.Clone(t[1 : len(t)-1]), time.Duration(secs) * time.Second, nil
}

// parseGrant reads the scopes and the account of Google's token answer data to
// a client. The id token came from Google over TLS in answer to the root's own
// client, so its signature needs no check (OpenID Connect Core §3.1.3.7).
func parseGrant(data []byte, clientID string) Grant {
	var a struct {
		Scope   string `json:"scope"`
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(data, &a) != nil {
		return Grant{}
	}
	g := Grant{Scopes: slices.Compact(slices.Sorted(slices.Values(strings.Fields(a.Scope))))}
	parts := strings.Split(a.IDToken, ".")
	if len(parts) != 3 {
		return g
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return g
	}
	var claims struct {
		Aud      string `json:"aud"`
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	if json.Unmarshal(payload, &claims) == nil && claims.Aud == clientID && claims.Verified {
		g.Account = claims.Email
	}
	return g
}

// printable reports whether b is printable ASCII with no space, quote or
// backslash, so a JSON string of it needs no escape.
func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// assertion is the RS256 JWT a service account sends for the JWT-bearer grant:
// issuer the client email, audience TokenURL, scope scopes, one hour.
func assertion(root Root, scopes []string, now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": root.PrivateKeyID})
	if err != nil {
		return "", err
	}
	iat := now.Unix()
	claims, err := json.Marshal(struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}{root.ClientEmail, strings.Join(scopes, " "), TokenURL, iat, iat + 3600})
	if err != nil {
		return "", err
	}
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, root.PrivateKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}
