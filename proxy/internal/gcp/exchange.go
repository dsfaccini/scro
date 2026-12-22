package gcp

import (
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
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/oauthcache"
)

// Scope is the one scope the proxy process asks for. The gate and the
// identity's IAM roles narrow what a request can do (docs/design/google-cloud.md §2.2).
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
// it is due. The caller clears the copy when the request is done.
func (x *Exchanger) Token(ctx context.Context, key string, root Root) ([]byte, error) {
	return x.sf.GetWithClock(ctx, key, x.Now, func(ctx context.Context, now time.Time) ([]byte, time.Duration, error) {
		return x.exchange(ctx, root, now)
	})
}

// Clear zeroes and drops every held token. The proxy process calls it when the
// vault's window closes, under the vault's lock, so no token outlives the
// vault key. It never waits for an exchange in flight: an entry such an
// exchange holds is zeroed once the exchange returns, and the exchange's
// token is dropped (ErrCleared).
func (x *Exchanger) Clear() { x.sf.Clear() }

func (x *Exchanger) exchange(ctx context.Context, root Root, now time.Time) ([]byte, time.Duration, error) {
	form := url.Values{}
	switch root.Kind {
	case KindAuthorizedUser:
		form.Set("grant_type", "refresh_token")
		form.Set("client_id", root.ClientID)
		form.Set("client_secret", root.ClientSecret)
		form.Set("refresh_token", root.RefreshToken)
	case KindServiceAccount:
		jwt, err := assertion(root, now)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", ErrExchange, err)
		}
		form.Set("grant_type", jwtGrant)
		form.Set("assertion", jwt)
	default:
		return nil, 0, fmt.Errorf("%w: root kind %q", ErrExchange, root.Kind)
	}
	// The form holds the root's secret members as Go strings, which cannot be
	// zeroed; they live until the collector takes them.
	body := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.URL, strings.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrExchange, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := x.Client.Do(req)
	if err != nil {
		// The error names the URL only; the form never enters it.
		return nil, 0, fmt.Errorf("%w: %v", ErrExchange, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	defer clear(data)
	if err != nil || len(data) > maxAnswer {
		return nil, 0, fmt.Errorf("%w: unreadable answer", ErrExchange)
	}
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		return nil, 0, ErrRootRefused
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("%w: status %d", ErrExchange, resp.StatusCode)
	}
	return parseAnswer(data)
}

// parseAnswer reads Google's token answer (oauthcache.ParseTokenAnswer).
func parseAnswer(data []byte) ([]byte, time.Duration, error) {
	token, life, err := oauthcache.ParseTokenAnswer(data, maxToken)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrExchange, err)
	}
	return token, life, nil
}

// assertion is the RS256 JWT a service account sends for the JWT-bearer grant:
// issuer the client email, audience TokenURL, scope Scope, one hour.
func assertion(root Root, now time.Time) (string, error) {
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
	}{root.ClientEmail, Scope, TokenURL, iat, iat + 3600})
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
