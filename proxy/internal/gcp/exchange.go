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
	"strconv"
	"strings"
	"sync"
	"time"
)

// Scope is the one scope the proxy process asks for. The gate and the
// identity's IAM roles narrow what a request can do (docs/design/google-cloud.md §2.2).
const Scope = "https://www.googleapis.com/auth/cloud-platform"

const (
	// refreshBefore is how long before expiry the proxy process gets a new token.
	refreshBefore = 5 * time.Minute
	// retryAfter is how long a refused or failed exchange is not tried again.
	retryAfter = 30 * time.Second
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
	ErrCleared = errors.New("google tokens cleared")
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

	mu      sync.Mutex
	entries map[string]*entry
	// epoch counts the calls to Clear; a token fetched across one is dropped.
	epoch uint64
}

type entry struct {
	mu      sync.Mutex
	token   []byte
	expiry  time.Time
	failed  time.Time
	failure error
}

// NewExchanger returns an Exchanger that sends grants to TokenURL with client.
func NewExchanger(client *http.Client, now func() time.Time) *Exchanger {
	return &Exchanger{Client: client, URL: TokenURL, Now: now}
}

// Token returns a copy of the access token for key, which names one
// credential and its stamp, exchanging root for a new one when none is held or
// it is due. The caller clears the copy when the request is done.
func (x *Exchanger) Token(ctx context.Context, key string, root Root) ([]byte, error) {
	x.mu.Lock()
	if x.entries == nil {
		x.entries = map[string]*entry{}
	}
	e := x.entries[key]
	if e == nil {
		e = &entry{}
		x.entries[key] = e
	}
	epoch := x.epoch
	x.mu.Unlock()
	cleared := func() bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.epoch != epoch
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	now := x.Now()
	if e.token != nil && now.Add(refreshBefore).Before(e.expiry) {
		if cleared() {
			return nil, ErrCleared
		}
		return bytes.Clone(e.token), nil
	}
	if e.failure != nil && now.Sub(e.failed) < retryAfter {
		return nil, e.failure
	}
	token, life, err := x.exchange(ctx, root, now)
	if err != nil {
		// A request whose client left does not hold back the next one.
		if ctx.Err() == nil {
			e.failed, e.failure = now, err
		}
		return nil, err
	}
	// Clear ran while the exchange was out: its entry is gone, and this
	// token is not kept.
	if cleared() {
		clear(token)
		return nil, ErrCleared
	}
	clear(e.token)
	e.token, e.expiry, e.failure = token, now.Add(life), nil
	return bytes.Clone(token), nil
}

// Clear zeroes and drops every held token. The proxy process calls it when the
// vault's window closes, under the vault's lock, so no token outlives the
// vault key. It never waits for an exchange in flight: an entry such an
// exchange holds is zeroed once the exchange returns, and the exchange's
// token is dropped (ErrCleared).
func (x *Exchanger) Clear() {
	x.mu.Lock()
	entries := x.entries
	x.entries = nil
	x.epoch++
	x.mu.Unlock()
	for _, e := range entries {
		if e.mu.TryLock() {
			e.zero()
			e.mu.Unlock()
			continue
		}
		go func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.zero()
		}()
	}
}

func (e *entry) zero() {
	clear(e.token)
	e.token, e.expiry = nil, time.Time{}
}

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
