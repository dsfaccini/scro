package azure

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

// LoginURL is the origin of Entra's token endpoint. A root names only a
// tenant, a GUID, so no root can send a grant to another host.
const LoginURL = "https://" + TokenHost

const (
	// maxAnswer bounds Entra's token answer.
	maxAnswer = 64 << 10
	// maxToken bounds an access token. Entra puts up to 200 group ids in one.
	maxToken      = 16 << 10
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// assertionLife is how long a signed assertion holds.
	assertionLife = 5 * time.Minute
)

var (
	// ErrRootRefused is a 400 or 401 from Entra's token endpoint: the client
	// secret or certificate is expired, removed or wrong.
	ErrRootRefused = errors.New("entra refused the stored root")
	// ErrExchange is any other failed exchange.
	ErrExchange = errors.New("could not get an Azure access token")
	// ErrCleared: the tokens were cleared, as the vault's window closed,
	// while the request held or fetched one.
	ErrCleared = oauthcache.ErrCleared
)

// Exchanger gets Entra access tokens from roots and keeps them in memory, one
// per key and audience, until five minutes before they expire or until Clear.
// It is safe for concurrent use; one exchange runs at a time per token.
type Exchanger struct {
	// Client sends the grants. Its transport reaches Entra directly.
	Client *http.Client
	// URL is LoginURL; tests point it at a fake.
	URL string
	Now func() time.Time

	sf oauthcache.Singleflight
}

// NewExchanger returns an Exchanger that sends grants to LoginURL with client.
func NewExchanger(client *http.Client, now func() time.Time) *Exchanger {
	return &Exchanger{Client: client, URL: LoginURL, Now: now}
}

// Token returns a copy of the access token for audience under key, which
// names one credential and its stamp, exchanging root for a new one when none
// is held or it is due. The caller clears the copy when the request is done.
func (x *Exchanger) Token(ctx context.Context, key string, audience Audience, root Root) ([]byte, error) {
	return x.sf.GetWithClock(ctx, key+"\x00"+string(audience), x.Now, func(ctx context.Context, now time.Time) ([]byte, time.Duration, error) {
		return x.exchange(ctx, audience, root, now)
	})
}

// Clear zeroes and drops every held token. The proxy process calls it when the
// vault's window closes, under the vault's lock, so no token outlives the
// vault key. It never waits for an exchange in flight, whose token is dropped
// once the exchange returns (ErrCleared).
func (x *Exchanger) Clear() { x.sf.Clear() }

func (x *Exchanger) exchange(ctx context.Context, audience Audience, root Root, now time.Time) ([]byte, time.Duration, error) {
	path := "/" + root.TenantID + "/oauth2/v2.0/token"
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", root.ClientID)
	form.Set("scope", string(audience)+"/.default")
	switch root.Kind {
	case KindClientSecret:
		form.Set("client_secret", root.ClientSecret)
	case KindCertificate:
		jwt, err := assertion(root, LoginURL+path, now)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", ErrExchange, err)
		}
		form.Set("client_assertion_type", assertionType)
		form.Set("client_assertion", jwt)
	default:
		return nil, 0, fmt.Errorf("%w: root kind %q", ErrExchange, root.Kind)
	}
	// The form holds the client secret as a Go string, which cannot be zeroed;
	// it lives until the collector takes it.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.URL+path, strings.NewReader(form.Encode()))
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
	token, life, err := oauthcache.ParseTokenAnswer(data, maxToken)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrExchange, err)
	}
	return token, life, nil
}

// assertion is the PS256 JWT a service principal with a certificate sends in
// place of a client secret: issuer and subject the client id, audience the
// token endpoint.
// https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
func assertion(root Root, audience string, now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	thumbprint := sha256.Sum256(root.Certificate.Raw)
	header, err := json.Marshal(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": enc.EncodeToString(thumbprint[:])})
	if err != nil {
		return "", err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	claims, err := json.Marshal(struct {
		Aud string `json:"aud"`
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		JTI string `json:"jti"`
		Nbf int64  `json:"nbf"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{audience, root.ClientID, root.ClientID, enc.EncodeToString(id[:]), now.Unix(), now.Unix(), now.Add(assertionLife).Unix()})
	if err != nil {
		return "", err
	}
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPSS(rand.Reader, root.PrivateKey, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}
