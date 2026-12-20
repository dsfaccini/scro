// Package gcp is what the proxy process knows about Google Cloud: the Google
// host table, the Google root, the exchange for Google access tokens, the
// token endpoint answer and the checks before the gate
// (docs/design/google-cloud.md).
package gcp

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// Gate is the gate id a credential on a host of the Google host table carries.
const Gate = "gcp"

// TokenURL is the one URL the proxy process sends grants to, whatever a root
// names (docs/design/google-cloud.md §2.1).
const TokenURL = "https://oauth2.googleapis.com/token"

// MaxRootBytes bounds a Google root, the JSON file Google issued.
const MaxRootBytes = 8 << 10

// Kind is a Google root's `type`.
type Kind string

const (
	// KindAuthorizedUser is the file `gcloud auth application-default login`
	// writes: a refresh token and the OAuth client it was issued to.
	KindAuthorizedUser Kind = "authorized_user"
	// KindServiceAccount is a service account key file.
	KindServiceAccount Kind = "service_account"
)

// Root is a parsed Google root. It holds secret members; the caller clears
// the secret it was parsed from when the request is done, and drops the Root.
type Root struct {
	Kind Kind
	// authorized_user
	ClientID     string
	ClientSecret string
	RefreshToken string
	// service_account
	ClientEmail  string
	PrivateKeyID string
	PrivateKey   *rsa.PrivateKey
	privateKey   string
}

// ErrRoot is the error ParseRoot wraps for every root it refuses.
var ErrRoot = errors.New("not a Google root scro takes")

// ParseRoot checks secret, a Google root, and returns it parsed. It takes only
// the two kinds, refuses a `token_uri` other than TokenURL and a
// `universe_domain` other than googleapis.com, and ignores the other members
// Google's files carry.
func ParseRoot(secret []byte) (Root, error) {
	if len(secret) == 0 || len(secret) > MaxRootBytes {
		return Root{}, fmt.Errorf("%w: a root is 1 to %d bytes", ErrRoot, MaxRootBytes)
	}
	var m map[string]json.RawMessage
	d := json.NewDecoder(bytes.NewReader(secret))
	if err := d.Decode(&m); err != nil || d.More() {
		return Root{}, fmt.Errorf("%w: not one JSON object", ErrRoot)
	}
	str := func(name string, required bool) (string, error) {
		raw, ok := m[name]
		if !ok {
			if required {
				return "", fmt.Errorf("%w: no %s", ErrRoot, name)
			}
			return "", nil
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", fmt.Errorf("%w: %s is not a string", ErrRoot, name)
		}
		if required && s == "" {
			return "", fmt.Errorf("%w: %s is empty", ErrRoot, name)
		}
		return s, nil
	}
	kind, err := str("type", true)
	if err != nil {
		return Root{}, err
	}
	if uri, err := str("token_uri", false); err != nil {
		return Root{}, err
	} else if uri != "" && uri != TokenURL {
		return Root{}, fmt.Errorf("%w: token_uri is not %s", ErrRoot, TokenURL)
	}
	if u, err := str("universe_domain", false); err != nil {
		return Root{}, err
	} else if u != "" && u != "googleapis.com" {
		return Root{}, fmt.Errorf("%w: universe_domain is not googleapis.com", ErrRoot)
	}
	r := Root{Kind: Kind(kind)}
	switch r.Kind {
	case KindAuthorizedUser:
		for _, f := range []struct {
			name string
			dst  *string
		}{{"client_id", &r.ClientID}, {"client_secret", &r.ClientSecret}, {"refresh_token", &r.RefreshToken}} {
			if *f.dst, err = str(f.name, true); err != nil {
				return Root{}, err
			}
		}
	case KindServiceAccount:
		if r.ClientEmail, err = str("client_email", true); err != nil {
			return Root{}, err
		}
		if r.PrivateKeyID, err = str("private_key_id", true); err != nil {
			return Root{}, err
		}
		if r.privateKey, err = str("private_key", true); err != nil {
			return Root{}, err
		}
		if r.PrivateKey, err = parseKey(r.privateKey); err != nil {
			return Root{}, err
		}
	default:
		return Root{}, fmt.Errorf("%w: type %q; scro takes %s or %s", ErrRoot, kind, KindAuthorizedUser, KindServiceAccount)
	}
	return r, nil
}

// parseKey reads a service account's private key: one PKCS #8 RSA key in PEM.
func parseKey(s string) (*rsa.PrivateKey, error) {
	b, rest := pem.Decode([]byte(s))
	if b == nil || b.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: private_key is not one PKCS #8 PEM block", ErrRoot)
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: private_key does not parse", ErrRoot)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok || rk.N.BitLen() < 2048 {
		return nil, fmt.Errorf("%w: private_key is not an RSA key of 2048 bits or more", ErrRoot)
	}
	return rk, nil
}

// Secrets returns the root's members the scrub takes: an authorized_user's
// client secret and refresh token. A service account's private key never
// leaves the proxy process, not even to Google, which sees only the JWT it
// signs, and its PEM's newlines would make the scrub hold back about 1.7 KB
// of every streamed answer (scrubReader.holdBack), so it is left out.
func (r Root) Secrets() [][]byte {
	var out [][]byte
	for _, s := range []string{r.ClientSecret, r.RefreshToken} {
		if s != "" {
			out = append(out, []byte(s))
		}
	}
	return out
}
