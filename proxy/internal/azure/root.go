// Package azure is what the proxy process knows about Azure: the host and
// audience table, the Azure root, the exchange for Entra access tokens, the
// token endpoint answer, the checks before the gate and the mint guard.
package azure

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Gate is the gate id a credential on a host of the Azure host table carries.
const Gate = "azure"

// MaxRootBytes bounds an Azure root.
const MaxRootBytes = 8 << 10

// maxClientSecret bounds a client secret.
const maxClientSecret = 1024

// Kind says how a service principal proves itself to Entra.
type Kind string

const (
	// KindClientSecret is a service principal's client secret.
	KindClientSecret Kind = "client_secret"
	// KindCertificate is a certificate and its private key.
	KindCertificate Kind = "certificate"
)

// Root is a parsed Azure root. It holds secret members; the caller clears the
// secret it was parsed from when the request is done, and drops the Root.
type Root struct {
	Kind Kind
	// TenantID and ClientID are lowercase GUIDs. They are not secrets.
	TenantID string
	ClientID string
	// ClientSecret is KindClientSecret's secret.
	ClientSecret string
	// PrivateKey and Certificate are KindCertificate's key pair.
	PrivateKey  *rsa.PrivateKey
	Certificate *x509.Certificate
}

// ErrRoot is the error ParseRoot wraps for every root it refuses.
var ErrRoot = errors.New("not an Azure root scro takes")

var guidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsGUID reports whether s is a lowercase GUID, the form a Root holds.
func IsGUID(s string) bool { return guidPattern.MatchString(s) }

// ParseRoot checks secret, an Azure root, and returns it parsed. A root is
// one JSON object with tenant_id and client_id, both GUIDs, and either
// client_secret, or private_key and certificate in PEM. It also takes the
// names `az ad sp create-for-rbac` prints: tenant, appId and password. Other
// members are ignored.
func ParseRoot(secret []byte) (Root, error) {
	if len(secret) == 0 || len(secret) > MaxRootBytes {
		return Root{}, fmt.Errorf("%w: a root is 1 to %d bytes", ErrRoot, MaxRootBytes)
	}
	var m map[string]json.RawMessage
	d := json.NewDecoder(bytes.NewReader(secret))
	if err := d.Decode(&m); err != nil || m == nil || d.More() {
		return Root{}, fmt.Errorf("%w: not one JSON object", ErrRoot)
	}
	// str reads the member called one of names, "" when none is there.
	str := func(names ...string) (string, error) {
		found := ""
		for _, name := range names {
			raw, ok := m[name]
			if !ok {
				continue
			}
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return "", fmt.Errorf("%w: %s is not a string", ErrRoot, name)
			}
			if s == "" {
				return "", fmt.Errorf("%w: %s is empty", ErrRoot, name)
			}
			if found != "" {
				return "", fmt.Errorf("%w: it holds both %s", ErrRoot, strings.Join(names, " and "))
			}
			found = s
		}
		return found, nil
	}
	var r Root
	var err error
	if r.TenantID, err = str("tenant_id", "tenant"); err != nil {
		return Root{}, err
	}
	if r.ClientID, err = str("client_id", "appId"); err != nil {
		return Root{}, err
	}
	r.TenantID, r.ClientID = strings.ToLower(r.TenantID), strings.ToLower(r.ClientID)
	if !IsGUID(r.TenantID) {
		return Root{}, fmt.Errorf("%w: tenant_id is not a GUID", ErrRoot)
	}
	if !IsGUID(r.ClientID) {
		return Root{}, fmt.Errorf("%w: client_id is not a GUID", ErrRoot)
	}
	if r.ClientSecret, err = str("client_secret", "password"); err != nil {
		return Root{}, err
	}
	key, err := str("private_key")
	if err != nil {
		return Root{}, err
	}
	cert, err := str("certificate")
	if err != nil {
		return Root{}, err
	}
	switch {
	case r.ClientSecret != "" && (key != "" || cert != ""):
		return Root{}, fmt.Errorf("%w: it holds both a client secret and a certificate", ErrRoot)
	case r.ClientSecret != "":
		if len(r.ClientSecret) > maxClientSecret || strings.ContainsFunc(r.ClientSecret, func(c rune) bool { return c < 0x21 || c > 0x7e }) {
			return Root{}, fmt.Errorf("%w: client_secret is not 1 to %d printable characters", ErrRoot, maxClientSecret)
		}
		r.Kind = KindClientSecret
		return r, nil
	case key == "" && cert == "":
		return Root{}, fmt.Errorf("%w: no client_secret, and no private_key with its certificate", ErrRoot)
	case key == "":
		return Root{}, fmt.Errorf("%w: no private_key for the certificate", ErrRoot)
	case cert == "":
		return Root{}, fmt.Errorf("%w: no certificate for the private_key", ErrRoot)
	}
	if r.PrivateKey, err = parseKey(key); err != nil {
		return Root{}, err
	}
	if r.Certificate, err = parseCertificate(cert); err != nil {
		return Root{}, err
	}
	if !r.PrivateKey.PublicKey.Equal(r.Certificate.PublicKey) {
		return Root{}, fmt.Errorf("%w: the certificate is not for the private_key", ErrRoot)
	}
	r.Kind = KindCertificate
	return r, nil
}

// parseKey reads one RSA private key in PEM, PKCS #8 or PKCS #1.
func parseKey(s string) (*rsa.PrivateKey, error) {
	b, rest := pem.Decode([]byte(s))
	if b == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: private_key is not one PEM block", ErrRoot)
	}
	var rk *rsa.PrivateKey
	switch b.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: private_key does not parse", ErrRoot)
		}
		var ok bool
		if rk, ok = k.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("%w: private_key is not an RSA key", ErrRoot)
		}
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: private_key does not parse", ErrRoot)
		}
		rk = k
	default:
		return nil, fmt.Errorf("%w: private_key is not an unencrypted PEM private key", ErrRoot)
	}
	if rk.N.BitLen() < 2048 {
		return nil, fmt.Errorf("%w: private_key is not an RSA key of 2048 bits or more", ErrRoot)
	}
	return rk, nil
}

func parseCertificate(s string) (*x509.Certificate, error) {
	b, rest := pem.Decode([]byte(s))
	if b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: certificate is not one PEM certificate", ErrRoot)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: certificate does not parse", ErrRoot)
	}
	return c, nil
}

// Secrets returns the root's members the scrub takes: the client secret. A
// private key never leaves the proxy process; Entra sees only the JWT it signs.
func (r Root) Secrets() [][]byte {
	if r.ClientSecret == "" {
		return nil
	}
	return [][]byte{[]byte(r.ClientSecret)}
}
