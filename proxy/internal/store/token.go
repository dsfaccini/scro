package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const tokenPrefix = "scro_"

var ErrMalformedToken = errors.New("malformed machine token")

// NewTokenSecret returns a fresh token id and secret (docs/formats.md, Capability token).
func NewTokenSecret() (id string, secret []byte, err error) {
	idBytes := make([]byte, 8)
	secret = make([]byte, 32)
	if _, err := rand.Read(idBytes); err != nil {
		return "", nil, err
	}
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	return base64.RawURLEncoding.EncodeToString(idBytes), secret, nil
}

// FormatToken renders the capability token the agent machine puts in its proxy URL.
func FormatToken(id string, secret []byte) string {
	return tokenPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(secret)
}

// ParseToken splits "scro_{id}_{secret}".
func ParseToken(s string) (id string, secret []byte, err error) {
	rest, ok := strings.CutPrefix(s, tokenPrefix)
	if !ok {
		return "", nil, ErrMalformedToken
	}
	// The id is 11 base64url characters, which may themselves contain "_".
	const idLen = 11
	if len(rest) < idLen+2 || rest[idLen] != '_' {
		return "", nil, ErrMalformedToken
	}
	secret, err = base64.RawURLEncoding.DecodeString(rest[idLen+1:])
	if err != nil || len(secret) != 32 {
		return "", nil, ErrMalformedToken
	}
	return rest[:idLen], secret, nil
}

// HashSecret is what the store keeps in place of a token secret.
func HashSecret(secret []byte) []byte {
	h := sha256.Sum256(secret)
	return h[:]
}

// SecretMatches reports whether secret is this token's, whatever its expiry
// and address.
func (t Token) SecretMatches(secret []byte) bool {
	return subtle.ConstantTimeCompare(HashSecret(secret), t.SecretHash) == 1
}

// Authenticates reports whether secret is this token's and the token has not
// expired at now, whatever the address.
func (t Token) Authenticates(secret []byte, now time.Time) bool {
	return t.SecretMatches(secret) && now.Before(t.ExpiresAt)
}

// Accepts reports whether secret authenticates this token from addr at now.
// A token that waits for its first use accepts no address until the proxy
// listener binds it (C159).
func (t Token) Accepts(secret []byte, now time.Time, addr netip.Addr) bool {
	if !t.Authenticates(secret, now) || t.BindFirstUse {
		return false
	}
	if len(t.SourceCIDRs) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, p := range t.SourceCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// FirstUsePrefix is the source CIDR a first use from addr binds (C159): the
// address itself for IPv4, its /64 for IPv6, where a host changes its address
// within one network.
func FirstUsePrefix(addr netip.Addr) (netip.Prefix, error) {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return netip.Prefix{}, errors.New("no address to bind")
	}
	if addr.Is4() {
		return addr.Prefix(32)
	}
	return addr.Prefix(64)
}

// Stamp is t's token stamp at now: lowercase hex of the first 16 bytes of
// SHA-256 over its record MAC's message, with one zero byte after it once t
// has expired. So the stamp changes whenever the record does, and when the
// token expires.
func (t Token) Stamp(now time.Time) (string, error) {
	msg, err := t.MACMessage()
	if err != nil {
		return "", err
	}
	if !now.Before(t.ExpiresAt) {
		msg = append(msg, 0)
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:16]), nil
}

// MayUse reports whether the token lists credentialID.
func (t Token) MayUse(credentialID string) bool {
	for _, id := range t.Credentials {
		if id == credentialID {
			return true
		}
	}
	return false
}

// CanonicalAgentID returns the token's agent id in lower case.
// Tokens stored before lowercasing keep their
// original AgentID so their record and state MACs still verify; callers use
// CanonicalAgentID wherever an agent id is compared, shown or forwarded.
func (t Token) CanonicalAgentID() string {
	return strings.ToLower(t.AgentID)
}
