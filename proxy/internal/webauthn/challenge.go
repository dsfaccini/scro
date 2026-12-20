package webauthn

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

const (
	// ChallengeTTL is how long an issued nonce stays redeemable.
	ChallengeTTL = 5 * time.Minute
	// nonceTimeSize, nonceRandomSize and the 32-byte HMAC make up a nonce (docs/formats.md).
	nonceTimeSize   = 8
	nonceRandomSize = 16
	nonceSize       = nonceTimeSize + nonceRandomSize + sha256.Size
	// nonceDomain and challengeDomain are signed domain labels kept across the scro rename.
	nonceDomain     = "egress-broker/v1/nonce"
	challengeDomain = "egress-broker/v1/challenge"
	// ResetNonceDomain is the distinct outer HMAC domain for vault.reset_enroll nonces.
	ResetNonceDomain = "scro/v1/reset-nonce"
)

var (
	ErrUnknownNonce        = errors.New("nonce not issued here or already redeemed")
	ErrNonceExpired        = errors.New("nonce expired")
	ErrCapExpired          = errors.New("challenge cap deadline expired")
	errMalformedBase64URL  = errors.New("not base64url without padding")
	strictBase64URLEncoder = base64.RawURLEncoding.Strict()
)

// Base64URL is binary data that JSON carries as base64url without padding.
type Base64URL []byte

func (b Base64URL) MarshalJSON() ([]byte, error) {
	return appendString(nil, strictBase64URLEncoder.EncodeToString(b)), nil
}

func (b *Base64URL) UnmarshalJSON(data []byte) error {
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errMalformedBase64URL
	}
	out, err := strictBase64URLEncoder.DecodeString(string(data[1 : len(data)-1]))
	if err != nil {
		return errors.Join(errMalformedBase64URL, err)
	}
	*b = out
	return nil
}

// ChallengeFor computes SHA-256(domain ‖ 0x00 ‖ canonical action ‖ 0x00 ‖ nonce).
// action may be any JSON encoding of the action; it is canonicalized first.
func ChallengeFor(action, nonce []byte) ([]byte, error) {
	canonical, err := CanonicalAction(action)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(challengeDomain))
	h.Write([]byte{0})
	h.Write(canonical)
	h.Write([]byte{0})
	h.Write(nonce)
	return h.Sum(nil), nil
}

// Issued is the response to POST /v1/challenges.
type Issued struct {
	Nonce     Base64URL `json:"nonce"`
	Challenge Base64URL `json:"challenge"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Challenges issues stateless nonces and redeems each at most once (D77). A
// nonce is ts ‖ random ‖ HMAC(server key, kind ‖ ts ‖ random), so issuing
// stores nothing. Only a redeem whose verification passed records the nonce as
// used, so whoever cannot produce a valid assertion cannot grow the used set.
type Challenges struct {
	key []byte // random per process
	now func() time.Time

	mu   sync.Mutex
	used map[string]time.Time // nonce → expiry
}

// NewChallenges returns a nonce issuer with a fresh random server key that
// reads time from now.
func NewChallenges(now func() time.Time) *Challenges {
	key := make([]byte, 32)
	rand.Read(key)
	return &Challenges{key: key, now: now, used: map[string]time.Time{}}
}

// Issue returns a fresh nonce and the challenge for action.
func (c *Challenges) Issue(action []byte) (Issued, error) {
	kind, err := actionKind(action)
	if err != nil {
		return Issued{}, err
	}
	issuedAt := c.now()
	nonce := make([]byte, nonceTimeSize, nonceSize)
	binary.BigEndian.PutUint64(nonce, uint64(issuedAt.UnixNano()))
	nonce = append(nonce, make([]byte, nonceRandomSize)...)
	rand.Read(nonce[nonceTimeSize:])
	nonce = append(nonce, c.mac(kind, nonce)...)
	challenge, err := ChallengeFor(action, nonce)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Nonce: nonce, Challenge: challenge, ExpiresAt: issuedAt.Add(ChallengeTTL)}, nil
}

// Redeem checks that nonce was issued by c for action's kind, is fresh and was
// not used, recomputes the challenge from action (the action the caller is
// about to apply) and passes it to verify. Only when verify returns nil is the
// nonce recorded as used; a failed verification leaves it redeemable until it
// expires.
func (c *Challenges) Redeem(action, nonce []byte, verify func(challenge []byte) error) error {
	kind, err := actionKind(action)
	if err != nil {
		return err
	}
	issuedAt, err := c.IssuedAt(kind, nonce)
	if err != nil {
		return err
	}
	expiresAt := issuedAt.Add(ChallengeTTL)
	challenge, err := ChallengeFor(action, nonce)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !now.Before(expiresAt) {
		return ErrNonceExpired
	}
	if _, used := c.used[string(nonce)]; used {
		return ErrUnknownNonce
	}
	if err := verify(challenge); err != nil {
		return err
	}
	for n, exp := range c.used {
		if !now.Before(exp) {
			delete(c.used, n)
		}
	}
	c.used[string(nonce)] = expiresAt
	return nil
}

// IssuedAt returns the authenticated issue time of a nonce for kind.
func (c *Challenges) IssuedAt(kind string, nonce []byte) (time.Time, error) {
	if len(nonce) != nonceSize || !hmac.Equal(c.mac(kind, nonce[:nonceTimeSize+nonceRandomSize]), nonce[nonceTimeSize+nonceRandomSize:]) {
		return time.Time{}, ErrUnknownNonce
	}
	return time.Unix(0, int64(binary.BigEndian.Uint64(nonce))), nil
}

// IssueWithContext issues a context-bound stateless nonce under a distinct outer
// domain ("domain\0kind\0context\0ts_be64_ns\0rand16" without a null between ts and rand)
// while keeping ChallengeFor(action, nonce) unchanged. If capExpiresAt is non-zero
// and earlier than issuedAt+ChallengeTTL, the returned ExpiresAt is capped at capExpiresAt.
func (c *Challenges) IssueWithContext(action []byte, domain string, context []byte, capExpiresAt time.Time) (Issued, error) {
	kind, err := actionKind(action)
	if err != nil {
		return Issued{}, err
	}
	issuedAt := c.now()
	nonce := make([]byte, nonceTimeSize, nonceSize)
	binary.BigEndian.PutUint64(nonce, uint64(issuedAt.UnixNano()))
	nonce = append(nonce, make([]byte, nonceRandomSize)...)
	rand.Read(nonce[nonceTimeSize:])
	nonce = append(nonce, c.macWithContext(domain, kind, context, nonce)...)
	challenge, err := ChallengeFor(action, nonce)
	if err != nil {
		return Issued{}, err
	}
	expiresAt := issuedAt.Add(ChallengeTTL)
	if !capExpiresAt.IsZero() && capExpiresAt.Before(expiresAt) {
		expiresAt = capExpiresAt
	}
	return Issued{Nonce: nonce, Challenge: challenge, ExpiresAt: expiresAt}, nil
}

// RedeemWithContext verifies a context-bound nonce issued under domain+context,
// enforcing exclusive deadlines at BOTH capExpiresAt (ErrCapExpired) and
// issuedAt+ChallengeTTL (ErrNonceExpired), then runs verify and marks the nonce used.
func (c *Challenges) RedeemWithContext(action, nonce []byte, domain string, context []byte, capExpiresAt time.Time, verify func(challenge []byte) error) error {
	kind, err := actionKind(action)
	if err != nil {
		return err
	}
	if len(nonce) != nonceSize || !hmac.Equal(c.macWithContext(domain, kind, context, nonce[:nonceTimeSize+nonceRandomSize]), nonce[nonceTimeSize+nonceRandomSize:]) {
		return ErrUnknownNonce
	}
	issuedAt := time.Unix(0, int64(binary.BigEndian.Uint64(nonce)))
	ordinaryExpiry := issuedAt.Add(ChallengeTTL)
	challenge, err := ChallengeFor(action, nonce)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !capExpiresAt.IsZero() && !now.Before(capExpiresAt) {
		return ErrCapExpired
	}
	if !now.Before(ordinaryExpiry) {
		return ErrNonceExpired
	}
	if _, used := c.used[string(nonce)]; used {
		return ErrUnknownNonce
	}
	if err := verify(challenge); err != nil {
		return err
	}
	usedExp := ordinaryExpiry
	if !capExpiresAt.IsZero() && capExpiresAt.Before(usedExp) {
		usedExp = capExpiresAt
	}
	for n, exp := range c.used {
		if !now.Before(exp) {
			delete(c.used, n)
		}
	}
	c.used[string(nonce)] = usedExp
	return nil
}

// macWithContext is HMAC(server key, domain ‖ 0x00 ‖ kind ‖ 0x00 ‖ context ‖ 0x00 ‖ ts ‖ random).
func (c *Challenges) macWithContext(domain, kind string, context, tsRandom []byte) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write(context)
	m.Write([]byte{0})
	m.Write(tsRandom)
	return m.Sum(nil)
}

// mac is HMAC(server key, domain ‖ 0x00 ‖ kind ‖ 0x00 ‖ ts ‖ random).
func (c *Challenges) mac(kind string, tsRandom []byte) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(nonceDomain))
	m.Write([]byte{0})
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write(tsRandom)
	return m.Sum(nil)
}

func actionKind(action []byte) (string, error) {
	canonical, err := CanonicalAction(action)
	if err != nil {
		return "", err
	}
	var head struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(canonical, &head); err != nil {
		return "", errors.Join(ErrNotCanonicalizable, err)
	}
	return head.Kind, nil
}
