package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"
)

// The relay token's layout (push-relay.md §1):
// base64url(0x01 || nonce || AES-256-GCM(key, nonce, plaintext, aad)).
const (
	tokenVersion   = 0x01
	tokenNonceSize = 12
)

var tokenAAD = []byte("scro relay token v1")

// tokenClaims is the relay token's plaintext.
type tokenClaims struct {
	DeviceToken string `json:"t"`
	Environment string `json:"e"`
	Kind        string `json:"k"`
	Expiry      int64  `json:"x"`
}

// errTokenExpired covers a relay token that does not open and one whose
// expiry has passed: /v1/send answers both 403 expired.
var errTokenExpired = errors.New("relay token does not open or has expired")

type tokenSealer struct{ aead cipher.AEAD }

func newTokenSealer(key []byte) (tokenSealer, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return tokenSealer{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return tokenSealer{}, err
	}
	return tokenSealer{aead: aead}, nil
}

func (s tokenSealer) seal(c tokenClaims) (string, error) {
	plaintext, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	out := make([]byte, 1+tokenNonceSize, 1+tokenNonceSize+len(plaintext)+s.aead.Overhead())
	out[0] = tokenVersion
	nonce := out[1:]
	rand.Read(nonce)
	return b64url.EncodeToString(s.aead.Seal(out, nonce, plaintext, tokenAAD)), nil
}

func (s tokenSealer) open(token string, now time.Time) (tokenClaims, error) {
	raw, err := decodeCanonical(token)
	if err != nil || len(raw) < 1+tokenNonceSize+s.aead.Overhead() || raw[0] != tokenVersion {
		return tokenClaims{}, errTokenExpired
	}
	plaintext, err := s.aead.Open(nil, raw[1:1+tokenNonceSize], raw[1+tokenNonceSize:], tokenAAD)
	if err != nil {
		return tokenClaims{}, errTokenExpired
	}
	var c tokenClaims
	if json.Unmarshal(plaintext, &c) != nil || !validDeviceToken(c.DeviceToken) || apnsHosts[c.Environment] == "" {
		return tokenClaims{}, errTokenExpired
	}
	if !now.Before(time.Unix(c.Expiry, 0)) {
		return tokenClaims{}, errTokenExpired
	}
	return c, nil
}

var errNotCanonical = errors.New("not the canonical base64url of its bytes")

// decodeCanonical decodes base64url without padding and refuses any string
// that is not the encoding of its bytes. Go's decoder skips CR and LF even
// in Strict mode, so without this check one relay token or notice has many
// spellings.
func decodeCanonical(s string) ([]byte, error) {
	raw, err := b64url.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if b64url.EncodeToString(raw) != s {
		return nil, errNotCanonical
	}
	return raw, nil
}

// validDeviceToken holds for an APNs device token as push-relay.md §2 takes
// it: lowercase hex, 64 to 200 characters, whole bytes.
func validDeviceToken(t string) bool {
	if len(t) < 64 || len(t) > 200 || len(t)%2 != 0 {
		return false
	}
	for _, c := range []byte(t) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
