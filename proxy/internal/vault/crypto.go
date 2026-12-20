package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

// KeySize is the size of the vault key, the KEK and a PRF output.
const KeySize = 32

// The egress-broker/v1/ strings are signed domain labels kept across the scro rename.
const (
	kekInfo          = "egress-broker/v1/kek"
	recordMACInfo    = "egress-broker/v1/record-mac"
	vaultKeyAAD      = "egress-broker/v1/vault-key"
	checkText        = "egress-broker/v1/check"
	credentialPrefix = "egress-broker/v1/credential:"
	nonceSize        = 12
	tagSize          = 16
)

var (
	ErrKeySize = errors.New("key must be 32 bytes")
	// ErrDoesNotOpen means a blob does not authenticate under the key and AAD given.
	ErrDoesNotOpen = errors.New("ciphertext does not open")
)

// DeriveKEK derives the KEK from a passkey's PRF output (docs/formats.md, "Vault crypto").
// In production the vault page does this; the proxy process never sees a PRF output.
func DeriveKEK(prfOutput []byte) ([]byte, error) {
	if len(prfOutput) != KeySize {
		return nil, ErrKeySize
	}
	return hkdf.Key(sha256.New, prfOutput, nil, kekInfo, KeySize)
}

// WrapVaultKey seals the vault key under a KEK. The vault page does this in production.
func WrapVaultKey(kek, vaultKey []byte) ([]byte, error) {
	return wrapVaultKey(rand.Reader, kek, vaultKey)
}

func wrapVaultKey(random io.Reader, kek, vaultKey []byte) ([]byte, error) {
	if len(vaultKey) != KeySize {
		return nil, ErrKeySize
	}
	return seal(random, kek, vaultKey, []byte(vaultKeyAAD))
}

// UnwrapVaultKey opens a wrapped vault key with a KEK. The vault page does this in production.
func UnwrapVaultKey(kek, wrapped []byte) ([]byte, error) {
	key, err := open(kek, wrapped, []byte(vaultKeyAAD))
	if err != nil {
		return nil, err
	}
	if len(key) != KeySize {
		clear(key)
		return nil, ErrKeySize
	}
	return key, nil
}

// SealVaultCheck returns the vault check for a vault key. The vault page does this at setup.
func SealVaultCheck(vaultKey []byte) ([]byte, error) {
	return sealVaultCheck(rand.Reader, vaultKey)
}

func sealVaultCheck(random io.Reader, vaultKey []byte) ([]byte, error) {
	return seal(random, vaultKey, []byte(checkText), []byte(checkText))
}

// SealCredential encrypts a secret for credentialID. The vault page does this before upload.
func SealCredential(vaultKey []byte, credentialID string, secret []byte) ([]byte, error) {
	return sealCredential(rand.Reader, vaultKey, credentialID, secret)
}

func sealCredential(random io.Reader, vaultKey []byte, credentialID string, secret []byte) ([]byte, error) {
	return seal(random, vaultKey, secret, credentialAAD(credentialID))
}

func credentialAAD(credentialID string) []byte {
	return []byte(credentialPrefix + credentialID)
}

func openVaultCheck(vaultKey, check []byte) error {
	text, err := open(vaultKey, check, []byte(checkText))
	if err != nil {
		return err
	}
	if string(text) != checkText {
		return ErrDoesNotOpen
	}
	return nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal returns nonce ‖ ciphertext ‖ tag, reading the nonce from random.
func seal(random io.Reader, key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize, nonceSize+len(plaintext)+tagSize)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func open(key, blob, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < nonceSize+tagSize {
		return nil, ErrDoesNotOpen
	}
	plaintext, err := gcm.Open(nil, blob[:nonceSize], blob[nonceSize:], aad)
	if err != nil {
		return nil, ErrDoesNotOpen
	}
	return plaintext, nil
}

func deriveRecordMACKey(vaultKey []byte) ([]byte, error) {
	if len(vaultKey) != KeySize {
		return nil, ErrKeySize
	}
	return hkdf.Key(sha256.New, vaultKey, nil, recordMACInfo, KeySize)
}

func recordMAC(macKey, macMessage []byte) []byte {
	m := hmac.New(sha256.New, macKey)
	m.Write(macMessage)
	return m.Sum(nil)
}

// MACKey is the record-MAC key of a vault key that is not (yet) in an open
// window: unlock checks the stored records with it before the window opens, and
// the vault page computes the first passkey's record MAC with the same key.
type MACKey struct{ key []byte }

// NewMACKey derives the record-MAC key from vaultKey. Call Clear when done.
func NewMACKey(vaultKey []byte) (MACKey, error) {
	key, err := deriveRecordMACKey(vaultKey)
	return MACKey{key}, err
}

// RecordMAC returns the record MAC of macMessage.
func (k MACKey) RecordMAC(macMessage []byte) ([]byte, error) {
	return recordMAC(k.key, macMessage), nil
}

// CheckRecordMAC reports whether mac is the record MAC of macMessage.
func (k MACKey) CheckRecordMAC(macMessage, mac []byte) error {
	if !hmac.Equal(recordMAC(k.key, macMessage), mac) {
		return ErrRecordMAC
	}
	return nil
}

// Clear overwrites the key.
func (k MACKey) Clear() { clear(k.key) }
