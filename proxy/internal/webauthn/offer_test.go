package webauthn

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestOfferStatusChallengeVector(t *testing.T) {
	base, err := hex.DecodeString("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
	if err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	if err != nil {
		t.Fatal(err)
	}
	commitment := sha256.Sum256(key)
	if got := hex.EncodeToString(commitment[:]); got != "ca2a4fe727faaecf16ecd130a86e0885c5540c05375340445071c0657555fd42" {
		t.Fatalf("commitment = %s", got)
	}
	if got := hex.EncodeToString(OfferStatusChallenge(base, commitment[:])); got != "4302be4b643bd0bcc6e646a87498cde144e5854ef4f1198b4d00551652929dbf" {
		t.Fatalf("possession challenge = %s", got)
	}
}

// TestOfferVector pins the passkey offer's challenge and code (docs/formats.md,
// "Passkey offers"); internal/admin/vault.test.mjs pins the same output for
// the vault page.
func TestOfferVector(t *testing.T) {
	offerID := make([]byte, OfferIDSize)
	for i := range offerID {
		offerID[i] = byte(i)
	}
	// The public key of the passkey_mac vector in docs/testdata/vectors.json.
	publicKey := make([]byte, 91)
	for i := range publicKey {
		publicKey[i] = byte(0x30 + i)
	}
	challenge := OfferChallenge(offerID, publicKey, nil)
	if got := hex.EncodeToString(challenge); got != "feb0439a54588791d54302c62f6185cc9c6f12b2471c3a17c143b7ef0867dd05" {
		t.Fatalf("challenge = %s", got)
	}
	if got := OfferCode(challenge); got != "7296 4506" {
		t.Fatalf("code = %q", got)
	}
	// Another public key gives another challenge and, here, another code.
	other := OfferChallenge(offerID, publicKey[:90], nil)
	if hex.EncodeToString(other) == hex.EncodeToString(challenge) || OfferCode(other) == OfferCode(challenge) {
		t.Fatal("the challenge or code does not depend on the public key")
	}
	if OfferCode([]byte{0, 0, 0, 7}) != "0000 0007" || OfferCode([]byte{255, 255, 255, 255}) != "9496 7295" {
		t.Fatal("code padding or modulus is wrong")
	}
	if OfferCode(nil) != "" {
		t.Fatal("a short challenge has a code")
	}
}
