package webauthn

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	// OfferIDSize is a passkey offer id's length: 128 random bits.
	OfferIDSize = 16
	// offerDomain is the passkey offer's challenge label, new with scro
	// (docs/formats.md, "Passkey offers").
	offerDomain = "cram/v1/passkey-offer"
)

// OfferChallenge computes SHA-256("cram/v1/passkey-offer" ‖ 0x00 ‖ offer id ‖
// public key ‖ unwrap key): what the offered passkey's possession assertion
// signs. The offer id has a fixed length and the public key (SPKI DER) its
// own length, so nothing separates them. unwrapKey is the scro app's 65-byte
// key-agreement point, empty for the testkit's offer, whose challenge is
// therefore unchanged.
func OfferChallenge(offerID, publicKey, unwrapKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte(offerDomain))
	h.Write([]byte{0})
	h.Write(offerID)
	h.Write(publicKey)
	h.Write(unwrapKey)
	return h.Sum(nil)
}

// OfferStatusChallenge binds possession to the native offer's status key
// commitment. The comparison code still comes from the base challenge.
func OfferStatusChallenge(baseChallenge, commitment []byte) []byte {
	h := sha256.New()
	h.Write([]byte("scro/v1/passkey-offer-status\x00"))
	h.Write(baseChallenge)
	h.Write(commitment)
	return h.Sum(nil)
}

// OfferCode is the code a person compares between the machine that made a
// passkey offer and the vault page: the first 4 bytes of the offer's
// challenge as a big-endian integer, modulo 10^8, as two groups of 4 decimal
// digits. The page derives it from the offer id and the public key its tap
// signs, so the code names that key.
func OfferCode(challenge []byte) string {
	if len(challenge) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(challenge) % 100_000_000
	return fmt.Sprintf("%04d %04d", n/10_000, n%10_000)
}
