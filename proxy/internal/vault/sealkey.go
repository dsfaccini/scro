package vault

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

// The seal keys (docs/formats.md, "Seal key"): HPKE key pairs the proxy
// process derives from the vault key, so a secret can be sealed to the vault
// without the vault key. They live exactly while the vault key does:
// DHKEM(P-256, HKDF-SHA256) for the vault page and older CLIs, and
// MLKEM768-X25519 for scro key add and scro key replace.
const (
	sealKeyInfo   = "scro/v1/seal-key"
	sealKeyPQInfo = "scro/v1/seal-key-mlkem768-x25519"
	// SealedEncSize is enc for the P-256 seal key: an uncompressed P-256 point.
	SealedEncSize = 65
	// SealedPQPublicKeySize is the MLKEM768-X25519 seal key's public half:
	// 1184-byte ML-KEM-768 encapsulation key followed by 32-byte X25519 key.
	SealedPQPublicKeySize = mlkem.EncapsulationKeySize768 + 32
	// SealedPQEncSize is enc for the MLKEM768-X25519 seal key: 1088-byte
	// ML-KEM-768 ciphertext followed by 32-byte ephemeral X25519 public key.
	SealedPQEncSize = mlkem.CiphertextSize768 + 32
	// MaxSealedSecret bounds a sealed secret's plaintext: the intake's
	// bound on one value (docs/intake.md §2).
	MaxSealedSecret = 8 << 10
	// sealTagSize is AES-256-GCM's tag.
	sealTagSize = 16
)

var (
	// ErrSealed means a sealed secret does not open for its use, or opens to
	// a secret outside 1 byte to 8 KiB or holding U+0000.
	ErrSealed = errors.New("the sealed secret does not open for this use, or opens to a secret outside 1 byte to 8 KiB or with U+0000")
	sealKEM   = hpke.DHKEM(ecdh.P256())
	sealKEMPQ = hpke.MLKEM768X25519()
)

// DeriveSealKey derives the P-256 seal key pair from a vault key:
// DeriveKeyPair(HKDF-SHA256(vault key, salt empty, info "scro/v1/seal-key", 32))
// in DHKEM(P-256, HKDF-SHA256).
func DeriveSealKey(vaultKey []byte) (hpke.PrivateKey, error) {
	if len(vaultKey) != KeySize {
		return nil, ErrKeySize
	}
	ikm, err := hkdf.Key(sha256.New, vaultKey, nil, sealKeyInfo, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)
	return sealKEM.DeriveKeyPair(ikm)
}

// DeriveSealKeyPQ derives the MLKEM768-X25519 seal key pair from a vault key:
// DeriveKeyPair(HKDF-SHA256(vault key, salt empty, info "scro/v1/seal-key-mlkem768-x25519", 32))
// in MLKEM768-X25519.
func DeriveSealKeyPQ(vaultKey []byte) (hpke.PrivateKey, error) {
	if len(vaultKey) != KeySize {
		return nil, ErrKeySize
	}
	ikm, err := hkdf.Key(sha256.New, vaultKey, nil, sealKeyPQInfo, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)
	return sealKEMPQ.DeriveKeyPair(ikm)
}

// OfferInfo is the HPKE info of a credential offer's seal:
// "scro/v1/credential-offer" ‖ LF ‖ the offer id's base64url ‖ LF ‖ the preset.
func OfferInfo(offerID []byte, preset string) []byte {
	return []byte("scro/v1/credential-offer\n" + base64.RawURLEncoding.EncodeToString(offerID) + "\n" + preset)
}

// AddInfo is the HPKE info of the vault page's own seal for credential.add:
// "scro/v1/credential-add" ‖ LF ‖ the credential id.
// AppVaultKeyInfo is the HPKE info of a scro app passkey's sealed vault key:
// "scro/v1/app-vault-key" ‖ 0x0A ‖ the credential id, base64url.
func AppVaultKeyInfo(credentialID []byte) []byte {
	return []byte("scro/v1/app-vault-key\n" + base64.RawURLEncoding.EncodeToString(credentialID))
}

// OpenAppVaultKey opens a scro app passkey's wrapped vault key, enc ‖
// ciphertext, with its unwrap key's private half. The proxy process never
// holds that half; the app and the tests do.
func OpenAppVaultKey(unwrap hpke.PrivateKey, credentialID, wrapped []byte) ([]byte, error) {
	if len(wrapped) != SealedEncSize+KeySize+sealTagSize {
		return nil, errors.New("a sealed vault key is enc, 65 bytes, and the sealed 32-byte vault key")
	}
	r, err := hpke.NewRecipient(wrapped[:SealedEncSize], unwrap, hpke.HKDFSHA256(), hpke.AES256GCM(), AppVaultKeyInfo(credentialID))
	if err != nil {
		return nil, ErrSealed
	}
	key, err := r.Open(nil, wrapped[SealedEncSize:])
	if err != nil {
		return nil, ErrSealed
	}
	return key, nil
}

func AddInfo(credentialID string) []byte {
	return []byte("scro/v1/credential-add\n" + credentialID)
}

// SealedSHA256 is what a change names for a sealed secret: SHA-256(enc ‖ ciphertext).
func SealedSHA256(enc, ciphertext []byte) [32]byte {
	h := sha256.New()
	h.Write(enc)
	h.Write(ciphertext)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// OfferCode is a credential offer's code: the first 4 bytes of
// SHA-256("scro/v1/credential-offer-code" ‖ 0x00 ‖ offer id ‖ sealed SHA-256)
// as a big-endian integer, modulo 10^8, in two groups of 4 digits.
func OfferCode(offerID []byte, sealedSHA256 [32]byte) string {
	h := sha256.New()
	h.Write([]byte("scro/v1/credential-offer-code\x00"))
	h.Write(offerID)
	h.Write(sealedSHA256[:])
	n := binary.BigEndian.Uint32(h.Sum(nil)[:4]) % 100_000_000
	return fmt.Sprintf("%04d %04d", n/10_000, n%10_000)
}

// CheckSealedSize reports whether enc and ciphertext can hold a sealed
// secret: enc a 65-byte P-256 point or 1120-byte MLKEM768-X25519
// encapsulation, the ciphertext 1 byte to 8 KiB of plaintext plus the tag.
func CheckSealedSize(enc, ciphertext []byte) error {
	if (len(enc) != SealedEncSize && len(enc) != SealedPQEncSize) || len(ciphertext) < 1+sealTagSize || len(ciphertext) > MaxSealedSecret+sealTagSize {
		return ErrSealed
	}
	return nil
}

// CheckSealed checks CheckSealedSize and, for a P-256 seal, that enc is a
// point on P-256.
func CheckSealed(enc, ciphertext []byte) error {
	if err := CheckSealedSize(enc, ciphertext); err != nil {
		return err
	}
	if len(enc) == SealedEncSize {
		if _, err := sealKEM.NewPublicKey(enc); err != nil {
			return ErrSealed
		}
	}
	return nil
}

// openSealed opens enc ‖ ciphertext with k for info, and checks the secret
// as the intake checks a value: 1 byte to 8 KiB, no U+0000.
func openSealed(k hpke.PrivateKey, info, enc, ciphertext []byte) ([]byte, error) {
	if err := CheckSealedSize(enc, ciphertext); err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, ErrSealed
	}
	secret, err := r.Open(nil, ciphertext)
	if err != nil {
		return nil, ErrSealed
	}
	for _, b := range secret {
		if b == 0 {
			clear(secret)
			return nil, ErrSealed
		}
	}
	return secret, nil
}

// SealToKey seals secret to a seal key's public half (65-byte P-256 or
// 1216-byte MLKEM768-X25519) for info, as scro add-key and the vault page do:
// RFC 9180 base mode, HKDF-SHA256, AES-256-GCM, empty aad. Tests and the
// testkit use it; the proxy process only opens.
func SealToKey(publicKey, info, secret []byte) (enc, ciphertext []byte, err error) {
	var kem hpke.KEM
	switch len(publicKey) {
	case SealedEncSize:
		kem = sealKEM
	case SealedPQPublicKeySize:
		kem = sealKEMPQ
	default:
		return nil, nil, ErrSealed
	}
	pk, err := kem.NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err = s.Seal(nil, secret)
	return enc, ciphertext, err
}
