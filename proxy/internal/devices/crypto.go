package devices

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// CanonicalJSON encodes any JSON object or array using webauthn.CanonicalObject's
// RFC 8785 integer-restricted rules (UTF-16 sorted keys, no whitespace, JS escaping).
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return CanonicalRawJSON(raw)
}

// CanonicalRawJSON canonicalizes raw JSON representing an object or array.
func CanonicalRawJSON(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, webauthn.ErrNotCanonicalizable
	}
	if trimmed[0] == '{' {
		return webauthn.CanonicalObject(trimmed)
	}
	wrapped := append([]byte(`{"_":`), trimmed...)
	wrapped = append(wrapped, '}')
	canon, err := webauthn.CanonicalObject(wrapped)
	if err != nil {
		return nil, err
	}
	const prefix = `{"_":`
	if !bytes.HasPrefix(canon, []byte(prefix)) || canon[len(canon)-1] != '}' {
		return nil, webauthn.ErrNotCanonicalizable
	}
	return canon[len(prefix) : len(canon)-1], nil
}

// SHA256Parts returns SHA-256 over the concatenation of parts.
func SHA256Parts(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// SHA256Hex returns lowercase hex SHA-256 over the concatenation of parts.
func SHA256Hex(parts ...[]byte) string {
	return hex.EncodeToString(SHA256Parts(parts...))
}

// HMACParts returns HMAC-SHA256(key, parts...).
func HMACParts(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// RandomB16 returns a fresh 16-byte CSPRNG value encoded as canonical B16.
func RandomB16() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return EncodeB64u(b[:])
}

// RandomB32 returns a fresh 32-byte CSPRNG value encoded as canonical B32.
func RandomB32() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return EncodeB64u(b[:])
}

// RandomMatchNumber returns a uniform CSPRNG 6-digit ASCII string ("000000".."999999").
func RandomMatchNumber() (string, error) {
	max := big.NewInt(1_000_000)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// BodySHA256Hex returns lowercase Hex64 SHA-256 of raw HTTP body bytes.
func BodySHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ParsePublicKey validates and parses a raw uncompressed X9.63 public key for alg:
//   - ES384: B97 (97 bytes, 0x04 || X(48) || Y(48)) validated via crypto/ecdh.P384().NewPublicKey
//   - ES256: B65 (65 bytes, 0x04 || X(32) || Y(32)) validated via crypto/ecdh.P256().NewPublicKey
func ParsePublicKey(alg, pubB64u string) (*ecdsa.PublicKey, []byte, error) {
	switch alg {
	case AlgES384:
		raw, err := ValidateB97(pubB64u)
		if err != nil || raw[0] != 0x04 {
			return nil, nil, ErrBadPublicKey
		}
		if _, err := ecdh.P384().NewPublicKey(raw); err != nil {
			return nil, nil, ErrBadPublicKey
		}
		x := new(big.Int).SetBytes(raw[1:49])
		y := new(big.Int).SetBytes(raw[49:97])
		return &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}, raw, nil
	case AlgES256:
		raw, err := ValidateB65(pubB64u)
		if err != nil || raw[0] != 0x04 {
			return nil, nil, ErrBadPublicKey
		}
		if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
			return nil, nil, ErrBadPublicKey
		}
		x := new(big.Int).SetBytes(raw[1:33])
		y := new(big.Int).SetBytes(raw[33:65])
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, raw, nil
	default:
		return nil, nil, ErrBadAlgorithm
	}
}

// ComputeDeviceID returns B32(SHA-256(rawX963PointBytes)) (§1.2).
func ComputeDeviceID(rawX963 []byte) string {
	sum := sha256.Sum256(rawX963)
	return EncodeB64u(sum[:])
}

// VerifyRawSignature verifies an IEEE P1363 ECDSA signature (B96 for ES384, B64 for ES256).
func VerifyRawSignature(pub *ecdsa.PublicKey, alg string, msg []byte, sigB64u string) error {
	if pub == nil {
		return ErrProofInvalid
	}
	switch alg {
	case AlgES384:
		if pub.Curve != elliptic.P384() {
			return ErrBadAlgorithm
		}
		sig, err := ValidateB96(sigB64u)
		if err != nil {
			return ErrProofInvalid
		}
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:96])
		d := sha512.Sum384(msg)
		if !ecdsa.Verify(pub, d[:], r, s) {
			return ErrProofInvalid
		}
		return nil
	case AlgES256:
		if pub.Curve != elliptic.P256() {
			return ErrBadAlgorithm
		}
		sig, err := ValidateB64(sigB64u)
		if err != nil {
			return ErrProofInvalid
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:64])
		d := sha256.Sum256(msg)
		if !ecdsa.Verify(pub, d[:], r, s) {
			return ErrProofInvalid
		}
		return nil
	default:
		return ErrBadAlgorithm
	}
}

// SignRaw signs msg with priv returning IEEE P1363 canonical base64url (B96 for ES384, B64 for ES256).
func SignRaw(priv *ecdsa.PrivateKey, alg string, msg []byte) (string, error) {
	if priv == nil {
		return "", ErrBadPublicKey
	}
	switch alg {
	case AlgES384:
		if priv.Curve != elliptic.P384() {
			return "", ErrBadAlgorithm
		}
		d := sha512.Sum384(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, d[:])
		if err != nil {
			return "", err
		}
		var out [96]byte
		r.FillBytes(out[:48])
		s.FillBytes(out[48:96])
		return EncodeB64u(out[:]), nil
	case AlgES256:
		if priv.Curve != elliptic.P256() {
			return "", ErrBadAlgorithm
		}
		d := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, d[:])
		if err != nil {
			return "", err
		}
		var out [64]byte
		r.FillBytes(out[:32])
		s.FillBytes(out[32:64])
		return EncodeB64u(out[:]), nil
	default:
		return "", ErrBadAlgorithm
	}
}

// MarshalPublicKeyX963 returns canonical B97 (P-384) or B65 (P-256) uncompressed point encoding.
func MarshalPublicKeyX963(pub *ecdsa.PublicKey) (string, []byte, error) {
	if pub == nil {
		return "", nil, ErrBadPublicKey
	}
	switch pub.Curve {
	case elliptic.P384():
		var out [97]byte
		out[0] = 0x04
		pub.X.FillBytes(out[1:49])
		pub.Y.FillBytes(out[49:97])
		return EncodeB64u(out[:]), out[:], nil
	case elliptic.P256():
		var out [65]byte
		out[0] = 0x04
		pub.X.FillBytes(out[1:33])
		pub.Y.FillBytes(out[33:65])
		return EncodeB64u(out[:]), out[:], nil
	default:
		return "", nil, ErrBadAlgorithm
	}
}

func joinNullUTF8(fields ...string) []byte {
	return []byte(strings.Join(fields, "\x00"))
}

// BuildMessage1 constructs Message 1 (Ceremony / Action Proof, §1.4 #1).
func BuildMessage1(alg, purpose, origin, peerOrigin, vaultID, scopeDigestB32, bodySHA256Hex, deviceID, timestampS, requestNonce string) []byte {
	return joinNullUTF8(
		DomainDeviceProof,
		alg,
		purpose,
		origin,
		peerOrigin,
		vaultID,
		scopeDigestB32,
		bodySHA256Hex,
		deviceID,
		timestampS,
		requestNonce,
	)
}

// BuildRequestDigest constructs request_digest for Message 2 (§1.4 #2).
func BuildRequestDigest(method, pathAndQuery, bodySHA256Hex string) string {
	return SHA256Hex(joinNullUTF8(DomainHTTPRequest, method, pathAndQuery, bodySHA256Hex))
}

// BuildMessage2 constructs Message 2 (HTTP Request-Bound Proof, §1.4 #2).
func BuildMessage2(alg, purpose, origin, peerOrigin, vaultID, enforcementGen, deviceRevVer, globalSignoutEpoch, sessionBindingID, requestDigest, keyID, timestampS, requestNonce string) []byte {
	return joinNullUTF8(
		DomainDeviceProof,
		alg,
		purpose,
		origin,
		peerOrigin,
		vaultID,
		enforcementGen,
		deviceRevVer,
		globalSignoutEpoch,
		sessionBindingID,
		requestDigest,
		keyID,
		timestampS,
		requestNonce,
	)
}

// BuildMessage3 constructs Message 3 (gate.signin_start, §1.4 #3).
func BuildMessage3(alg, uiOrigin, vaultOrigin, ceremonyID, signinTxBindingID, uiBindNonceHash, uiDeviceID, timestampS, clientNonce string) []byte {
	return joinNullUTF8(
		DomainDeviceProof,
		alg,
		"gate.signin_start",
		uiOrigin,
		vaultOrigin,
		ceremonyID,
		signinTxBindingID,
		uiBindNonceHash,
		uiDeviceID,
		timestampS,
		clientNonce,
	)
}

// ScopeDigestDeviceStatus returns scope_digest_b32 for POST /v1/devices/self (§1.4 #1).
func ScopeDigestDeviceStatus(vaultID, deviceID string) string {
	return EncodeB64u(SHA256Parts(joinNullUTF8(DomainDeviceStatus, vaultID, deviceID)))
}

// ScopeDigestAttemptClaim returns scope_digest_b32 for device.attempt.claim (§1.4 #1).
func ScopeDigestAttemptClaim(vaultID, attemptID, operationID string) string {
	return EncodeB64u(SHA256Parts(joinNullUTF8(DomainAttemptClaim, vaultID, attemptID, operationID)))
}

// ScopeDigestAttemptOp returns scope_digest_b32 for device.attempt.{read,cancel} (§1.4 #1).
func ScopeDigestAttemptOp(purpose, vaultID, attemptID string) string {
	return EncodeB64u(SHA256Parts(joinNullUTF8(DomainAttemptOp, purpose, vaultID, attemptID)))
}

// HandoffBindingID computes session_binding_id for gate.signin_finish (§1.4 #2).
func HandoffBindingID(ceremonyID, codeHashB32, signinTxBindingID string) string {
	return EncodeB64u(SHA256Parts(joinNullUTF8(DomainSigninHandoff, ceremonyID, codeHashB32, signinTxBindingID)))
}

// SigninTxBindingHashB32 computes B32(SHA-256(UTF8(signinTxBindingID))) matching Gate's stored transaction hash.
func SigninTxBindingHashB32(signinTxBindingID string) string {
	sum := sha256.Sum256([]byte(signinTxBindingID))
	return EncodeB64u(sum[:])
}

// SignSigninHandoffWitness MAC-signs and base64url-encodes a Step 3 X-Scro-Signin-Handoff witness.
func SignSigninHandoffWitness(seamSecret string, w SigninHandoffWitness) (string, error) {
	if w.V == 0 {
		w.V = 1
	}
	if w.V != 1 || w.GateOrigin == "" || w.VaultOrigin == "" {
		return "", errors.New("invalid signin handoff witness metadata")
	}
	if _, err := ValidateB16(w.AuthID); err != nil {
		return "", fmt.Errorf("signin handoff witness auth_id: %w", err)
	}
	if _, err := ValidateB16(w.CeremonyID); err != nil {
		return "", fmt.Errorf("signin handoff witness ceremony_id: %w", err)
	}
	if _, err := ValidateB32(w.CodeHashB32); err != nil {
		return "", fmt.Errorf("signin handoff witness code_hash_b32: %w", err)
	}
	if _, err := ValidateB32(w.SigninTxBindingHashB32); err != nil {
		return "", fmt.Errorf("signin handoff witness signin_tx_binding_hash_b32: %w", err)
	}
	key := DeriveSeamSubkey(seamSecret, SubkeyLabelSigninCeremony)
	mac, _, err := SignCanonicalMAC(key, DomainSigninHandoffWitness, map[string]any{
		"auth_id":                    w.AuthID,
		"ceremony_id":                w.CeremonyID,
		"code_hash_b32":              w.CodeHashB32,
		"gate_origin":                w.GateOrigin,
		"signin_tx_binding_hash_b32": w.SigninTxBindingHashB32,
		"v":                          1,
		"vault_origin":               w.VaultOrigin,
	})
	if err != nil {
		return "", err
	}
	w.MACB32 = mac
	canon, err := CanonicalJSON(w)
	if err != nil {
		return "", err
	}
	return EncodeB64u(canon), nil
}

// VerifySigninHandoffWitness strictly decodes and MAC-verifies an internal Step 3 X-Scro-Signin-Handoff header.
func VerifySigninHandoffWitness(
	seamSecret, rawHeader, wantAuthID, wantCeremonyID, wantCodeHashB32, wantGateOrigin, wantVaultOrigin string,
) (SigninHandoffWitness, error) {
	var zero SigninHandoffWitness
	if rawHeader == "" || len(rawHeader) > 2048 {
		return zero, errors.New("signin handoff witness missing or oversized")
	}
	rawJSON, err := DecodeB64u(rawHeader)
	if err != nil {
		return zero, fmt.Errorf("signin handoff witness base64url: %w", err)
	}
	if _, err := CanonicalRawJSON(rawJSON); err != nil {
		return zero, fmt.Errorf("signin handoff witness json: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	var w SigninHandoffWitness
	if err := dec.Decode(&w); err != nil {
		return zero, fmt.Errorf("signin handoff witness decode: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return zero, errors.New("signin handoff witness trailing data")
	}
	if w.V != 1 {
		return zero, errors.New("signin handoff witness unsupported version")
	}
	if _, err := ValidateB16(w.AuthID); err != nil {
		return zero, fmt.Errorf("signin handoff witness auth_id: %w", err)
	}
	if _, err := ValidateB16(w.CeremonyID); err != nil {
		return zero, fmt.Errorf("signin handoff witness ceremony_id: %w", err)
	}
	if _, err := ValidateB32(w.CodeHashB32); err != nil {
		return zero, fmt.Errorf("signin handoff witness code_hash_b32: %w", err)
	}
	if _, err := ValidateB32(w.SigninTxBindingHashB32); err != nil {
		return zero, fmt.Errorf("signin handoff witness signin_tx_binding_hash_b32: %w", err)
	}
	if _, err := ValidateB32(w.MACB32); err != nil {
		return zero, fmt.Errorf("signin handoff witness mac_b32: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(w.AuthID), []byte(wantAuthID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(w.CeremonyID), []byte(wantCeremonyID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(w.CodeHashB32), []byte(wantCodeHashB32)) != 1 ||
		w.GateOrigin != wantGateOrigin ||
		w.VaultOrigin != wantVaultOrigin {
		return zero, errors.New("signin handoff witness binding mismatch")
	}
	key := DeriveSeamSubkey(seamSecret, SubkeyLabelSigninCeremony)
	if err := VerifyCanonicalMAC(key, DomainSigninHandoffWitness, map[string]any{
		"auth_id":                    w.AuthID,
		"ceremony_id":                w.CeremonyID,
		"code_hash_b32":              w.CodeHashB32,
		"gate_origin":                w.GateOrigin,
		"signin_tx_binding_hash_b32": w.SigninTxBindingHashB32,
		"v":                          1,
		"vault_origin":               w.VaultOrigin,
	}, w.MACB32); err != nil {
		return zero, fmt.Errorf("signin handoff witness mac: %w", err)
	}
	return w, nil
}

// SetupAuthDigest computes Hex64(SHA-256("scro/v1/setup-auth\0" || setupCode)) (§3.1).
func SetupAuthDigest(setupCode string) string {
	return SHA256Hex(joinNullUTF8(DomainSetupAuth, setupCode))
}

// ResetAuthDigest computes Hex64(SHA-256("scro/v1/reset-auth\0" || resetCode)) (§2.2 #4).
func ResetAuthDigest(resetCode string) string {
	return SHA256Hex(joinNullUTF8(DomainResetAuth, resetCode))
}

// UIBindNonceHash computes B32(SHA-256(UTF8(uiBindNonce))) (§5.1).
func UIBindNonceHash(uiBindNonce string) string {
	sum := sha256.Sum256([]byte(uiBindNonce))
	return EncodeB64u(sum[:])
}

// WireNonceHash computes Hex64(SHA-256(UTF8(nonceB64u))) for receipt binding (§4.3.2).
func WireNonceHash(nonceB64u string) string {
	sum := sha256.Sum256([]byte(nonceB64u))
	return hex.EncodeToString(sum[:])
}

// MatchNumberHMAC computes B32(HMAC-SHA256(deviceMetaKey, "scro/v1/match-number\0" || attemptID || "\0" || matchGen || "\0" || matchNumber)) (§1.4 #5).
func MatchNumberHMAC(deviceMetaKey []byte, attemptID, matchGeneration, matchNumber string) string {
	return EncodeB64u(HMACParts(deviceMetaKey, joinNullUTF8(DomainMatchNumber, attemptID, matchGeneration, matchNumber)))
}

// StopTargetBinding computes the opaque Hex64 stop_target_binding (§4.3.1).
func StopTargetBinding(vaultID, attemptID, attemptStartedAt, initiatorPasskeyID, targetDeviceID string) (string, error) {
	canon, err := CanonicalJSON(map[string]any{
		"attempt_id":           attemptID,
		"attempt_started_at":   attemptStartedAt,
		"initiator_passkey_id": initiatorPasskeyID,
		"target_device_id":     targetDeviceID,
		"vault_id":             vaultID,
	})
	if err != nil {
		return "", err
	}
	return SHA256Hex([]byte(DomainStopTarget+"\x00"), canon), nil
}

// PasskeyVerifierDigest computes Hex64(SHA-256("scro/v1/passkey-verifier\0" || CanonicalJSON(input))) (§2.1 #4).
// Preserves *bool BackupEligible faithfully (true, false, or null for legacy passkeys).
func PasskeyVerifierDigest(in PasskeyVerifierInput) (string, error) {
	canon, err := CanonicalJSON(in)
	if err != nil {
		return "", err
	}
	return SHA256Hex([]byte(DomainPasskeyVerifier+"\x00"), canon), nil
}

// WebPushDestinationSHA256 computes Hex64(SHA-256("scro/v1/webpush-dest\0" || CanonicalJSON({auth, endpoint, p256dh}))) (§5.2).
func WebPushDestinationSHA256(endpoint, p256dh, auth string) (string, error) {
	if _, _, err := ParsePublicKey(AlgES256, p256dh); err != nil {
		return "", err
	}
	canon, err := CanonicalJSON(map[string]any{
		"auth":     auth,
		"endpoint": endpoint,
		"p256dh":   p256dh,
	})
	if err != nil {
		return "", err
	}
	return SHA256Hex([]byte(DomainWebPushDest+"\x00"), canon), nil
}

// APNsDestinationSHA256 computes Hex64(SHA-256("scro/v1/apns-dest\0" || deviceKeyX963B65 || "\0" || relayToken)) (§5.2).
func APNsDestinationSHA256(deviceKeyX963B65, relayToken string) (string, error) {
	if _, _, err := ParsePublicKey(AlgES256, deviceKeyX963B65); err != nil {
		return "", err
	}
	return SHA256Hex(joinNullUTF8(DomainAPNsDest, deviceKeyX963B65, relayToken)), nil
}

// APNsV1DestinationSHA256 computes the domain-separated signed-notice v1 APNs
// destination digest shared byte-for-byte with Gate TypeScript
// (`gate/apps/web/src/server/notify/signed-notice.ts`).
func APNsV1DestinationSHA256(recipientPublicKeyB97, relayToken, pairingIDB16, namespaceB32 string) (string, error) {
	if _, _, err := ParsePublicKey(AlgES384, recipientPublicKeyB97); err != nil {
		return "", fmt.Errorf("invalid P-384 recipient public key: %w", err)
	}
	if len(relayToken) < 100 || len(relayToken) > 1024 {
		return "", errors.New("invalid relay token length")
	}
	if _, err := ValidateB16(pairingIDB16); err != nil {
		return "", fmt.Errorf("invalid pairing_id: %w", err)
	}
	if _, err := ValidateB32(namespaceB32); err != nil {
		return "", fmt.Errorf("invalid namespace: %w", err)
	}
	return SHA256Hex(joinNullUTF8(DomainAPNsV1Dest, recipientPublicKeyB97, relayToken, pairingIDB16, namespaceB32)), nil
}

// DeriveSeamSubkey returns HMAC-SHA256(seamSecretUTF8, label) (§1.4 #4).
func DeriveSeamSubkey(seamSecret, label string) []byte {
	return HMACParts([]byte(seamSecret), []byte(label))
}

// SignCanonicalMAC returns B32(HMAC-SHA256(subkey, domain || "\0" || CanonicalJSON(payload))).
func SignCanonicalMAC(subkey []byte, domain string, payload any) (string, []byte, error) {
	canon, err := CanonicalJSON(payload)
	if err != nil {
		return "", nil, err
	}
	mac := EncodeB64u(HMACParts(subkey, []byte(domain+"\x00"), canon))
	return mac, canon, nil
}

// VerifyCanonicalMAC checks a B32 MAC over domain || "\0" || CanonicalJSON(payload) in constant time.
func VerifyCanonicalMAC(subkey []byte, domain string, payload any, macB32 string) error {
	got, err := ValidateB32(macB32)
	if err != nil {
		return ErrMACInvalid
	}
	canon, err := CanonicalJSON(payload)
	if err != nil {
		return err
	}
	want := HMACParts(subkey, []byte(domain+"\x00"), canon)
	if !hmac.Equal(got, want) {
		return ErrMACInvalid
	}
	return nil
}

// ComputeAdmissionAck computes X-Scro-Admission-Ack (§1.4 #4, §2.3).
func ComputeAdmissionAck(admissionKey []byte, role, bootID, admissionNonce, enforcementGen, mode, fenceWitnessHash string) string {
	return EncodeB64u(HMACParts(
		admissionKey,
		joinNullUTF8(DomainAdmissionAck, role, bootID, admissionNonce, enforcementGen, mode, fenceWitnessHash),
	))
}

// VerifyAdmissionAck checks X-Scro-Admission-Ack in constant time.
func VerifyAdmissionAck(admissionKey []byte, role, bootID, admissionNonce, enforcementGen, mode, fenceWitnessHash, gotB32 string) error {
	got, err := ValidateB32(gotB32)
	if err != nil {
		return ErrMACInvalid
	}
	want := HMACParts(
		admissionKey,
		joinNullUTF8(DomainAdmissionAck, role, bootID, admissionNonce, enforcementGen, mode, fenceWitnessHash),
	)
	if !hmac.Equal(got, want) {
		return ErrMACInvalid
	}
	return nil
}

// CheckTimestampWindow checks |now - timestamp_s| <= 60s (§1.4).
func CheckTimestampWindow(timestampS string, now time.Time) (int64, error) {
	ts, err := ValidateDPlus(timestampS)
	if err != nil {
		return 0, ErrBadEncoding
	}
	tsSec := int64(ts)
	diff := now.Unix() - tsSec
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > ProofMaxSkew {
		return 0, ErrProofExpired
	}
	return tsSec, nil
}

// ParseCeremonyProofHeader parses and strictly validates a base64url Type B X-Scro-Device-Proof header.
func ParseCeremonyProofHeader(headerVal string) (CeremonyProofHeader, error) {
	var h CeremonyProofHeader
	if len(headerVal) == 0 || len(headerVal) > MaxProofHeaderBytes {
		return h, ErrBadEncoding
	}
	raw, err := strictB64u.DecodeString(headerVal)
	if err != nil || len(raw) > MaxProofHeaderBytes || strictB64u.EncodeToString(raw) != headerVal {
		return h, ErrBadEncoding
	}
	if _, err := webauthn.CanonicalObject(raw); err != nil {
		return h, ErrBadEncoding
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return h, ErrBadEncoding
	}
	if h.V != 1 || h.Format != ProofFormatCeremonyV1 {
		return h, ErrBadEncoding
	}
	if _, err := ValidateB32(h.DeviceID); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateB32(h.ScopeDigestB32); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateB16(h.RequestNonce); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateDPlus(h.TimestampS); err != nil {
		return h, ErrBadEncoding
	}
	return h, nil
}

var httpProofHeaderExactKeys = [13]string{
	"alg",
	"device_id",
	"device_revocation_version",
	"enforcement_generation",
	"format",
	"global_signout_epoch",
	"key_id",
	"purpose",
	"request_nonce",
	"session_binding_id",
	"signature",
	"timestamp_s",
	"v",
}

// ParseHTTPProofHeader parses and strictly validates a base64url Type C X-Scro-Device-Proof header.
func ParseHTTPProofHeader(headerVal string) (HTTPProofHeader, error) {
	var h HTTPProofHeader
	if len(headerVal) == 0 || len(headerVal) > MaxProofHeaderBytes {
		return h, ErrBadEncoding
	}
	raw, err := strictB64u.DecodeString(headerVal)
	if err != nil || len(raw) > MaxProofHeaderBytes || strictB64u.EncodeToString(raw) != headerVal {
		return h, ErrBadEncoding
	}
	if _, err := webauthn.CanonicalObject(raw); err != nil {
		return h, ErrBadEncoding
	}
	var rawMembers map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMembers); err != nil {
		return h, ErrBadEncoding
	}
	if len(rawMembers) != len(httpProofHeaderExactKeys) {
		return h, ErrBadEncoding
	}
	for _, k := range httpProofHeaderExactKeys {
		if _, ok := rawMembers[k]; !ok {
			return h, ErrBadEncoding
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return h, ErrBadEncoding
	}
	if h.V != 1 || h.Format != ProofFormatHTTPV1 {
		return h, ErrBadEncoding
	}
	if h.DeviceID != nil {
		if _, err := ValidateB32(*h.DeviceID); err != nil {
			return h, ErrBadEncoding
		}
	}
	if _, err := ValidateB32(h.KeyID); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateD0(h.EnforcementGeneration); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateD0(h.DeviceRevocationVersion); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateD0(h.GlobalSignoutEpoch); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateB16(h.SessionBindingID); err != nil {
		if _, err2 := ValidateB32(h.SessionBindingID); err2 != nil {
			return h, ErrBadEncoding
		}
	}
	if _, err := ValidateB16(h.RequestNonce); err != nil {
		return h, ErrBadEncoding
	}
	if _, err := ValidateDPlus(h.TimestampS); err != nil {
		return h, ErrBadEncoding
	}
	return h, nil
}

// ReplayCache tracks consumed (key_id, purpose, request_nonce) tuples for 120 seconds (§1.4).
type ReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func NewReplayCache() *ReplayCache {
	return &ReplayCache{entries: make(map[string]time.Time)}
}

func replayKey(keyID, purpose, nonce string) string {
	return keyID + "\x00" + purpose + "\x00" + nonce
}

// Seen checks read-only whether (keyID, purpose, nonce) is currently consumed.
func (c *ReplayCache) Seen(keyID, purpose, nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.entries[replayKey(keyID, purpose, nonce)]
	return ok && now.Before(exp)
}

// Consume atomically records (keyID, purpose, nonce) for ProofReplayWindow.
// Returns ErrProofReplayed if already consumed and unexpired.
func (c *ReplayCache) Consume(keyID, purpose, nonce string, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exp := range c.entries {
		if !now.Before(exp) {
			delete(c.entries, k)
		}
	}
	rk := replayKey(keyID, purpose, nonce)
	if exp, ok := c.entries[rk]; ok && now.Before(exp) {
		return ErrProofReplayed
	}
	c.entries[rk] = now.Add(ProofReplayWindow)
	return nil
}

// ErrInvalidProofEnvelope wraps bad formatting separately from crypto mismatch.
var ErrInvalidProofEnvelope = errors.New("invalid proof envelope")
