// Package webauthn issues and redeems challenges and verifies passkey
// registrations and assertions, without CBOR: the browser sends the SPKI public
// key from response.getPublicKey() and the authenticator data from
// response.getAuthenticatorData().
package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
)

// COSE algorithm identifiers the proxy process accepts.
const (
	AlgES256 = -7
	AlgEdDSA = -8
)

const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40

	authDataMinLen = 32 + 1 + 4
	aaguidLen      = 16
	maxCredIDLen   = 1023
)

var (
	ErrMalformed           = errors.New("malformed WebAuthn response")
	ErrClientDataType      = errors.New("wrong clientDataJSON type")
	ErrChallengeMismatch   = errors.New("challenge does not match")
	ErrOrigin              = errors.New("wrong origin")
	ErrCrossOrigin         = errors.New("cross-origin ceremony")
	ErrRPID                = errors.New("wrong relying party id")
	ErrUserPresence        = errors.New("user presence flag not set")
	ErrUserVerification    = errors.New("user verification flag not set")
	ErrBackupState         = errors.New("backup state flag set without backup eligibility")
	ErrBackupEligibility   = errors.New("backup eligibility flag differs from the passkey's")
	ErrCredentialID        = errors.New("credential id does not match")
	ErrPublicKey           = errors.New("public key does not parse for its algorithm")
	ErrSignature           = errors.New("signature does not verify")
	ErrSignCountRegression = errors.New("sign count did not increase")
)

// RelyingParty is what every ceremony is checked against.
type RelyingParty struct {
	ID     string // RP ID, e.g. "vault.example.com"
	Origin string // exact origin of the vault page, e.g. "https://vault.example.com"
}

// Registration is what the browser sends after navigator.credentials.create.
// Unknown fields are rejected, so clientExtensionResults (which carries PRF
// output) cannot be sent by accident.
type Registration struct {
	CredentialID      Base64URL `json:"credential_id"`
	ClientDataJSON    Base64URL `json:"client_data_json"`
	AuthenticatorData Base64URL `json:"authenticator_data"`
	PublicKey         Base64URL `json:"public_key"` // SPKI DER
	Alg               int       `json:"alg"`
}

// Assertion is what the browser sends after navigator.credentials.get.
// Unknown fields are rejected, as for Registration.
type Assertion struct {
	CredentialID      Base64URL `json:"credential_id"`
	ClientDataJSON    Base64URL `json:"client_data_json"`
	AuthenticatorData Base64URL `json:"authenticator_data"`
	Signature         Base64URL `json:"signature"`
}

// Passkey is a registered passkey's verification material.
type Passkey struct {
	CredentialID Base64URL `json:"credential_id"`
	PublicKey    Base64URL `json:"public_key"` // SPKI DER
	Alg          int       `json:"alg"`
	SignCount    uint32    `json:"sign_count"`
	// BackupEligible is the BE flag the passkey was created with, nil when
	// not known, as for a record stored before it was read. An assertion
	// whose BE differs is refused: "The value of the BE flag ... MUST NOT
	// change" (WebAuthn L3 §6.1.3).
	BackupEligible *bool `json:"backup_eligible,omitempty"`
}

// BackupEligible reports the BE flag of authenticator data, false when it is
// too short to hold flags.
func BackupEligible(authData []byte) bool {
	return len(authData) > 32 && authData[32]&flagBE != 0
}

type (
	registrationFields Registration
	assertionFields    Assertion
)

func (r *Registration) UnmarshalJSON(data []byte) error {
	return decodeStrict(data, (*registrationFields)(r))
}

func (a *Assertion) UnmarshalJSON(data []byte) error {
	return decodeStrict(data, (*assertionFields)(a))
}

func decodeStrict[T registrationFields | assertionFields](data []byte, v *T) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.Join(ErrMalformed, err)
	}
	return nil
}

// VerifyRegistration checks a passkey creation over challenge and returns the
// passkey to store. Attestation is not verified.
func (rp RelyingParty) VerifyRegistration(challenge []byte, r Registration) (Passkey, error) {
	if err := rp.checkClientData(r.ClientDataJSON, "webauthn.create", challenge); err != nil {
		return Passkey{}, err
	}
	flags, signCount, err := rp.checkAuthData(r.AuthenticatorData)
	if err != nil {
		return Passkey{}, err
	}
	if flags&flagAT == 0 {
		return Passkey{}, errors.Join(ErrMalformed, errors.New("no attested credential data"))
	}
	rest := r.AuthenticatorData[authDataMinLen:]
	if len(rest) < aaguidLen+2 {
		return Passkey{}, errors.Join(ErrMalformed, errors.New("short attested credential data"))
	}
	idLen := int(binary.BigEndian.Uint16(rest[aaguidLen:]))
	rest = rest[aaguidLen+2:]
	if len(rest) < idLen {
		return Passkey{}, errors.Join(ErrMalformed, errors.New("short credential id"))
	}
	if err := checkCredentialID(r.CredentialID); err != nil {
		return Passkey{}, err
	}
	if !bytes.Equal(rest[:idLen], r.CredentialID) {
		return Passkey{}, ErrCredentialID
	}
	if err := CheckPublicKey(r.PublicKey, r.Alg); err != nil {
		return Passkey{}, err
	}
	be := flags&flagBE != 0
	return Passkey{
		CredentialID:   bytes.Clone(r.CredentialID),
		PublicKey:      bytes.Clone(r.PublicKey),
		Alg:            r.Alg,
		SignCount:      signCount,
		BackupEligible: &be,
	}, nil
}

// VerifyCreation checks a passkey creation whose challenge the vault page chose,
// and returns the passkey to store. It checks everything VerifyRegistration
// checks except which challenge was signed: vault.setup and passkey.add name
// the new public key, so their action cannot exist before create(). The
// proof-of-possession assertion over the action's challenge binds the passkey
// to the action (D49).
func (rp RelyingParty) VerifyCreation(r Registration) (Passkey, error) {
	var cd clientData
	if err := json.Unmarshal(r.ClientDataJSON, &cd); err != nil {
		return Passkey{}, errors.Join(ErrMalformed, err)
	}
	return rp.VerifyRegistration(cd.Challenge, r)
}

// VerifyAssertion checks an assertion by p over challenge and returns the sign
// count to store for p.
func (rp RelyingParty) VerifyAssertion(challenge []byte, p Passkey, a Assertion) (uint32, error) {
	signCount, err := rp.checkAssertion(challenge, p, a)
	if err != nil {
		return 0, err
	}
	if (signCount != 0 || p.SignCount != 0) && signCount <= p.SignCount {
		return 0, ErrSignCountRegression
	}
	return signCount, nil
}

// CheckAssertion checks an assertion by p over challenge as VerifyAssertion
// does, except the sign count: the assertion may be an old one another
// process stored, whose count is old (docs/seam.md §5, "Assertion check").
func (rp RelyingParty) CheckAssertion(challenge []byte, p Passkey, a Assertion) error {
	_, err := rp.checkAssertion(challenge, p, a)
	return err
}

// checkAssertion checks credential id, type, challenge, origin, crossOrigin,
// RP ID hash, UP, UV, BS against BE, BE against p's, and signature, and
// returns the assertion's sign count.
func (rp RelyingParty) checkAssertion(challenge []byte, p Passkey, a Assertion) (uint32, error) {
	if !bytes.Equal(a.CredentialID, p.CredentialID) {
		return 0, ErrCredentialID
	}
	if err := rp.checkClientData(a.ClientDataJSON, "webauthn.get", challenge); err != nil {
		return 0, err
	}
	flags, signCount, err := rp.checkAuthData(a.AuthenticatorData)
	if err != nil {
		return 0, err
	}
	clientDataHash := sha256.Sum256(a.ClientDataJSON)
	signed := append(bytes.Clone(a.AuthenticatorData), clientDataHash[:]...)
	if err := verifySignature(p.PublicKey, p.Alg, signed, a.Signature); err != nil {
		return 0, err
	}
	if p.BackupEligible != nil && (flags&flagBE != 0) != *p.BackupEligible {
		return 0, ErrBackupEligibility
	}
	return signCount, nil
}

// RecordedRP is what an audit record's assertion is re-checked against: the
// RP ID hash and the origin the vault was set up with (docs/formats.md, "Audit").
type RecordedRP struct {
	RPIDHash []byte
	Origin   string
}

// RecordedRPOf reads the RP ID hash and origin from an assertion the live path
// accepted, e.g. the possession assertion of vault.setup.
func RecordedRPOf(a Assertion) (RecordedRP, error) {
	var cd clientData
	if err := json.Unmarshal(a.ClientDataJSON, &cd); err != nil {
		return RecordedRP{}, errors.Join(ErrMalformed, err)
	}
	if len(a.AuthenticatorData) < authDataMinLen {
		return RecordedRP{}, errors.Join(ErrMalformed, errors.New("short authenticator data"))
	}
	return RecordedRP{RPIDHash: bytes.Clone(a.AuthenticatorData[:32]), Origin: cd.Origin}, nil
}

// VerifyRecorded re-checks a stored assertion by publicKey over challenge as
// VerifyAssertion did when it was accepted: type, challenge, origin, crossOrigin,
// RP ID hash, UP, UV and signature. Only the sign count is not checked, since
// the stored count has moved on.
func (rp RecordedRP) VerifyRecorded(challenge, publicKey []byte, alg int, a Assertion) error {
	if err := checkClientData(a.ClientDataJSON, "webauthn.get", challenge, rp.Origin); err != nil {
		return err
	}
	if _, _, err := checkAuthData(a.AuthenticatorData, rp.RPIDHash); err != nil {
		return err
	}
	clientDataHash := sha256.Sum256(a.ClientDataJSON)
	signed := append(bytes.Clone(a.AuthenticatorData), clientDataHash[:]...)
	return verifySignature(publicKey, alg, signed, a.Signature)
}

// CheckPublicKey reports whether spki is a public key for alg (ES256 on P-256, or Ed25519).
func CheckPublicKey(spki []byte, alg int) error {
	_, _, err := parsePublicKey(spki, alg)
	return err
}

func parsePublicKey(spki []byte, alg int) (*ecdsa.PublicKey, ed25519.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, nil, errors.Join(ErrPublicKey, err)
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if alg == AlgES256 && k.Curve == elliptic.P256() {
			return k, nil, nil
		}
	case ed25519.PublicKey:
		if alg == AlgEdDSA {
			return nil, k, nil
		}
	}
	return nil, nil, ErrPublicKey
}

func verifySignature(spki []byte, alg int, msg, sig []byte) error {
	ec, ed, err := parsePublicKey(spki, alg)
	if err != nil {
		return err
	}
	if ec != nil {
		digest := sha256.Sum256(msg)
		if ecdsa.VerifyASN1(ec, digest[:], sig) {
			return nil
		}
		return ErrSignature
	}
	if ed25519.Verify(ed, msg, sig) {
		return nil
	}
	return ErrSignature
}

func checkCredentialID(id []byte) error {
	if len(id) == 0 || len(id) > maxCredIDLen {
		return errors.Join(ErrMalformed, errors.New("credential id length"))
	}
	return nil
}

type clientData struct {
	Type        string    `json:"type"`
	Challenge   Base64URL `json:"challenge"`
	Origin      string    `json:"origin"`
	CrossOrigin bool      `json:"crossOrigin"`
}

func (rp RelyingParty) checkClientData(raw []byte, wantType string, challenge []byte) error {
	return checkClientData(raw, wantType, challenge, rp.Origin)
}

func checkClientData(raw []byte, wantType string, challenge []byte, origin string) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.Join(ErrMalformed, err)
	}
	if cd.Type != wantType {
		return ErrClientDataType
	}
	if len(challenge) == 0 || subtle.ConstantTimeCompare(cd.Challenge, challenge) != 1 {
		return ErrChallengeMismatch
	}
	if origin == "" || cd.Origin != origin {
		return ErrOrigin
	}
	if cd.CrossOrigin {
		return ErrCrossOrigin
	}
	return nil
}

func (rp RelyingParty) checkAuthData(authData []byte) (flags byte, signCount uint32, err error) {
	if rp.ID == "" {
		return 0, 0, ErrRPID
	}
	rpIDHash := sha256.Sum256([]byte(rp.ID))
	return checkAuthData(authData, rpIDHash[:])
}

func checkAuthData(authData, rpIDHash []byte) (flags byte, signCount uint32, err error) {
	if len(authData) < authDataMinLen {
		return 0, 0, errors.Join(ErrMalformed, errors.New("short authenticator data"))
	}
	if len(rpIDHash) != sha256.Size || !bytes.Equal(authData[:32], rpIDHash) {
		return 0, 0, ErrRPID
	}
	flags = authData[32]
	if flags&flagUP == 0 {
		return 0, 0, ErrUserPresence
	}
	if flags&flagUV == 0 {
		return 0, 0, ErrUserVerification
	}
	// WebAuthn L3 §7.1 step 17: a credential that cannot be backed up is not backed up.
	if flags&flagBS != 0 && flags&flagBE == 0 {
		return 0, 0, ErrBackupState
	}
	return flags, binary.BigEndian.Uint32(authData[33:37]), nil
}
