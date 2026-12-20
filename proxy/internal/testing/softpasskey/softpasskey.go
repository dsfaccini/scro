// Package softpasskey is a software authenticator with the PRF extension, plus
// the vault key handling the vault page does in the browser. Tests only:
// make check fails if cmd/scro-proxy depends on it (DECISIONS D21).
package softpasskey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

// Authenticator creates passkeys for one relying party. Its fields shape every
// response it produces; tests change them to build negative cases.
type Authenticator struct {
	RPID   string // hashed into authenticator data
	Origin string // written into clientDataJSON
	Alg    int    // webauthn.AlgES256 (default when zero) or webauthn.AlgEdDSA

	ClientDataType string // overrides clientDataJSON type when non-empty
	CrossOrigin    bool   // sets clientDataJSON crossOrigin
	NoUP, NoUV     bool   // clear the UP or UV flag
	BE, BS         bool   // set the backup eligibility or backup state flag
	NoCounter      bool   // keep the sign count at zero, as many passkeys do
}

// New returns an authenticator for rpID whose client reports origin.
func New(rpID, origin string) *Authenticator {
	return &Authenticator{RPID: rpID, Origin: origin, Alg: webauthn.AlgES256}
}

// Credential is one software passkey.
type Credential struct {
	ID        []byte
	Alg       int
	SignCount uint32 // last count signed; tests may set it back
	auth      *Authenticator
	ec        *ecdsa.PrivateKey
	ed        ed25519.PrivateKey
	prfSecret []byte
}

// Register creates a passkey over challenge and returns it with the registration
// the vault page sends.
func (a *Authenticator) Register(challenge []byte) (*Credential, webauthn.Registration, error) {
	c := &Credential{ID: random(16), Alg: a.Alg, auth: a, prfSecret: random(32)}
	if c.Alg == 0 {
		c.Alg = webauthn.AlgES256
	}
	var spki, cose []byte
	var err error
	switch c.Alg {
	case webauthn.AlgES256:
		if c.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, webauthn.Registration{}, err
		}
		spki, err = x509.MarshalPKIXPublicKey(&c.ec.PublicKey)
		raw, _ := c.ec.PublicKey.Bytes() // 0x04 ‖ x ‖ y
		// COSE_Key {1: 2, 3: -7, -1: 1, -2: x, -3: y}
		cose = append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, raw[1:33]...)
		cose = append(append(cose, 0x22, 0x58, 0x20), raw[33:]...)
	case webauthn.AlgEdDSA:
		var pub ed25519.PublicKey
		if pub, c.ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, webauthn.Registration{}, err
		}
		spki, err = x509.MarshalPKIXPublicKey(pub)
		// COSE_Key {1: 1, 3: -8, -1: 6, -2: x}
		cose = append([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, pub...)
	default:
		return nil, webauthn.Registration{}, errors.New("softpasskey: unsupported algorithm")
	}
	if err != nil {
		return nil, webauthn.Registration{}, err
	}
	authData := a.authData(flagAT, 0)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(c.ID)))
	authData = append(append(authData, c.ID...), cose...)
	clientData, err := a.clientData("webauthn.create", challenge)
	if err != nil {
		return nil, webauthn.Registration{}, err
	}
	return c, webauthn.Registration{
		CredentialID:      c.ID,
		ClientDataJSON:    clientData,
		AuthenticatorData: authData,
		PublicKey:         spki,
		Alg:               c.Alg,
	}, nil
}

// Assert signs challenge and returns the assertion the vault page sends.
func (c *Credential) Assert(challenge []byte) (webauthn.Assertion, error) {
	if !c.auth.NoCounter {
		c.SignCount++
	}
	authData := c.auth.authData(0, c.SignCount)
	clientData, err := c.auth.clientData("webauthn.get", challenge)
	if err != nil {
		return webauthn.Assertion{}, err
	}
	clientDataHash := sha256.Sum256(clientData)
	msg := append(append([]byte{}, authData...), clientDataHash[:]...)
	var sig []byte
	if c.ec != nil {
		digest := sha256.Sum256(msg)
		if sig, err = ecdsa.SignASN1(rand.Reader, c.ec, digest[:]); err != nil {
			return webauthn.Assertion{}, err
		}
	} else {
		sig = ed25519.Sign(c.ed, msg)
	}
	return webauthn.Assertion{
		CredentialID:      c.ID,
		ClientDataJSON:    clientData,
		AuthenticatorData: authData,
		Signature:         sig,
	}, nil
}

// PRF evaluates the PRF extension for salt (prf.eval.first) the way an
// authenticator's hmac-secret does: HMAC-SHA256(per-credential secret,
// SHA-256("WebAuthn PRF" ‖ 0x00 ‖ salt)). Same credential and salt, same output.
func (c *Credential) PRF(salt []byte) []byte {
	input := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), salt...))
	m := hmac.New(sha256.New, c.prfSecret)
	m.Write(input[:])
	return m.Sum(nil)
}

func (a *Authenticator) authData(extraFlags byte, signCount uint32) []byte {
	rpIDHash := sha256.Sum256([]byte(a.RPID))
	flags := extraFlags
	if !a.NoUP {
		flags |= flagUP
	}
	if !a.NoUV {
		flags |= flagUV
	}
	if a.BE {
		flags |= flagBE
	}
	if a.BS {
		flags |= flagBS
	}
	out := append(rpIDHash[:], flags)
	return binary.BigEndian.AppendUint32(out, signCount)
}

func (a *Authenticator) clientData(typ string, challenge []byte) ([]byte, error) {
	if a.ClientDataType != "" {
		typ = a.ClientDataType
	}
	return json.Marshal(struct {
		Type        string             `json:"type"`
		Challenge   webauthn.Base64URL `json:"challenge"`
		Origin      string             `json:"origin"`
		CrossOrigin bool               `json:"crossOrigin"`
	}{typ, challenge, a.Origin, a.CrossOrigin})
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// NewVaultKey generates a vault key, as the vault page does at setup.
func NewVaultKey() []byte {
	return random(vault.KeySize)
}

// NewPRFSalt generates a PRF salt, as the vault page does at registration.
func NewPRFSalt() []byte {
	return random(32)
}

// WrapWithPRF wraps vaultKey under the KEK derived from prfOutput, as the admin
// page does at setup and when it adds a passkey.
func WrapWithPRF(prfOutput, vaultKey []byte) ([]byte, error) {
	kek, err := vault.DeriveKEK(prfOutput)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	return vault.WrapVaultKey(kek, vaultKey)
}

// UnwrapWithPRF recovers the vault key from a wrapped vault key and a PRF
// output, as the vault page does before unlock.
func UnwrapWithPRF(prfOutput, wrapped []byte) ([]byte, error) {
	kek, err := vault.DeriveKEK(prfOutput)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	return vault.UnwrapVaultKey(kek, wrapped)
}

// Saved is a credential in a form a test harness can write to a file and load
// in a later process. It holds the private key and the PRF secret: test
// material only.
type Saved struct {
	ID         webauthn.Base64URL `json:"id"`
	Alg        int                `json:"alg"`
	SignCount  uint32             `json:"sign_count"`
	PrivateKey webauthn.Base64URL `json:"private_key"` // PKCS #8
	PRFSecret  webauthn.Base64URL `json:"prf_secret"`
}

// Save returns c with its private key and PRF secret.
func (c *Credential) Save() (Saved, error) {
	var key any = c.ec
	if c.ec == nil {
		key = c.ed
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Saved{}, err
	}
	return Saved{ID: c.ID, Alg: c.Alg, SignCount: c.SignCount, PrivateKey: der, PRFSecret: c.prfSecret}, nil
}

// Load restores a saved credential under a.
func (a *Authenticator) Load(s Saved) (*Credential, error) {
	key, err := x509.ParsePKCS8PrivateKey(s.PrivateKey)
	if err != nil {
		return nil, err
	}
	if len(s.ID) == 0 || len(s.PRFSecret) != 32 {
		return nil, errors.New("softpasskey: saved credential lacks an id or a PRF secret")
	}
	c := &Credential{ID: s.ID, Alg: s.Alg, SignCount: s.SignCount, auth: a, prfSecret: s.PRFSecret}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if s.Alg != webauthn.AlgES256 {
			return nil, errors.New("softpasskey: saved key does not match its algorithm")
		}
		c.ec = k
	case ed25519.PrivateKey:
		if s.Alg != webauthn.AlgEdDSA {
			return nil, errors.New("softpasskey: saved key does not match its algorithm")
		}
		c.ed = k
	default:
		return nil, errors.New("softpasskey: unsupported saved key")
	}
	return c, nil
}
