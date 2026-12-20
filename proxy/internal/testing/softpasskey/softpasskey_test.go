package softpasskey_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	rpID   = "vault.example.com"
	origin = "https://vault.example.com"
)

var rp = webauthn.RelyingParty{ID: rpID, Origin: origin}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }
func (c *clock) AfterFunc(time.Duration, func()) (stop func() bool) {
	return func() bool { return true }
}

func TestPRFDeterministic(t *testing.T) {
	a := softpasskey.New(rpID, origin)
	c1, _, _ := a.Register([]byte("c"))
	c2, _, _ := a.Register([]byte("c"))
	s1, s2 := softpasskey.NewPRFSalt(), softpasskey.NewPRFSalt()
	if !bytes.Equal(c1.PRF(s1), c1.PRF(s1)) {
		t.Error("same credential and salt gave different outputs")
	}
	if len(c1.PRF(s1)) != 32 {
		t.Error("PRF output is not 32 bytes")
	}
	if bytes.Equal(c1.PRF(s1), c1.PRF(s2)) || bytes.Equal(c1.PRF(s1), c2.PRF(s1)) {
		t.Error("PRF output does not depend on credential and salt")
	}
}

func TestWrapUnwrapWithPRF(t *testing.T) {
	cred, _, _ := softpasskey.New(rpID, origin).Register([]byte("c"))
	other, _, _ := softpasskey.New(rpID, origin).Register([]byte("c"))
	salt := softpasskey.NewPRFSalt()
	key := softpasskey.NewVaultKey()
	wrapped, err := softpasskey.WrapWithPRF(cred.PRF(salt), key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := softpasskey.UnwrapWithPRF(cred.PRF(salt), wrapped)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("unwrap = %x, %v", got, err)
	}
	if _, err := softpasskey.UnwrapWithPRF(other.PRF(salt), wrapped); !errors.Is(err, vault.ErrDoesNotOpen) {
		t.Errorf("unwrap with another passkey's PRF: %v", err)
	}
	if _, err := softpasskey.UnwrapWithPRF(cred.PRF(softpasskey.NewPRFSalt()), wrapped); !errors.Is(err, vault.ErrDoesNotOpen) {
		t.Errorf("unwrap with another salt: %v", err)
	}
}

// approve runs one challenge round for action and returns the verified sign count.
func approve(t *testing.T, ch *webauthn.Challenges, cred *softpasskey.Credential, p webauthn.Passkey, action []byte) uint32 {
	t.Helper()
	issued, err := ch.Issue(action)
	if err != nil {
		t.Fatal(err)
	}
	as, err := cred.Assert(issued.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	// The browser sends JSON; the proxy process decodes it strictly.
	raw, _ := json.Marshal(as)
	var got webauthn.Assertion
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	var n uint32
	err = ch.Redeem(action, issued.Nonce, func(challenge []byte) error {
		n, err = rp.VerifyAssertion(challenge, p, got)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestVaultCeremonies runs setup, unlock, credential put, passkey add (D30) and
// unlock with the added passkey, the way the vault page and the proxy process split the work.
func TestVaultCeremonies(t *testing.T) {
	clk := &clock{now: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)}
	ch := webauthn.NewChallenges(clk.Now)
	v := vault.New(nil, clk, nil)
	auth := softpasskey.New(rpID, origin)

	// Setup: register the first passkey, evaluate its PRF, wrap a fresh vault key.
	setupAction := []byte(`{"kind":"vault.setup"}`)
	issued, _ := ch.Issue(setupAction)
	first, reg, err := auth.Register(issued.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	salt := softpasskey.NewPRFSalt()
	vaultKey := softpasskey.NewVaultKey()
	wrapped, _ := softpasskey.WrapWithPRF(first.PRF(salt), vaultKey)
	check, _ := vault.SealVaultCheck(vaultKey)
	var firstPasskey webauthn.Passkey
	err = ch.Redeem(setupAction, issued.Nonce, func(challenge []byte) error {
		firstPasskey, err = rp.VerifyRegistration(challenge, reg)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Setup(check); err != nil {
		t.Fatal(err)
	}
	clear(vaultKey) // the proxy process never held it at setup

	// Unlock: assert over vault.unlock, unwrap with the same assertion's PRF output.
	firstPasskey.SignCount = approve(t, ch, first, firstPasskey, []byte(`{"kind":"vault.unlock","duration_s":600}`))
	key, err := softpasskey.UnwrapWithPRF(first.PRF(salt), wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(key, 600*time.Second); err != nil {
		t.Fatal(err)
	}

	// Credential put: the browser seals, the proxy process accepts only what opens.
	ct, _ := vault.SealCredential(key, "github-main", []byte("ghp_generated"))
	if err := v.CheckCiphertext("github-main", ct, nil); err != nil {
		t.Fatalf("ciphertext does not open: %v", err)
	}

	// Passkey add: create the new passkey, re-wrap under its PRF, assert with the first.
	second, reg2, _ := auth.Register(bytes.Repeat([]byte{0}, 32))
	salt2 := softpasskey.NewPRFSalt()
	wrapped2, _ := softpasskey.WrapWithPRF(second.PRF(salt2), key)
	clear(key)
	addAction, _ := json.Marshal(struct {
		Kind            string             `json:"kind"`
		CredentialID    webauthn.Base64URL `json:"credential_id"`
		Name            string             `json:"name"`
		PublicKey       webauthn.Base64URL `json:"public_key"`
		Alg             int                `json:"alg"`
		PRFSalt         webauthn.Base64URL `json:"prf_salt"`
		WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key"`
	}{"passkey.add", reg2.CredentialID, "laptop", reg2.PublicKey, reg2.Alg, salt2, wrapped2})
	firstPasskey.SignCount = approve(t, ch, first, firstPasskey, addAction)
	if err := webauthn.CheckPublicKey(reg2.PublicKey, reg2.Alg); err != nil {
		t.Fatal(err)
	}
	secondPasskey := webauthn.Passkey{CredentialID: second.ID, PublicKey: reg2.PublicKey, Alg: reg2.Alg}

	// Lock, then unlock with the added passkey.
	if err := v.Lock(vault.EventLock); err != nil {
		t.Fatal(err)
	}
	approve(t, ch, second, secondPasskey, []byte(`{"kind":"vault.unlock","duration_s":60}`))
	key2, err := softpasskey.UnwrapWithPRF(second.PRF(salt2), wrapped2)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(key2, time.Minute); err != nil {
		t.Fatalf("unlock with the added passkey: %v", err)
	}
}

func TestSaveLoad(t *testing.T) {
	for _, alg := range []int{webauthn.AlgES256, webauthn.AlgEdDSA} {
		auth := softpasskey.New(rpID, origin)
		auth.Alg = alg
		cred, reg, err := auth.Register(softpasskey.NewPRFSalt())
		if err != nil {
			t.Fatal(err)
		}
		p, err := rp.VerifyCreation(reg)
		if err != nil {
			t.Fatal(err)
		}
		challenge := softpasskey.NewPRFSalt()
		a, _ := cred.Assert(challenge)
		if p.SignCount, err = rp.VerifyAssertion(challenge, p, a); err != nil {
			t.Fatal(err)
		}
		saved, err := cred.Save()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(saved)
		var back softpasskey.Saved
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		loaded, err := softpasskey.New(rpID, origin).Load(back)
		if err != nil {
			t.Fatalf("alg %d: Load: %v", alg, err)
		}
		salt := softpasskey.NewPRFSalt()
		if !bytes.Equal(loaded.PRF(salt), cred.PRF(salt)) {
			t.Errorf("alg %d: loaded PRF differs", alg)
		}
		a, _ = loaded.Assert(challenge)
		if _, err := rp.VerifyAssertion(challenge, p, a); err != nil {
			t.Errorf("alg %d: loaded assertion: %v", alg, err)
		}
		back.Alg = webauthn.AlgES256 + webauthn.AlgEdDSA - alg
		if _, err := softpasskey.New(rpID, origin).Load(back); err == nil {
			t.Errorf("alg %d: Load accepted a key that does not match its algorithm", alg)
		}
	}
}
