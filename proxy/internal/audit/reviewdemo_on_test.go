//go:build scrodemo

package audit

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// TestVerifyReviewDemo: the scrodemo build's audit verify trusts an app
// passkey from its review_demo.passkey_add record, whose possession it
// checks over the offer's challenge, and drops the passkeys the record
// removes. Any other form fails.
func TestVerifyReviewDemo(t *testing.T) {
	l := newReviewDemoLog(t)
	_, keys, err := Verify(writeEntries(t, l.setup, l.app1))
	if err != nil || len(keys) != 2 {
		t.Fatalf("Verify = %d keys, %v", len(keys), err)
	}
	_, keys, err = Verify(writeEntries(t, l.setup, l.app1, l.app2))
	if err != nil || len(keys) != 2 {
		t.Fatalf("Verify after a removal = %d keys, %v", len(keys), err)
	}
	for _, k := range keys {
		if bytes.Equal(k.CredentialID, l.a1.ID) || !k.Unlocks {
			t.Fatalf("keys = %+v, want first and app 2, each unlocking", keys)
		}
	}
	// A record app 1 signs after its removal fails.
	after := signedEntry(t, l.a1, t0.Add(3*time.Minute), `{"kind":"vault.lock"}`)
	if _, _, err := Verify(writeEntries(t, l.setup, l.app1, l.app2, after)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a removed app passkey's record: %v", err)
	}

	// An approves-only passkey stays: no record of the review demo removes it.
	approver, regApprover, _ := softpasskey.New("vault.test", "https://vault.test").Register([]byte{0})
	addApprover := signedEntry(t, l.first, t0.Add(time.Minute), passkeyActionJSON("passkey.add", approver, regApprover))
	if _, keys, err := Verify(writeEntries(t, l.setup, addApprover, reviewDemoEntry(t, l.a1, l.regA1, t0.Add(2*time.Minute), nil))); err != nil || len(keys) != 3 {
		t.Fatalf("Verify with an approves-only passkey = %d keys, %v", len(keys), err)
	}
	removesApprover := reviewDemoEntry(t, l.a1, l.regA1, t0.Add(2*time.Minute), []webauthn.Base64URL{approver.ID})
	offer := bytes.Repeat([]byte{1}, webauthn.OfferIDSize)
	unwrapKey := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)

	otherOffer := l.app1
	otherOffer.Nonce = bytes.Repeat([]byte{9}, webauthn.OfferIDSize)
	bySetup := l.app1
	bySetup.PasskeyID = l.first.ID
	extra := l.app1
	extra.Action = append([]byte(`{"extra":1,`), l.app1.Action[1:]...)
	removesUnknown := l.app2
	for name, es := range map[string][]Entry{
		"before the setup record":   {l.app1},
		"the same passkey twice":    {l.setup, l.app1, l.app1},
		"a nonce other than offer":  {l.setup, otherOffer},
		"another passkey's id":      {l.setup, bySetup},
		"an unknown member":         {l.setup, extra},
		"a removal of no such key":  {l.setup, removesUnknown},
		"a removal of an approver":  {l.setup, addApprover, removesApprover},
		"a removal of the setup":    {l.setup, reviewDemoEntry(t, l.a1, l.regA1, t0.Add(time.Minute), []webauthn.Base64URL{l.first.ID})},
		"a short unwrap key":        {l.setup, reviewDemoKeysEntry(t, l.a1, l.regA1, t0.Add(time.Minute), offer, unwrapKey[:64], make([]byte, 113), nil)},
		"a long wrapped vault key":  {l.setup, reviewDemoKeysEntry(t, l.a1, l.regA1, t0.Add(time.Minute), offer, unwrapKey, make([]byte, 114), nil)},
		"a short offer id":          {l.setup, reviewDemoOfferEntry(t, l.a1, l.regA1, t0.Add(time.Minute), []byte{1, 2, 3}, nil)},
		"a possession of another":   {l.setup, func() Entry { e := l.app2; e.Assertion = l.app1.Assertion; return e }()},
		"a record with a duration":  {l.setup, func() Entry { e := l.app1; e.Duration = time.Hour; return e }()},
		"a ciphertext_sha256 field": {l.setup, func() Entry { e := l.app1; e.CiphertextSHA256 = "ab"; return e }()},
	} {
		if _, _, err := Verify(writeEntries(t, es...)); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}
