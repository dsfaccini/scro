package webauthn_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	rpID   = "vault.example.com"
	origin = "https://vault.example.com"
)

var rp = webauthn.RelyingParty{ID: rpID, Origin: origin}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newClock() *clock { return &clock{now: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)} }

var unlockAction = []byte(`{"kind":"vault.unlock","duration_s":3600}`)

func register(t *testing.T, a *softpasskey.Authenticator) (*softpasskey.Credential, webauthn.Passkey) {
	t.Helper()
	challenge := bytes.Repeat([]byte{1}, 32)
	cred, reg, err := a.Register(challenge)
	if err != nil {
		t.Fatal(err)
	}
	p, err := rp.VerifyRegistration(challenge, reg)
	if err != nil {
		t.Fatal(err)
	}
	return cred, p
}

// redeemOK is a verify callback that accepts and keeps the challenge.
func redeemOK(got *[]byte) func([]byte) error {
	return func(c []byte) error { *got = c; return nil }
}

func TestChallengeIssueRedeem(t *testing.T) {
	c := newClock()
	reg := webauthn.NewChallenges(c.Now)
	issued, err := reg.Issue([]byte(`{ "duration_s": 3600, "kind": "vault.unlock" }`))
	if err != nil {
		t.Fatal(err)
	}
	if len(issued.Nonce) != 56 || !issued.ExpiresAt.Equal(c.now.Add(5*time.Minute)) {
		t.Fatalf("issued = %+v", issued)
	}
	want, _ := webauthn.ChallengeFor(unlockAction, issued.Nonce)
	if !bytes.Equal(issued.Challenge, want) {
		t.Fatal("issued challenge differs from ChallengeFor")
	}

	// A failed verification does not use the nonce up.
	boom := errors.New("assertion failed")
	if err := reg.Redeem(unlockAction, issued.Nonce, func([]byte) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("failed verify: %v", err)
	}
	var got []byte
	if err := reg.Redeem(unlockAction, issued.Nonce, redeemOK(&got)); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("redeem = %x, %v", got, err)
	}
	if err := reg.Redeem(unlockAction, issued.Nonce, redeemOK(&got)); !errors.Is(err, webauthn.ErrUnknownNonce) {
		t.Errorf("replayed nonce: %v, want ErrUnknownNonce", err)
	}

	bad := bytes.Clone(issued.Nonce)
	bad[10] ^= 1
	for name, n := range map[string][]byte{"never issued": bytes.Repeat([]byte{9}, 56), "tampered": bad, "short": issued.Nonce[:32]} {
		if err := reg.Redeem(unlockAction, n, redeemOK(&got)); !errors.Is(err, webauthn.ErrUnknownNonce) {
			t.Errorf("%s nonce: %v, want ErrUnknownNonce", name, err)
		}
	}

	// A nonce is bound to its kind and to the issuing process.
	lockNonce, _ := reg.Issue([]byte(`{"kind":"vault.lock"}`))
	if err := reg.Redeem([]byte(`{"kind":"token.revoke","id":"AAAAAAAAAAA"}`), lockNonce.Nonce, redeemOK(&got)); !errors.Is(err, webauthn.ErrUnknownNonce) {
		t.Errorf("nonce for another kind: %v, want ErrUnknownNonce", err)
	}
	other := webauthn.NewChallenges(c.Now)
	if err := other.Redeem([]byte(`{"kind":"vault.lock"}`), lockNonce.Nonce, redeemOK(&got)); !errors.Is(err, webauthn.ErrUnknownNonce) {
		t.Errorf("nonce from another process: %v, want ErrUnknownNonce", err)
	}
}

func TestChallengeExpiry(t *testing.T) {
	c := newClock()
	reg := webauthn.NewChallenges(c.Now)
	early, _ := reg.Issue(unlockAction)
	late, _ := reg.Issue(unlockAction)
	var got []byte
	c.now = c.now.Add(5*time.Minute - time.Nanosecond)
	if err := reg.Redeem(unlockAction, early.Nonce, redeemOK(&got)); err != nil {
		t.Errorf("redeem just before expiry: %v", err)
	}
	c.now = c.now.Add(time.Nanosecond)
	if err := reg.Redeem(unlockAction, late.Nonce, redeemOK(&got)); !errors.Is(err, webauthn.ErrNonceExpired) {
		t.Errorf("redeem at expiry: %v, want ErrNonceExpired", err)
	}
	if err := reg.Redeem(unlockAction, early.Nonce, redeemOK(&got)); !errors.Is(err, webauthn.ErrNonceExpired) {
		t.Errorf("used nonce after expiry: %v, want ErrNonceExpired", err)
	}
}

// TestChallengeFloodCostsNothing: issuing has no cap, so a flood of issued
// nonces neither fails nor stops a later redeem (D77).
func TestChallengeFloodCostsNothing(t *testing.T) {
	c := newClock()
	reg := webauthn.NewChallenges(c.Now)
	for range 10000 {
		if _, err := reg.Issue(unlockAction); err != nil {
			t.Fatal(err)
		}
	}
	issued, err := reg.Issue(unlockAction)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	if err := reg.Redeem(unlockAction, issued.Nonce, redeemOK(&got)); err != nil {
		t.Fatal(err)
	}
}

func TestChallengeRejectsBadAction(t *testing.T) {
	reg := webauthn.NewChallenges(newClock().Now)
	if _, err := reg.Issue([]byte(`{"duration_s":1.5,"kind":"vault.unlock"}`)); !errors.Is(err, webauthn.ErrNotCanonicalizable) {
		t.Errorf("issue: %v", err)
	}
}

// TestCeremony runs issue → assert → redeem → verify, and its negative cases
// that involve the challenge registry.
func TestCeremony(t *testing.T) {
	c := newClock()
	reg := webauthn.NewChallenges(c.Now)
	cred, p := register(t, softpasskey.New(rpID, origin))

	run := func(issueFor, applyAction []byte, advance time.Duration, redeemTwice bool) error {
		issued, err := reg.Issue(issueFor)
		if err != nil {
			return err
		}
		a, err := cred.Assert(issued.Challenge)
		if err != nil {
			return err
		}
		c.now = c.now.Add(advance)
		verify := func(challenge []byte) error {
			n, err := rp.VerifyAssertion(challenge, p, a)
			if err == nil {
				p.SignCount = n
			}
			return err
		}
		if redeemTwice {
			if err := reg.Redeem(applyAction, issued.Nonce, verify); err != nil {
				return err
			}
		}
		return reg.Redeem(applyAction, issued.Nonce, verify)
	}

	if err := run(unlockAction, unlockAction, 0, false); err != nil {
		t.Fatalf("valid ceremony: %v", err)
	}
	longer := []byte(`{"kind":"vault.unlock","duration_s":86400}`)
	if err := run(unlockAction, longer, 0, false); !errors.Is(err, webauthn.ErrChallengeMismatch) {
		t.Errorf("action swapped after issue: %v, want ErrChallengeMismatch", err)
	}
	if err := run(unlockAction, unlockAction, 0, true); !errors.Is(err, webauthn.ErrUnknownNonce) {
		t.Errorf("replayed nonce: %v, want ErrUnknownNonce", err)
	}
	if err := run(unlockAction, unlockAction, 5*time.Minute, false); !errors.Is(err, webauthn.ErrNonceExpired) {
		t.Errorf("expired nonce: %v, want ErrNonceExpired", err)
	}
}

func TestVerifyRegistration(t *testing.T) {
	challenge := bytes.Repeat([]byte{1}, 32)
	for _, alg := range []int{webauthn.AlgES256, webauthn.AlgEdDSA} {
		a := softpasskey.New(rpID, origin)
		a.Alg = alg
		cred, reg, err := a.Register(challenge)
		if err != nil {
			t.Fatal(err)
		}
		p, err := rp.VerifyRegistration(challenge, reg)
		if err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		if !bytes.Equal(p.CredentialID, cred.ID) || p.Alg != alg || p.SignCount != 0 {
			t.Errorf("alg %d: passkey = %+v", alg, p)
		}
		// The registered key verifies an assertion.
		as, _ := cred.Assert(challenge)
		if _, err := rp.VerifyAssertion(challenge, p, as); err != nil {
			t.Errorf("alg %d: assertion with registered key: %v", alg, err)
		}
	}
}

func TestVerifyRegistrationRejects(t *testing.T) {
	challenge := bytes.Repeat([]byte{1}, 32)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384, _ := x509.MarshalPKIXPublicKey(&otherKey.PublicKey)

	cases := []struct {
		name   string
		auth   func(*softpasskey.Authenticator)
		edit   func(*webauthn.Registration)
		verify []byte
		want   error
	}{
		{name: "wrong type", auth: func(a *softpasskey.Authenticator) { a.ClientDataType = "webauthn.get" }, want: webauthn.ErrClientDataType},
		{name: "wrong challenge", verify: bytes.Repeat([]byte{2}, 32), want: webauthn.ErrChallengeMismatch},
		{name: "wrong origin", auth: func(a *softpasskey.Authenticator) { a.Origin = "https://evil.example.com" }, want: webauthn.ErrOrigin},
		{name: "cross origin", auth: func(a *softpasskey.Authenticator) { a.CrossOrigin = true }, want: webauthn.ErrCrossOrigin},
		{name: "wrong rp id", auth: func(a *softpasskey.Authenticator) { a.RPID = "evil.example.com" }, want: webauthn.ErrRPID},
		{name: "missing UP", auth: func(a *softpasskey.Authenticator) { a.NoUP = true }, want: webauthn.ErrUserPresence},
		{name: "missing UV", auth: func(a *softpasskey.Authenticator) { a.NoUV = true }, want: webauthn.ErrUserVerification},
		{name: "BS without BE", auth: func(a *softpasskey.Authenticator) { a.BS = true }, want: webauthn.ErrBackupState},
		{name: "credential id differs from authenticator data", edit: func(r *webauthn.Registration) { r.CredentialID = []byte("other") }, want: webauthn.ErrCredentialID},
		{name: "empty credential id", edit: func(r *webauthn.Registration) { r.CredentialID = nil }, want: webauthn.ErrMalformed},
		{name: "garbage public key", edit: func(r *webauthn.Registration) { r.PublicKey = []byte("nope") }, want: webauthn.ErrPublicKey},
		{name: "P-384 key", edit: func(r *webauthn.Registration) { r.PublicKey = p384 }, want: webauthn.ErrPublicKey},
		{name: "alg does not match key", edit: func(r *webauthn.Registration) { r.Alg = webauthn.AlgEdDSA }, want: webauthn.ErrPublicKey},
		{name: "RS256", edit: func(r *webauthn.Registration) { r.Alg = -257 }, want: webauthn.ErrPublicKey},
		{name: "no attested data", edit: func(r *webauthn.Registration) { r.AuthenticatorData[32] &^= 0x40 }, want: webauthn.ErrMalformed},
		{name: "truncated attested data", edit: func(r *webauthn.Registration) { r.AuthenticatorData = r.AuthenticatorData[:40] }, want: webauthn.ErrMalformed},
		{name: "short authenticator data", edit: func(r *webauthn.Registration) { r.AuthenticatorData = r.AuthenticatorData[:36] }, want: webauthn.ErrMalformed},
		{name: "clientDataJSON not JSON", edit: func(r *webauthn.Registration) { r.ClientDataJSON = []byte("{") }, want: webauthn.ErrMalformed},
	}
	for _, c := range cases {
		a := softpasskey.New(rpID, origin)
		if c.auth != nil {
			c.auth(a)
		}
		_, reg, err := a.Register(challenge)
		if err != nil {
			t.Fatal(err)
		}
		if c.edit != nil {
			c.edit(&reg)
		}
		verify := challenge
		if c.verify != nil {
			verify = c.verify
		}
		if _, err := rp.VerifyRegistration(verify, reg); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestVerifyAssertionRejects(t *testing.T) {
	challenge := bytes.Repeat([]byte{3}, 32)
	cases := []struct {
		name   string
		auth   func(*softpasskey.Authenticator)
		edit   func(*webauthn.Assertion)
		verify []byte
		want   error
	}{
		{name: "wrong type", auth: func(a *softpasskey.Authenticator) { a.ClientDataType = "webauthn.create" }, want: webauthn.ErrClientDataType},
		{name: "wrong challenge", verify: bytes.Repeat([]byte{4}, 32), want: webauthn.ErrChallengeMismatch},
		{name: "wrong origin", auth: func(a *softpasskey.Authenticator) { a.Origin = "https://evil.example.com" }, want: webauthn.ErrOrigin},
		{name: "cross origin", auth: func(a *softpasskey.Authenticator) { a.CrossOrigin = true }, want: webauthn.ErrCrossOrigin},
		{name: "wrong rp id", auth: func(a *softpasskey.Authenticator) { a.RPID = "evil.example.com" }, want: webauthn.ErrRPID},
		{name: "missing UP", auth: func(a *softpasskey.Authenticator) { a.NoUP = true }, want: webauthn.ErrUserPresence},
		{name: "missing UV", auth: func(a *softpasskey.Authenticator) { a.NoUV = true }, want: webauthn.ErrUserVerification},
		{name: "BS without BE", auth: func(a *softpasskey.Authenticator) { a.BS = true }, want: webauthn.ErrBackupState},
		{name: "BE set on a passkey created without it", auth: func(a *softpasskey.Authenticator) { a.BE = true }, want: webauthn.ErrBackupEligibility},
		{name: "bad signature", edit: func(as *webauthn.Assertion) { as.Signature[len(as.Signature)-1] ^= 1 }, want: webauthn.ErrSignature},
		{name: "signature from another assertion", edit: func(as *webauthn.Assertion) { as.AuthenticatorData[36]++ }, want: webauthn.ErrSignature},
		{name: "other credential id", edit: func(as *webauthn.Assertion) { as.CredentialID = []byte("other") }, want: webauthn.ErrCredentialID},
		{name: "short authenticator data", edit: func(as *webauthn.Assertion) { as.AuthenticatorData = as.AuthenticatorData[:36] }, want: webauthn.ErrMalformed},
	}
	for _, c := range cases {
		a := softpasskey.New(rpID, origin)
		cred, p := register(t, a)
		if c.auth != nil {
			c.auth(a)
		}
		as, err := cred.Assert(challenge)
		if err != nil {
			t.Fatal(err)
		}
		if c.edit != nil {
			c.edit(&as)
		}
		verify := challenge
		if c.verify != nil {
			verify = c.verify
		}
		if _, err := rp.VerifyAssertion(verify, p, as); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if err := rp.CheckAssertion(verify, p, as); !errors.Is(err, c.want) {
			t.Errorf("%s: CheckAssertion %v, want %v", c.name, err, c.want)
		}
	}
}

// TestBackupEligibility: a registration records its BE flag, BS may go with
// BE either way, an assertion must keep the recorded BE, and a passkey whose
// BE is not recorded takes either (WebAuthn L3 §6.1.3, §7.1 step 17).
func TestBackupEligibility(t *testing.T) {
	challenge := bytes.Repeat([]byte{5}, 32)
	for _, synced := range []bool{false, true} {
		a := softpasskey.New(rpID, origin)
		a.BE, a.BS = synced, synced
		cred, p := register(t, a)
		if p.BackupEligible == nil || *p.BackupEligible != synced {
			t.Fatalf("BE %t: recorded %v", synced, p.BackupEligible)
		}
		a.BS = false
		as, _ := cred.Assert(challenge)
		if _, err := rp.VerifyAssertion(challenge, p, as); err != nil {
			t.Fatalf("BE %t, BS cleared: %v", synced, err)
		}
		a.BE = !synced
		as, _ = cred.Assert(challenge)
		if _, err := rp.VerifyAssertion(challenge, p, as); !errors.Is(err, webauthn.ErrBackupEligibility) {
			t.Fatalf("BE %t flipped: %v, want ErrBackupEligibility", synced, err)
		}
		// A record from before BE was read takes either.
		p.BackupEligible = nil
		if _, err := rp.VerifyAssertion(challenge, p, as); err != nil {
			t.Fatalf("BE %t flipped, none recorded: %v", synced, err)
		}
	}
}

// CheckAssertion checks everything VerifyAssertion checks but the sign count:
// an old assertion, whose count is below the stored one, still checks.
func TestCheckAssertionIgnoresSignCount(t *testing.T) {
	challenge := bytes.Repeat([]byte{6}, 32)
	a := softpasskey.New(rpID, origin)
	cred, p := register(t, a)
	old, _ := cred.Assert(challenge)
	newer, _ := cred.Assert(challenge)
	n, err := rp.VerifyAssertion(challenge, p, newer)
	if err != nil {
		t.Fatal(err)
	}
	p.SignCount = n
	if _, err := rp.VerifyAssertion(challenge, p, old); !errors.Is(err, webauthn.ErrSignCountRegression) {
		t.Fatalf("VerifyAssertion of the old assertion: %v, want ErrSignCountRegression", err)
	}
	if err := rp.CheckAssertion(challenge, p, old); err != nil {
		t.Fatalf("CheckAssertion of the old assertion: %v", err)
	}
}

func TestSignatureFromAnotherPasskey(t *testing.T) {
	challenge := bytes.Repeat([]byte{3}, 32)
	a := softpasskey.New(rpID, origin)
	_, p := register(t, a)
	other, _ := register(t, a)
	as, _ := other.Assert(challenge)
	as.CredentialID = p.CredentialID
	if _, err := rp.VerifyAssertion(challenge, p, as); !errors.Is(err, webauthn.ErrSignature) {
		t.Errorf("assertion signed by another passkey: %v, want ErrSignature", err)
	}
}

func TestSignCount(t *testing.T) {
	challenge := bytes.Repeat([]byte{5}, 32)
	a := softpasskey.New(rpID, origin)
	cred, p := register(t, a)

	as, _ := cred.Assert(challenge)
	n, err := rp.VerifyAssertion(challenge, p, as)
	if err != nil || n != 1 {
		t.Fatalf("first assertion: %d, %v", n, err)
	}
	p.SignCount = n
	cred.SignCount = 0 // a cloned authenticator restarts its counter
	as, _ = cred.Assert(challenge)
	if _, err := rp.VerifyAssertion(challenge, p, as); !errors.Is(err, webauthn.ErrSignCountRegression) {
		t.Errorf("equal count: %v, want ErrSignCountRegression", err)
	}

	// Counter stays zero on both sides: accepted.
	a2 := softpasskey.New(rpID, origin)
	a2.NoCounter = true
	cred2, p2 := register(t, a2)
	for range 2 {
		as, _ := cred2.Assert(challenge)
		if n, err := rp.VerifyAssertion(challenge, p2, as); err != nil || n != 0 {
			t.Fatalf("zero counter: %d, %v", n, err)
		}
	}
	// Stored count non-zero, authenticator now reports zero: regression.
	p2.SignCount = 4
	as, _ = cred2.Assert(challenge)
	if _, err := rp.VerifyAssertion(challenge, p2, as); !errors.Is(err, webauthn.ErrSignCountRegression) {
		t.Errorf("count dropped to zero: %v, want ErrSignCountRegression", err)
	}
}

func TestDecodeRejectsUnknownFields(t *testing.T) {
	// clientExtensionResults would carry the PRF output; the proxy process must refuse it.
	var as webauthn.Assertion
	err := json.Unmarshal([]byte(`{"credential_id":"AA","client_data_json":"AA","authenticator_data":"AA","signature":"AA","clientExtensionResults":{"prf":{"results":{"first":"AA"}}}}`), &as)
	if !errors.Is(err, webauthn.ErrMalformed) {
		t.Errorf("assertion with extension results: %v", err)
	}
	var reg webauthn.Registration
	if err := json.Unmarshal([]byte(`{"credential_id":"AA","prf":"AA"}`), &reg); !errors.Is(err, webauthn.ErrMalformed) {
		t.Errorf("registration with unknown field: %v", err)
	}
	for _, bad := range []string{`"AA=="`, `"A+/="`, `"AB"`, `1`} {
		if err := json.Unmarshal([]byte(`{"credential_id":`+bad+`}`), &as); err == nil {
			t.Errorf("credential_id %s accepted", bad)
		}
	}
}

func TestJSONShapes(t *testing.T) {
	cred, reg, err := softpasskey.New(rpID, origin).Register(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	as, _ := cred.Assert(bytes.Repeat([]byte{1}, 32))
	regJSON, _ := json.Marshal(reg)
	asJSON, _ := json.Marshal(as)
	for name, raw := range map[string][]byte{"registration": regJSON, "assertion": asJSON} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for k, val := range fields {
			if k != "alg" && bytes.ContainsAny(val, "+/=") {
				t.Errorf("%s.%s is not base64url without padding: %s", name, k, val)
			}
		}
	}
	var back webauthn.Registration
	if err := json.Unmarshal(regJSON, &back); err != nil {
		t.Fatal(err)
	}
	if _, err := rp.VerifyRegistration(bytes.Repeat([]byte{1}, 32), back); err != nil {
		t.Errorf("registration after a JSON round trip: %v", err)
	}
}

func TestVerifyCreation(t *testing.T) {
	a := softpasskey.New(rpID, origin)
	cred, reg, err := a.Register(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p, err := rp.VerifyCreation(reg)
	if err != nil || !bytes.Equal(p.CredentialID, cred.ID) {
		t.Fatalf("VerifyCreation = %+v, %v", p, err)
	}
	for name, edit := range map[string]func(*softpasskey.Authenticator){
		"wrong origin": func(a *softpasskey.Authenticator) { a.Origin = "https://evil.example.com" },
		"wrong rp id":  func(a *softpasskey.Authenticator) { a.RPID = "evil.example.com" },
		"missing UV":   func(a *softpasskey.Authenticator) { a.NoUV = true },
		"get, not create": func(a *softpasskey.Authenticator) {
			a.ClientDataType = "webauthn.get"
		},
	} {
		bad := softpasskey.New(rpID, origin)
		edit(bad)
		_, reg, _ := bad.Register(bytes.Repeat([]byte{9}, 32))
		if _, err := rp.VerifyCreation(reg); err == nil {
			t.Errorf("%s: VerifyCreation accepted", name)
		}
	}
	_, empty, _ := a.Register(nil)
	if _, err := rp.VerifyCreation(empty); !errors.Is(err, webauthn.ErrChallengeMismatch) {
		t.Errorf("empty challenge: %v", err)
	}
}

func TestVerifyRecorded(t *testing.T) {
	a := softpasskey.New(rpID, origin)
	cred, p := register(t, a)
	challenge := bytes.Repeat([]byte{4}, 32)
	as, _ := cred.Assert(challenge)
	recorded, err := webauthn.RecordedRPOf(as)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorded.VerifyRecorded(challenge, p.PublicKey, p.Alg, as); err != nil {
		t.Fatal(err)
	}
	if err := recorded.VerifyRecorded(bytes.Repeat([]byte{5}, 32), p.PublicKey, p.Alg, as); !errors.Is(err, webauthn.ErrChallengeMismatch) {
		t.Errorf("other challenge: %v", err)
	}
	for name, c := range map[string]struct {
		edit func(*softpasskey.Authenticator)
		want error
	}{
		"wrong origin": {func(a *softpasskey.Authenticator) { a.Origin = "https://evil.example.com" }, webauthn.ErrOrigin},
		"wrong rp id":  {func(a *softpasskey.Authenticator) { a.RPID = "evil.example.com" }, webauthn.ErrRPID},
		"missing UV":   {func(a *softpasskey.Authenticator) { a.NoUV = true }, webauthn.ErrUserVerification},
	} {
		c.edit(a)
		bad, _ := cred.Assert(challenge)
		if err := recorded.VerifyRecorded(challenge, p.PublicKey, p.Alg, bad); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		*a = *softpasskey.New(rpID, origin)
	}
	as.Signature[len(as.Signature)-1] ^= 1
	if err := recorded.VerifyRecorded(challenge, p.PublicKey, p.Alg, as); err == nil {
		t.Error("tampered signature accepted")
	}
}
