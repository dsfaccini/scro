package admin_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// newOffersEnv is newEnv with SCRO_PROXY_PASSKEY_OFFERS=on, set up and
// unlocked by the first passkey, which unlocks.
func newOffersEnv(t *testing.T) (*env, passkey, []byte) {
	t.Helper()
	e := &env{
		t:             t,
		clock:         &fakeClock{now: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)},
		dir:           t.TempDir(),
		logs:          &syncBuffer{},
		auth:          softpasskey.New(rpID, origin),
		gates:         []string{"github"},
		passkeyOffers: true,
	}
	e.open()
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	return e, first, vaultKey
}

// offered is a passkey the testkit offers, and the offer the proxy process opened.
type offered struct {
	p         passkey
	id        webauthn.Base64URL
	challenge []byte
	code      string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func fromB64(t *testing.T, v any) []byte {
	t.Helper()
	s, _ := v.(string)
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("%v is not base64url: %v", v, err)
	}
	return b
}

// openOffer registers a new passkey that approves only and opens an offer for it.
func (e *env) openOffer(name string) (offered, int, map[string]any) {
	e.t.Helper()
	p := e.newApprovesOnly()
	status, resp := e.do("POST", "/v1/passkey-offers", map[string]any{"name": name, "registration": p.reg})
	o := offered{p: p}
	if status == http.StatusOK {
		o.id, o.challenge, o.code = fromB64(e.t, resp["offer_id"]), fromB64(e.t, resp["challenge"]), resp["code"].(string)
	}
	return o, status, resp
}

func (e *env) mustOffer(name string) offered {
	e.t.Helper()
	o, status, resp := e.openOffer(name)
	if status != http.StatusOK {
		e.t.Fatalf("open offer: %d %v", status, resp)
	}
	return o
}

// possess posts the offered passkey's assertion over challenge.
func (e *env) possess(id []byte, by *softpasskey.Credential, challenge []byte) (int, map[string]any) {
	e.t.Helper()
	as, err := by.Assert(challenge)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.do("POST", "/v1/passkey-offers/"+b64(id)+"/possession", map[string]any{"possession": as})
}

func (e *env) mustPossess(o offered) {
	e.t.Helper()
	if status, resp := e.possess(o.id, o.p.cred, o.challenge); status != http.StatusOK || resp["ok"] != true {
		e.t.Fatalf("possession: %d %v", status, resp)
	}
}

// offerAddAction is the passkey.add the vault page builds from a listed offer.
func offerAddAction(o offered, name string) map[string]any {
	a := o.p.fields(admin.KindPasskeyAdd, name)
	a["offer"] = o.id
	return a
}

func (e *env) offerList() []map[string]any {
	e.t.Helper()
	status, resp := e.do("GET", "/v1/passkey-offers", nil)
	if status != http.StatusOK {
		e.t.Fatalf("offer list: %d %v", status, resp)
	}
	var out []map[string]any
	for _, v := range resp["offers"].([]any) {
		out = append(out, v.(map[string]any))
	}
	return out
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPasskeyOffersOff: with the testkit's offers off (the default), an offer
// without an unwrap key answers 404 and status says so; the list is empty and
// a possession finds no offer; a passkey.add that names an offer without an
// unwrap key is refused at the challenge.
func TestPasskeyOffersOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	if _, resp := e.do("GET", "/v1/status", nil); resp["passkey_offers"] != false {
		t.Fatalf("status passkey_offers = %v, want false", resp["passkey_offers"])
	}
	p := e.newApprovesOnly()
	status, resp := e.do("POST", "/v1/passkey-offers", map[string]any{"name": "runner", "registration": p.reg})
	wantError(t, "open the testkit's offer", status, resp, http.StatusNotFound, "offers_off")
	status, resp = e.do("POST", "/v1/passkey-offers/AAECAwQFBgcICQoLDA0ODw/possession", map[string]any{"possession": map[string]any{}})
	wantError(t, "possession", status, resp, http.StatusNotFound, "no_offer")
	if got := e.offerList(); len(got) != 0 {
		t.Fatalf("offer list = %v", got)
	}
	a := p.fields(admin.KindPasskeyAdd, "runner")
	a["offer"] = webauthn.Base64URL(make([]byte, webauthn.OfferIDSize))
	status, resp = e.do("POST", "/v1/challenges", map[string]any{"action": a})
	wantError(t, "passkey.add with offer", status, resp, http.StatusNotFound, "offers_off")
	if _, _, _, ok := e.h.ShownPasskeyOffer(); ok {
		t.Fatal("the notice read gets an offer while offers are off")
	}
}

// TestPasskeyOffer: the testkit's offer, its possession and one tap of a
// passkey that unlocks add a passkey that approves only. The offer routes
// write nothing to state.json or the audit log, and log no key material, id
// or challenge. The added passkey signs an approval-type check through
// POST /v1/verify-assertion and changes that need no vault key and widen
// nothing, and cannot unlock, add or remove a passkey.
func TestPasskeyOffer(t *testing.T) {
	t.Parallel()
	e, first, vaultKey := newOffersEnv(t)
	if _, resp := e.do("GET", "/v1/status", nil); resp["passkey_offers"] != true {
		t.Fatalf("status passkey_offers = %v, want true", resp["passkey_offers"])
	}
	statePath, auditPath := filepath.Join(e.dir, store.FileName), filepath.Join(e.dir, "audit.jsonl")
	stateBefore, auditBefore := readFile(t, statePath), readFile(t, auditPath)

	o := e.mustOffer("canary-runner")
	if want := webauthn.OfferChallenge(o.id, o.p.reg.PublicKey, nil); len(o.id) != webauthn.OfferIDSize || !bytes.Equal(o.challenge, want) {
		t.Fatalf("offer id %x, challenge %x; want 16 bytes and %x", o.id, o.challenge, want)
	}
	if o.code != webauthn.OfferCode(o.challenge) || len(o.code) != 9 {
		t.Fatalf("code = %q", o.code)
	}
	if got := e.offerList(); len(got) != 0 {
		t.Fatalf("a pending offer is listed: %v", got)
	}
	if _, _, _, ok := e.h.ShownPasskeyOffer(); ok {
		t.Fatal("the notice read gets a pending offer")
	}
	// The vault page cannot add it before possession.
	status, resp := e.act(offerAddAction(o, "canary-runner"), first.cred, nil, nil)
	wantError(t, "add before possession", status, resp, http.StatusConflict, "offer_not_possessed")
	e.mustPossess(o)
	possessed := o.p.cred.SignCount
	status, resp = e.possess(o.id, o.p.cred, o.challenge)
	wantError(t, "possession twice", status, resp, http.StatusConflict, "offer_not_pending")

	list := e.offerList()
	if len(list) != 1 || list[0]["offer_id"] != b64(o.id) || list[0]["credential_id"] != b64(o.p.cred.ID) ||
		list[0]["public_key"] != b64(o.p.reg.PublicKey) || list[0]["name"] != "canary-runner" || list[0]["alg"] != float64(webauthn.AlgES256) ||
		list[0]["expires_at"] != e.clock.Now().Add(10*time.Minute).Format(time.RFC3339) {
		t.Fatalf("offer list = %v", list)
	}
	// The notice read gets the offer the page lists: its id, code and expiry.
	if id, code, expiresAt, ok := e.h.ShownPasskeyOffer(); !ok || !bytes.Equal(id, o.id) || code != o.code || !expiresAt.Equal(e.clock.Now().Add(10*time.Minute)) {
		t.Fatalf("shown offer = %x %q %v %v", id, code, expiresAt, ok)
	}
	_, second, _ := e.openOffer("second")
	if second != http.StatusConflict {
		t.Fatalf("a second offer while one is open: %d", second)
	}
	if !bytes.Equal(readFile(t, statePath), stateBefore) || !bytes.Equal(readFile(t, auditPath), auditBefore) {
		t.Fatal("an offer route wrote to state.json or the audit log")
	}

	// One tap by the passkey that unlocks.
	e.mustAct(offerAddAction(o, "canary-runner"), first.cred, nil, nil)
	if got := e.passkeyKinds(); got["canary-runner"] != "approves only" || got["phone"] != "unlocks" || len(got) != 2 {
		t.Fatalf("status kinds = %v", got)
	}
	added := e.store.Snapshot().Passkeys[1]
	if added.Unlocks() || len(added.PRFSalt) != 0 || len(added.WrappedVaultKey) != 0 || !bytes.Equal(added.PublicKey, o.p.reg.PublicKey) || added.SignCount != possessed {
		t.Fatalf("added record = %+v", added)
	}
	// The offer closed on commit: it is not listed, cannot be added again, and the slot is free.
	if got := e.offerList(); len(got) != 0 {
		t.Fatalf("offer list after add = %v", got)
	}
	if _, _, _, ok := e.h.ShownPasskeyOffer(); ok {
		t.Fatal("the notice read gets an added offer")
	}
	status, resp = e.act(offerAddAction(o, "canary-runner"), first.cred, nil, nil)
	wantError(t, "add the passkey twice", status, resp, http.StatusConflict, "passkey_exists")
	if _, status, _ := e.openOffer("next"); status != http.StatusOK {
		t.Fatalf("a new offer after the add: %d", status)
	}

	// The audit log verifies: the passkey.add record carries the offer and the
	// signer's assertion over its own challenge.
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	if !strings.Contains(string(readFile(t, auditPath)), `"offer":"`+b64(o.id)+`"`) {
		t.Fatal("the passkey.add audit record does not name the offer")
	}
	logs := e.logs.String()
	for name, secret := range map[string][]byte{"offer id": o.id, "challenge": o.challenge, "public key": o.p.reg.PublicKey} {
		if strings.Contains(logs, b64(secret)) || strings.Contains(logs, base64.StdEncoding.EncodeToString(secret)) {
			t.Errorf("the log holds the %s", name)
		}
	}
	if strings.Contains(logs, "canary-runner") || strings.Contains(logs, o.code) {
		t.Error("the log holds the offer's name or code")
	}

	// The offered passkey signs an approval-type check, with kind approves only.
	as, err := o.p.cred.Assert(digest(change))
	if err != nil {
		t.Fatal(err)
	}
	status, resp = e.checkAssertion(digest(change), gateAssertionJSON(as))
	if status != http.StatusOK || resp["verified"] != true || resp["kind"] != "approves only" || resp["credential_id"] != b64(o.p.cred.ID) {
		t.Fatalf("verify-assertion by the offered passkey: %d %v", status, resp)
	}
	// It signs changes that need no vault key and widen nothing; its sign
	// count carries on from the possession.
	ct, _ := vault.SealCredential(vaultKey, "github-main", []byte("ghp_x"))
	e.mustAct(credentialPut("github-main", ct), first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
	e.mustAct(map[string]any{"kind": admin.KindCredentialSetLabel, "id": "github-main", "label": "canary"}, o.p.cred, nil, nil)
	// It cannot mint a token (C275), add or remove a passkey, nor unlock.
	status, resp = e.act(tokenMint(), o.p.cred, nil, nil)
	wantError(t, "offered passkey mints a token", status, resp, http.StatusForbidden, "approves_only")
	third := e.newApprovesOnly()
	status, resp = e.act(third.fields(admin.KindPasskeyAdd, "third"), o.p.cred, third.cred, map[string]any{"registration": third.reg})
	wantError(t, "offered passkey signs passkey.add", status, resp, http.StatusForbidden, "approves_only")
	status, resp = e.act(removeAction(first), o.p.cred, nil, nil)
	wantError(t, "offered passkey removes a passkey", status, resp, http.StatusForbidden, "approves_only")
	status, resp = e.act(removeAction(passkey{cred: o.p.cred}), o.p.cred, nil, nil)
	wantError(t, "offered passkey removes itself", status, resp, http.StatusForbidden, "approves_only")
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, o.p.cred, nil, nil)
	status, resp = e.act(unlockAction(600), o.p.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(vaultKey)})
	wantError(t, "offered passkey unlocks", status, resp, http.StatusForbidden, "approves_only")

	// After a restart the first unlock verifies the added record's MAC.
	e.open()
	e.unlock(first, 600)
	e.mustAct(removeAction(passkey{cred: o.p.cred}), first.cred, nil, nil)
}

// TestPasskeyOfferRules: what opening, possession and the add refuse.
func TestPasskeyOfferRules(t *testing.T) {
	t.Parallel()
	e, first, _ := newOffersEnv(t)

	// Opening.
	p := e.newApprovesOnly()
	for name, body := range map[string]any{
		"no registration": map[string]any{"name": "runner"},
		"no name":         map[string]any{"registration": p.reg},
		"empty name":      map[string]any{"name": "", "registration": p.reg},
		"long name":       map[string]any{"name": strings.Repeat("n", 65), "registration": p.reg},
		"control in name": map[string]any{"name": "a\nb", "registration": p.reg},
		"unknown member":  map[string]any{"name": "runner", "registration": p.reg, "prf_salt": "AAAA"},
	} {
		status, resp := e.do("POST", "/v1/passkey-offers", body)
		wantError(t, "open: "+name, status, resp, http.StatusBadRequest, "bad_request")
	}
	status, resp := e.do("POST", "/v1/passkey-offers", []byte(`{"name":"runner","registration":`+strings.Repeat(" ", admin.MaxBodyBytes)+`}`))
	wantError(t, "open: too large", status, resp, http.StatusRequestEntityTooLarge, "too_large")
	other := softpasskey.New(rpID, "https://scro.example.com")
	_, foreign, _ := other.Register(softpasskey.NewPRFSalt())
	status, resp = e.do("POST", "/v1/passkey-offers", map[string]any{"name": "runner", "registration": foreign})
	wantError(t, "open: another origin's registration", status, resp, http.StatusUnauthorized, "registration_failed")
	status, resp = e.do("POST", "/v1/passkey-offers", map[string]any{"name": "phone again", "registration": first.reg})
	wantError(t, "open: a registered passkey", status, resp, http.StatusConflict, "passkey_exists")

	// Possession.
	o := e.mustOffer("runner")
	status, resp = e.possess(make([]byte, webauthn.OfferIDSize), o.p.cred, o.challenge)
	wantError(t, "possession: unknown id", status, resp, http.StatusNotFound, "no_offer")
	status, resp = e.do("POST", "/v1/passkey-offers/not-an-id/possession", map[string]any{"possession": o.p.reg})
	wantError(t, "possession: malformed id", status, resp, http.StatusBadRequest, "bad_request")
	as, _ := o.p.cred.Assert(o.challenge)
	status, resp = e.do("POST", "/v1/passkey-offers/not-an-id/possession", map[string]any{"possession": as})
	wantError(t, "possession: malformed id", status, resp, http.StatusNotFound, "no_offer")
	status, resp = e.do("POST", "/v1/passkey-offers/"+b64(o.id)+"/possession", map[string]any{})
	wantError(t, "possession: no possession", status, resp, http.StatusBadRequest, "bad_request")
	// A possession over another challenge fails and closes the offer.
	status, resp = e.possess(o.id, o.p.cred, digest([]byte("another challenge")))
	wantError(t, "possession: wrong challenge", status, resp, http.StatusUnauthorized, "possession_failed")
	status, resp = e.possess(o.id, o.p.cred, o.challenge)
	wantError(t, "possession after a failed one", status, resp, http.StatusNotFound, "no_offer")
	// By another key over the right challenge: also fails.
	o = e.mustOffer("runner")
	stranger := e.newApprovesOnly()
	status, resp = e.possess(o.id, stranger.cred, o.challenge)
	wantError(t, "possession: another key", status, resp, http.StatusUnauthorized, "possession_failed")

	// The add.
	o = e.mustOffer("runner")
	e.mustPossess(o)
	for name, mutate := range map[string]func(map[string]any){
		"short offer id": func(a map[string]any) { a["offer"] = webauthn.Base64URL(o.id[:15]) },
		"empty offer id": func(a map[string]any) { a["offer"] = "" },
		"with a PRF salt": func(a map[string]any) {
			a["prf_salt"], a["wrapped_vault_key"] = b64(make([]byte, 32)), b64(make([]byte, 60))
		},
		"offer is not bytes": func(a map[string]any) { a["offer"] = 7 },
	} {
		a := offerAddAction(o, "runner")
		mutate(a)
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, "add: "+name, status, resp, http.StatusBadRequest, "bad_request")
	}
	// It carries neither a registration nor a possession.
	status, resp = e.act(offerAddAction(o, "runner"), first.cred, o.p.cred, map[string]any{"registration": o.p.reg})
	wantError(t, "add: with registration and possession", status, resp, http.StatusBadRequest, "bad_request")
	status, resp = e.act(offerAddAction(o, "runner"), first.cred, nil, map[string]any{"registration": o.p.reg})
	wantError(t, "add: with a registration", status, resp, http.StatusBadRequest, "bad_request")
	// It names exactly the offer's passkey.
	for name, mutate := range map[string]func(map[string]any){
		"another name":       func(a map[string]any) { a["name"] = "renamed" },
		"another public key": func(a map[string]any) { a["public_key"] = webauthn.Base64URL(stranger.reg.PublicKey) },
		"another credential": func(a map[string]any) { a["credential_id"] = webauthn.Base64URL(stranger.cred.ID) },
	} {
		a := offerAddAction(o, "runner")
		mutate(a)
		status, resp := e.act(a, first.cred, nil, nil)
		wantError(t, "add: "+name, status, resp, http.StatusBadRequest, "bad_request")
	}
	wrongID := offerAddAction(o, "runner")
	wrongID["offer"] = webauthn.Base64URL(make([]byte, webauthn.OfferIDSize))
	status, resp = e.act(wrongID, first.cred, nil, nil)
	wantError(t, "add: another offer id", status, resp, http.StatusNotFound, "no_offer")
	// Only a passkey that unlocks signs it.
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "laptop"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	status, resp = e.act(offerAddAction(o, "runner"), approver.cred, nil, nil)
	wantError(t, "add: signed by a passkey that approves only", status, resp, http.StatusForbidden, "approves_only")
	// The offer is still open: the passkey that unlocks adds it.
	e.mustAct(offerAddAction(o, "runner"), first.cred, nil, nil)

	// A locked vault takes no offer.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	_, status, resp = e.openOffer("locked")
	wantError(t, "open while locked", status, resp, http.StatusConflict, "vault_locked")
}

// TestPasskeyOfferCloses: expiry, a lock of any kind, a window that expired
// and a restart close an offer, pending or possessed; a closed offer is never
// listed or added, and frees the slot.
func TestPasskeyOfferCloses(t *testing.T) {
	t.Parallel()
	cases := map[string]func(e *env, first passkey){
		"expiry": func(e *env, _ passkey) { e.clock.Advance(10 * time.Minute) },
		"signed lock": func(e *env, first passkey) {
			e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
			e.unlock(first, 3600)
		},
		"local lock": func(e *env, first passkey) {
			e.h.LocalLock()
			e.unlock(first, 3600)
		},
		"window expiry, unlocked again": func(e *env, first passkey) {
			e.clock.Advance(time.Hour)
			e.unlock(first, 3600)
		},
		"window expiry": func(e *env, _ passkey) { e.clock.Advance(time.Hour) },
		"restart": func(e *env, first passkey) {
			e.open()
			e.unlock(first, 3600)
		},
	}
	for name, closeIt := range cases {
		for _, possessed := range []bool{false, true} {
			e, first, _ := newOffersEnv(t)
			o := e.mustOffer("runner")
			if possessed {
				e.mustPossess(o)
			}
			e.clock.Advance(time.Minute)
			closeIt(e, first)
			what := name
			if possessed {
				what += ", possessed"
			}
			if e.vault.State().String() == "unlocked" {
				if got := e.offerList(); len(got) != 0 {
					t.Errorf("%s: listed after close: %v", what, got)
				}
				if !possessed {
					status, resp := e.possess(o.id, o.p.cred, o.challenge)
					wantError(t, what+": possession", status, resp, http.StatusNotFound, "no_offer")
				} else {
					status, resp := e.act(offerAddAction(o, "runner"), first.cred, nil, nil)
					wantError(t, what+": add", status, resp, http.StatusNotFound, "no_offer")
				}
				if _, status, resp := e.openOffer("next"); status != http.StatusOK {
					t.Errorf("%s: a new offer after close: %d %v", what, status, resp)
				}
			} else if got := e.offerList(); len(got) != 0 {
				t.Errorf("%s: listed while locked: %v", what, got)
			}
			if len(e.store.Snapshot().Passkeys) != 1 {
				t.Errorf("%s: a passkey was added", what)
			}
		}
	}
	// Just before expiry the offer is still open.
	e, first, _ := newOffersEnv(t)
	o := e.mustOffer("runner")
	e.mustPossess(o)
	e.clock.Advance(10*time.Minute - time.Second)
	e.mustAct(offerAddAction(o, "runner"), first.cred, nil, nil)
}
