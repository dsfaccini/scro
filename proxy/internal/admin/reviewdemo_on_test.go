//go:build scrodemo

package admin_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// appOffer opens the scro app's offer for a new passkey with a new unwrap
// key, and posts its possession, as the app does at pairing.
func (e *env) appOffer(name string) (passkey, hpke.PrivateKey, int, map[string]any) {
	e.t.Helper()
	o, unwrap, _ := e.openAppOffer(name)
	status, resp := e.possess(o.id, o.p.cred, o.challenge)
	return o.p, unwrap, status, resp
}

func (e *env) openAppOffer(name string) (offered, hpke.PrivateKey, []byte) {
	e.t.Helper()
	app := e.newApprovesOnly()
	unwrap, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		e.t.Fatal(err)
	}
	key := make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		e.t.Fatal(err)
	}
	commitment := sha256.Sum256(key)
	status, resp := e.do("POST", "/v1/passkey-offers", map[string]any{
		"name": name, "registration": app.reg, "unwrap_key": webauthn.Base64URL(unwrap.PublicKey().Bytes()),
		"status_key_sha256": webauthn.Base64URL(commitment[:]),
	})
	if status != http.StatusOK {
		e.t.Fatalf("open the app's offer: %d %v", status, resp)
	}
	challenge := webauthn.OfferStatusChallenge(fromB64(e.t, resp["challenge"]), commitment[:])
	return offered{p: app, id: fromB64(e.t, resp["offer_id"]), challenge: challenge}, unwrap, key
}

// acceptAppOffers turns the switch on as the scrodemo build's serve does,
// after the saved passkeys and the audit log agree.
func (e *env) acceptAppOffers() {
	e.t.Helper()
	if err := audit.CheckReviewDemoState(filepath.Join(e.dir, server.AuditFile), e.store.Snapshot()); err != nil {
		e.t.Fatal(err)
	}
	if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, e.vault.SealAppVaultKeyForReviewDemo); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) expectDemoStartupRefusal() {
	e.t.Helper()
	cfg, err := config.Parse([]string{"SCRO_PROXY_DATA_DIR=" + e.dir, "SCRO_PROXY_VAULT_ORIGIN=https://" + rpID})
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	ctx, cancel := context.WithCancel(e.t.Context())
	defer cancel()
	err = server.Run(ctx, cfg, server.Options{ReviewDemo: server.ReviewDemo{Host: rpID}, Ready: func(server.Addrs) {
		cancel()
		e.t.Error("server accepted inconsistent review demo data")
	}})
	if err == nil || !strings.Contains(err.Error(), "review demo audit history does not match the saved vault passkeys") {
		e.t.Fatalf("server startup returned %v", err)
	}
}

func TestReviewDemoEnrollmentFailureClosesOffer(t *testing.T) {
	t.Parallel()
	for _, lock := range []bool{false, true} {
		name := "sealing error"
		if lock {
			name = "vault locks during enrollment"
		}
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			publisher, _ := e.setUp()
			e.unlock(publisher, 3600)
			fail := true
			seal := func(unwrapKey, credentialID []byte) ([]byte, error) {
				if fail {
					fail = false
					if !lock {
						return nil, errors.New("test sealing error")
					}
					if err := e.vault.Lock(vault.EventLocalLock); err != nil {
						t.Fatal(err)
					}
				}
				return e.vault.SealAppVaultKeyForReviewDemo(unwrapKey, credentialID)
			}
			if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, seal); err != nil {
				t.Fatal(err)
			}
			o, _, key := e.openAppOffer("failed app")
			status, resp := e.possess(o.id, o.p.cred, o.challenge)
			if lock {
				wantError(t, "vault locked after possession", status, resp, http.StatusConflict, "vault_locked")
				e.unlock(publisher, 3600)
			} else {
				wantError(t, "sealing failed after possession", status, resp, http.StatusInternalServerError, "internal")
			}
			e.nativeOfferStatus(o, key, map[string]any{"state": "ended"})
			if e.passkeyKinds()["failed app"] != "" || len(e.offerList()) != 0 {
				t.Fatal("failed enrollment left a passkey or an open offer")
			}
			status, resp = e.possess(o.id, o.p.cred, o.challenge)
			wantError(t, "retry of the closed offer", status, resp, http.StatusNotFound, "no_offer")
			if _, _, status, resp := e.appOffer("new app"); status != http.StatusOK || e.passkeyKinds()["new app"] != "unlocks" {
				t.Fatalf("fresh offer: %d %v", status, resp)
			}
		})
	}
}

func TestReviewDemoOfferExpiresBeforeAdmissionAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	publisher, _ := e.setUp()
	e.unlock(publisher, 3600)
	seal := func(unwrapKey, credentialID []byte) ([]byte, error) {
		sealed, err := e.vault.SealAppVaultKeyForReviewDemo(unwrapKey, credentialID)
		e.clock.Advance(admin.OfferTTL)
		return sealed, err
	}
	if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, seal); err != nil {
		t.Fatal(err)
	}
	offer, _, key := e.openAppOffer("expiring app")
	auditPath := filepath.Join(e.dir, server.AuditFile)
	before := readFile(t, auditPath)
	status, response := e.possess(offer.id, offer.p.cred, offer.challenge)
	wantError(t, "offer expired during enrollment", status, response, http.StatusNotFound, "no_offer")
	if !bytes.Equal(readFile(t, auditPath), before) {
		t.Fatal("the expired offer added an audit entry")
	}
	e.nativeOfferStatus(offer, key, map[string]any{"state": "ended"})
	if e.passkeyKinds()["expiring app"] != "" || len(e.offerList()) != 0 {
		t.Fatal("the expired offer added a passkey or stayed open")
	}
	if err := audit.CheckReviewDemoState(auditPath, e.store.Snapshot()); err != nil {
		t.Fatal(err)
	}
}

func TestReviewDemoAdmissionKeepsInstantAcrossAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	publisher, _ := e.setUp()
	e.unlock(publisher, 3600)
	seal := func(unwrapKey, credentialID []byte) ([]byte, error) {
		sealed, err := e.vault.SealAppVaultKeyForReviewDemo(unwrapKey, credentialID)
		e.clock.Advance(admin.OfferTTL - time.Second)
		return sealed, err
	}
	if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, seal); err != nil {
		t.Fatal(err)
	}
	offer, _, key := e.openAppOffer("app near expiry")
	deadline := e.clock.Now().Add(admin.OfferTTL)
	admittedAt := deadline.Add(-time.Second)
	var auditedAt time.Time
	e.audit.afterAppend = func(entry audit.Entry) {
		if entry.Kind == audit.KindReviewDemoPasskeyAdd {
			auditedAt = entry.Time
			e.clock.Advance(2 * time.Second)
		}
	}
	e.mustPossess(offer)
	if !auditedAt.Equal(admittedAt) || !e.clock.Now().After(deadline) {
		t.Fatalf("audit time = %s, clock = %s, deadline = %s", auditedAt, e.clock.Now(), deadline)
	}

	e.open()
	e.acceptAppOffers()
	saved := e.store.Snapshot()
	if !saved.ReviewDemo || !slices.ContainsFunc(saved.Passkeys, func(p store.Passkey) bool {
		return bytes.Equal(p.CredentialID, offer.p.cred.ID) && p.ReviewDemo && p.CreatedAt.Equal(admittedAt)
	}) {
		t.Fatal("tagged enrollment did not persist at the admission instant")
	}
	receipt, ok := saved.OfferStatus(offer.id, sha256.Sum256(key))
	if !ok || receipt.State != store.OfferAdmitted || !receipt.ExpiresAt.Equal(admittedAt.Add(store.OfferReceiptLifetime)) {
		t.Fatal("admitted offer receipt did not persist with the admission cutoff")
	}
	e.nativeOfferStatus(offer, key, nil)
	e.unlock(publisher, 3600)
	e.nativeOfferStatus(offer, key, map[string]any{"state": "admitted"})
}

func TestReviewDemoRefusesRestartAfterFailedEvictionWrite(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, int(admin.DefaultMaxWindow/time.Second))
	e.acceptAppOffers()
	for i := range admin.ReviewDemoAppPasskeys {
		_, _, status, resp := e.appOffer(fmt.Sprintf("app %d", i))
		if status != http.StatusOK {
			t.Fatalf("possession of app %d: %d %v", i, status, resp)
		}
		e.clock.Advance(6 * time.Minute)
	}
	statePath := filepath.Join(e.dir, store.FileName)
	saved := readFile(t, statePath)
	blockAdmissionWrite := func(unwrapKey, credentialID []byte) ([]byte, error) {
		sealed, err := e.vault.SealAppVaultKeyForReviewDemo(unwrapKey, credentialID)
		if err != nil {
			return nil, err
		}
		if err := os.Remove(statePath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(statePath, 0o700); err != nil {
			t.Fatal(err)
		}
		return sealed, nil
	}
	if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, blockAdmissionWrite); err != nil {
		t.Fatal(err)
	}
	_, _, status, resp := e.appOffer("replacement")
	if status != http.StatusInternalServerError {
		t.Fatalf("possession with blocked state write: %d %v", status, resp)
	}
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteAtomic(statePath, saved); err != nil {
		t.Fatal(err)
	}
	if kinds := e.passkeyKinds(); kinds["app 0"] != "unlocks" || len(kinds) != 1+admin.ReviewDemoAppPasskeys {
		t.Fatalf("passkeys after the failed write: %v", kinds)
	}
	e.expectDemoStartupRefusal()
}

func TestReviewDemoRefusesRestartWithoutEnrollmentHistory(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	e.acceptAppOffers()
	auditPath := filepath.Join(e.dir, server.AuditFile)
	before := readFile(t, auditPath)
	if _, _, status, resp := e.appOffer("demo app"); status != http.StatusOK {
		t.Fatalf("possession: %d %v", status, resp)
	}
	if err := os.WriteFile(auditPath, before, 0o600); err != nil {
		t.Fatal(err)
	}
	e.expectDemoStartupRefusal()
	if err := os.Remove(auditPath); err != nil {
		t.Fatal(err)
	}
	e.expectDemoStartupRefusal()
}

// servedVaultKey is the wrapped vault key GET /v1/wrapped-vault-keys serves
// for the passkey with credentialID, and its unwrap key.
func (e *env) servedVaultKey(credentialID []byte) (wrapped, unwrapKey []byte) {
	e.t.Helper()
	_, resp := e.do("GET", "/v1/wrapped-vault-keys", nil)
	for _, w := range resp["wrapped_vault_keys"].([]any) {
		if m := w.(map[string]any); m["credential_id"] == b64(credentialID) {
			return fromB64(e.t, m["wrapped_vault_key"]), fromB64(e.t, m["unwrap_key"])
		}
	}
	return nil, nil
}

// TestReviewDemoAcceptsAppOffers: with SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS on
// (docs/design/native-app.md §8.3), the app's possession adds its passkey at
// once, though two passkeys unlock and the vault page's add would wait the
// security delay (C289). The vault key is sealed to the unwrap key in the
// vault page's format, the offer closes as added, the app passkey unlocks,
// its record MAC verifies after a restart, and audit verify accepts the
// record. Past 20 passkeys that joined through the switch the oldest go, and
// no other passkey does.
func TestReviewDemoAcceptsAppOffers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, int(admin.DefaultMaxWindow/time.Second))
	yubikey := e.newApprovesOnly()
	e.mustAct(yubikey.fields(admin.KindPasskeyAdd, "yubikey"), first.cred, yubikey.cred, map[string]any{"registration": yubikey.reg})
	laptop := e.newPasskey(vaultKey)
	e.mustAct(laptop.fields(admin.KindPasskeyAdd, "laptop"), first.cred, laptop.cred, map[string]any{"registration": laptop.reg})
	e.acceptAppOffers()

	offer, unwrap, statusKey := e.openAppOffer("app 1")
	app := offer.p
	status, resp := e.possess(offer.id, app.cred, offer.challenge)
	if status != http.StatusOK || resp["ok"] != true {
		t.Fatalf("possession: %d %v", status, resp)
	}
	e.nativeOfferStatus(offer, statusKey, map[string]any{"state": "admitted"})
	if got := e.passkeyKinds(); got["app 1"] != "unlocks" || len(got) != 4 {
		t.Fatalf("status kinds = %v", got)
	}
	if changes := e.securityChanges(); len(changes) != 0 {
		t.Fatalf("security changes = %v, want none", changes)
	}
	if list := e.offerList(); len(list) != 0 {
		t.Fatalf("offer list = %v, want the offer closed as added", list)
	}
	if _, _, _, ok := e.h.ShownPasskeyOffer(); ok {
		t.Fatal("the notice read still shows the offer")
	}
	wrapped, unwrapKey := e.servedVaultKey(app.cred.ID)
	if !bytes.Equal(unwrapKey, unwrap.PublicKey().Bytes()) || len(wrapped) != 113 {
		t.Fatalf("served unwrap key %x, wrapped vault key of %d bytes", unwrapKey, len(wrapped))
	}
	opened, err := vault.OpenAppVaultKey(unwrap, app.cred.ID, wrapped)
	if err != nil || !bytes.Equal(opened, vaultKey) {
		t.Fatalf("open the sealed vault key: %x %v", opened, err)
	}
	_, resp = e.do("GET", "/v1/audit?limit=1", nil)
	if last := resp["records"].([]any)[0].(map[string]any); last["kind"] != audit.KindReviewDemoPasskeyAdd || last["passkey_id"] != b64(app.cred.ID) {
		t.Fatalf("last audit record = %v", last)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	if listed, ok := e.h.VerifiedPasskeys(); !ok || len(listed) != 4 {
		t.Fatalf("passkey read = %d passkeys, %v", len(listed), ok)
	}

	// After a restart, which locks the vault, the app passkey unlocks with
	// the vault key it opened, and the unlock verifies its record MAC.
	e.open()
	e.nativeOfferStatus(offer, statusKey, nil)
	e.mustAct(unlockAction(int(admin.DefaultMaxWindow/time.Second)), app.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(opened)})
	e.nativeOfferStatus(offer, statusKey, map[string]any{"state": "admitted"})
	e.acceptAppOffers()
	e.mustAct(map[string]any{"kind": admin.KindVaultRead}, first.cred, nil, nil)

	var apps []passkey
	for i := 2; i <= admin.ReviewDemoAppPasskeys+2; i++ {
		e.clock.Advance(6 * time.Minute)
		p, _, status, resp := e.appOffer(fmt.Sprintf("app %d", i))
		if status != http.StatusOK {
			t.Fatalf("possession of app %d: %d %v", i, status, resp)
		}
		apps = append(apps, p)
	}
	kinds := e.passkeyKinds()
	if len(kinds) != 3+admin.ReviewDemoAppPasskeys {
		t.Fatalf("status kinds = %v, want phone, yubikey, laptop and %d app passkeys", kinds, admin.ReviewDemoAppPasskeys)
	}
	for _, name := range []string{"phone", "yubikey", "laptop", "app 3", fmt.Sprintf("app %d", admin.ReviewDemoAppPasskeys+2)} {
		if _, ok := kinds[name]; !ok {
			t.Fatalf("status kinds = %v, want %s kept", kinds, name)
		}
	}
	for _, name := range []string{"app 1", "app 2"} {
		if _, ok := kinds[name]; ok {
			t.Fatalf("status kinds = %v, want %s removed", kinds, name)
		}
	}
	if w, _ := e.servedVaultKey(apps[0].cred.ID); w != nil {
		t.Fatal("app 2's wrapped vault key is still served")
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify after the removals: %v", err)
	}
	e.open()
	e.unlock(first, 600)
}

// TestReviewDemoPasskeyOnlyUnlocksAndReads: a passkey that joined through
// the switch unlocks and reads the vault and signs nothing else, also after
// a restart. The vault's own passkeys sign as before.
func TestReviewDemoPasskeyOnlyUnlocksAndReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	laptop := e.newPasskey(vaultKey)
	e.mustAct(laptop.fields(admin.KindPasskeyAdd, "laptop"), first.cred, laptop.cred, map[string]any{"registration": laptop.reg})
	e.mustAct(map[string]any{"kind": admin.KindTokenMint, "agent_id": "demo", "credentials": []string{}, "ttl_s": 3600, "source_cidrs": []string{"0.0.0.0/0"}}, first.cred, nil, nil)
	if status, resp := e.do("POST", "/v1/blocks", map[string]any{"agent_id": "demo"}); status != http.StatusOK {
		t.Fatalf("block: %d %v", status, resp)
	}
	lift := map[string]any{"kind": admin.KindBlockLift, "agent_id": "demo"}
	e.acceptAppOffers()
	app, unwrap, status, resp := e.appOffer("app")
	if status != http.StatusOK {
		t.Fatalf("possession: %d %v", status, resp)
	}
	wrapped, _ := e.servedVaultKey(app.cred.ID)
	opened, err := vault.OpenAppVaultKey(unwrap, app.cred.ID, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(when string) {
		t.Helper()
		for _, action := range []map[string]any{
			{"kind": admin.KindVaultLock},
			{"kind": admin.KindVaultExtend, "duration_s": 60},
			lift,
			removeAction(laptop),
		} {
			status, resp := e.act(action, app.cred, nil, nil)
			wantError(t, fmt.Sprintf("%s: %v by the app", when, action["kind"]), status, resp, http.StatusForbidden, "review_demo_passkey")
		}
	}
	refused("unlocked")
	e.mustAct(map[string]any{"kind": admin.KindVaultRead}, app.cred, nil, nil)

	e.open()
	e.acceptAppOffers()
	e.mustAct(unlockAction(3600), app.cred, nil, map[string]any{"vault_key": webauthn.Base64URL(opened)})
	refused("after a restart")
	e.mustAct(lift, first.cred, nil, nil)
	if changes := e.securityChanges(); len(changes) != 0 {
		t.Fatalf("security changes = %v, want none", changes)
	}
	e.mustAct(removeAction(app), first.cred, nil, nil)
	if changes := e.securityChanges(); len(changes) != 1 {
		t.Fatalf("security changes = %v, want the phone's removal of the app", changes)
	}
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
}

// TestReviewDemoPasskeyFinishesOnlySignInAndApprovals: the relay refuses a
// passkey that joined through the switch the finish of every gate ceremony
// but sign-in and approvals, before the gate process sees it, also after a
// restart. It reads the signer as the gate process does. The publisher's
// passkey finishes every ceremony.
func TestReviewDemoPasskeyFinishesOnlySignInAndApprovals(t *testing.T) {
	t.Parallel()
	g := newFakeGate(t, jsonAnswer(http.StatusOK, `{"ok":true}`))
	e := newRelayEnv(t, g, 5*time.Second, admin.RelayNames...)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "approver"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	e.acceptAppOffers()
	app, _, status, resp := e.appOffer("app")
	if status != http.StatusOK {
		t.Fatalf("possession: %d %v", status, resp)
	}
	unknown := e.newApprovesOnly()
	finish := func(name, body string) *httptest.ResponseRecorder {
		t.Helper()
		return e.post("/v1/relay/"+name, "application/json", []byte(body), map[string]string{
			"Cookie": admin.ReadCookieName + "=" + e.readCookie,
		})
	}
	signed := func(id []byte) string {
		return fmt.Sprintf(`{"ceremony_id":"c","assertion":{"id":%q,"rawId":%q}}`, b64(id), b64(id))
	}
	check := func(when string) {
		t.Helper()
		for _, name := range []string{"policy.finish", "unfreeze.finish"} {
			before := len(g.received())
			if rec := finish(name, fmt.Sprintf(`{"assertion":{"id":%q,"rawId":%q}}`, b64(app.cred.ID), b64(first.cred.ID))); rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: %s with differing assertion IDs: %d %s", when, name, rec.Code, rec.Body)
			}
			for _, body := range []string{
				signed(app.cred.ID),
				signed(approver.cred.ID),
				signed(unknown.cred.ID),
				// The gate process reads the last of a repeated member, and
				// only the exact name.
				fmt.Sprintf(`{"ceremony_id":"c","assertion":{"rawId":%q},"assertion":{"id":%q,"rawId":%q}}`, b64(first.cred.ID), b64(app.cred.ID), b64(app.cred.ID)),
				fmt.Sprintf(`{"ceremony_id":"c","assertion":{"id":%q,"rawId":%q},"Assertion":{"rawId":%q}}`, b64(app.cred.ID), b64(app.cred.ID), b64(first.cred.ID)),
			} {
				rec := finish(name, body)
				var got map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &got)
				wantError(t, fmt.Sprintf("%s: %s by the app", when, name), rec.Code, got, http.StatusForbidden, "review_demo_passkey")
			}
			if after := len(g.received()); after != before {
				t.Fatalf("%s: the gate process received %d refused %s calls", when, after-before, name)
			}
		}
		for _, name := range []string{"signin.finish", "approval.finish", "approvals.finish"} {
			if rec := finish(name, signed(app.cred.ID)); rec.Code != http.StatusOK {
				t.Fatalf("%s: %s by the app: %d %s", when, name, rec.Code, rec.Body)
			}
		}
		for _, name := range admin.RelayNames {
			if !strings.HasSuffix(name, ".finish") {
				continue
			}
			if rec := finish(name, signed(first.cred.ID)); rec.Code != http.StatusOK {
				t.Fatalf("%s: %s by the publisher: %d %s", when, name, rec.Code, rec.Body)
			}
		}
	}
	check("unlocked")
	e.open()
	e.acceptAppOffers()
	if rec := finish("policy.finish", signed(first.cred.ID)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("publisher before the passkey list is verified: %d %s", rec.Code, rec.Body)
	}
	e.unlock(first, 3600)
	check("after a restart")
}

// TestReviewDemoPacesAdds: the switch adds at most one passkey a minute and
// 10 an hour. An add it refuses leaves the offer possessed, on the vault
// page, and says when to offer again.
func TestReviewDemoPacesAdds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 7200)
	e.acceptAppOffers()
	if _, _, status, resp := e.appOffer("app 1"); status != http.StatusOK {
		t.Fatalf("possession of app 1: %d %v", status, resp)
	}
	app2, _, status, resp := e.appOffer("app 2")
	wantError(t, "a second add within the minute", status, resp, http.StatusTooManyRequests, "review_demo_busy")
	if msg, _ := resp["message"].(string); !strings.Contains(msg, "offer again after "+e.clock.Now().Add(admin.OfferTTL).UTC().Format(time.RFC3339)) {
		t.Fatalf("message = %q, want when to offer again", msg)
	}
	if list := e.offerList(); len(list) != 1 || list[0]["credential_id"] != b64(app2.cred.ID) {
		t.Fatalf("offer list = %v, want app 2's offer possessed", list)
	}
	e.clock.Advance(admin.OfferTTL + time.Second)
	for i := 3; i <= admin.ReviewDemoAcceptsPerHour+1; i++ {
		if _, _, status, resp := e.appOffer(fmt.Sprintf("app %d", i)); status != http.StatusOK {
			t.Fatalf("possession of app %d: %d %v", i, status, resp)
		}
		e.clock.Advance(admin.ReviewDemoAcceptGap)
	}
	_, _, status, resp = e.appOffer("app 12")
	wantError(t, "an eleventh add within the hour", status, resp, http.StatusTooManyRequests, "review_demo_busy")
	if got := e.passkeyKinds(); len(got) != 1+admin.ReviewDemoAcceptsPerHour {
		t.Fatalf("status kinds = %v", got)
	}
}

// TestReviewDemoKeepsNewApps: the switch removes no passkey that joined
// through it within the hour. Restarts clear the pace, so 20 passkeys can
// join within the hour; the 21st waits until the oldest has been on the list
// an hour.
func TestReviewDemoKeepsNewApps(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	joinedAt := e.clock.Now()
	for batch := 0; batch < 2; batch++ {
		e.open()
		e.unlock(first, 7200)
		e.acceptAppOffers()
		for i := 1; i <= admin.ReviewDemoAppPasskeys/2; i++ {
			if _, _, status, resp := e.appOffer(fmt.Sprintf("app %d.%d", batch, i)); status != http.StatusOK {
				t.Fatalf("possession of app %d.%d: %d %v", batch, i, status, resp)
			}
			e.clock.Advance(admin.ReviewDemoAcceptGap)
		}
	}
	e.open()
	e.unlock(first, 7200)
	e.acceptAppOffers()
	_, _, status, resp := e.appOffer("app 21")
	wantError(t, "an add that would remove an app of the last hour", status, resp, http.StatusTooManyRequests, "review_demo_busy")
	if msg, _ := resp["message"].(string); !strings.Contains(msg, "offer again after "+joinedAt.Add(admin.ReviewDemoKeepFor).UTC().Format(time.RFC3339)) {
		t.Fatalf("message = %q, want an hour after app 0.1 joined", msg)
	}
	e.clock.Advance(joinedAt.Add(admin.ReviewDemoKeepFor).Sub(e.clock.Now()))
	if _, _, status, resp := e.appOffer("app 22"); status != http.StatusOK {
		t.Fatalf("possession of app 22: %d %v", status, resp)
	}
	kinds := e.passkeyKinds()
	if _, ok := kinds["app 0.1"]; ok || len(kinds) != 1+admin.ReviewDemoAppPasskeys {
		t.Fatalf("status kinds = %v, want app 0.1 removed", kinds)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}

// TestReviewDemoSwitchOnlyOnTheDemoHost: the switch turns on only when
// SCRO_PROXY_DEMO_HOST is the vault origin's host; refused, it leaves the
// app's offer to the vault page.
func TestReviewDemoSwitchOnlyOnTheDemoHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 3600)
	seal := e.vault.SealAppVaultKeyForReviewDemo
	for _, host := range []string{"", "other.example.com", "example.com"} {
		if err := e.h.AcceptAppOffersForReviewDemo(host, rpID, seal); err == nil {
			t.Fatalf("host %q turned the switch on for %s", host, rpID)
		}
	}
	if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, nil); err == nil {
		t.Fatal("no seal turned the switch on")
	}
	app, _, status, resp := e.appOffer("app")
	if status != http.StatusOK {
		t.Fatalf("possession: %d %v", status, resp)
	}
	if list := e.offerList(); len(list) != 1 || list[0]["credential_id"] != b64(app.cred.ID) {
		t.Fatalf("offer list = %v, want the possessed offer waiting for the vault page", list)
	}
	if got := e.passkeyKinds(); len(got) != 1 {
		t.Fatalf("status kinds = %v", got)
	}
}

// TestReviewDemoLeavesTheTestkitOffer: the switch adds only the scro app's
// offer, which unlocks; the testkit's, which approves only, waits for the
// vault page as before.
func TestReviewDemoLeavesTheTestkitOffer(t *testing.T) {
	t.Parallel()
	e, _, _ := newOffersEnv(t)
	e.acceptAppOffers()
	o := e.mustOffer("canary")
	e.mustPossess(o)
	if list := e.offerList(); len(list) != 1 {
		t.Fatalf("offer list = %v, want the testkit's offer waiting", list)
	}
	if got := e.passkeyKinds(); len(got) != 1 {
		t.Fatalf("status kinds = %v", got)
	}
}

// TestReviewDemoAdmitAndCloseAdvanceStagedR21Fence: on an R21 staged vault
// with an external witness Fence, review-demo auto-admission and its failure
// close-offer commit must both advance fence.json atomically instead of
// diverging and fencing/locking the vault.
func TestReviewDemoAdmitAndCloseAdvanceStagedR21Fence(t *testing.T) {
	t.Parallel()
	t.Run("admit advances staged fence and stays unlocked", func(t *testing.T) {
		e, owner, key := stagedNativeOfferEnv(t)
		front := e.nativeOfferEnv()
		front.unlock(owner, 3600)
		if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, e.v.SealAppVaultKeyForReviewDemo); err != nil {
			t.Fatal(err)
		}
		before := offerFence(t, e)
		if before.EnforcementMode != devices.ModeStaged || before.EnforcementGeneration != "0" {
			t.Fatalf("before fence = %s gen %s, want staged gen 0", before.EnforcementMode, before.EnforcementGeneration)
		}

		statusKey := bytes.Repeat([]byte{0x71}, sha256.Size)
		offer, _ := front.nativeOffer(statusKey, key)
		code, reply := front.possess(offer.id, offer.p.cred, offer.challenge)
		if code != http.StatusOK {
			t.Fatalf("possession: %d %v", code, reply)
		}

		after := offerFence(t, e)
		if after.EnforcementMode != devices.ModeStaged || after.EnforcementGeneration != "0" {
			t.Fatalf("after fence = %s gen %s, want staged gen 0", after.EnforcementMode, after.EnforcementGeneration)
		}
		if after.WitnessHash == before.WitnessHash || after.FenceSeq == before.FenceSeq {
			t.Fatalf("fence did not advance: seq %s -> %s", before.FenceSeq, after.FenceSeq)
		}
		if !slices.Contains(after.ActivePasskeyIDs, b64(offer.p.cred.ID)) {
			t.Fatalf("active_passkey_ids = %v, want admitted app passkey %s", after.ActivePasskeyIDs, b64(offer.p.cred.ID))
		}
		if e.v.State() != vault.Unlocked {
			t.Fatalf("vault state = %v, want unlocked", e.v.State())
		}
		health := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
		if health.Code != http.StatusOK {
			t.Fatalf("health: %d %s", health.Code, health.Body.String())
		}
		var hBody map[string]any
		if err := json.Unmarshal(health.Body.Bytes(), &hBody); err != nil {
			t.Fatal(err)
		}
		if hBody["mode"] != devices.ModeStaged || hBody["fence_witness_hash"] != after.WitnessHash {
			t.Fatalf("health = %v, want staged with witness %s", hBody, after.WitnessHash)
		}
		front.nativeOfferStatus(offer, statusKey, map[string]any{"state": "admitted"})
	})

	t.Run("failed admit close-offer advances staged fence without fencing", func(t *testing.T) {
		e, owner, key := stagedNativeOfferEnv(t)
		front := e.nativeOfferEnv()
		front.unlock(owner, 3600)
		boom := errors.New("injected seal failure")
		if err := e.h.AcceptAppOffersForReviewDemo(rpID, rpID, func(_, _ []byte) ([]byte, error) { return nil, boom }); err != nil {
			t.Fatal(err)
		}
		before := offerFence(t, e)
		statusKey := bytes.Repeat([]byte{0x72}, sha256.Size)
		offer, _ := front.nativeOffer(statusKey, key)
		code, _ := front.possess(offer.id, offer.p.cred, offer.challenge)
		if code == http.StatusOK {
			t.Fatal("expected possession/admit to fail on seal error")
		}
		after := offerFence(t, e)
		if after.EnforcementMode != devices.ModeStaged || after.WitnessHash == before.WitnessHash {
			t.Fatalf("after failed admit fence = %s seq %s, want advanced staged fence", after.EnforcementMode, after.FenceSeq)
		}
		if e.v.State() != vault.Unlocked {
			t.Fatalf("vault state = %v, want unlocked", e.v.State())
		}
		health := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
		var hBody map[string]any
		if err := json.Unmarshal(health.Body.Bytes(), &hBody); err != nil {
			t.Fatal(err)
		}
		if hBody["mode"] != devices.ModeStaged || hBody["fence_witness_hash"] != after.WitnessHash {
			t.Fatalf("health after failed admit = %v, want staged with witness %s", hBody, after.WitnessHash)
		}
	})
}
