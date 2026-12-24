package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/claim"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func claimFor(secret, operation string, expiry time.Time) claim.Link {
	sum := sha256.Sum256([]byte(secret))
	return claim.Link{Hash: hex.EncodeToString(sum[:]), OperationID: operation, ExpiresAt: expiry}
}

type claimRelyingParty struct {
	webauthn.RelyingParty
	afterProof func()
}

func (r claimRelyingParty) VerifyAssertion(challenge []byte, p webauthn.Passkey, a webauthn.Assertion) (uint32, error) {
	count, err := r.RelyingParty.VerifyAssertion(challenge, p, a)
	if err == nil {
		r.afterProof()
	}
	return count, err
}

func TestHostedClaimExpiresAfterPasskeyProof(t *testing.T) {
	t.Parallel()
	e := fixtureEnv(t, nil)
	const secret = "0123456789ABCDEF0123456789"
	link := claimFor(secret, "create", e.clock.Now().Add(time.Minute))
	e.hostedClaim = &link
	proved := false
	e.rp = claimRelyingParty{webauthn.RelyingParty{ID: rpID, Origin: origin}, func() {
		proved = true
		e.clock.Advance(time.Minute)
	}}
	e.open()
	key := softpasskey.NewVaultKey()
	first := e.newPasskey(key)
	check, err := vault.SealVaultCheck(key)
	if err != nil {
		t.Fatal(err)
	}
	status, resp := e.act(setupAction(first, check), nil, first.cred, map[string]any{
		"registration": first.reg, "setup_code": secret, "passkey_mac": first.mac(t, "phone", key),
	})
	wantError(t, "claim expires during proof", status, resp, http.StatusForbidden, "claim_refused")
	if st := e.store.Snapshot(); !proved || st.VaultCheck != nil || len(st.Passkeys) != 0 || e.audit.Records() != 0 {
		t.Fatal("expiry during passkey proof skipped verification or published setup")
	}

	const replacement = "FEDCBA9876543210FEDCBA9876"
	next := claimFor(replacement, "rotate", e.clock.Now().Add(time.Hour))
	if rec := rotateClaimRequest(t, e.h, next); rec.Code != http.StatusOK {
		t.Fatalf("could not replace the expired link: HTTP %d", rec.Code)
	}
	var auditedAt time.Time
	e.audit.afterAppend = func(record audit.Entry) {
		auditedAt = record.Time
		e.clock.Advance(time.Second)
	}
	e.mustAct(setupAction(first, check), nil, first.cred, map[string]any{
		"registration": first.reg, "setup_code": replacement, "passkey_mac": first.mac(t, "phone", key),
	})
	out := e.store.Snapshot()
	if len(out.Passkeys) != 1 || !out.Passkeys[0].CreatedAt.Equal(auditedAt) || e.audit.Records() != 1 {
		t.Fatal("the committed passkey and audit record did not share admission time")
	}
}

type claimAdmissionStore struct {
	admin.Store
	beforeUpdate func()
}

func (s claimAdmissionStore) Update(f func(*store.State) error) error {
	s.beforeUpdate()
	return s.Store.Update(f)
}

func TestHostedClaimReplacementExpiresBeforePublication(t *testing.T) {
	t.Parallel()
	e := fixtureEnv(t, nil)
	link := claimFor("0123456789ABCDEF0123456789", "create", e.clock.Now().Add(time.Hour))
	next := claimFor("FEDCBA9876543210FEDCBA9876", "rotate", e.clock.Now().Add(time.Minute))
	e.hostedClaim = &link
	var advance time.Duration
	e.wrapStore = func(s admin.Store) admin.Store {
		return claimAdmissionStore{s, func() { e.clock.Advance(advance) }}
	}
	e.open()
	advance = time.Minute
	rec := rotateClaimRequest(t, e.h, next)
	st := e.store.Snapshot()
	if rec.Code != http.StatusBadRequest || len(st.HostedClaims) != 1 || st.HostedClaims[0] != link || e.audit.Records() != 0 {
		t.Fatalf("expired replacement published state or audit: HTTP %d", rec.Code)
	}
}

func rotateClaimRequest(t *testing.T, h *admin.Handler, next claim.Link) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(struct {
		claim.Link
		ExpectedGeneration int `json:"expected_generation"`
	}{next, 1})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/claim/rotate", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.HostedClaimHandler().ServeHTTP(rec, req)
	return rec
}
