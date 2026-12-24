package admin_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func testPGCA(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pg-admin-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(b)
	return string(b), hex.EncodeToString(sum[:])
}

func samplePGTarget(t *testing.T, readCred, execCred string) store.PGTarget {
	t.Helper()
	caPEM, caSHA := testPGCA(t)
	minVal := int64(1)
	maxLen := 32
	return store.PGTarget{
		Schema:         store.PGTargetSchema,
		TargetID:       "jobs-prod",
		TargetRevision: 1,
		Environment:    "production",
		Endpoint:       store.PGEndpoint{Host: "198.51.100.10", Port: 5432, Database: "appdb"},
		TLS:            store.PGTLSConfig{Mode: "verify-full", ServerName: "db.example", CAPEM: caPEM, CASHA256: caSHA},
		Auth:           store.PGAuthConfig{Method: "scram-sha-256", ChannelBinding: "require"},
		Principals: store.PGPrincipals{
			ReadCredentialID: readCred, ReadDBUser: "scro_reader",
			ExecCredentialID: execCred, ExecDBUser: "scro_exec",
		},
		TenantByAgent: map[string]store.PGTenantEntry{"laptop": {TenantID: "acme", DisplayName: "Acme"}},
		Operations: []store.PGOperation{
			{
				OperationID: "job.status", MCPToolName: "job_status", Kind: store.PGOpRead,
				Description: "Read job status", SQLRevision: "2026-12-22.1",
				TargetObject: store.PGTargetObject{Kind: "view", Schema: "app_scro", Name: "v_status", ExpectedOwner: "app_owner", ExpectedObjectSHA256: strings.Repeat("a", 64)},
				SQLTemplate:  "SELECT job_id, state FROM app_scro.v_status WHERE tenant_id = $1 AND job_id = $2",
				ParamOrder:   []string{"$tenant_id", "job_id"},
				InputSchema:  store.PGInputSchema{Fields: []store.PGInputField{{Name: "job_id", Type: "int64", Min: &minVal}}},
				OutputSchema: store.PGOutputSchema{Cardinality: "zero_or_one", Columns: []store.PGOutputColumn{{Name: "job_id", Type: "int64"}, {Name: "state", Type: "text", MaxLen: &maxLen}}},
				Limits:       store.PGLimits{MaxRows: 1, MaxBytes: 1024, TimeoutMs: 2000},
			},
		},
	}
}

func TestPGTargetsLockedAndDisabledFailClosed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pk, _ := e.setUp()
	e.unlock(pk, 600)

	// While vault is unlocked, GET /v1/pg-targets returns 200.
	status, body := e.do(http.MethodGet, "/v1/pg-targets", nil)
	if status != http.StatusOK {
		t.Fatalf("unlocked GET /v1/pg-targets = %d %v, want 200", status, body)
	}

	// Lock the vault and confirm GET /v1/pg-targets fails closed with 409 vault_locked.
	if err := e.vault.Lock(vault.EventLock); err != nil {
		t.Fatal(err)
	}
	statusLocked, bodyLocked := e.do(http.MethodGet, "/v1/pg-targets", nil)
	if statusLocked != http.StatusConflict || bodyLocked["error"] != "vault_locked" {
		t.Fatalf("locked GET /v1/pg-targets = %d %v, want 409 vault_locked", statusLocked, bodyLocked)
	}

	// When DisablePGTargetOffers is true (SCRO_PROXY_PG_BROKER=off), offers fail closed with 503.
	readCookieKey, err := admin.LoadOrCreateReadCookieKey(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	hDisabled, err := admin.New(admin.Options{
		Store:                 e.store,
		Vault:                 e.vault,
		Audit:                 e.audit,
		RelyingParty:          webauthn.RelyingParty{ID: rpID, Origin: origin},
		CA:                    e.ca,
		ReadCookieKey:         readCookieKey,
		Gates:                 e.gates,
		DisablePGTargetOffers: true,
		Now:                   e.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hDisabled.OfferPGTarget(samplePGTarget(t, "pg-read", "pg-exec")); err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_PG_BROKER=off") {
		t.Fatalf("expected 503 error when PGTargetOffers disabled, got %v", err)
	}
	recOff := httptest.NewRecorder()
	reqOff := httptest.NewRequest(http.MethodGet, "/v1/pg-target-offers/abc", nil)
	if e.readCookie != "" {
		reqOff.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: e.readCookie})
	}
	hDisabled.ServeHTTP(recOff, reqOff)
	if recOff.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled GET /v1/pg-target-offers/{id} = %d %s, want 503", recOff.Code, recOff.Body.String())
	}
}

func TestPGTargetReferentialIntegrityOnCredentialDelete(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pk, vaultKey := e.setUp()
	e.unlock(pk, 600)
	readCt, err := vault.SealCredential(vaultKey, "pg-read", []byte("read-pw"))
	if err != nil {
		t.Fatal(err)
	}
	execCt, err := vault.SealCredential(vaultKey, "pg-exec", []byte("exec-pw"))
	if err != nil {
		t.Fatal(err)
	}
	readCred := store.Credential{
		ID:          "pg-read",
		Gate:        "pg",
		Ciphertext:  readCt,
		PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead},
		UpdatedAt:   e.clock.Now(),
	}
	execCred := store.Credential{
		ID:          "pg-exec",
		Gate:        "pg",
		Ciphertext:  execCt,
		PGPrincipal: &store.PGPrincipal{DBUser: "scro_exec", RoleKind: store.PGRoleExec},
		UpdatedAt:   e.clock.Now(),
	}
	target := samplePGTarget(t, readCred.ID, execCred.ID)

	if err := e.store.Update(func(st *store.State) error {
		var err error
		if readCred.MAC, err = e.vault.RecordMAC(mustBytes(readCred.MACMessage)); err != nil {
			return err
		}
		if execCred.MAC, err = e.vault.RecordMAC(mustBytes(execCred.MACMessage)); err != nil {
			return err
		}
		if target.MAC, err = e.vault.RecordMAC(mustBytes(target.MACMessage)); err != nil {
			return err
		}
		st.Credentials = append(st.Credentials, readCred, execCred)
		st.PGTargets = append(st.PGTargets, target)
		return st.Seal(e.vault)
	}); err != nil {
		t.Fatal(err)
	}

	status, body := e.act(map[string]any{"kind": "credential.delete", "id": "pg-read"}, pk.cred, nil, nil)
	if status != http.StatusConflict {
		t.Fatalf("credential.delete referenced by PGTarget = %d %v, want 409", status, body)
	}
	if !strings.Contains(fmt.Sprint(body["message"]), "jobs-prod") {
		t.Fatalf("expected target id in error message, got %v", body["message"])
	}

	// Replacing an existing target requires strictly higher target_revision.
	stalePut := samplePGTarget(t, readCred.ID, execCred.ID)
	stalePut.TargetRevision = 1
	stStatus, stBody := e.act(map[string]any{"kind": "pg_target.put", "target": stalePut}, pk.cred, nil, nil)
	if stStatus != http.StatusConflict || stBody["error"] != "stale_target_revision" {
		t.Fatalf("stale pg_target.put = %d %v, want 409 stale_target_revision", stStatus, stBody)
	}
	nextPut := stalePut
	nextPut.TargetRevision = 2
	okStatus, okBody := e.act(map[string]any{"kind": "pg_target.put", "target": nextPut}, pk.cred, nil, nil)
	if okStatus != http.StatusOK {
		t.Fatalf("monotonic pg_target.put = %d %v, want 200", okStatus, okBody)
	}
}

func mustBytes(fn func() ([]byte, error)) []byte {
	b, err := fn()
	if err != nil {
		panic(err)
	}
	return b
}
