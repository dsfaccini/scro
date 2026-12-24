package admin_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func writeLegacyP256CA(t *testing.T, dir string, now time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "scro CA", Organization: []string{"scro"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ca.KeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ca.CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestCAReplace: a passkey that unlocks replaces
// the proxy CA in place while unlocked, upgrades a legacy P-256 CA to P-384,
// updates /v1/ca.pem and /v1/status, clears cached leaves without a restart,
// keeps stored credentials and capability tokens intact, writes a verifiable
// audit record, and refuses while locked or from an approves-only passkey.
func TestCAReplace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	writeLegacyP256CA(t, e.dir, e.clock.Now())
	e.open()

	first, _ := e.setUp()
	// Refused while locked.
	status, resp := e.act(map[string]any{"kind": admin.KindCAReplace}, first.cred, nil, nil)
	wantError(t, "while locked", status, resp, http.StatusConflict, "vault_locked")

	e.unlock(first, 3600)

	// Store a credential and mint a token so we prove both stay intact.
	enc, ct, err := vault.SealToKey(e.sealKey(), vault.AddInfo("typesafe-1"), []byte("ts_live_secret"))
	if err != nil {
		t.Fatal(err)
	}
	e.mustAct(addAction("typesafe-1", presets.TypeSafe(), enc, ct, []string{"TYPESAFE_API_KEY"}), first.cred, nil, map[string]any{
		"sealed": map[string]any{"enc": webauthn.Base64URL(enc), "ciphertext": webauthn.Base64URL(ct)},
	})
	mint := tokenMint()
	mint["credentials"] = []string{"typesafe-1"}
	tokID := e.mustAct(mint, first.cred, nil, nil)["id"].(string)

	// Add an approves-only passkey; it must be refused for ca.replace.
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "approver"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	status, resp = e.act(map[string]any{"kind": admin.KindCAReplace}, approver.cred, nil, nil)
	wantError(t, "approves-only passkey", status, resp, http.StatusForbidden, "approves_only")

	// Confirm initial status shows legacy P-256 CA and cache a leaf under it.
	_, stBefore := e.do("GET", "/v1/status", nil)
	if stBefore["ca_curve"] != "P-256" {
		t.Fatalf("status ca_curve before = %v, want P-256", stBefore["ca_curve"])
	}
	oldSHA, _ := stBefore["ca_sha256"].(string)
	oldRec := httptest.NewRecorder()
	e.h.ServeHTTP(oldRec, httptest.NewRequest("GET", "/v1/ca.pem", nil))
	oldPEM := oldRec.Body.Bytes()
	oldLeaf, err := e.ca.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}

	// Replace the proxy CA with a passkey that unlocks.
	records := countAudit(t, e)
	out := e.mustAct(map[string]any{"kind": admin.KindCAReplace}, first.cred, nil, nil)
	if out["ok"] != true || out["ca_curve"] != "P-384" || out["ca_sha256"] == oldSHA || out["ca_hash"] != "a34fd6f2" {
		t.Fatalf("ca.replace response = %v", out)
	}

	// /v1/status and /v1/ca.pem reflect the new P-384 CA immediately.
	_, stAfter := e.do("GET", "/v1/status", nil)
	if stAfter["ca_curve"] != "P-384" || stAfter["ca_sha256"] != out["ca_sha256"] {
		t.Fatalf("status after = %v", stAfter)
	}
	newRec := httptest.NewRecorder()
	e.h.ServeHTTP(newRec, httptest.NewRequest("GET", "/v1/ca.pem", nil))
	newPEM := newRec.Body.Bytes()
	if bytes.Equal(newPEM, oldPEM) {
		t.Fatal("/v1/ca.pem still returned the old CA")
	}

	// A new leaf chains to the new CA and fails against the old CA.
	newLeaf, err := e.ca.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if newLeaf == oldLeaf {
		t.Fatal("cached leaf was not cleared on ca.replace")
	}
	newRoots := x509.NewCertPool()
	newRoots.AppendCertsFromPEM(newPEM)
	if _, err := newLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: newRoots, CurrentTime: e.clock.Now()}); err != nil {
		t.Fatalf("new leaf did not verify against new /v1/ca.pem: %v", err)
	}
	oldRoots := x509.NewCertPool()
	oldRoots.AppendCertsFromPEM(oldPEM)
	if _, err := newLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: oldRoots, CurrentTime: e.clock.Now()}); err == nil {
		t.Fatal("new leaf still verified against old CA")
	}

	// Credentials and tokens stay intact, and the vault remains unlocked.
	if _, ok := e.store.Token(tokID); !ok {
		t.Fatal("token missing after ca.replace")
	}
	cred, ok := e.store.Credential("typesafe-1")
	if !ok {
		t.Fatal("credential missing after ca.replace")
	}
	if secret, err := store.OpenCredential(e.vault, cred); err != nil || string(secret) != "ts_live_secret" {
		t.Fatalf("open credential after ca.replace = %q, %v", secret, err)
	}

	// Audit log recorded ca.replace and verifies cleanly.
	if got := countAudit(t, e); got != records+1 {
		t.Fatalf("audit records = %d, want %d", got, records+1)
	}
	if _, err := server.VerifyAudit(e.dir); err != nil {
		t.Fatalf("VerifyAudit after ca.replace: %v", err)
	}

	// Persists across process restart.
	e.open()
	if !bytes.Equal(e.ca.PEM(), newPEM) || e.ca.CurveName() != "P-384" {
		t.Fatal("reopened CA did not match rotated CA")
	}
}

func TestStatusCoherentAcrossSubjectRotation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := e.clock.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cram CA", Organization: []string{"cram"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, ca.KeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, ca.CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	e.open()
	e.setUp()
	readCookie := e.readCookie
	oldHash, oldCurve, oldSHA, err := e.ca.Info()
	if err != nil {
		t.Fatal(err)
	}
	if oldHash != "b9c6da09" || oldCurve != "P-256" || len(oldSHA) != 64 {
		t.Fatalf("legacy status seed = (%q, %q, %q)", oldHash, oldCurve, oldSHA)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan string, 1)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
				req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: readCookie})
				rec := httptest.NewRecorder()
				e.h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					select {
					case errCh <- fmt.Sprintf("status HTTP %d", rec.Code):
					default:
					}
					return
				}
				var body struct {
					CAHash   string `json:"ca_hash"`
					CACurve  string `json:"ca_curve"`
					CASHA256 string `json:"ca_sha256"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					select {
					case errCh <- err.Error():
					default:
					}
					return
				}
				oldGen := body.CAHash == oldHash && body.CACurve == "P-256" && body.CASHA256 == oldSHA
				newGen := body.CAHash == "a34fd6f2" && body.CACurve == "P-384" && body.CASHA256 != oldSHA && len(body.CASHA256) == 64
				if !oldGen && !newGen {
					select {
					case errCh <- fmt.Sprintf("mixed /v1/status CA generation: %+v", body):
					default:
					}
					return
				}
			}
		}()
	}
	for range 12 {
		if err := e.ca.Rotate(); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatal(err)
		}
	}
	stop.Store(true)
	wg.Wait()
	select {
	case msg := <-errCh:
		t.Fatal(msg)
	default:
	}
}
