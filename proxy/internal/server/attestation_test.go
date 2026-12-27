package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/attestation"
	"github.com/dsfaccini/scro/proxy/internal/ca"
)

type testAzureCertBundle struct {
	leafDER, leafPEM   []byte
	interDER, interPEM []byte
	rootDER, rootPEM   []byte
}

func makeTestAzureCerts(t *testing.T) testAzureCertBundle {
	t.Helper()
	now := time.Now()
	makeKey := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sign := func(tmpl, parent *x509.Certificate, pub any, signer *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return der, c
	}
	rk := makeKey()
	rTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test-ARK"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rDER, rCert := sign(rTmpl, rTmpl, &rk.PublicKey, rk)

	ik := makeKey()
	iTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test-ASK"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	iDER, iCert := sign(iTmpl, rCert, &ik.PublicKey, rk)

	lk := makeKey()
	lTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Test-VCEK"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: false, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	lDER, _ := sign(lTmpl, iCert, &lk.PublicKey, ik)

	toPEM := func(der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return testAzureCertBundle{
		leafDER: lDER, leafPEM: toPEM(lDER),
		interDER: iDER, interPEM: toPEM(iDER),
		rootDER: rDER, rootPEM: toPEM(rDER),
	}
}

func makeTestLeafCertFile(t *testing.T, dir, name string) (path, spkiHex string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, hex.EncodeToString(sum[:])
}

func makeTestSKRSidecar(t *testing.T, chain testAzureCertBundle, policy []byte, leafOnly bool, gate func()) *httptest.Server {
	t.Helper()
	var lastReport []byte
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/attest/combined":
			if gate != nil {
				gate()
			}
			var req struct {
				RuntimeData string `json:"runtime_data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			rdBytes, err := base64.StdEncoding.DecodeString(req.RuntimeData)
			if err != nil {
				http.Error(w, "bad b64", http.StatusBadRequest)
				return
			}
			rep := make([]byte, attestation.ReportSize)
			rdHash := sha256.Sum256(rdBytes)
			copy(rep[0x50:0x70], rdHash[:])
			copy(rep[0x90:0xc0], bytes.Repeat([]byte{0x2a}, 0x30))
			hd := sha256.Sum256(policy)
			copy(rep[0xc0:0xe0], hd[:])
			copy(rep[0x140:0x160], bytes.Repeat([]byte{0x4c}, 0x20))
			lastReport = rep

			endorsements := append(append(bytes.Clone(chain.leafPEM), chain.interPEM...), chain.rootPEM...)
			if leafOnly {
				endorsements = chain.leafPEM
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"evidence":     base64.StdEncoding.EncodeToString(rep),
				"endorsements": base64.StdEncoding.EncodeToString(endorsements),
			})
		case "/attest/maa":
			header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "test-kid"})
			claims, _ := json.Marshal(map[string]any{
				"x-ms-sevsnpvm-reportdata":        hex.EncodeToString(lastReport[0x50:0x90]),
				"x-ms-sevsnpvm-reportid":          hex.EncodeToString(lastReport[0x140:0x160]),
				"x-ms-sevsnpvm-hostdata":          hex.EncodeToString(lastReport[0xc0:0xe0]),
				"x-ms-sevsnpvm-launchmeasurement": hex.EncodeToString(lastReport[0x90:0xc0]),
			})
			enc := base64.RawURLEncoding.EncodeToString
			tok := enc(header) + "." + enc(claims) + "." + enc([]byte("sig"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"token": tok})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestRunServesAzureSKRAttestationAndBusy(t *testing.T) {
	chain := makeTestAzureCerts(t)
	policy := []byte("package azure_test\nallow := true\n")
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "security-policy-base64")
	if err := os.WriteFile(policyFile, []byte(base64.StdEncoding.EncodeToString(policy)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vaultCert, vaultSPKI := makeTestLeafCertFile(t, dir, "vault.crt")
	uiCert, uiSPKI := makeTestLeafCertFile(t, dir, "ui.crt")
	interFile := filepath.Join(dir, "ask.der")
	rootFile := filepath.Join(dir, "ark.der")
	if err := os.WriteFile(interFile, chain.interDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootFile, chain.rootDER, 0o600); err != nil {
		t.Fatal(err)
	}
	settingsDigest := strings.Repeat("b", 64)

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	sidecar := makeTestSKRSidecar(t, chain, policy, true, func() {
		select {
		case started <- struct{}{}:
			<-release
		default:
		}
	})
	defer sidecar.Close()

	cfg := testConfig(t)
	cfg.AttestationSettingsSHA256 = settingsDigest
	cfg.AttestationVaultCert = vaultCert
	cfg.AttestationUICert = uiCert
	cfg.AttestationIntermediate = interFile
	cfg.AttestationRoot = rootFile
	cfg.AttestationAzureSKRURL = sidecar.URL
	cfg.AttestationAzureMAAEndpoint = "sharedeus.eus.attest.azure.net"
	cfg.AttestationAzureCCEPolicyFile = policyFile

	ready := make(chan Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, Options{Ready: func(a Addrs) { ready <- a }}) }()

	var addrs Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("Run failed before ready: %v", err)
	}
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run after cancel = %v", err)
		}
	}()

	// Compute live proxy CA DER SHA-256 from the server's CA certificate file.
	caPEM, err := os.ReadFile(filepath.Join(cfg.DataDir, ca.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		t.Fatal("failed to decode proxy CA certificate")
	}
	caSum := sha256.Sum256(caBlock.Bytes)
	wantCADigest := hex.EncodeToString(caSum[:])

	// Concurrent request check: first blocks in sidecar; second gets 503 attestation_busy.
	type result struct {
		code         int
		cacheControl string
		body         []byte
		err          error
	}
	firstCh := make(chan result, 1)
	go func() {
		resp, reqErr := http.Get("http://" + addrs.Admin.String() + "/v1/attestation?nonce=srv-az-1")
		if reqErr != nil {
			firstCh <- result{err: reqErr}
			return
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		firstCh <- result{code: resp.StatusCode, cacheControl: resp.Header.Get("Cache-Control"), body: buf.Bytes()}
	}()

	<-started
	busyResp, err := http.Get("http://" + addrs.Admin.String() + "/v1/attestation?nonce=srv-az-2")
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	var busyBuf bytes.Buffer
	_, _ = busyBuf.ReadFrom(busyResp.Body)
	busyResp.Body.Close()
	if busyResp.StatusCode != http.StatusServiceUnavailable ||
		busyResp.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(busyBuf.String(), `"attestation_busy"`) {
		close(release)
		t.Fatalf("expected 503 attestation_busy, got %d %q %s", busyResp.StatusCode, busyResp.Header.Get("Cache-Control"), busyBuf.String())
	}

	close(release)
	first := <-firstCh
	if first.err != nil {
		t.Fatal(first.err)
	}
	if first.code != http.StatusOK || first.cacheControl != "no-store" {
		t.Fatalf("first attestation = %d %q %s", first.code, first.cacheControl, first.body)
	}
	var b attestation.Bundle
	if err := json.Unmarshal(first.body, &b); err != nil {
		t.Fatal(err)
	}
	if b.Version != 1 || b.Provider != "azure" || b.Nonce != "srv-az-1" || b.MAAToken == "" {
		t.Fatalf("unexpected Azure bundle: %+v", b)
	}
	if b.CCEPolicy != base64.StdEncoding.EncodeToString(policy) {
		t.Fatal("ccePolicy mismatch")
	}
	if b.Certificates.Leaf != base64.StdEncoding.EncodeToString(chain.leafDER) ||
		b.Certificates.Intermediate != base64.StdEncoding.EncodeToString(chain.interDER) ||
		b.Certificates.Root != base64.StdEncoding.EncodeToString(chain.rootDER) {
		t.Fatal("expected fallback ASK/ARK chain in bundle")
	}
	rdBytes, err := base64.StdEncoding.DecodeString(b.RuntimeData)
	if err != nil {
		t.Fatal(err)
	}
	wantRD := `{"nonce":"srv-az-1","proxy_ca_sha256":"` + wantCADigest + `","settings_sha256":"` + settingsDigest + `","vault_tls_spki_sha256":"` + vaultSPKI + `","ui_tls_spki_sha256":"` + uiSPKI + `"}`
	if string(rdBytes) != wantRD {
		t.Fatalf("runtimeData = %s, want %s", rdBytes, wantRD)
	}
}

func TestRunRejectsInvalidAzureAttestationConfig(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "security-policy-base64")
	if err := os.WriteFile(policyFile, []byte(base64.StdEncoding.EncodeToString([]byte("policy"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vaultCert, _ := makeTestLeafCertFile(t, dir, "vault.crt")
	uiCert, _ := makeTestLeafCertFile(t, dir, "ui.crt")
	fifo := filepath.Join(dir, "policy.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	// Partial Azure fields bypassing config.Parse.
	cfg := testConfig(t)
	cfg.AttestationAzureSKRURL = "http://127.0.0.1:8080"
	if err := Run(t.Context(), cfg, Options{}); err == nil {
		t.Fatal("expected error for partial Azure attestation config")
	}

	// Missing hosted bindings bypassing config.Parse.
	cfg = testConfig(t)
	cfg.AttestationAzureSKRURL = "http://127.0.0.1:8080"
	cfg.AttestationAzureMAAEndpoint = "sharedeus.eus.attest.azure.net"
	cfg.AttestationAzureCCEPolicyFile = policyFile
	if err := Run(t.Context(), cfg, Options{}); err == nil {
		t.Fatal("expected error for Azure attestation config without hosted bindings")
	}

	// FIFO policy file fails closed without blocking startup.
	cfg.AttestationSettingsSHA256 = strings.Repeat("b", 64)
	cfg.AttestationVaultCert = vaultCert
	cfg.AttestationUICert = uiCert
	cfg.AttestationAzureCCEPolicyFile = fifo
	if err := Run(t.Context(), cfg, Options{}); err == nil {
		t.Fatal("expected error for FIFO CCE policy file")
	}
}
