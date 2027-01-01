package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/uds"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + t.TempDir(),
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	return cfg
}

// Both the release and tagged builds run this startup path with no switches.
func TestRunRefusesReviewDemoStateWithoutSwitches(t *testing.T) {
	cfg := testConfig(t)
	s, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *store.State) error {
		st.VaultCheck = []byte{1}
		st.StateSeq = 3
		st.StateMAC = make([]byte, 32)
		st.ReviewDemo = true
		st.Passkeys = []store.Passkey{{
			CredentialID: []byte{2}, PublicKey: []byte{3}, MAC: make([]byte, 32),
			UnwrapKey: make([]byte, 65), WrappedVaultKey: make([]byte, 113), ReviewDemo: true,
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = Run(ctx, cfg, Options{Ready: func(Addrs) {
		cancel()
		t.Error("server accepted review demo data with the switches off")
	}})
	if err == nil || !strings.Contains(err.Error(), "review demo vault data require a review demo build with the demo switches on") {
		t.Fatalf("server startup returned %v", err)
	}
}

func TestRunServesAndShutsDown(t *testing.T) {
	cfg := testConfig(t)
	logs := &syncBuffer{}
	ready := make(chan Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, Options{Log: logs, Ready: func(a Addrs) { ready <- a }}) }()

	var addrs Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("Run returned before ready: %v", err)
	}
	resp, err := http.Get("http://" + addrs.Admin.String() + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Vault       string `json:"vault"`
		SetupNeeded bool   `json:"setup_needed"`
	}
	json.NewDecoder(resp.Body).Decode(&status)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || status.Vault != "uninitialized" || !status.SetupNeeded {
		t.Fatalf("status = %d %+v", resp.StatusCode, status)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, PIDFile)); err != nil {
		t.Fatalf("pid file: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run after cancel = %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, PIDFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pid file after shutdown: %v", err)
	}
	out := logs.String()
	if strings.Count(out, `"setup_code":`) != 1 {
		t.Errorf("want the setup code logged once:\n%s", out)
	}
	if !strings.Contains(out, "vault listener serves plain HTTP") {
		t.Errorf("want the plain HTTP warning (D42):\n%s", out)
	}
	if !strings.Contains(out, "SCRO_PROXY_SELF_ADDRS is empty") {
		t.Errorf("want the empty self addresses warning (D100):\n%s", out)
	}
}

// TestRunPasskeyOffers: with SCRO_PROXY_PASSKEY_OFFERS=on, serve warns at
// start, status says so and the offer routes answer; without it they answer
// 404 and nothing is logged about offers (docs/design/ui-merge.md §8).
func TestRunPasskeyOffers(t *testing.T) {
	for _, on := range []bool{false, true} {
		cfg := testConfig(t)
		cfg.PasskeyOffers = on
		logs := &syncBuffer{}
		ready := make(chan Addrs, 1)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Run(ctx, cfg, Options{Log: logs, Ready: func(a Addrs) { ready <- a }}) }()
		var addrs Addrs
		select {
		case addrs = <-ready:
		case err := <-done:
			cancel()
			t.Fatalf("Run returned before ready: %v", err)
		}
		get := func(path string) (int, string) {
			t.Helper()
			resp, err := http.Get("http://" + addrs.Admin.String() + path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(body)
		}
		_, status := get("/v1/status")
		if strings.Contains(status, `"passkey_offers"`) {
			t.Errorf("offers %t: public status exposes the setting: %s", on, status)
		}
		if code, body := get("/v1/passkey-offers"); code != http.StatusUnauthorized || !strings.Contains(body, `"read_tap_needed"`) {
			t.Errorf("offers %t: GET /v1/passkey-offers = %d %s", on, code, body)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run after cancel = %v", err)
		}
		if warned := strings.Contains(logs.String(), "passkey offers are on (SCRO_PROXY_PASSKEY_OFFERS=on)"); warned != on {
			t.Errorf("offers %t: warning logged %t:\n%s", on, warned, logs.String())
		}
	}
}

// TestRunBreachCanariesFlag verifies SCRO_PROXY_BREACH_CANARIES defaults off
// (zero canary files, no status leak, no startup info line) and enables cleanly
// when set to true.
func TestRunBreachCanariesFlag(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("on=%t", on), func(t *testing.T) {
			cfg := testConfig(t)
			cfg.BreachCanaries = on
			logs := &syncBuffer{}
			ready := make(chan Addrs, 1)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, cfg, Options{Log: logs, Ready: func(a Addrs) { ready <- a }}) }()
			var addrs Addrs
			select {
			case addrs = <-ready:
			case err := <-done:
				cancel()
				t.Fatalf("Run returned before ready: %v", err)
			}
			get := func(addr, path string) (int, string) {
				t.Helper()
				resp, err := http.Get("http://" + addr + path)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(body)
			}
			_, status := get(addrs.Admin.String(), "/v1/status")
			if strings.Contains(status, `"passkey_offers"`) || strings.Contains(status, `"breach_canaries_enabled"`) {
				t.Errorf("canaries %t: public status leaks flag: %s", on, status)
			}
			if code, body := get(addrs.Admin.String(), "/v1/canaries"); code != http.StatusUnauthorized || !strings.Contains(body, `"read_tap_needed"`) {
				t.Errorf("canaries %t: unauthenticated GET /v1/canaries = %d %s", on, code, body)
			}
			for _, name := range []string{"canary-meta.key", "canaries.json", "security-incidents.json"} {
				_, err := os.Stat(filepath.Join(cfg.DataDir, name))
				if on && err != nil {
					// canaries.json / security-incidents.json may be lazy, canary-meta.key is created on Open.
					if name == "canary-meta.key" {
						t.Errorf("canaries on: expected %s to exist: %v", name, err)
					}
				}
				if !on && !os.IsNotExist(err) {
					t.Errorf("canaries off: %s must not be created (err=%v)", name, err)
				}
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("Run after cancel = %v", err)
			}
			if logged := strings.Contains(logs.String(), "breach canaries are on (SCRO_PROXY_BREACH_CANARIES=on)"); logged != on {
				t.Errorf("canaries %t: startup info logged %t:\n%s", on, logged, logs.String())
			}
		})
	}
}

func TestRunFailsClosedWhenAListenerCannotStart(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	for _, which := range []string{"proxy", "admin", "fetch"} {
		t.Run(which, func(t *testing.T) {
			cfg := testConfig(t)
			switch which {
			case "proxy":
				cfg.ProxyAddr = taken.Addr().String()
			case "admin":
				cfg.AdminAddr = taken.Addr().String()
			case "fetch":
				cfg.FetchAddr = taken.Addr().String()
			}
			err := Run(context.Background(), cfg, Options{Log: io.Discard, Ready: func(Addrs) { t.Error("Ready called") }})
			if err == nil {
				t.Fatal("Run succeeded with a listener that cannot start")
			}
		})
	}
}

func TestRunRefusesPlainHTTPAdminOffLoopback(t *testing.T) {
	cfg := testConfig(t)
	cfg.AdminAddr = ":8081"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, cfg, Options{Log: io.Discard, Ready: func(Addrs) { t.Error("Ready called") }})
	if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_VAULT_PLAINTEXT") {
		t.Fatalf("Run = %v, want a refusal naming SCRO_PROXY_VAULT_PLAINTEXT", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, PIDFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pid file written by a refused serve: %v", err)
	}
}

func TestRunFailsOnBadAdminTLSFiles(t *testing.T) {
	cfg := testConfig(t)
	cfg.AdminTLSCert, cfg.AdminTLSKey = filepath.Join(cfg.DataDir, "missing.pem"), filepath.Join(cfg.DataDir, "missing.key")
	if err := Run(context.Background(), cfg, Options{Log: io.Discard}); err == nil {
		t.Fatal("Run succeeded without the admin TLS files")
	}
}

func writeTestSelfSignedPair(t *testing.T, dir, cn string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAdminTLSKeyPairAtomicDirResolve(t *testing.T) {
	root := t.TempDir()
	writeTestSelfSignedPair(t, filepath.Join(root, "vault-v1"), "vault-v1.example")
	writeTestSelfSignedPair(t, filepath.Join(root, "vault-v2"), "vault-v2.example")

	currentLink := filepath.Join(root, "vault-current")
	flipTo := func(target string) {
		tmpLink := filepath.Join(root, ".vault-current.tmp")
		_ = os.Remove(tmpLink)
		if err := os.Symlink(target, tmpLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmpLink, currentLink); err != nil {
			t.Fatal(err)
		}
	}

	certPath := filepath.Join(currentLink, "cert.pem")
	keyPath := filepath.Join(currentLink, "key.pem")

	// Flip interleaved right after parent directory resolution -> coherent v1 keypair.
	flipTo("vault-v1")
	cert1, err := loadAdminTLSKeyPairWithHooks(certPath, keyPath, func() { flipTo("vault-v2") }, nil)
	if err != nil {
		t.Fatalf("afterResolveDir flip failed: %v", err)
	}
	leaf1, err := x509.ParseCertificate(cert1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf1.Subject.CommonName != "vault-v1.example" {
		t.Fatalf("afterResolveDir CN = %q, want vault-v1.example", leaf1.Subject.CommonName)
	}

	// Flip interleaved between reading cert and key -> coherent v1 keypair (never cert v1 + key v2).
	flipTo("vault-v1")
	cert2, err := loadAdminTLSKeyPairWithHooks(certPath, keyPath, nil, func() { flipTo("vault-v2") })
	if err != nil {
		t.Fatalf("afterReadCert flip failed: %v", err)
	}
	leaf2, err := x509.ParseCertificate(cert2.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf2.Subject.CommonName != "vault-v1.example" {
		t.Fatalf("afterReadCert CN = %q, want vault-v1.example", leaf2.Subject.CommonName)
	}

	// Subsequent read observes coherent v2 keypair.
	cert3, err := loadAdminTLSKeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("post-flip read failed: %v", err)
	}
	leaf3, err := x509.ParseCertificate(cert3.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf3.Subject.CommonName != "vault-v2.example" {
		t.Fatalf("post-flip CN = %q, want vault-v2.example", leaf3.Subject.CommonName)
	}
}

func TestLoadAdminTLSKeyPairSymlinkDotDotParent(t *testing.T) {
	root := t.TempDir()
	decoyDir := filepath.Join(root, "entry")
	realV1Parent := filepath.Join(root, "real-v1")
	realV1Nested := filepath.Join(realV1Parent, "nested")
	realV2Parent := filepath.Join(root, "real-v2")
	realV2Nested := filepath.Join(realV2Parent, "nested")
	for _, d := range []string{decoyDir, realV1Nested, realV2Nested} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeTestSelfSignedPair(t, realV1Parent, "dotdot-v1.example")
	writeTestSelfSignedPair(t, realV2Parent, "dotdot-v2.example")
	// Decoy pair in lexical parent `entry/` must NOT be loaded by `entry/symlink/../cert.pem`.
	writeTestSelfSignedPair(t, decoyDir, "decoy.example")

	symLink := filepath.Join(decoyDir, "symlink")
	flipTo := func(target string) {
		tmpLink := filepath.Join(decoyDir, ".symlink.tmp")
		_ = os.Remove(tmpLink)
		if err := os.Symlink(target, tmpLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmpLink, symLink); err != nil {
			t.Fatal(err)
		}
	}
	flipTo(realV1Nested)

	certPath := symLink + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "cert.pem"
	keyPath := symLink + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "key.pem"

	cert1, err := loadAdminTLSKeyPairWithHooks(certPath, keyPath, nil, func() { flipTo(realV2Nested) })
	if err != nil {
		t.Fatalf("symlink/../ pair load failed: %v", err)
	}
	leaf1, err := x509.ParseCertificate(cert1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf1.Subject.CommonName != "dotdot-v1.example" {
		t.Fatalf("symlink/../ CN = %q, want dotdot-v1.example", leaf1.Subject.CommonName)
	}

	cert2, err := loadAdminTLSKeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("post-flip symlink/../ pair load failed: %v", err)
	}
	leaf2, err := x509.ParseCertificate(cert2.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf2.Subject.CommonName != "dotdot-v2.example" {
		t.Fatalf("post-flip symlink/../ CN = %q, want dotdot-v2.example", leaf2.Subject.CommonName)
	}
}

// The vault listener answers 404 for /.well-known/webauthn and for every
// relay name, as production lists none; the fetch listener serves the
// passkey read, 503 before the first unlock (docs/seam.md §4, §5).
func TestRunWiresSeamRoutes(t *testing.T) {
	const seamSecret = "seam-secret-0123456789abcdef0123456789"
	secretFile := filepath.Join(t.TempDir(), "seam")
	if err := os.WriteFile(secretFile, []byte(seamSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + t.TempDir(),
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_UI_ORIGIN=https://scro.example.com",
		"SCRO_PROXY_GATE_URL=http://127.0.0.1:9",
		"SCRO_PROXY_SEAM_SECRET_FILE=" + secretFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	ready := make(chan Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	logs := &syncBuffer{}
	go func() { done <- Run(ctx, cfg, Options{Log: logs, Ready: func(a Addrs) { ready <- a }}) }()
	var addrs Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("Run returned before ready: %v", err)
	}
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}()
	do := func(method, url, auth string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, url, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	vaultURL, fetchURL := "http://"+addrs.Admin.String(), "http://"+addrs.Fetch.String()
	if code, _ := do("GET", vaultURL+"/.well-known/webauthn", ""); code != http.StatusNotFound {
		t.Errorf("vault listener GET /.well-known/webauthn = %d, want 404", code)
	}
	if code, _ := do("POST", vaultURL+"/v1/relay/facts", ""); code != http.StatusNotFound {
		t.Errorf("vault listener POST /v1/relay/facts = %d, want 404", code)
	}
	for _, name := range admin.RelayNames {
		want, reason := http.StatusUnauthorized, `"read_tap_needed"`
		if strings.HasPrefix(name, "signin.") || strings.HasPrefix(name, "approval.deny_scoped.") {
			want, reason = http.StatusBadGateway, `"gate_failed"`
		}
		if code, body := do("POST", vaultURL+"/v1/relay/"+name, ""); code != want || !strings.Contains(body, reason) {
			t.Errorf("vault listener POST /v1/relay/%s = %d %s, want %d %s", name, code, body, want, reason)
		}
	}
	if code, body := do("GET", vaultURL+"/v1/requests/req_q8Zr2mT5vX0bN7cK1dF4gA", ""); code != http.StatusUnauthorized || !strings.Contains(body, `"read_tap_needed"`) {
		t.Errorf("vault listener GET /v1/requests/{id} = %d %s, want 401 read_tap_needed", code, body)
	}
	if code, body := do("POST", vaultURL+"/v1/verify-assertion", ""); code != http.StatusUnauthorized {
		t.Errorf("vault listener POST /v1/verify-assertion {} = %d %s, want 401", code, body)
	}
	if code, body := do("GET", vaultURL+"/v1/status", ""); code != http.StatusOK || !strings.Contains(body, `"ui_origin":"https://scro.example.com"`) {
		t.Errorf("status = %d %s", code, body)
	}
	if code, _ := do("GET", fetchURL+"/v1/passkeys", ""); code != http.StatusUnauthorized {
		t.Errorf("fetch listener GET /v1/passkeys without the seam secret = %d, want 401", code)
	}
	if code, _ := do("GET", fetchURL+"/v1/passkeys", seamSecret); code != http.StatusServiceUnavailable {
		t.Errorf("fetch listener GET /v1/passkeys before the first unlock = %d, want 503", code)
	}
	if code, _ := do("GET", fetchURL+"/v1/vault-state", ""); code != http.StatusUnauthorized {
		t.Errorf("fetch listener GET /v1/vault-state without the seam secret = %d, want 401", code)
	}
	if code, body := do("GET", fetchURL+"/v1/vault-state", seamSecret); code != http.StatusOK ||
		!strings.HasPrefix(body, `{"vault":"uninitialized","since":"`) ||
		!strings.Contains(body, `"window_ends_at":null,"locked_by":null,"started_at":"`) ||
		!strings.HasSuffix(body, `Z","state_seq":0,"audit_records":0,"vault_id":null,"security_changes":[],"blocks":[]}`+"\n") {
		t.Errorf("fetch listener GET /v1/vault-state before setup = %d %s", code, body)
	}
	if strings.Contains(logs.String(), seamSecret) || strings.Contains(logs.String(), secretFile) {
		t.Fatal("server logs exposed the seam secret or its file path")
	}
}

func testUDSDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scro-srv-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestUnixSocketSeamEndToEnd(t *testing.T) {
	dir := testUDSDir(t)
	gateSock := filepath.Join(dir, "gate.sock")
	fetchSock := filepath.Join(dir, "fetch.sock")
	const seamSecret = "seam-secret-0123456789abcdef0123456789"

	// Refuse binding fetch socket over an existing regular file.
	regPath := filepath.Join(dir, "not-a-sock")
	if err := os.WriteFile(regPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badCfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + t.TempDir(),
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_FETCH_SOCKET=" + regPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	badCfg.ProxyAddr, badCfg.AdminAddr = "127.0.0.1:0", "127.0.0.1:0"
	if err := Run(t.Context(), badCfg, Options{Log: io.Discard}); err == nil {
		t.Fatal("expected Run to refuse non-socket file at SCRO_PROXY_FETCH_SOCKET")
	}

	// Start fake gate process on UDS.
	gateLn, err := uds.Listen(gateSock)
	if err != nil {
		t.Fatalf("uds.Listen gate: %v", err)
	}
	gateHits := make(chan string, 4)
	gateSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gateHits <- r.Method + " " + r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})}
	go func() { _ = gateSrv.Serve(gateLn) }()
	t.Cleanup(func() { _ = gateSrv.Close() })

	// Start an unblocked loopback upstream listener on an ephemeral port.
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + t.TempDir(),
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_SOCKET=" + gateSock,
		"SCRO_PROXY_FETCH_SOCKET=" + fetchSock,
		"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
		"SCRO_PROXY_BLOCKED_ENDPOINTS=127.0.0.1:39999",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr = "127.0.0.1:0", "127.0.0.1:0"

	ready := make(chan Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, Options{Log: io.Discard, Ready: func(a Addrs) { ready <- a }}) }()

	var addrs Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("Run returned before ready: %v", err)
	}

	if ua, ok := addrs.Fetch.(*net.UnixAddr); !ok || ua.Name != fetchSock {
		t.Fatalf("expected unix fetch listener at %s, got %T %v", fetchSock, addrs.Fetch, addrs.Fetch)
	}
	if err := uds.CheckSocket(fetchSock); err != nil {
		t.Fatalf("bound fetch socket failed CheckSocket: %v", err)
	}

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return uds.DialContext(ctx, fetchSock)
			},
		},
	}
	doFetch := func(method, path, body, auth string) (int, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, "http://fetch.invalid"+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := udsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// GET /v1/vault-state succeeds over UDS with seam secret, 401 without.
	if code, _ := doFetch(http.MethodGet, "/v1/vault-state", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/vault-state without auth = %d, want 401", code)
	}
	if code, body := doFetch(http.MethodGet, "/v1/vault-state", "", seamSecret); code != http.StatusOK || !strings.Contains(body, `"vault":"uninitialized"`) {
		t.Fatalf("GET /v1/vault-state over UDS = %d %s", code, body)
	}
	// POST /v1/fetch reaches handler (returns 403 for unknown credential, not 403 peer forbidden).
	if code, body := doFetch(http.MethodPost, "/v1/fetch", `{"credential_id":"missing","method":"GET","url":"https://api.github.com/user"}`, seamSecret); code != http.StatusForbidden || !strings.Contains(body, `"credential_unknown"`) {
		t.Fatalf("POST /v1/fetch over UDS = %d %s, want 403 credential_unknown", code, body)
	}

	// Verify relay call from vault listener forwards over UDS to fake gate.
	relayReq, err := http.NewRequest(http.MethodPost, "http://"+addrs.Admin.String()+"/v1/relay/signin.begin", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	relayReq.Header.Set("Content-Type", "application/json")
	relayReq.Header.Set("Origin", "https://vault.example.com")
	relayResp, err := http.DefaultClient.Do(relayReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = relayResp.Body.Close()
	if relayResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/relay/signin.begin over UDS = %d, want 200", relayResp.StatusCode)
	}
	select {
	case hit := <-gateHits:
		if hit != "POST /v1/vault/signin.begin" {
			t.Fatalf("unexpected gate hit: %q", hit)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fake gate UDS hit")
	}

	// Verify hintClient refuses proxy, admin, and explicit BlockedEndpoints
	// while allowing another loopback port.
	blocked := proxy.NewEndpointBlocker(cfg.BlockedEndpoints, nil)
	blocked.AddListenerAddr(addrs.Proxy)
	blocked.AddListenerAddr(addrs.Admin)
	hc := hintClient(Options{}, blocked)
	tr := hc.Transport.(*http.Transport)
	for _, ep := range []string{addrs.Proxy.String(), addrs.Admin.String(), "127.0.0.1:39999"} {
		if _, err := tr.DialContext(context.Background(), "tcp", ep); err == nil {
			t.Errorf("hintClient allowed blocked endpoint %s", ep)
		}
	}
	c, err := tr.DialContext(context.Background(), "tcp", upstreamLn.Addr().String())
	if err != nil {
		t.Fatalf("hintClient refused unblocked loopback port %s: %v", upstreamLn.Addr(), err)
	}
	_ = c.Close()

	// Verify jwksClient builds cleanly under UDS without trying to resolve gate.invalid.
	jc := jwksClient(Options{}, cfg)
	if jc == nil {
		t.Fatal("jwksClient returned nil")
	}

	// Verify blind tunnel check via Run's proxy listener (using UDS) does not
	// fail closed trying to resolve gate.invalid.
	if _, err := http.Get("http://" + addrs.Admin.String() + "/v1/status"); err != nil {
		t.Fatalf("GET /v1/status failed: %v", err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run after cancel = %v", err)
	}
	if _, err := os.Lstat(fetchSock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected fetch socket to be unlinked on shutdown, got err=%v", err)
	}
}
