package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/dsfaccini/scro/proxy/internal/store"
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
