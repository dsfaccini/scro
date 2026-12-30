package gate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/devices"
)

// The relay posts under the gate URL's own path, and refuses a name that is
// not one path segment of the relay name rule before any call.
func TestRelayURLAndNames(t *testing.T) {
	var calls atomic.Int32
	var path atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		path.Store(r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/gate")
	cfg, err := config.Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com", "SCRO_PROXY_GATE_URL=" + u.String(), "SCRO_PROXY_SEAM_SECRET=" + testSecret})
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(*cfg.GateProcess, "https://vault.example.com", 0, nil)
	status, body, err := r.Relay(context.Background(), "approval.facts", "application/json", []byte(`{}`))
	if err != nil || status != 200 || string(body) != `{}` || path.Load() != "/gate/v1/vault/approval.facts" {
		t.Fatalf("relay = %d %q %v, path %v", status, body, err, path.Load())
	}
	for _, name := range []string{"", "..", "../authorize", "a/b", "A", "a%2fb", "-a", ".a", "a b"} {
		if _, _, err := r.Relay(context.Background(), name, "application/json", nil); err == nil {
			t.Errorf("name %q relayed", name)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("gate calls = %d, want 1", n)
	}
}

func TestRelayWithHeadersAndResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Scro-Device-Auth") != "auth-hdr" {
			http.Error(w, "missing header", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Scro-Signin-Handoff", "witness-hdr-value")
		_, _ = w.Write([]byte(`{"code":"abc"}`))
	}))
	defer srv.Close()
	cfg, err := config.Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com", "SCRO_PROXY_GATE_URL=" + srv.URL, "SCRO_PROXY_SEAM_SECRET=" + testSecret})
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(*cfg.GateProcess, "https://vault.example.com", 0, nil)
	status, body, hdrs, err := r.RelayWithHeadersAndResponse(context.Background(), "signin.finish", "application/json", []byte(`{}`), map[string]string{"X-Scro-Device-Auth": "auth-hdr"})
	if err != nil || status != http.StatusOK || string(body) != `{"code":"abc"}` || hdrs.Get("X-Scro-Signin-Handoff") != "witness-hdr-value" {
		t.Fatalf("got status=%d body=%q hdr=%q err=%v", status, body, hdrs.Get("X-Scro-Signin-Handoff"), err)
	}
}

func TestInspectGateHealthValidation(t *testing.T) {
	admKey := make([]byte, 32)
	_, _ = rand.Read(admKey)
	bootID := devices.RandomB16()
	vaultID := devices.SHA256Hex([]byte("v-health"))
	witness := devices.SHA256Hex([]byte("w-health"))

	var respMode, respGen, respWitness string
	var signAck bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		if signAck {
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(admKey, "gate", bootID, nonce, respGen, respMode, respWitness))
		}
		w.Header().Set("Content-Type", "application/json")
		payload := map[string]any{
			"ok":                     true,
			"r21_device_auth_v1":     true,
			"boot_id":                bootID,
			"vault_id":               vaultID,
			"mode":                   respMode,
			"enforcement_generation": respGen,
		}
		if respWitness != "" {
			payload["fence_witness_hash"] = respWitness
		}
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	cfg, err := config.Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com", "SCRO_PROXY_GATE_URL=" + srv.URL, "SCRO_PROXY_SEAM_SECRET=" + testSecret})
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(*cfg.GateProcess, "https://vault.example.com", 0, nil)

	// Valid enforced Gate with canonical Hex64 fence_witness_hash.
	respMode, respGen, respWitness, signAck = devices.ModeEnforced, "1", witness, true
	gotVault, gotW, err := r.InspectGateHealth(context.Background(), "1", admKey)
	if err != nil || gotVault != vaultID || gotW != witness {
		t.Fatalf("expected valid enforced inspect, got vault=%q w=%q err=%v", gotVault, gotW, err)
	}
	if err := r.CheckGateHealth(context.Background(), "1", admKey); err != nil {
		t.Fatalf("CheckGateHealth unexpected err: %v", err)
	}

	// Valid enforced Gate with omitted fence_witness_hash (post-commit-1 graduated Gate).
	respWitness = ""
	gotVault, gotW, err = r.InspectGateHealth(context.Background(), "1", admKey)
	if err != nil || gotVault != vaultID || gotW != "" {
		t.Fatalf("expected valid omitted-witness inspect, got vault=%q w=%q err=%v", gotVault, gotW, err)
	}

	// Non-enforced mode when expectedGen >= 1 MUST fail closed.
	respMode = devices.ModeResetPending
	if _, _, err := r.InspectGateHealth(context.Background(), "1", admKey); err == nil {
		t.Fatalf("expected error for reset_pending when expectedGen=1")
	}

	// Non-canonical fence_witness_hash MUST fail closed.
	respMode, respWitness = devices.ModeEnforced, "NOT-HEX64"
	if _, _, err := r.InspectGateHealth(context.Background(), "1", admKey); err == nil {
		t.Fatalf("expected error for malformed fence_witness_hash")
	}

	// Missing X-Scro-Admission-Ack MUST fail closed.
	respWitness, signAck = witness, false
	if _, _, err := r.InspectGateHealth(context.Background(), "1", admKey); err == nil {
		t.Fatalf("expected error for missing X-Scro-Admission-Ack")
	}

	// Valid ModeStaged Gate when expectedGen == "0" with canonical Hex64 fence_witness_hash.
	respMode, respGen, respWitness, signAck = devices.ModeStaged, "0", witness, true
	gotVault, gotW, err = r.InspectGateHealth(context.Background(), "0", admKey)
	if err != nil || gotVault != vaultID || gotW != witness {
		t.Fatalf("expected valid staged inspect, got vault=%q w=%q err=%v", gotVault, gotW, err)
	}

	// Non-staged modes when expectedGen == "0" MUST fail closed.
	for _, badMode := range []string{devices.ModeUninitialized, devices.ModeFenced, devices.ModeResetPending, devices.ModeEnforced} {
		respMode = badMode
		if _, _, err := r.InspectGateHealth(context.Background(), "0", admKey); err == nil {
			t.Fatalf("expected error for mode %q when expectedGen=0", badMode)
		}
	}
}

func TestHasSecurityDestination(t *testing.T) {
	var status int
	var contentType string
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/internal/security-events/destinations" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testSecret {
			t.Errorf("Authorization = %q, want seam secret", got)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	cfg, err := config.Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com", "SCRO_PROXY_GATE_URL=" + srv.URL, "SCRO_PROXY_SEAM_SECRET=" + testSecret})
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(*cfg.GateProcess, "https://vault.example.com", 0, srv.Client())

	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		body        string
		wantHas     bool
		wantOK      bool
	}{
		{"true", http.StatusOK, "application/json; charset=utf-8", `{"has_security_destination":true}`, true, true},
		{"false", http.StatusOK, "application/json", `{"has_security_destination":false}`, false, true},
		{"missing field", http.StatusOK, "application/json", `{}`, false, false},
		{"non-boolean field", http.StatusOK, "application/json", `{"has_security_destination":"yes"}`, false, false},
		{"non-json content type", http.StatusOK, "text/plain", `{"has_security_destination":true}`, false, false},
		{"404 older gate", http.StatusNotFound, "application/json", `{"error":"not_found"}`, false, false},
		{"500 error", http.StatusInternalServerError, "application/json", `{"error":"internal"}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, contentType, body = tc.status, tc.contentType, tc.body
			has, ok := r.HasSecurityDestination(context.Background())
			if has != tc.wantHas || ok != tc.wantOK {
				t.Fatalf("HasSecurityDestination() = (%v, %v), want (%v, %v)", has, ok, tc.wantHas, tc.wantOK)
			}
		})
	}
}

func TestCloudflareStoreChoice(t *testing.T) {
	const accountID = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	var calls atomic.Int32
	var status int
	var contentType string
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/v1/internal/cloudflare/store-choice" || r.URL.Query().Get("account") != accountID {
			t.Errorf("unexpected request %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testSecret {
			t.Errorf("Authorization = %q, want seam secret", got)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	cfg, err := config.Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com", "SCRO_PROXY_GATE_URL=" + srv.URL, "SCRO_PROXY_SEAM_SECRET=" + testSecret})
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(*cfg.GateProcess, "https://vault.example.com", 0, srv.Client())

	// Invalid account IDs must fail closed before making any HTTP call.
	for _, bad := range []string{"", "not-hex", "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4", accountID + "0"} {
		if allows, ver, ok := r.CloudflareStoreChoice(context.Background(), bad); ok || allows || ver != nil {
			t.Fatalf("CloudflareStoreChoice(%q) = (%v, %v, %v), want (false, nil, false)", bad, allows, ver, ok)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid account IDs triggered %d HTTP calls, want 0", calls.Load())
	}

	intPtr := func(v int) *int { return &v }
	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		body        string
		wantAllows  bool
		wantVer     *int
		wantOK      bool
	}{
		{"allows v4", http.StatusOK, "application/json; charset=utf-8", `{"account":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","allows":true,"policy_version":4}`, true, intPtr(4), true},
		{"asks default", http.StatusOK, "application/json", `{"account":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","allows":false,"policy_version":null}`, false, nil, true},
		{"asks v2", http.StatusOK, "application/json", `{"account":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","allows":false,"policy_version":2}`, false, intPtr(2), true},
		{"missing account", http.StatusOK, "application/json", `{"allows":true,"policy_version":4}`, false, nil, false},
		{"mismatched account", http.StatusOK, "application/json", `{"account":"9a7806061c88ada191ed06f989cc3dac","allows":true,"policy_version":4}`, false, nil, false},
		{"missing allows", http.StatusOK, "application/json", `{"account":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","policy_version":4}`, false, nil, false},
		{"zero version", http.StatusOK, "application/json", `{"account":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","allows":true,"policy_version":0}`, false, nil, false},
		{"non-json", http.StatusOK, "text/plain", `{"account":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","allows":true}`, false, nil, false},
		{"404 older gate", http.StatusNotFound, "application/json", `{"error":"not_found"}`, false, nil, false},
		{"500 error", http.StatusInternalServerError, "application/json", `{"error":"internal"}`, false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, contentType, body = tc.status, tc.contentType, tc.body
			allows, ver, ok := r.CloudflareStoreChoice(context.Background(), accountID)
			verMatch := (ver == nil && tc.wantVer == nil) || (ver != nil && tc.wantVer != nil && *ver == *tc.wantVer)
			if allows != tc.wantAllows || !verMatch || ok != tc.wantOK {
				t.Fatalf("CloudflareStoreChoice() = (%v, %v, %v), want (%v, %v, %v)", allows, ver, ok, tc.wantAllows, tc.wantVer, tc.wantOK)
			}
		})
	}
}

func TestRefreshGenesisWitness(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/internal/fence-witness/refresh" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testSecret {
			t.Errorf("Authorization = %q, want seam secret", got)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", got)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || string(raw) != "{}" {
			t.Errorf("body = %q (err=%v), want {}", string(raw), err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	cfg, err := config.Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com", "SCRO_PROXY_GATE_URL=" + srv.URL, "SCRO_PROXY_SEAM_SECRET=" + testSecret})
	if err != nil {
		t.Fatal(err)
	}
	r := NewRelay(*cfg.GateProcess, "https://vault.example.com", 0, srv.Client())
	r.RefreshGenesisWitness(context.Background())
	if got := calls.Load(); got != 1 {
		t.Fatalf("RefreshGenesisWitness calls = %d, want 1", got)
	}
}
