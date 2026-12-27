package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestHetznerGateRouting verifies the Hetzner Cloud gate on the proxy
// side: HetznerCloud() credentials route every allowed call through gate
// "hetzner", deny rules refuse directly in Hetzner's error envelope without
// hitting the gate, and allowed calls attach the bearer token.
func TestHetznerGateRouting(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	var upMu sync.Mutex
	var lastAuth string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		lastAuth = r.Header.Get("Authorization")
		upMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"server":{"id":42,"name":"bltest-vm"}}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	var mu sync.Mutex
	var gateCalls []map[string]any
	allowGate := true

	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{hetzner.APIHost: netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = upAddr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		mu.Lock()
		gateCalls = append(gateCalls, body)
		ok := allowGate
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": "deny", "status": 403, "content_type": "application/json",
				"body": string(hetzner.ErrorBody(hetzner.CodeDenied, "scro: denied by person")), "pending_approval": false,
			})
			return
		}
		ids := body["credential_ids"].([]any)
		credID := ids[0].(string)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "allow", "credential_id": credID,
			"request_hash": expectedHash(credID, body),
		})
	})

	hz := presets.HetznerCloud()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID: "hetzner-main", Gate: hz.Gate, Allow: hz.Allow, Deny: hz.Deny, Inject: hz.Inject,
	})
	h.state.secrets["hetzner-main"] = []byte("hcloud-secret-token")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "hetzner-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(method, path string) (int, string) {
		t.Helper()
		tc, br := h.terminated(hetzner.APIHost + ":443")
		defer tc.Close()
		_, err := io.WriteString(tc, method+" "+path+" HTTP/1.1\r\nHost: "+hetzner.APIHost+"\r\nConnection: close\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Allowed DELETE routes through gate "hetzner" and attaches bearer token.
	status, body := send("DELETE", "/v1/servers/42")
	upMu.Lock()
	gotAuth := lastAuth
	upMu.Unlock()
	if status != 200 || gotAuth != "Bearer hcloud-secret-token" {
		t.Fatalf("DELETE = %d %s auth=%q", status, body, gotAuth)
	}
	if len(gateCalls) != 1 || gateCalls[0]["gate"] != hetzner.Gate {
		t.Fatalf("gateCalls = %+v", gateCalls)
	}

	// 2. Deny rule (reset_password) refuses in Hetzner's error envelope without hitting the gate.
	status, body = send("POST", "/v1/servers/42/actions/reset_password")
	if status != 403 || !strings.Contains(body, `"code":"scro_denied"`) || len(gateCalls) != 1 {
		t.Fatalf("deny rule = %d %s gateCalls=%d", status, body, len(gateCalls))
	}
}

// TestHetznerCreateOutcomeReporting verifies the proxy peeks POST /v1/servers
// responses, reports server_id/name/type/location (or ambiguous=true on
// non-JSON 201) to /v1/hetzner/create-outcome, and returns the exact upstream
// body unchanged to the client.
func TestHetznerCreateOutcomeReporting(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	var upMu sync.Mutex
	upStatus := http.StatusCreated
	upBody := `{"server":{"id":512,"name":"bltest-7f3a","server_type":{"name":"cx23"},"location":{"name":"fsn1"}}}`
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		st, b := upStatus, upBody
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		_, _ = io.WriteString(w, b)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	var mu sync.Mutex
	var outcomes []map[string]any
	gateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/authorize":
			ids := body["credential_ids"].([]any)
			credID := ids[0].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": "allow", "credential_id": credID,
				"request_hash": expectedHash(credID, body),
			})
		case "/v1/hetzner/create-outcome":
			mu.Lock()
			outcomes = append(outcomes, body)
			mu.Unlock()
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gateSrv.Close()

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_URL=" + gateSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + strings.Repeat("s", 32),
		"SCRO_PROXY_AGENT_HOST=" + agentHostName,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{hetzner.APIHost: netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = upAddr
			}
			return d.DialContext(ctx, network, address)
		}
		c.GateProcess = cfg.GateProcess
	})
	hz := presets.HetznerCloud()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID: "hetzner-main", Gate: hz.Gate, Allow: hz.Allow, Deny: hz.Deny, Inject: hz.Inject,
	})
	h.state.secrets["hetzner-main"] = []byte("hcloud-secret-token")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "hetzner-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	postCreate := func(reqBody string) (int, string) {
		t.Helper()
		tc, br := h.terminated(hetzner.APIHost + ":443")
		defer tc.Close()
		_, err := io.WriteString(tc, "POST /v1/servers HTTP/1.1\r\nHost: "+hetzner.APIHost+"\r\nContent-Type: application/json\r\nContent-Length: "+strings.TrimSpace(jsonInt(len(reqBody)))+"\r\nConnection: close\r\n\r\n"+reqBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: "POST"})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Valid 201 JSON reports tracked metadata and returns exact upstream bytes.
	status, body := postCreate(`{"name":"bltest-7f3a","server_type":"cx23","location":"fsn1"}`)
	if status != 201 || body != upBody {
		t.Fatalf("create = %d %q", status, body)
	}
	mu.Lock()
	if len(outcomes) != 1 || outcomes[0]["server_id"] != "512" || outcomes[0]["server_name"] != "bltest-7f3a" || outcomes[0]["server_type"] != "cx23" || outcomes[0]["location"] != "fsn1" {
		t.Fatalf("outcomes[0] = %+v", outcomes)
	}
	mu.Unlock()

	// 2. Ambiguous non-JSON 201 reports ambiguous=true and still preserves upstream body.
	upMu.Lock()
	upBody = `not-json`
	upMu.Unlock()
	status, body = postCreate(`{"name":"bltest-bad","server_type":"cx23","location":"fsn1"}`)
	if status != 201 || body != "not-json" {
		t.Fatalf("ambiguous create = %d %q", status, body)
	}
	mu.Lock()
	if len(outcomes) != 2 || outcomes[1]["ambiguous"] != true {
		t.Fatalf("outcomes[1] = %+v", outcomes)
	}
	mu.Unlock()
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// TestHetznerPlaceholderSelection verifies that holding two Hetzner Cloud
// credentials on one machine token selects deterministically by bearer
// placeholder, sends exactly one candidate to gate "hetzner", attaches the
// chosen secret, and refuses missing/unknown placeholders before calling the
// gate.
func TestHetznerPlaceholderSelection(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	var upMu sync.Mutex
	var auths []string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"servers":[]}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	var mu sync.Mutex
	var gateCalls []map[string]any
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{hetzner.APIHost: netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = upAddr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		mu.Lock()
		gateCalls = append(gateCalls, body)
		mu.Unlock()
		ids := body["credential_ids"].([]any)
		credID := ids[0].(string)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "allow", "credential_id": credID,
			"request_hash": expectedHash(credID, body),
		})
	})

	hz := presets.HetznerCloud()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{
			ID: "hetzner-dev", Gate: hz.Gate, Group: hz.Gate,
			Allow: hz.Allow, Deny: hz.Deny, Inject: hz.Inject,
			Env: []string{"HCLOUD_TOKEN"}, Placeholder: "scro-hetzner-dev",
		},
		store.Credential{
			ID: "hetzner-prod", Gate: hz.Gate, Group: hz.Gate,
			Allow: hz.Allow, Deny: hz.Deny, Inject: hz.Inject,
			Env: []string{"HCLOUD_PROD_TOKEN"}, Placeholder: "scro-hetzner-prod",
		},
	)
	h.state.secrets["hetzner-dev"] = []byte("secret-hetzner-dev")
	h.state.secrets["hetzner-prod"] = []byte("secret-hetzner-prod")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "hetzner-dev", "hetzner-prod")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(auth string) (int, string) {
		t.Helper()
		tc, br := h.terminated(hetzner.APIHost + ":443")
		defer tc.Close()
		var hdr strings.Builder
		if auth != "" {
			hdr.WriteString("Authorization: " + auth + "\r\n")
		}
		_, err := io.WriteString(tc, "GET /v1/servers HTTP/1.1\r\nHost: "+hetzner.APIHost+"\r\n"+hdr.String()+"Connection: close\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Placeholder A selects hetzner-dev.
	if st, b := send("Bearer scro-hetzner-dev"); st != http.StatusOK {
		t.Fatalf("dev placeholder: %d %s", st, b)
	}
	// 2. Placeholder B selects hetzner-prod.
	if st, b := send("Bearer scro-hetzner-prod"); st != http.StatusOK {
		t.Fatalf("prod placeholder: %d %s", st, b)
	}

	mu.Lock()
	if len(gateCalls) != 2 {
		t.Fatalf("gateCalls = %d, want 2", len(gateCalls))
	}
	if ids, _ := gateCalls[0]["credential_ids"].([]any); len(ids) != 1 || ids[0] != "hetzner-dev" {
		t.Fatalf("gateCalls[0] credential_ids = %v, want [hetzner-dev]", gateCalls[0]["credential_ids"])
	}
	if ids, _ := gateCalls[1]["credential_ids"].([]any); len(ids) != 1 || ids[0] != "hetzner-prod" {
		t.Fatalf("gateCalls[1] credential_ids = %v, want [hetzner-prod]", gateCalls[1]["credential_ids"])
	}
	mu.Unlock()

	upMu.Lock()
	if len(auths) != 2 || auths[0] != "Bearer secret-hetzner-dev" || auths[1] != "Bearer secret-hetzner-prod" {
		t.Fatalf("upstream auths = %v", auths)
	}
	upMu.Unlock()

	// 3. Missing or unknown placeholder refuses 403 in Hetzner error shape before calling the gate.
	for _, bad := range []string{"", "Bearer unknown-placeholder"} {
		st, b := send(bad)
		if st != http.StatusForbidden || !strings.Contains(b, `"code":"scro_denied"`) || !strings.Contains(b, "several credentials match") {
			t.Fatalf("bad auth %q = %d %s", bad, st, b)
		}
	}
	mu.Lock()
	if len(gateCalls) != 2 {
		t.Fatalf("refused requests hit gate: gateCalls=%d, want 2", len(gateCalls))
	}
	mu.Unlock()
}
