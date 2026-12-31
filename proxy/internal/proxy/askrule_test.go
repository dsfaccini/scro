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

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestAskRulesRouteToGenericGate verifies ask rules and Q4 of
// docs/design/credential-prompts.md:
//   - a credential without a service gate forwards plain allowed routes
//     directly, refuses deny rules directly, and holds ask-rule matches for
//     the generic gate ("route") with ask_rule set;
//   - a stored credential whose route is in Deny (pre-upgrade) stays denied
//     and never reaches the gate.
func TestAskRulesRouteToGenericGate(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	var upMu sync.Mutex
	var lastAuth string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		lastAuth = r.Header.Get("Authorization")
		upMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	const tsHost = "api.tailscale.com"
	const hzHost = "api.hetzner.cloud"

	var mu sync.Mutex
	var gateCalls []map[string]any
	allowGate := true

	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{
			tsHost: netip.MustParseAddr("127.0.0.1"),
			hzHost: netip.MustParseAddr("127.0.0.1"),
		}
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
				"body": `{"message":"scro: denied by person"}`, "pending_approval": false,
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

	ts := presets.Tailscale()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "ts-ask", Allow: ts.Allow, Ask: ts.Ask, Deny: ts.Deny, Inject: ts.Inject},
		// A pre-upgrade ungated Hetzner credential with an explicit ask rule still routes through gate "route".
		store.Credential{
			ID:     "hz-ask",
			Allow:  []allowlist.Rule{{Host: hzHost, Methods: []string{"*"}, Path: "/v1/**"}},
			Ask:    []allowlist.Rule{{Host: hzHost, Methods: []string{"DELETE"}, Path: "/v1/servers/*"}},
			Inject: []store.Injection{{Host: hzHost, Scheme: store.SchemeBearer}},
		},
	)
	h.state.secrets["ts-ask"] = []byte("tskey-secret")
	h.state.secrets["hz-ask"] = []byte("hcloud-secret")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "ts-ask", "hz-ask")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(method, host, path string) (int, string) {
		t.Helper()
		tc, br := h.terminated(host + ":443")
		defer tc.Close()
		_, err := io.WriteString(tc, method+" "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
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

	// 1. Plain Tailscale GET bypasses gate completely.
	status, body := send("GET", tsHost, "/api/v2/device/n1")
	upMu.Lock()
	auth1 := lastAuth
	upMu.Unlock()
	if status != 200 || auth1 != "Bearer tskey-secret" {
		t.Fatalf("GET device = %d %s auth=%q", status, body, auth1)
	}
	if len(gateCalls) != 0 {
		t.Fatalf("GET device hit gate: %d calls", len(gateCalls))
	}

	// 2. Tailscale DELETE /api/v2/device/n1 routes to gate "route" with ask_rule.
	status, body = send("DELETE", tsHost, "/api/v2/device/n1")
	upMu.Lock()
	auth2 := lastAuth
	upMu.Unlock()
	if status != 200 || auth2 != "Bearer tskey-secret" {
		t.Fatalf("DELETE device = %d %s auth=%q", status, body, auth2)
	}
	if len(gateCalls) != 1 || gateCalls[0]["gate"] != "route" || gateCalls[0]["ask_rule"] != "DELETE "+tsHost+"/api/v2/device/*" {
		t.Fatalf("gateCalls = %+v", gateCalls)
	}

	// 3. Hetzner DELETE /v1/servers/42 routes to gate "route", and deny relays to client.
	mu.Lock()
	allowGate = false
	mu.Unlock()
	status, body = send("DELETE", hzHost, "/v1/servers/42")
	if status != 403 || !strings.Contains(body, "denied by person") {
		t.Fatalf("denied DELETE server = %d %s", status, body)
	}
	if len(gateCalls) != 2 || gateCalls[1]["gate"] != "route" || gateCalls[1]["ask_rule"] != "DELETE "+hzHost+"/v1/servers/*" {
		t.Fatalf("gateCalls[1] = %+v", gateCalls[1])
	}

	// 4. Tailscale deny rule (creating an auth key) is refused directly without calling gate.
	status, _ = send("POST", tsHost, "/api/v2/tailnet/-/keys")
	if status != 403 || len(gateCalls) != 2 {
		t.Fatalf("deny rule = %d, gateCalls=%d", status, len(gateCalls))
	}

	// 5. A pre-upgrade credential with DELETE /api/v2/device/* in Deny (not Ask)
	// stays denied directly and never reaches the gate.
	h.state.mu.Lock()
	for i := range h.state.creds {
		if h.state.creds[i].ID == "ts-ask" {
			h.state.creds[i].Deny = append(append([]allowlist.Rule(nil), ts.Deny...), ts.Ask...)
			h.state.creds[i].Ask = nil
		}
	}
	h.state.mu.Unlock()
	status, _ = send("DELETE", tsHost, "/api/v2/device/n1")
	if status != 403 || len(gateCalls) != 2 {
		t.Fatalf("pre-upgrade deny = %d, gateCalls=%d", status, len(gateCalls))
	}
}

func TestAgentCredentialsIncludesRouteAskRuleCredentials(t *testing.T) {
	t.Parallel()
	tok := store.Token{
		AgentID:     "laptop",
		Credentials: []string{"gh-1", "custom-ask", "custom-allow-only", "mcp-1"},
	}
	creds := []store.Credential{
		{ID: "gh-1", Gate: "github"},
		{ID: "custom-ask", Ask: []allowlist.Rule{{Host: "api.example.com", Methods: []string{"DELETE"}, Path: "/v2/instances/*"}}},
		{ID: "custom-allow-only", Allow: []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/v2/**"}}},
		{ID: "mcp-1", Gate: "mcp"},
		{ID: "other-ask", Ask: []allowlist.Rule{{Host: "api.other.com", Methods: []string{"DELETE"}, Path: "/v1/*"}}},
	}
	if got, want := AgentCredentials(tok, creds), "github:gh-1,mcp:mcp-1,route:custom-ask"; got != want {
		t.Fatalf("AgentCredentials = %q, want %q", got, want)
	}
}
