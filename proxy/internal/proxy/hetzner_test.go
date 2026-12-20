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

	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestHetznerGateRouting verifies the Hetzner Cloud gate on the proxy
// side: HetznerCloud() credentials route every allowed call through gate
// "hetzner", deny rules refuse directly in Hetzner's error envelope without
// hitting the gate, and allowed calls attach the bearer token.
func TestHetznerGateRouting(t *testing.T) {
	upCA, err := ca.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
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
