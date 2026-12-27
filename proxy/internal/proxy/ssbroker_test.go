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

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestSSBrokerGateRouting verifies the broker gate on the proxy side: a call
// to the host the credential names goes through the gate ssbroker, reads
// included, and carries the token once allowed; a deny passes through; and a
// route the preset lacks is refused in the broker's error shape, without the
// gate.
func TestSSBrokerGateRouting(t *testing.T) {
	t.Parallel()
	const brokerHost = "broker-admin.example.com"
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

	var mu sync.Mutex
	var gateCalls []map[string]any
	allowGate := true

	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{brokerHost: netip.MustParseAddr("127.0.0.1")}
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
				"body": string(ssbroker.ErrorBody(ssbroker.CodeDenied, "scro: denied by person")), "pending_approval": false,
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

	p := presets.SSBroker().ForRegions([]string{brokerHost})
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID: "ss-broker-main", Gate: p.Gate, Allow: p.Allow, Deny: p.Deny, Inject: p.Inject,
	})
	h.state.secrets["ss-broker-main"] = []byte("ss-admin-test-token")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "ss-broker-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(method, path string) (int, string) {
		t.Helper()
		tc, br := h.terminated(brokerHost + ":443")
		defer tc.Close()
		_, err := io.WriteString(tc, method+" "+path+" HTTP/1.1\r\nHost: "+brokerHost+"\r\nConnection: close\r\n\r\n")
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

	for i, call := range [][2]string{{"GET", "/v1/admin/machines"}, {"POST", "/v1/admin/revoke"}, {"DELETE", "/v1/admin/pending-devices/dev-0a1b2c3d"}} {
		status, body := send(call[0], call[1])
		upMu.Lock()
		gotAuth := lastAuth
		lastAuth = ""
		upMu.Unlock()
		if status != 200 || gotAuth != "Bearer ss-admin-test-token" {
			t.Fatalf("%v = %d %s auth=%q", call, status, body, gotAuth)
		}
		mu.Lock()
		if len(gateCalls) != i+1 || gateCalls[i]["gate"] != ssbroker.Gate {
			t.Fatalf("%v: gate calls = %+v", call, gateCalls)
		}
		mu.Unlock()
	}

	mu.Lock()
	allowGate = false
	mu.Unlock()
	if status, body := send("POST", "/v1/admin/enroll"); status != 403 || body != `{"error":"scro_denied","message":"scro: denied by person"}` {
		t.Fatalf("gate deny = %d %s", status, body)
	}

	for _, call := range [][2]string{{"PUT", "/v1/admin/machines/box-1"}, {"GET", "/v1/admin/keys"}, {"POST", "/v1/send"}} {
		status, body := send(call[0], call[1])
		if status != 403 || !strings.HasPrefix(body, `{"error":"scro_denied","message":"scro: `) {
			t.Fatalf("%v = %d %s", call, status, body)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gateCalls) != 4 {
		t.Fatalf("a refused route reached the gate: %+v", gateCalls)
	}
}

// TestSSBrokerOffer checks the one host an ss-broker offer names.
func TestSSBrokerOffer(t *testing.T) {
	t.Parallel()
	offer := func(regions ...string) string {
		_, _, refused := checkOffer(offerBody{Preset: "ss-broker", Label: "broker", Regions: regions}, presets.SSBroker())
		return refused
	}
	if got := offer("broker-admin.example.com"); got != "" {
		t.Fatalf("one host refused: %s", got)
	}
	tooLong := strings.Repeat(strings.Repeat("a", 60)+".", 4) + "example.com"
	for want, regions := range map[string][]string{
		"the preset ss-broker needs exactly one host: pass --host":                                                  {"a.example.com", "b.example.com"},
		"regions holds a value that is not a host name in lowercase with no port, such as broker-admin.example.com": {"a.example.com:8443"},
	} {
		if got := offer(regions...); got != want {
			t.Errorf("%v = %q, want %q", regions, got, want)
		}
	}
	if got := offer(tooLong); got != "regions holds a value that is not a host name in lowercase with no port, such as broker-admin.example.com" {
		t.Errorf("tooLong (%d bytes) = %q", len(tooLong), got)
	}
	if got := offer(); got != "the preset ss-broker needs exactly one host: pass --host" {
		t.Errorf("no host = %q", got)
	}
}
