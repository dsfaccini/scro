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
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/npm"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestNPM: on registry.npmjs.org a scoped name's %2f reaches the ask rule and
// the registry as sent, the one-time password travels while npm's other
// headers do not, the registry's challenge for one reaches npm, and a refusal
// carries the member npm prints.
func TestNPM(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	upstream := make(chan *http.Request, 4)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream <- r.Clone(context.Background())
		if r.Header.Get("npm-otp") == "" && r.Method == http.MethodPut {
			w.Header().Set("Www-Authenticate", "OTP")
			w.WriteHeader(http.StatusUnauthorized)
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{npm.Host: netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = upAddr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	asked := make(chan map[string]any, 4)
	var refuse atomic.Bool
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		asked <- body
		w.Header().Set("Content-Type", "application/json")
		if refuse.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": "deny", "status": 403, "content_type": "application/json",
				"body": `{"message":"scro: route.call is waiting for approval (approval apr_1)","documentation_url":"https://scro.example.com"}`, "pending_approval": true,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow", "credential_id": "npm-1", "request_hash": expectedHash("npm-1", body)})
	})
	p := presets.NPM()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "npm-1", Allow: p.Allow, Ask: p.Ask, Deny: p.Deny, Inject: p.Inject})
	h.state.secrets["npm-1"] = []byte("npm_secret")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "npm-1")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(method, path, headers string) (*http.Response, string) {
		t.Helper()
		tc, br := h.terminated(npm.Host + ":443")
		defer tc.Close()
		if _, err := io.WriteString(tc, method+" "+path+" HTTP/1.1\r\nHost: "+npm.Host+"\r\nConnection: close\r\n"+headers+"\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	resp, body := send("PUT", "/@acme%2fweb", "npm-auth-type: web\r\nnpm-command: publish\r\n")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Www-Authenticate") != "OTP" {
		t.Fatalf("publish without a one-time password = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	if call := <-asked; call["gate"] != "route" || call["url"] != "https://"+npm.Host+"/@acme%2fweb" {
		t.Errorf("gate call = %v", call)
	}
	if r := <-upstream; r.RequestURI != "/@acme%2fweb" || r.Header.Get("Authorization") != "Bearer npm_secret" || r.Header.Get("npm-auth-type") != "web" || r.Header.Get("npm-command") != "" {
		t.Errorf("upstream got %s %v", r.RequestURI, r.Header)
	}

	if resp, body = send("PUT", "/@acme%2fweb", "npm-otp: 123456\r\n"); resp.StatusCode != http.StatusOK {
		t.Fatalf("publish with a one-time password = %d %s", resp.StatusCode, body)
	}
	<-asked
	if r := <-upstream; r.Header.Get("npm-otp") != "123456" {
		t.Errorf("upstream got %v", r.Header)
	}

	// The gate's answer names the approval in the member npm prints.
	refuse.Store(true)
	var refusal struct{ Error, Message string }
	resp, body = send("PUT", "/@acme%2fweb", "")
	if err := json.Unmarshal([]byte(body), &refusal); err != nil || resp.StatusCode != http.StatusForbidden || !strings.Contains(refusal.Error, "apr_1") {
		t.Errorf("held publish = %d %s", resp.StatusCode, body)
	}
	<-asked

	resp, body = send("PUT", "/-/user/org.couchdb.user:octo", "")
	if err := json.Unmarshal([]byte(body), &refusal); err != nil || resp.StatusCode != http.StatusForbidden || !strings.HasPrefix(refusal.Error, "scro: ") || refusal.Error != refusal.Message {
		t.Errorf("refusal = %d %s", resp.StatusCode, body)
	}
	if len(asked)+len(upstream) != 0 {
		t.Error("a denied route reached the gate or the registry")
	}

	// A machine without the credential installs public packages, and publishes
	// or logs in to nothing.
	h.state.mu.Lock()
	tok = h.state.tokens[h.tokenID]
	tok.Credentials = slices.DeleteFunc(slices.Clone(tok.Credentials), func(id string) bool { return id == "npm-1" })
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	for _, r := range []struct{ method, path string }{{"GET", "/@acme%2fweb"}, {"POST", "/-/npm/v1/security/advisories/bulk"}} {
		if resp, body = send(r.method, r.path, ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("anonymous %s %s = %d %s", r.method, r.path, resp.StatusCode, body)
		}
		if got := <-upstream; got.Header.Get("Authorization") != "" {
			t.Errorf("anonymous %s %s carried a credential", r.method, r.path)
		}
	}
	for _, r := range []struct{ method, path, headers string }{
		{"PUT", "/@acme%2fweb", ""},
		{"POST", "/-/v1/login", ""},
		{"GET", "/@acme%2fweb", "Authorization: Bearer npm_other\r\n"},
	} {
		if resp, body = send(r.method, r.path, r.headers); resp.StatusCode != http.StatusForbidden || len(upstream) != 0 {
			t.Errorf("%s %s without the credential = %d %s", r.method, r.path, resp.StatusCode, body)
		}
	}

	// Public reads outlast a vault lock; one that carries a placeholder waits
	// for the person.
	h.lockVault()
	if resp, body = send("GET", "/left-pad", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("anonymous read while locked = %d %s", resp.StatusCode, body)
	}
	if got := <-upstream; got.Header.Get("Authorization") != "" {
		t.Error("anonymous read while locked carried a credential")
	}
	if resp, body = send("GET", "/left-pad", "Authorization: Bearer scro-npm-1\r\n"); resp.StatusCode != http.StatusServiceUnavailable || len(upstream) != 0 {
		t.Errorf("read with a placeholder while locked = %d %s", resp.StatusCode, body)
	}
}
