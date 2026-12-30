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
	"time"

	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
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

	// Public reads outlast a vault lock, strip cookies and npm headers, and
	// never attach a credential; one that carries a placeholder waits for the
	// person.
	h.lockVault()
	if resp, body = send("GET", "/left-pad", "Cookie: session=secret\r\nnpm-otp: 654321\r\n"); resp.StatusCode != http.StatusOK {
		t.Fatalf("anonymous read while locked = %d %s", resp.StatusCode, body)
	}
	if got := <-upstream; got.Header.Get("Authorization") != "" || got.Header.Get("Cookie") != "" || got.Header.Get("npm-otp") != "" {
		t.Errorf("anonymous read while locked leaked headers: %v", got.Header)
	}
	if resp, body = send("GET", "/left-pad", "Authorization: Bearer scro-npm-1\r\n"); resp.StatusCode != http.StatusServiceUnavailable || len(upstream) != 0 {
		t.Errorf("read with a placeholder while locked = %d %s", resp.StatusCode, body)
	}
}

// TestPublicRegistryReadsOtherHosts: test.pypi.org and crates.io also serve
// unauthenticated GET/HEAD reads while the vault is locked (and without the
// credential on the token), never attaching a credential or forwarding cookies,
// while writes and placeholder-bearing reads still fail closed.
func TestPublicRegistryReadsOtherHosts(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	upstream := make(chan *http.Request, 8)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream <- r.Clone(context.Background())
		_, _ = io.WriteString(w, `{}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{
			"test.pypi.org": netip.MustParseAddr("127.0.0.1"),
			"crates.io":     netip.MustParseAddr("127.0.0.1"),
		}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = upAddr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	tp, cr := presets.TestPyPI(), presets.CratesIO()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "testpypi-1", Allow: tp.Allow, Deny: tp.Deny, Inject: tp.Inject},
		store.Credential{ID: "crates-io-1", Allow: cr.Allow, Ask: cr.Ask, Deny: cr.Deny, Inject: cr.Inject},
	)
	h.state.secrets["testpypi-1"] = []byte("pypi-test-secret")
	h.state.secrets["crates-io-1"] = []byte("cio_secret")
	tok := h.state.tokens[h.tokenID]
	// Token holds testpypi-1 (terminates test.pypi.org) and does not hold
	// crates-io-1 (crates.io still terminates because crates-io-1 has ask rules).
	tok.Credentials = append(tok.Credentials, "testpypi-1")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(host, method, path, headers string) (*http.Response, string) {
		t.Helper()
		tc, br := h.terminated(host + ":443")
		defer tc.Close()
		if _, err := io.WriteString(tc, method+" "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n"+headers+"\r\n"); err != nil {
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

	h.lockVault()
	for _, tc := range []struct{ host, method, path string }{
		{"test.pypi.org", "GET", "/simple/web/"},
		{"test.pypi.org", "HEAD", "/simple/web/"},
		{"crates.io", "GET", "/api/v1/crates/serde"},
		{"crates.io", "HEAD", "/api/v1/crates/serde"},
	} {
		resp, body := send(tc.host, tc.method, tc.path, "Cookie: c=1\r\n")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s%s while locked = %d %s", tc.method, tc.host, tc.path, resp.StatusCode, body)
		}
		got := <-upstream
		if got.Header.Get("Authorization") != "" || got.Header.Get("Cookie") != "" {
			t.Errorf("%s %s%s leaked headers: %v", tc.method, tc.host, tc.path, got.Header)
		}
	}
	// A POST on test.pypi.org or crates.io is not a public read and stays refused while locked.
	if resp, body := send("test.pypi.org", "POST", "/legacy/", ""); resp.StatusCode != http.StatusServiceUnavailable || len(upstream) != 0 {
		t.Errorf("POST test.pypi.org/legacy/ while locked = %d %s", resp.StatusCode, body)
	}
	if resp, body := send("crates.io", "PUT", "/api/v1/crates/new", ""); resp.StatusCode != http.StatusServiceUnavailable || len(upstream) != 0 {
		t.Errorf("PUT crates.io/api/v1/crates/new while locked = %d %s", resp.StatusCode, body)
	}
	// A placeholder-bearing read still waits for the unlock.
	if resp, body := send("crates.io", "GET", "/api/v1/crates/serde", "Authorization: scro-crates-io-1\r\n"); resp.StatusCode != http.StatusServiceUnavailable || len(upstream) != 0 {
		t.Errorf("authenticated crates.io read while locked = %d %s", resp.StatusCode, body)
	}
}

// TestPublicRegistryReadEphemeralLock: an ephemeral token ends when the vault
// locks, so an open terminated connection to a public registry is refused
// instead of passing through after a lock (C550).
func TestPublicRegistryReadEphemeralLock(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	upstream := make(chan *http.Request, 4)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream <- r.Clone(context.Background())
		_, _ = io.WriteString(w, `{}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	var exch *testExchanger
	h := newHarness(t, func(c *Config) {
		exch = &testExchanger{ephemeral: jwttrust.NewEphemeralStore(c.Now), state: c.Tokens.(*fakeState)}
		c.JWTExchanger = exch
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
	trust := store.JWTTrust{ID: "ci", Issuer: "https://issuer.example", AgentID: "ci-fleet", Credentials: []string{"github-gated"}, TTLS: 900}
	sub := "repo:acme/web:ref:refs/heads/main"
	ephTok, et, err := exch.ephemeral.Mint(trust, sub, store.FormatInstanceID(trust.ID, sub), "", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	p := presets.NPM()
	h.state.mu.Lock()
	h.state.tokens[et.Token.ID] = et.Token
	h.state.creds = append(h.state.creds, store.Credential{ID: "npm-1", Allow: p.Allow, Ask: p.Ask, Deny: p.Deny, Inject: p.Inject})
	h.state.secrets["npm-1"] = []byte("npm_secret")
	h.state.mu.Unlock()
	h.token = ephTok

	conn, br := h.terminatedAs(npm.Host+":443", et.Token.AgentID)
	r := raw(t, conn, br, "GET /left-pad HTTP/1.1\r\nHost: "+npm.Host+"\r\n\r\n")
	if r.status != http.StatusOK || len(upstream) != 1 {
		t.Fatalf("ephemeral unlocked public read = %d, upstream=%d", r.status, len(upstream))
	}
	<-upstream
	// Simulate vault lock clearing the ephemeral token store.
	h.state.mu.Lock()
	h.state.unlocked = false
	delete(h.state.tokens, et.Token.ID)
	h.state.mu.Unlock()
	r = raw(t, conn, br, "GET /left-pad HTTP/1.1\r\nHost: "+npm.Host+"\r\n\r\n")
	if r.status != http.StatusForbidden || !strings.Contains(r.body, "exchange a new JWT") || len(upstream) != 0 {
		t.Fatalf("ephemeral locked public read = %d %q, upstream=%d", r.status, r.body, len(upstream))
	}
}
