package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestE2BPresetEndToEnd verifies the E2B preset across the proxy request path:
//   - allowed management routes on api.e2b.app replace the placeholder with the
//     vaulted X-API-Key and scrub any echoed secret;
//   - denied routes (api-keys, secrets, webhooks, template publish, admin) are
//     refused directly with their C536 deny notes without reaching gate or upstream;
//   - unlisted routes on api.e2b.app (such as /health) are refused;
//   - destructive deletes (sandboxes, templates, template tags, volumes) route
//     through the generic gate ("route") with ask_rule set;
//   - volume content routes on api.e2b.app/volumecontent/{id}/... pass through
//     internal/passroute with the client's bearer JWT and never receive X-API-Key;
//   - redirects from api.e2b.app are not followed by the proxy, and override
//     hosts and per-sandbox envd hosts (sandbox.e2b.app, 49983-sbx1.e2b.app)
//     are blind-tunneled with their own headers untouched and no X-API-Key.
func TestE2BPresetEndToEnd(t *testing.T) {
	upCA, err := ca.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	const (
		apiHost      = "api.e2b.app"
		envdHost     = "sandbox.e2b.app"
		envdDirect   = "49983-sbx1.e2b.app"
		overrideHost = "api.e2b.dev"
		evilHost     = "evil.example"
		vaultSecret  = "e2b_real_vault_secret_0123456789abcdef"
		envdToken    = "envd-per-sandbox-token-xyz"
		volumeJWT    = "vol-per-volume-jwt-abc"
	)

	type recorded struct {
		host, method, path, query string
		apiKey, auth, accessToken string
		sandboxID, sandboxPort    string
	}
	var upMu sync.Mutex
	var hits []recorded
	var redirectNext bool
	var echoSecretNext bool

	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		hits = append(hits, recorded{
			host:        r.Host,
			method:      r.Method,
			path:        r.URL.Path,
			query:       r.URL.RawQuery,
			apiKey:      r.Header.Get("X-API-Key"),
			auth:        r.Header.Get("Authorization"),
			accessToken: r.Header.Get("X-Access-Token"),
			sandboxID:   r.Header.Get("E2b-Sandbox-Id"),
			sandboxPort: r.Header.Get("E2b-Sandbox-Port"),
		})
		doRedir := redirectNext
		redirectNext = false
		doEcho := echoSecretNext
		echoSecretNext = false
		upMu.Unlock()

		if doRedir {
			w.Header().Set("Location", "https://"+evilHost+"/steal")
			w.WriteHeader(http.StatusFound)
			return
		}
		if doEcho {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"leaked":"`+vaultSecret+`"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	var gateMu sync.Mutex
	var gateCalls []map[string]any
	allowGate := true

	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		// Public unicast IP so blind tunnels to non-credentialed hosts
		// (envd, override, evil) pass the network guard while Dial
		// redirects port 443 to our local fake upstream.
		testIP := netip.MustParseAddr("93.184.216.34")
		c.Resolver = fakeResolver{
			apiHost:      testIP,
			envdHost:     testIP,
			envdDirect:   testIP,
			overrideHost: testIP,
			evilHost:     testIP,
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
		gateMu.Lock()
		gateCalls = append(gateCalls, body)
		ok := allowGate
		gateMu.Unlock()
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

	e2b := presets.E2B()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "e2b-k3n9x2ab",
		Allow:       e2b.Allow,
		Ask:         e2b.Ask,
		Deny:        e2b.Deny,
		Inject:      e2b.Inject,
		Env:         e2b.Env,
		Placeholder: e2b.PlaceholderValue(),
	})
	h.state.secrets["e2b-k3n9x2ab"] = []byte(vaultSecret)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "e2b-k3n9x2ab")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	sendTerminatedBody := func(method, host, target string, hdrs map[string]string, reqBody string) (int, http.Header, string) {
		t.Helper()
		tc, br := h.terminated(host + ":443")
		defer tc.Close()
		var b strings.Builder
		b.WriteString(method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n")
		if reqBody != "" {
			b.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(reqBody)))
		}
		for k, v := range hdrs {
			b.WriteString(k + ": " + v + "\r\n")
		}
		b.WriteString("\r\n")
		b.WriteString(reqBody)
		if _, err := io.WriteString(tc, b.String()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(body)
	}
	sendTerminated := func(method, host, target string, hdrs map[string]string) (int, http.Header, string) {
		t.Helper()
		return sendTerminatedBody(method, host, target, hdrs, "")
	}

	sendBlind := func(method, host, target string, hdrs map[string]string) (int, string) {
		t.Helper()
		conn, cresp := h.connect(host+":443", basicAuth(agentID, h.token))
		if cresp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT %s = %d", host, cresp.StatusCode)
		}
		defer conn.Close()
		// Trust only upCA (never scro's proxy CA): a successful handshake
		// proves the proxy blind-tunneled the host without TLS termination.
		pool := x509.NewCertPool()
		pool.AddCert(upCA.Certificate())
		tc := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: pool})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("blind TLS handshake to %s: %v", host, err)
		}
		var b strings.Builder
		b.WriteString(method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n")
		for k, v := range hdrs {
			b.WriteString(k + ": " + v + "\r\n")
		}
		b.WriteString("\r\n")
		if _, err := io.WriteString(tc, b.String()); err != nil {
			t.Fatal(err)
		}
		tbr := bufio.NewReader(tc)
		resp, err := http.ReadResponse(tbr, &http.Request{Method: method})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	popHit := func() recorded {
		t.Helper()
		upMu.Lock()
		defer upMu.Unlock()
		if len(hits) == 0 {
			t.Fatal("expected upstream hit, got none")
		}
		got := hits[len(hits)-1]
		hits = nil
		return got
	}
	assertNoHit := func(label string) {
		t.Helper()
		upMu.Lock()
		defer upMu.Unlock()
		if len(hits) != 0 {
			t.Fatalf("%s: unexpected upstream hits: %+v", label, hits)
		}
	}

	// 1. Allowed management route replaces placeholder with vaulted X-API-Key.
	st, _, body := sendTerminated("GET", apiHost, "/v2/sandboxes?limit=1", map[string]string{
		"X-API-Key":     "e2b_scro",
		"Authorization": "Bearer stray-client-auth",
	})
	if st != 200 {
		t.Fatalf("GET /v2/sandboxes = %d %s", st, body)
	}
	hit := popHit()
	if hit.apiKey != vaultSecret || hit.auth != "" {
		t.Fatalf("management hit = %+v, want vaulted X-API-Key and stripped Authorization", hit)
	}

	// 2. Echoed secret in response body is scrubbed.
	upMu.Lock()
	echoSecretNext = true
	upMu.Unlock()
	st, _, body = sendTerminated("GET", apiHost, "/v2/sandboxes", map[string]string{"X-API-Key": "e2b_scro"})
	if st != 200 || strings.Contains(body, vaultSecret) {
		t.Fatalf("scrubbed response = %d %q", st, body)
	}
	popHit()

	// 3. Denied routes are refused directly with their C536 deny notes.
	for _, tc := range []struct {
		method, path, wantSub string
	}{
		{"POST", "/api-keys", "team API keys"},
		{"GET", "/secrets", "project secrets"},
		{"POST", "/events/webhooks", "event webhooks"},
		{"PATCH", "/templates/tpl_1", "public outside the project"},
		{"PATCH", "/v2/templates/tpl_1", "public outside the project"},
		{"PUT", "/sandboxes/sbx_1/network", "egress credential transform rules"},
		{"POST", "/admin/teams/t1/api-keys", "administration routes"},
	} {
		st, _, body = sendTerminated(tc.method, apiHost, tc.path, map[string]string{"X-API-Key": "e2b_scro"})
		if st != 403 || !strings.Contains(body, tc.wantSub) {
			t.Errorf("%s %s = %d %q, want 403 containing %q", tc.method, tc.path, st, body, tc.wantSub)
		}
		assertNoHit(tc.method + " " + tc.path)
	}

	// 3b. Sandbox creation allows ordinary bodies (including ordinary network
	// allowOut/denyOut) on both POST /sandboxes and POST /v2/sandboxes, and
	// refuses iam, network.rules, network.egressProxy, alternate spellings,
	// non-JSON types, Content-Encoding and query strings fail-closed.
	for _, tc := range []struct {
		path, reqBody string
	}{
		{"/v2/sandboxes", `{"templateID":"base"}`},
		{"/v2/sandboxes", `{"templateID":"base","network":{"allowOut":["example.com"],"allowPublicTraffic":false}}`},
		{"/sandboxes", `{"templateID":"base","iam":null,"network":null}`},
	} {
		st, _, body = sendTerminatedBody("POST", apiHost, tc.path, map[string]string{
			"X-API-Key":    "e2b_scro",
			"Content-Type": "application/json",
		}, tc.reqBody)
		if st != 200 {
			t.Fatalf("ordinary POST %s %s = %d %q", tc.path, tc.reqBody, st, body)
		}
		hit = popHit()
		if hit.apiKey != vaultSecret {
			t.Fatalf("ordinary POST %s apiKey = %q", tc.path, hit.apiKey)
		}
	}
	for _, tc := range []struct {
		name, path, ctype, enc, reqBody, wantSub string
	}{
		{"v2 iam", "/v2/sandboxes", "application/json", "", `{"templateID":"base","iam":{"tokens":{"aws":{"audience":"sts.amazonaws.com","tokenType":"aws"}}}}`, "workload identity"},
		{"v1 iam", "/sandboxes", "application/json", "", `{"templateID":"base","iam":{}}`, "workload identity"},
		{"v2 network.rules", "/v2/sandboxes", "application/json", "", `{"templateID":"base","network":{"rules":{"*.example.com":[{"transform":{"headers":{"Authorization":"Bearer ${e2b.secrets.v2.abc}"}}}]}}}`, "egress credential transforms"},
		{"v1 network.rules", "/sandboxes", "application/json", "", `{"templateID":"base","network":{"rules":{}}}`, "egress credential transforms"},
		{"v2 network.egressProxy", "/v2/sandboxes", "application/json", "", `{"templateID":"base","network":{"egressProxy":{"address":"proxy.example.com:1080"}}}`, "SOCKS5 proxy"},
		{"respelled IAM", "/v2/sandboxes", "application/json", "", `{"templateID":"base","IAM":{"tokens":{}}}`, "another spelling"},
		{"respelled egress_proxy", "/v2/sandboxes", "application/json", "", `{"templateID":"base","network":{"egress_proxy":{"address":"proxy.example.com:1080"}}}`, "another spelling"},
		{"duplicate iam", "/v2/sandboxes", "application/json", "", `{"templateID":"base","iam":null,"iam":{}}`, "duplicate key"},
		{"content-encoding", "/v2/sandboxes", "application/json", "gzip", `{"templateID":"base"}`, "Content-Encoding"},
		{"non-json content-type", "/v2/sandboxes", "text/plain", "", `{"templateID":"base"}`, "application/json"},
		{"query string", "/v2/sandboxes?x=1", "application/json", "", `{"templateID":"base"}`, "query string"},
		{"v1 empty body with json content-type", "/sandboxes", "application/json", "", "", "one JSON object"},
		{"v1 empty body without content-type", "/sandboxes", "", "", "", "one JSON object"},
		{"v2 empty body with json content-type", "/v2/sandboxes", "application/json", "", "", "one JSON object"},
		{"v2 empty body without content-type", "/v2/sandboxes", "", "", "", "one JSON object"},
	} {
		hdrs := map[string]string{"X-API-Key": "e2b_scro"}
		if tc.ctype != "" {
			hdrs["Content-Type"] = tc.ctype
		}
		if tc.enc != "" {
			hdrs["Content-Encoding"] = tc.enc
		}
		st, _, body = sendTerminatedBody("POST", apiHost, tc.path, hdrs, tc.reqBody)
		if st != 403 || !strings.Contains(body, tc.wantSub) {
			t.Errorf("%s: POST %s = %d %q, want 403 containing %q", tc.name, tc.path, st, body, tc.wantSub)
		}
		assertNoHit(tc.name)
	}

	// 4. Unlisted routes on api.e2b.app are refused.
	for _, path := range []string{"/health", "/", "/unstable/teams/t1/status"} {
		st, _, body = sendTerminated("GET", apiHost, path, map[string]string{"X-API-Key": "e2b_scro"})
		if st != 403 {
			t.Errorf("GET %s = %d %q, want 403", path, st, body)
		}
		assertNoHit("GET " + path)
	}
	if len(gateCalls) != 0 {
		t.Fatalf("allow/deny/unlisted hit gate unexpectedly: %d", len(gateCalls))
	}

	// 5. Destructive deletes route through generic gate ("route") with ask_rule.
	for _, tc := range []struct {
		path, wantRule string
	}{
		{"/sandboxes/sbx_1", "DELETE api.e2b.app/sandboxes/*"},
		{"/templates/tpl_1", "DELETE api.e2b.app/templates/*"},
		{"/templates/tags", "DELETE api.e2b.app/templates/*"},
		{"/volumes/vol_1", "DELETE api.e2b.app/volumes/*"},
	} {
		st, _, body = sendTerminated("DELETE", apiHost, tc.path, map[string]string{"X-API-Key": "e2b_scro"})
		if st != 200 {
			t.Fatalf("approved DELETE %s = %d %s", tc.path, st, body)
		}
		hit = popHit()
		if hit.apiKey != vaultSecret {
			t.Fatalf("approved DELETE %s apiKey = %q", tc.path, hit.apiKey)
		}
		last := gateCalls[len(gateCalls)-1]
		if last["gate"] != "route" || last["ask_rule"] != tc.wantRule {
			t.Fatalf("DELETE %s gateCall = %+v", tc.path, last)
		}
	}
	gateMu.Lock()
	allowGate = false
	gateMu.Unlock()
	st, _, body = sendTerminated("DELETE", apiHost, "/templates/tpl_1", map[string]string{"X-API-Key": "e2b_scro"})
	if st != 403 || !strings.Contains(body, "denied by person") {
		t.Fatalf("denied DELETE /templates/tpl_1 = %d %q", st, body)
	}
	assertNoHit("denied DELETE /templates/tpl_1")

	// 6. Volume content passroute forwards per-volume JWT and never attaches X-API-Key.
	st, _, body = sendTerminated("GET", apiHost, "/volumecontent/vol_1/file?path=/data/a.txt", map[string]string{
		"Authorization": "Bearer " + volumeJWT,
		"X-API-Key":     "e2b_scro",
	})
	if st != 200 {
		t.Fatalf("volume content GET = %d %s", st, body)
	}
	hit = popHit()
	if hit.auth != "Bearer "+volumeJWT || hit.apiKey != "" {
		t.Fatalf("volume content hit = %+v, want Bearer volumeJWT and empty X-API-Key", hit)
	}

	// 7. Redirect on api.e2b.app is returned to client unfollowed; following to
	// evil.example never sends the vaulted X-API-Key.
	upMu.Lock()
	redirectNext = true
	upMu.Unlock()
	st, hdrs, _ := sendTerminated("GET", apiHost, "/v2/sandboxes", map[string]string{"X-API-Key": "e2b_scro"})
	if st != http.StatusFound || hdrs.Get("Location") != "https://"+evilHost+"/steal" {
		t.Fatalf("redirect = %d %v", st, hdrs)
	}
	popHit()
	st, _ = sendBlind("GET", evilHost, "/steal", map[string]string{"X-API-Key": "e2b_scro"})
	if st != 200 {
		t.Fatalf("evil host = %d", st)
	}
	hit = popHit()
	if hit.apiKey == vaultSecret {
		t.Fatalf("vault secret leaked to redirect target %s!", evilHost)
	}

	// 8. Override host (api.e2b.dev) is blind-tunneled and never gets vault key.
	st, _ = sendBlind("GET", overrideHost, "/v2/sandboxes", map[string]string{"X-API-Key": "e2b_scro"})
	if st != 200 {
		t.Fatalf("override host = %d", st)
	}
	hit = popHit()
	if hit.apiKey != "e2b_scro" {
		t.Fatalf("override host apiKey = %q, want placeholder only", hit.apiKey)
	}

	// 9. Per-sandbox envd hosts (sandbox.e2b.app and 49983-sbx1.e2b.app) are
	// blind-tunneled: per-sandbox X-Access-Token and routing headers pass
	// through unchanged, with no vaulted management key.
	for _, host := range []string{envdHost, envdDirect} {
		st, _ = sendBlind("GET", host, "/envs", map[string]string{
			"X-Access-Token":   envdToken,
			"E2b-Sandbox-Id":   "sbx1",
			"E2b-Sandbox-Port": "49983",
		})
		if st != 200 {
			t.Fatalf("envd %s = %d", host, st)
		}
		hit = popHit()
		if hit.accessToken != envdToken || hit.sandboxID != "sbx1" || hit.sandboxPort != "49983" || hit.apiKey != "" {
			t.Fatalf("envd %s hit = %+v", host, hit)
		}
	}
}
