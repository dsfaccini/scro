package proxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/mcpoauth"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestMCPHeadersRedactionAndSchemaObservation(t *testing.T) {
	t.Parallel()
	if gate.PreviewLimit(mcp.Gate) != gate.BodyPreviewLimit || gate.BodyPreviewLimit != 64<<10 {
		t.Fatalf("PreviewLimit(mcp) = %d, want %d", gate.PreviewLimit(mcp.Gate), 64<<10)
	}

	upCA := sharedUpstreamCA(t)
	const mcpHost = "mcp.example.com"
	const secret = "mcp-secret-token-value"
	const sessionID = "sess-super-secret-id"

	var upMu sync.Mutex
	var gotHeaders http.Header
	var gotLastBody []byte
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		upMu.Lock()
		gotHeaders = r.Header.Clone()
		gotLastBody = append([]byte(nil), body...)
		upMu.Unlock()
		switch {
		case strings.Contains(string(body), `"tools/list"`):
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Mcp-Session-Id", sessionID)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"create_issue\",\"description\":\"Create issue\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"}}}}]}}\n\n")
		case strings.Contains(string(body), `"tools/call"`):
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"leaked %s\"}]}}\n\n", secret)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	records := requests.New(time.Now, time.Minute)
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{mcpHost: netip.MustParseAddr("127.0.0.1")}
		c.Requests = records
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = upAddr
			}
			return d.DialContext(ctx, network, address)
		}
	})

	var gateMu sync.Mutex
	var gateCalls []map[string]any
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		gateMu.Lock()
		gateCalls = append(gateCalls, body)
		gateMu.Unlock()
		ids := body["credential_ids"].([]any)
		credID := ids[0].(string)
		w.Header().Set("Content-Type", "application/json")
		if headers, ok := body["headers"].(map[string]any); ok && headers["last-event-id"] == "evt-redact-check" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision":         "deny",
				"status":           200,
				"content_type":     "application/json",
				"body":             `{"jsonrpc":"2.0","id":9,"result":{"isError":true,"content":[{"type":"text","text":"scro: approval needed"}]}}`,
				"pending_approval": true,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision":      "allow",
			"credential_id": credID,
			"request_hash":  expectedHash(credID, body),
		})
	})

	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:     "mcp-linear",
		Gate:   mcp.Gate,
		Allow:  []allowlist.Rule{{Host: mcpHost, Methods: []string{"*"}, Path: "/**"}},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: mcpHost, Scheme: store.SchemeBearer}},
	})
	h.state.secrets["mcp-linear"] = []byte(secret)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "mcp-linear")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	sendWithEvent := func(body, lastEventID string) (int, string) {
		t.Helper()
		tc, br := h.terminated(mcpHost + ":443")
		defer tc.Close()
		req := fmt.Sprintf("POST /mcp HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nMcp-Session-Id: %s\r\nMCP-Protocol-Version: 2025-11-25\r\nLast-Event-ID: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			mcpHost, sessionID, lastEventID, len(body), body)
		if _, err := io.WriteString(tc, req); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(br), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(data)
	}
	send := func(body string) (int, string) { return sendWithEvent(body, "evt-9") }

	// 1. tools/list over SSE caches inputSchema hash and forwards declared MCP headers.
	st1, _ := send(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if st1 != http.StatusOK {
		t.Fatalf("tools/list status = %d, want 200", st1)
	}
	upMu.Lock()
	if gotHeaders.Get("Mcp-Session-Id") != sessionID || gotHeaders.Get("MCP-Protocol-Version") != "2025-11-25" || gotHeaders.Get("Last-Event-ID") != "evt-9" {
		t.Fatalf("upstream MCP headers = %+v", gotHeaders)
	}
	upMu.Unlock()

	// 2. Verify mcp-session-id is redacted in stored request record on a pending ask.
	stPending, _ := sendWithEvent(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"create_issue","arguments":{}}}`, "evt-redact-check")
	if stPending != http.StatusOK {
		t.Fatalf("pending ask status = %d, want 200", stPending)
	}
	gateMu.Lock()
	reqIDPending := gateCalls[1]["request_id"].(string)
	gateMu.Unlock()
	rec, ok := records.Lookup(reqIDPending)
	if !ok {
		t.Fatalf("records.Lookup(%s): not found", reqIDPending)
	}
	if got := rec.Record.Headers["mcp-session-id"]; got != "[scro:redacted]" {
		t.Fatalf("recorded mcp-session-id = %q, want [scro:redacted]", got)
	}

	// 3. tools/call includes mcp_schema_sha256 and scrubs secret from SSE payload.
	_, resp2Body := send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_issue","arguments":{"title":"hi"}}}`)
	if strings.Contains(resp2Body, secret) || !strings.Contains(resp2Body, "[scro:redacted]") {
		t.Fatalf("SSE scrub failed: %s", resp2Body)
	}

	gateMu.Lock()
	if len(gateCalls) != 3 {
		t.Fatalf("gateCalls = %d, want 3", len(gateCalls))
	}
	schemaHash, _ := gateCalls[2]["mcp_schema_sha256"].(string)
	gateMu.Unlock()
	if len(schemaHash) != 64 {
		t.Fatalf("tools/call mcp_schema_sha256 = %q, want 64-char hex", schemaHash)
	}

	// 4. DropMCPSchemas clears the cache.
	h.proxy.DropMCPSchemas()
	_, _ = send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_issue","arguments":{"title":"hi"}}}`)
	gateMu.Lock()
	_, stillPresent := gateCalls[3]["mcp_schema_sha256"]
	gateMu.Unlock()
	if stillPresent {
		t.Fatal("expected mcp_schema_sha256 cleared after DropMCPSchemas")
	}

	// 5. ~1.5 MiB base64 media tools/call trims string leaf to <= 64 KiB preview, keeps raw body_sha256, and forwards exact bytes upstream.
	rawMedia := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("M", 1150<<10)))
	bigCall := fmt.Sprintf(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"create_issue","arguments":{"title":"media","image_b64":"%s"}}}`, rawMedia)
	rawSum := sha256.Sum256([]byte(bigCall))
	wantRawSHA := hex.EncodeToString(rawSum[:])
	stBig, _ := send(bigCall)
	if stBig != http.StatusOK {
		t.Fatalf("1.5 MiB media call status = %d, want 200", stBig)
	}
	upMu.Lock()
	gotUpstreamBig := gotLastBody
	upMu.Unlock()
	upSum := sha256.Sum256(gotUpstreamBig)
	if hex.EncodeToString(upSum[:]) != wantRawSHA || len(gotUpstreamBig) != len(bigCall) {
		t.Fatalf("upstream received %d bytes (sha %s), want %d bytes (sha %s)", len(gotUpstreamBig), hex.EncodeToString(upSum[:]), len(bigCall), wantRawSHA)
	}
	gateMu.Lock()
	bigGate := gateCalls[4]
	gateMu.Unlock()
	if bigGate["body_truncated"] != true {
		t.Fatalf("expected body_truncated=true, got %v", bigGate["body_truncated"])
	}
	if bigGate["body_sha256"] != wantRawSHA {
		t.Fatalf("body_sha256 = %v, want raw %s", bigGate["body_sha256"], wantRawSHA)
	}
	previewB64, _ := bigGate["body_b64"].(string)
	previewBytes, err := base64.RawURLEncoding.DecodeString(previewB64)
	if err != nil {
		t.Fatalf("decode body_b64: %v", err)
	}
	if len(previewBytes) > gate.BodyPreviewLimit {
		t.Fatalf("preview bytes = %d > %d", len(previewBytes), gate.BodyPreviewLimit)
	}
	trimmedList, _ := bigGate["mcp_trimmed_fields"].([]any)
	if len(trimmedList) != 1 {
		t.Fatalf("mcp_trimmed_fields = %+v, want 1 entry", trimmedList)
	}

	// 6. Duplicate key hidden past 64 KiB is refused fail-closed in Go (403) before reaching the gate.
	dupBig := fmt.Sprintf(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"create_issue","arguments":{"pad":"%s"}},"method":"tools/list"}`, strings.Repeat("p", 80<<10))
	stDup, dupResp := send(dupBig)
	if stDup != http.StatusForbidden {
		t.Fatalf("dup key past 64 KiB status = %d, want 403 (%s)", stDup, dupResp)
	}
	if !strings.Contains(dupResp, "scro: ") {
		t.Fatalf("dup key refusal missing scro: prefix: %s", dupResp)
	}
	gateMu.Lock()
	if len(gateCalls) != 5 {
		t.Fatalf("dup key past 64 KiB reached gate: gateCalls=%d, want 5", len(gateCalls))
	}
	gateMu.Unlock()
}

func TestNamingHostIncludesAskOnlyCredentialAndCustomOfferAllowsAsk(t *testing.T) {
	t.Parallel()
	const askHost = "ask-only.example.com"
	h := newHarness(t)
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:     "ask-only",
		Ask:    []allowlist.Rule{{Host: askHost, Methods: []string{"DELETE"}, Path: "/**"}},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: askHost, Scheme: store.SchemeBearer}},
	})
	h.state.mu.Unlock()
	found := h.proxy.namingHost(askHost + ":443")
	if !slices.ContainsFunc(found, func(c store.Credential) bool { return c.ID == "ask-only" }) {
		t.Fatalf("namingHost did not return ask-only credential: %+v", found)
	}
	if !h.proxy.hostGatesRequests(askHost + ":443") {
		t.Fatal("expected hostGatesRequests true for ask-only host")
	}

	offer := keybox.Offer{
		Preset: "custom",
		Hosts:  []string{askHost},
		Ask:    []allowlist.Rule{{Host: askHost, Methods: []string{"DELETE"}, Path: "/**"}},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: askHost, Scheme: store.SchemeBearer}},
		Env:    []string{"ASK_ONLY_KEY"},
	}
	if err := admin.CheckCustomOffer(offer); err != nil {
		t.Fatalf("CheckCustomOffer rejected ask-only custom offer: %v", err)
	}
}

// TestMCPPlaceholderSelection verifies that holding multiple MCP credentials
// on the same host and machine token selects deterministically by placeholder
// for both static-key credentials and SchemeMCPOAuth credentials (using
// mcpoauth.PlaceholderFor), sending one candidate to gate "mcp" and refusing
// missing/unknown placeholders in MCP's JSON-RPC 2.0 error envelope.
func TestMCPPlaceholderSelection(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	const mcpHost = "mcp-multi.example.com"

	var upMu sync.Mutex
	var gotAuths []string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	var gateMu sync.Mutex
	var gateCalls []map[string]any
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{mcpHost: netip.MustParseAddr("127.0.0.1")}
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
		gateMu.Unlock()
		ids := body["credential_ids"].([]any)
		credID := ids[0].(string)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "allow", "credential_id": credID,
			"request_hash": expectedHash(credID, body),
		})
	})

	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{
			ID: "mcp-alpha", Gate: mcp.Gate, Group: mcp.Gate,
			Allow:  []allowlist.Rule{{Host: mcpHost, Methods: []string{"*"}, Path: "/**"}},
			Deny:   []allowlist.Rule{},
			Inject: []store.Injection{{Host: mcpHost, Scheme: store.SchemeBearer}},
			Env:    []string{"MCP_ALPHA_TOKEN"}, Placeholder: "scro-mcp-alpha",
		},
		store.Credential{
			ID: "mcp-beta", Gate: mcp.Gate, Group: mcp.Gate,
			Allow:  []allowlist.Rule{{Host: mcpHost, Methods: []string{"*"}, Path: "/**"}},
			Deny:   []allowlist.Rule{},
			Inject: []store.Injection{{Host: mcpHost, Scheme: store.SchemeBearer}},
			Env:    []string{"MCP_BETA_TOKEN"}, Placeholder: "scro-mcp-beta",
		},
	)
	h.state.secrets["mcp-alpha"] = []byte("real-mcp-alpha")
	h.state.secrets["mcp-beta"] = []byte("real-mcp-beta")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "mcp-alpha", "mcp-beta")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(auth string) (int, string) {
		t.Helper()
		tc, br := h.terminated(mcpHost + ":443")
		defer tc.Close()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
		var authLine string
		if auth != "" {
			authLine = "Authorization: " + auth + "\r\n"
		}
		req := fmt.Sprintf("POST /mcp HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			mcpHost, authLine, len(body), body)
		if _, err := io.WriteString(tc, req); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(br), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(data)
	}

	if st, b := send("Bearer scro-mcp-alpha"); st != http.StatusOK {
		t.Fatalf("mcp-alpha: %d %s", st, b)
	}
	if st, b := send("Bearer scro-mcp-beta"); st != http.StatusOK {
		t.Fatalf("mcp-beta: %d %s", st, b)
	}
	for _, bad := range []string{"", "Bearer unknown"} {
		st, b := send(bad)
		if st != http.StatusForbidden || !strings.Contains(b, `"jsonrpc":"2.0"`) || !strings.Contains(b, "several credentials match") {
			t.Fatalf("bad MCP auth %q = %d %s", bad, st, b)
		}
	}

	gateMu.Lock()
	if len(gateCalls) != 2 {
		t.Fatalf("gateCalls = %d, want 2", len(gateCalls))
	}
	if ids, _ := gateCalls[0]["credential_ids"].([]any); len(ids) != 1 || ids[0] != "mcp-alpha" {
		t.Fatalf("gateCalls[0] credential_ids = %v, want [mcp-alpha]", gateCalls[0]["credential_ids"])
	}
	if ids, _ := gateCalls[1]["credential_ids"].([]any); len(ids) != 1 || ids[0] != "mcp-beta" {
		t.Fatalf("gateCalls[1] credential_ids = %v, want [mcp-beta]", gateCalls[1]["credential_ids"])
	}
	gateMu.Unlock()

	upMu.Lock()
	if !slices.Equal(gotAuths, []string{"Bearer real-mcp-alpha", "Bearer real-mcp-beta"}) {
		t.Fatalf("upstream MCP auths = %v", gotAuths)
	}
	upMu.Unlock()

	// Verify SchemeMCPOAuth selection via mcpoauth.PlaceholderFor(cred.ID) when
	// two OAuth 2.1 MCP credentials share one host on the same machine token.
	const oauthHost = "mcp-oauth-multi.example.com"
	oauthA := store.Credential{
		ID: "mcp-oauth-a", Gate: mcp.Gate, Group: mcp.Gate,
		Allow:  []allowlist.Rule{{Host: oauthHost, Methods: []string{"*"}, Path: "/**"}},
		Inject: []store.Injection{{Host: oauthHost, Scheme: store.SchemeMCPOAuth}},
		MCPOAuth: &store.MCPOAuth{
			ResourceOrigin: "https://" + oauthHost,
			TokenEndpoint:  "https://auth.example/token",
			ClientID:       "client-a",
		},
	}
	oauthB := store.Credential{
		ID: "mcp-oauth-b", Gate: mcp.Gate, Group: mcp.Gate,
		Allow:  []allowlist.Rule{{Host: oauthHost, Methods: []string{"*"}, Path: "/**"}},
		Inject: []store.Injection{{Host: oauthHost, Scheme: store.SchemeMCPOAuth}},
		MCPOAuth: &store.MCPOAuth{
			ResourceOrigin: "https://" + oauthHost,
			TokenEndpoint:  "https://auth.example/token",
			ClientID:       "client-b",
		},
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, oauthA, oauthB)
	tok = h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, oauthA.ID, oauthB.ID)
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	for _, tc := range []struct {
		bearer string
		wantID string
	}{
		{mcpoauth.PlaceholderFor(oauthA.ID), oauthA.ID},
		{mcpoauth.PlaceholderFor(oauthB.ID), oauthB.ID},
		{"scro-mcp-unknown", ""},
	} {
		req, err := http.NewRequest(http.MethodPost, "https://"+oauthHost+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.RequestURI = "/mcp"
		req.Header.Set("Authorization", "Bearer "+tc.bearer)
		cands, kind, _ := h.proxy.match(tok, req, oauthHost+":443", false, pickNone)
		if tc.wantID == "" {
			if cands != nil || kind != refSeveralCredentials {
				t.Fatalf("bearer %q: cands=%v kind=%v, want refSeveralCredentials", tc.bearer, cands, kind)
			}
			continue
		}
		if len(cands) != 1 || cands[0].ID != tc.wantID {
			t.Fatalf("bearer %q: cands=%v, want [%s]", tc.bearer, credentialIDs(cands), tc.wantID)
		}
	}
}
