package proxy

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestConfigurableBodyPreviewProxyAndReload verifies that the proxy applies
// proxy-wide and per-gate body preview limits, honors SIGHUP-style ReloadGates
// updates live, and passes the raised cap to MCP structural trimming.
func TestConfigurableBodyPreviewProxyAndReload(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) {
		cfg.BodyPreviewLimit = 128 << 10
		cfg.Gates = map[string]config.Gate{
			"cloudflare": {ID: "cloudflare", BodyPreviewLimit: 256 << 10},
			mcp.Gate:     {ID: mcp.Gate, BodyPreviewLimit: 256 << 10},
		}
	})
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{
			ID:     "cf-main",
			Gate:   "cloudflare",
			Allow:  []allowlist.Rule{{Host: h.ghHost, Methods: []string{"POST"}, Path: "/cf/**"}},
			Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeBearer}},
		},
		store.Credential{
			ID:     "mcp-main",
			Gate:   mcp.Gate,
			Allow:  []allowlist.Rule{{Host: h.ghHost, Methods: []string{"POST"}, Path: "/mcp"}},
			Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeBearer}},
		},
	)
	h.state.secrets["cf-main"] = newSecret("cf_secret_")
	h.state.secrets["mcp-main"] = newSecret("mcp_secret_")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "cf-main", "mcp-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(path string, body []byte) map[string]any {
		t.Helper()
		conn, br := h.terminated(h.ghHost)
		res := do(t, conn, br, http.MethodPost, "https://"+h.ghHost+path, http.Header{"Content-Type": {"application/json"}}, string(body))
		if res.status != 200 {
			t.Fatalf("POST %s (%d bytes): status %d, body %q", path, len(body), res.status, res.body)
		}
		calls := h.authorizeCalls()
		return calls[len(calls)-1].req
	}

	// 1. 150 KiB body on cloudflare fits inside its 256 KiB override (untruncated, body_preview_limit=262144).
	body150 := bytes.Repeat([]byte("a"), 150<<10)
	req1 := send("/cf/upload", body150)
	preview1, err := base64.RawURLEncoding.DecodeString(req1["body_b64"].(string))
	if err != nil || len(preview1) != len(body150) || req1["body_truncated"] != false || req1["body_preview_limit"] != float64(256<<10) {
		t.Fatalf("cf 150KiB: preview=%d truncated=%v limit=%v err=%v", len(preview1), req1["body_truncated"], req1["body_preview_limit"], err)
	}

	// 2. 256 KiB + 1 body on cloudflare truncates at exactly 256 KiB and sets body_truncated=true.
	bodyOver := bytes.Repeat([]byte("b"), 256<<10+1)
	req2 := send("/cf/upload", bodyOver)
	preview2, err := base64.RawURLEncoding.DecodeString(req2["body_b64"].(string))
	if err != nil || len(preview2) != 256<<10 || req2["body_truncated"] != true || req2["body_preview_limit"] != float64(256<<10) {
		t.Fatalf("cf 256KiB+1: preview=%d truncated=%v limit=%v err=%v", len(preview2), req2["body_truncated"], req2["body_preview_limit"], err)
	}

	// 3. ReloadGates (SIGHUP) raises cloudflare to 512 KiB; the same 256 KiB + 1 body now passes untruncated.
	if err := h.proxy.ReloadGates(map[string]config.Gate{
		"cloudflare": {ID: "cloudflare", BodyPreviewLimit: 512 << 10},
		mcp.Gate:     {ID: mcp.Gate, BodyPreviewLimit: 256 << 10},
	}); err != nil {
		t.Fatal(err)
	}
	req3 := send("/cf/upload", bodyOver)
	preview3, err := base64.RawURLEncoding.DecodeString(req3["body_b64"].(string))
	if err != nil || len(preview3) != len(bodyOver) || req3["body_truncated"] != false || req3["body_preview_limit"] != float64(512<<10) {
		t.Fatalf("cf after reload: preview=%d truncated=%v limit=%v err=%v", len(preview3), req3["body_truncated"], req3["body_preview_limit"], err)
	}

	// 4. MCP with 256 KiB override: 100 KiB JSON-RPC body passes whole without structural trimming;
	// 300 KiB JSON-RPC body triggers trimming down to <= 256 KiB with mcp_trimmed_fields.
	mcpUnder := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_doc","arguments":{"text":"%s"}}}`, strings.Repeat("c", 100<<10)))
	reqMCP1 := send("/mcp", mcpUnder)
	previewMCP1, err := base64.RawURLEncoding.DecodeString(reqMCP1["body_b64"].(string))
	if err != nil || len(previewMCP1) != len(mcpUnder) || reqMCP1["body_truncated"] != false || reqMCP1["mcp_trimmed_fields"] != nil {
		t.Fatalf("mcp 100KiB under 256KiB cap: preview=%d truncated=%v trimmed=%v err=%v", len(previewMCP1), reqMCP1["body_truncated"], reqMCP1["mcp_trimmed_fields"], err)
	}

	mcpOver := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_doc","arguments":{"text":"%s"}}}`, strings.Repeat("d", 300<<10)))
	reqMCP2 := send("/mcp", mcpOver)
	previewMCP2, err := base64.RawURLEncoding.DecodeString(reqMCP2["body_b64"].(string))
	if err != nil || len(previewMCP2) > 256<<10 || reqMCP2["body_truncated"] != true || reqMCP2["mcp_trimmed_fields"] == nil {
		t.Fatalf("mcp 300KiB over 256KiB cap: preview=%d truncated=%v trimmed=%v err=%v", len(previewMCP2), reqMCP2["body_truncated"], reqMCP2["mcp_trimmed_fields"], err)
	}

	// 5. Invalid ReloadGates fails closed and leaves existing limits intact.
	if err := h.proxy.ReloadGates(map[string]config.Gate{
		"cloudflare": {ID: "cloudflare", BodyPreviewLimit: gate.MaxBodyPreviewLimit + 1},
	}); err == nil {
		t.Fatal("expected error for ReloadGates exceeding MaxBodyPreviewLimit")
	}
	if got := h.proxy.previewLimit("cloudflare"); got != 512<<10 {
		t.Fatalf("cloudflare previewLimit after failed reload = %d, want %d", got, 512<<10)
	}
}
