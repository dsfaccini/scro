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
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/llm"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestLlmPresetsStayUngatedAndExcludedFromGatedHosts(t *testing.T) {
	t.Parallel()
	gated := presets.GatedHosts()
	for _, p := range []presets.Preset{presets.OpenAI(), presets.Anthropic(), presets.Gemini(), presets.OpenRouter()} {
		if p.Gate != "" {
			t.Fatalf("preset %s has Gate=%q, want empty (opt-in only)", p.Name, p.Gate)
		}
		for _, r := range p.Allow {
			h, err := allowlist.CanonicalHost(r.Host)
			if err != nil {
				t.Fatalf("preset %s host %q: %v", p.Name, r.Host, err)
			}
			if g := gated[h]; g != "" {
				t.Fatalf("preset %s host %s is in GatedHosts() with gate %q", p.Name, h, g)
			}
		}
	}
}

func TestLlmExtraHeaders(t *testing.T) {
	t.Parallel()
	extra := extraHeaders(llm.Gate, false, false, false)
	for _, want := range []string{"anthropic-version", "anthropic-beta", "openai-organization", "x-goog-upload-protocol", "x-openrouter-title"} {
		if !slices.Contains(extra.names, want) {
			t.Errorf("extraHeaders(llm) missing %q", want)
		}
	}
}

func TestLlmGateBlocksWebSocketUpgrade(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:     "openai-llm-gated",
		Gate:   llm.Gate,
		Allow:  []allowlist.Rule{{Host: "api.openai.com", Methods: []string{"GET", "POST", allowlist.MethodWebSocket}, Path: "/v1/**"}},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}},
	})
	h.state.mu.Unlock()

	tok := store.Token{ID: "tok", Credentials: []string{"openai-llm-gated"}}
	req, err := http.NewRequest(http.MethodGet, "https://api.openai.com/v1/realtime", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.RequestURI = "/v1/realtime"
	_, kind, detail, ok := h.proxy.socketMatch(tok, req, "api.openai.com:443")
	if ok || kind != refSocketGated {
		t.Fatalf("socketMatch gated llm cred = (ok=%v, kind=%v, detail=%q), want (false, refSocketGated)", ok, kind, detail)
	}

	// Ungated OpenAI credential stays allowed for WebSocket upgrades.
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:     "openai-ungated",
		Gate:   "",
		Allow:  presets.OpenAI().Allow,
		Deny:   presets.OpenAI().Deny,
		Inject: presets.OpenAI().Inject,
	})
	h.state.mu.Unlock()
	ungatedTok := store.Token{ID: "tok2", Credentials: []string{"openai-ungated"}}
	cred, kind, detail, ok := h.proxy.socketMatch(ungatedTok, req, "api.openai.com:443")
	if !ok || cred.ID != "openai-ungated" {
		t.Fatalf("socketMatch ungated openai cred = (ok=%v, kind=%v, detail=%q), want allowed openai-ungated", ok, kind, detail)
	}
}

// TestLlmPlaceholderSelection verifies that holding multiple direct LLM
// credentials on one machine token selects deterministically by placeholder:
// two gated OpenAI Bearer credentials, two gated Anthropic x-api-key
// credentials, and a gated LLM credential alongside an ungated credential on
// the same host.
func TestLlmPlaceholderSelection(t *testing.T) {
	t.Parallel()
	upCA := sharedUpstreamCA(t)
	var upMu sync.Mutex
	var gotAuths []string
	var gotAPIKeys []string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		gotAPIKeys = append(gotAPIKeys, r.Header.Get("x-api-key"))
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"ok"}`)
	}))
	up.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	up.StartTLS()
	defer up.Close()
	upAddr := up.Listener.Addr().String()

	var mu sync.Mutex
	var gateCalls []map[string]any
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{
			"api.openai.com":    netip.MustParseAddr("127.0.0.1"),
			"api.anthropic.com": netip.MustParseAddr("127.0.0.1"),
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
		mu.Unlock()
		ids := body["credential_ids"].([]any)
		credID := ids[0].(string)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "allow", "credential_id": credID,
			"request_hash": expectedHash(credID, body),
		})
	})

	oa := presets.OpenAI()
	an := presets.Anthropic()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{
			ID: "openai-work", Gate: llm.Gate, Group: llm.Gate,
			Allow: oa.Allow, Deny: oa.Deny, Inject: oa.Inject,
			Env: []string{"OPENAI_API_KEY"}, Placeholder: "scro-openai-work",
		},
		store.Credential{
			ID: "openai-personal", Gate: llm.Gate, Group: llm.Gate,
			Allow: oa.Allow, Deny: oa.Deny, Inject: oa.Inject,
			Env: []string{"OPENAI_PERSONAL_KEY"}, Placeholder: "scro-openai-personal",
		},
		store.Credential{
			ID: "openai-ungated", Gate: "",
			Allow: oa.Allow, Deny: oa.Deny, Inject: oa.Inject,
			Env: []string{"OPENAI_UNGATED_KEY"}, Placeholder: "scro-openai-ungated",
		},
		store.Credential{
			ID: "anthropic-a", Gate: llm.Gate, Group: llm.Gate,
			Allow: an.Allow, Deny: an.Deny, Inject: an.Inject,
			Env: []string{"ANTHROPIC_API_KEY"}, Placeholder: "scro-anthropic-a",
		},
		store.Credential{
			ID: "anthropic-b", Gate: llm.Gate, Group: llm.Gate,
			Allow: an.Allow, Deny: an.Deny, Inject: an.Inject,
			Env: []string{"ANTHROPIC_B_KEY"}, Placeholder: "scro-anthropic-b",
		},
	)
	h.state.secrets["openai-work"] = []byte("sk-work-real")
	h.state.secrets["openai-personal"] = []byte("sk-personal-real")
	h.state.secrets["openai-ungated"] = []byte("sk-ungated-real")
	h.state.secrets["anthropic-a"] = []byte("sk-ant-a-real")
	h.state.secrets["anthropic-b"] = []byte("sk-ant-b-real")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "openai-work", "openai-personal", "openai-ungated", "anthropic-a", "anthropic-b")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	send := func(host, path, extraHdr string) (int, string) {
		t.Helper()
		tc, br := h.terminated(host + ":443")
		defer tc.Close()
		_, err := io.WriteString(tc, "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\n"+extraHdr+"Connection: close\r\n\r\n")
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

	// OpenAI: two gated + one ungated.
	if st, b := send("api.openai.com", "/v1/models", "Authorization: Bearer scro-openai-work\r\n"); st != http.StatusOK {
		t.Fatalf("openai-work: %d %s", st, b)
	}
	if st, b := send("api.openai.com", "/v1/models", "Authorization: Bearer scro-openai-personal\r\n"); st != http.StatusOK {
		t.Fatalf("openai-personal: %d %s", st, b)
	}
	if st, b := send("api.openai.com", "/v1/models", "Authorization: Bearer scro-openai-ungated\r\n"); st != http.StatusOK {
		t.Fatalf("openai-ungated: %d %s", st, b)
	}
	if st, b := send("api.openai.com", "/v1/models", "Authorization: Bearer unknown\r\n"); st != http.StatusForbidden || !strings.Contains(b, "several credentials match") {
		t.Fatalf("openai unknown placeholder: %d %s", st, b)
	}

	// Anthropic: two gated x-api-key credentials.
	if st, b := send("api.anthropic.com", "/v1/models", "x-api-key: scro-anthropic-a\r\n"); st != http.StatusOK {
		t.Fatalf("anthropic-a: %d %s", st, b)
	}
	if st, b := send("api.anthropic.com", "/v1/models", "x-api-key: scro-anthropic-b\r\n"); st != http.StatusOK {
		t.Fatalf("anthropic-b: %d %s", st, b)
	}
	if st, b := send("api.anthropic.com", "/v1/models", ""); st != http.StatusForbidden || !strings.Contains(b, "several credentials match") {
		t.Fatalf("anthropic missing placeholder: %d %s", st, b)
	}

	mu.Lock()
	// Ungated OpenAI call bypasses the gate, so only 4 calls hit gate "llm".
	wantGateIDs := []string{"openai-work", "openai-personal", "anthropic-a", "anthropic-b"}
	if len(gateCalls) != len(wantGateIDs) {
		t.Fatalf("gateCalls = %d, want %d", len(gateCalls), len(wantGateIDs))
	}
	for i, want := range wantGateIDs {
		if gateCalls[i]["gate"] != llm.Gate {
			t.Fatalf("gateCalls[%d].gate = %v, want %s", i, gateCalls[i]["gate"], llm.Gate)
		}
		if ids, _ := gateCalls[i]["credential_ids"].([]any); len(ids) != 1 || ids[0] != want {
			t.Fatalf("gateCalls[%d].credential_ids = %v, want [%s]", i, gateCalls[i]["credential_ids"], want)
		}
	}
	mu.Unlock()

	upMu.Lock()
	if !slices.Equal(gotAuths, []string{"Bearer sk-work-real", "Bearer sk-personal-real", "Bearer sk-ungated-real", "", ""}) {
		t.Fatalf("upstream Authorization headers = %v", gotAuths)
	}
	if !slices.Equal(gotAPIKeys, []string{"", "", "", "sk-ant-a-real", "sk-ant-b-real"}) {
		t.Fatalf("upstream x-api-key headers = %v", gotAPIKeys)
	}
	upMu.Unlock()
}
