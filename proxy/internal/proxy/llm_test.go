package proxy

import (
	"net/http"
	"slices"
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
	extra := extraHeaders(llm.Gate, false)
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
