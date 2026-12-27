package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func loadElevenLabsFixtureBody(t *testing.T, scenario string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "testdata", "provider_responses.json"))
	if err != nil {
		t.Fatalf("read provider_responses.json: %v", err)
	}
	var parsed struct {
		Scenarios map[string]struct {
			Responses map[string]struct {
				Body string `json:"body"`
			} `json:"responses"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse provider_responses.json: %v", err)
	}
	body := parsed.Scenarios[scenario].Responses["GET https://api.elevenlabs.io/v1/models"].Body
	if body == "" {
		t.Fatalf("missing GET /v1/models fixture body for %s", scenario)
	}
	return body
}

// TestElevenLabs401Tracking replays the scrubbed restricted and revoked
// ElevenLabs 401 fixtures: restricted keys record last_401_missing_permission
// on GET /v1/token without altering resp.Body, while a revoked 401 clears it.
func TestElevenLabs401Tracking(t *testing.T) {
	t.Parallel()
	restrictedBody := loadElevenLabsFixtureBody(t, "elevenlabs_restricted")
	revokedBody := loadElevenLabsFixtureBody(t, "elevenlabs_revoked")

	req, err := http.NewRequest(http.MethodGet, "https://api.elevenlabs.io/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}

	resp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(restrictedBody)),
	}
	perm := elevenLabsMissingPermission(req, "api.elevenlabs.io", resp)
	if perm != "models_read" {
		t.Fatalf("restricted elevenlabs missing perm = %q, want models_read", perm)
	}
	restored, err := io.ReadAll(resp.Body)
	if err != nil || string(restored) != restrictedBody {
		t.Fatalf("resp.Body altered: err=%v got=%q", err, string(restored))
	}

	revokedResp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(revokedBody)),
	}
	if got := elevenLabsMissingPermission(req, "api.elevenlabs.io", revokedResp); got != "" {
		t.Fatalf("revoked elevenlabs missing perm = %q, want empty", got)
	}
	restoredRevoked, err := io.ReadAll(revokedResp.Body)
	if err != nil || string(restoredRevoked) != revokedBody {
		t.Fatalf("revoked resp.Body altered: err=%v got=%q", err, string(restoredRevoked))
	}

	// Non-ElevenLabs host is never peeked as ElevenLabs.
	otherResp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewBufferString(restrictedBody)),
	}
	if got := elevenLabsMissingPermission(req, "api.openai.com", otherResp); got != "" {
		t.Fatalf("other host missing perm = %q, want empty", got)
	}

	// Verify GET /v1/token carries and clears last_401_missing_permission.
	h := newHarness(t)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	setNow := func(ts time.Time) { h.mu.Lock(); h.now = ts; h.mu.Unlock() }
	setNow(now)
	el := presets.ElevenLabs()
	stored := store.Credential{
		ID:          "elevenlabs-raaniivf",
		Ciphertext:  []byte("sealed-secret-bytes"),
		Allow:       el.Allow,
		Deny:        el.Deny,
		Inject:      el.Inject,
		Env:         el.Env,
		Placeholder: "scro-elevenlabs-raaniivf",
	}
	h.state.creds = []store.Credential{stored}
	tok := h.state.tokens[h.tokenID]
	tok.BoundAt = now.Add(-2 * time.Hour)
	tok.ExpiresAt = now.Add(24 * time.Hour)
	tok.Credentials = []string{stored.ID}
	h.state.tokens[h.tokenID] = tok

	setNow(now.Add(time.Minute))
	h.proxy.RecordUpstreamDetail(stored.ID, stored.Stamp(), http.StatusUnauthorized, "models_read")
	r := h.intakePost("GET", "/v1/token", "")
	var got tokenReplyBody
	if err := json.Unmarshal([]byte(r.body), &got); err != nil || got.Credentials[0].Upstream == nil ||
		got.Credentials[0].Upstream.Last401MissingPermission != "models_read" {
		t.Fatalf("restricted /v1/token = %+v (body=%s)", got.Credentials[0].Upstream, r.body)
	}

	// Subsequent 200 keeps last_401_missing_permission alongside last_401_at.
	setNow(now.Add(2 * time.Minute))
	h.proxy.RecordUpstream(stored.ID, stored.Stamp(), http.StatusOK)
	r = h.intakePost("GET", "/v1/token", "")
	got = tokenReplyBody{}
	if err := json.Unmarshal([]byte(r.body), &got); err != nil || got.Credentials[0].Upstream == nil ||
		got.Credentials[0].Upstream.LastStatus != 200 || got.Credentials[0].Upstream.Last401MissingPermission != "models_read" {
		t.Fatalf("after 200 /v1/token = %+v", got.Credentials[0].Upstream)
	}

	// Later revoked 401 clears last_401_missing_permission.
	setNow(now.Add(3 * time.Minute))
	h.proxy.RecordUpstreamDetail(stored.ID, stored.Stamp(), http.StatusUnauthorized, "")
	r = h.intakePost("GET", "/v1/token", "")
	got = tokenReplyBody{}
	if err := json.Unmarshal([]byte(r.body), &got); err != nil || got.Credentials[0].Upstream == nil ||
		got.Credentials[0].Upstream.Last401MissingPermission != "" {
		t.Fatalf("after revoked 401 /v1/token = %+v", got.Credentials[0].Upstream)
	}
}
