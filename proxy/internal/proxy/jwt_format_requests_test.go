package proxy

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestPresetRequestFormatIsolationAndMismatch(t *testing.T) {
	t.Parallel()
	h, _, _ := newKeysHarness(t)
	openai := presets.OpenAI()

	// Seed a plain OpenAI credential on the token.
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "openai-plain",
		Allow:       openai.Allow,
		Deny:        openai.Deny,
		Inject:      openai.Inject,
		Env:         []string{"OPENAI_API_KEY"},
		Placeholder: "scro-openai-plain",
	})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "openai-plain")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	// Asking for jwt on default slot (no --env) surfaces explicit format mismatch.
	rDefault := h.intakePost("POST", "/v1/credential-requests", `{"preset":"openai","placeholder_format":"jwt"}`)
	intakeRefused(t, "jwt on occupied default preset slot", rDefault, http.StatusConflict, "name_taken")
	if !strings.Contains(rDefault.body, "default") || !strings.Contains(rDefault.body, "jwt") || !strings.Contains(rDefault.body, "--env") {
		t.Fatalf("expected format-mismatch message explaining default vs jwt and --env, got: %s", rDefault.body)
	}

	// Asking for jwt under the occupied env name also surfaces explicit format mismatch.
	rSameEnv := h.intakePost("POST", "/v1/credential-requests", `{"preset":"openai","env":["OPENAI_API_KEY"],"placeholder_format":"jwt"}`)
	intakeRefused(t, "jwt on occupied env name", rSameEnv, http.StatusConflict, "name_taken")
	if !strings.Contains(rSameEnv.body, "default") || !strings.Contains(rSameEnv.body, "jwt") {
		t.Fatalf("expected format-mismatch message, got: %s", rSameEnv.body)
	}

	// Asking for jwt under a separate --env name succeeds.
	rNew := h.intakePost("POST", "/v1/credential-requests", `{"preset":"openai","env":["OPENAI_JWT_API_KEY"],"placeholder_format":"jwt"}`)
	var asked struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(rNew.body), &asked); rNew.status != http.StatusCreated || err != nil {
		t.Fatalf("jwt request with distinct env = %d %s", rNew.status, rNew.body)
	}

	// Plain credential does NOT mark the jwt request answered.
	poll := h.intakePost("POST", "/v1/credential-requests/result", `{"request_id":"`+asked.RequestID+`"}`)
	if poll.status != http.StatusOK || !strings.Contains(poll.body, `"state":"asked"`) {
		t.Fatalf("jwt request polluted by plain credential: %d %s", poll.status, poll.body)
	}

	// Adding a matching JWT credential answers the jwt request.
	jwtPH, err := store.FormatJWTPlaceholder("scro-openai-jwt")
	if err != nil {
		t.Fatal(err)
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "openai-jwt",
		Allow:       openai.Allow,
		Deny:        openai.Deny,
		Inject:      openai.Inject,
		Env:         []string{"OPENAI_JWT_API_KEY"},
		Placeholder: jwtPH,
	})
	tok = h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "openai-jwt")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	poll2 := h.intakePost("POST", "/v1/credential-requests/result", `{"request_id":"`+asked.RequestID+`"}`)
	if poll2.status != http.StatusOK || !strings.Contains(poll2.body, `"state":"answered"`) || !strings.Contains(poll2.body, `"credential_id":"openai-jwt"`) {
		t.Fatalf("jwt request not answered by matching jwt credential: %d %s", poll2.status, poll2.body)
	}
}

func TestCustomRequestFormatIsolationAndMismatch(t *testing.T) {
	t.Parallel()
	h, _, _ := newKeysHarness(t)
	allow := []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/v1/**"}}
	inject := []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}

	// Seed a plain custom credential on the token.
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "custom-plain",
		Allow:       allow,
		Deny:        []allowlist.Rule{},
		Inject:      inject,
		Env:         []string{"EXAMPLE_API_KEY"},
		Placeholder: "scro-custom-plain",
	})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "custom-plain")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	// Occupied custom slot with different format surfaces explicit format mismatch.
	rOccupied := h.intakePost("POST", "/v1/credential-requests", `{
		"custom":{"hosts":["api.example.com"],"allow":[{"host":"api.example.com","methods":["GET"],"path":"/v1/**"}],"inject":[{"host":"api.example.com","scheme":"bearer"}],"label":"Example"},
		"env":["EXAMPLE_API_KEY"],
		"placeholder_format":"jwt"
	}`)
	intakeRefused(t, "jwt custom on occupied plain env", rOccupied, http.StatusConflict, "name_taken")
	if !strings.Contains(rOccupied.body, "default") || !strings.Contains(rOccupied.body, "jwt") {
		t.Fatalf("expected format-mismatch message, got: %s", rOccupied.body)
	}

	// Custom JWT request with its own env name opens and stays asked while only plain exists.
	rNew := h.intakePost("POST", "/v1/credential-requests", `{
		"custom":{"hosts":["api.example.com"],"allow":[{"host":"api.example.com","methods":["GET"],"path":"/v1/**"}],"inject":[{"host":"api.example.com","scheme":"bearer"}],"label":"Example"},
		"env":["EXAMPLE_JWT_API_KEY"],
		"placeholder_format":"jwt"
	}`)
	var asked struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(rNew.body), &asked); rNew.status != http.StatusCreated || err != nil {
		t.Fatalf("jwt custom request = %d %s", rNew.status, rNew.body)
	}
	poll := h.intakePost("POST", "/v1/credential-requests/result", `{"request_id":"`+asked.RequestID+`"}`)
	if poll.status != http.StatusOK || !strings.Contains(poll.body, `"state":"asked"`) {
		t.Fatalf("custom jwt request polluted by plain credential: %d %s", poll.status, poll.body)
	}
}
