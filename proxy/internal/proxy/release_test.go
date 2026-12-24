package proxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestCredentialReleasesAndChangeRequests covers POST /v1/credential-releases,
// release-aware refusals, GET /v1/setup-lines credentials list, and
// POST /v1/credential-requests by ids with --release (docs/design/credential-prompts.md §4, §5).
func TestCredentialReleasesAndChangeRequests(t *testing.T) {
	t.Parallel()
	h, box, _ := newKeysHarness(t)
	h.state.mu.Lock()
	ts := presets.Tailscale()
	hz := presets.HetznerCloud()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "tailscale-p4m7c2xd", Label: "bltest-ts", Allow: ts.Allow, Deny: ts.Deny, Inject: ts.Inject, Env: ts.Env},
		store.Credential{ID: "hetzner-cloud-k3n9x2ab", Label: "bltest-hz", Allow: hz.Allow, Deny: hz.Deny, Inject: hz.Inject, Env: hz.Env},
	)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "tailscale-p4m7c2xd")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	// GET /v1/setup-lines includes token credentials.
	r := h.intakePost("GET", "/v1/setup-lines", "")
	if r.status != http.StatusOK {
		t.Fatalf("setup-lines = %d %s", r.status, r.body)
	}
	var setup struct {
		Lines       []string `json:"lines"`
		Credentials []struct {
			ID     string   `json:"id"`
			Preset string   `json:"preset"`
			Label  string   `json:"label"`
			Env    []string `json:"env"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal([]byte(r.body), &setup); err != nil {
		t.Fatal(err)
	}
	foundTS := false
	for _, c := range setup.Credentials {
		if c.ID == "tailscale-p4m7c2xd" && c.Preset == "tailscale" && c.Label == "bltest-ts" {
			foundTS = true
		}
	}
	if !foundTS {
		t.Fatalf("setup-lines credentials = %+v, missing tailscale-p4m7c2xd", setup.Credentials)
	}

	// POST /v1/credential-releases removes tailscale by preset name.
	r = h.intakePost("POST", "/v1/credential-releases", `{"credentials":["tailscale"]}`)
	if r.status != http.StatusOK {
		t.Fatalf("release = %d %s", r.status, r.body)
	}
	var rel struct {
		Released   []string `json:"released"`
		NotUsed    []string `json:"not_used"`
		RemovedEnv []string `json:"removed_env"`
	}
	if err := json.Unmarshal([]byte(r.body), &rel); err != nil {
		t.Fatal(err)
	}
	if len(rel.Released) != 1 || rel.Released[0] != "tailscale-p4m7c2xd" || len(rel.RemovedEnv) != 1 || rel.RemovedEnv[0] != "TS_API_KEY" {
		t.Fatalf("release body = %+v", rel)
	}

	// Unknown name returns 400 unknown_credential.
	r = h.intakePost("POST", "/v1/credential-releases", `{"credentials":["tailscal"]}`)
	if r.status != http.StatusBadRequest || !strings.Contains(r.body, `"unknown_credential"`) {
		t.Fatalf("unknown release = %d %s", r.status, r.body)
	}

	// Locked vault returns 409 vault_locked on /v1/credential-releases.
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	r = h.intakePost("POST", "/v1/credential-releases", `{"credentials":["tailscale-p4m7c2xd"]}`)
	if r.status != http.StatusConflict || !strings.Contains(r.body, `"vault_locked"`) {
		t.Fatalf("locked release = %d %s", r.status, r.body)
	}
	h.state.mu.Lock()
	h.state.unlocked = true
	h.state.mu.Unlock()

	// POST /v1/credential-requests by ids opens a change request, then result tracks it.
	r = h.intakePost("POST", "/v1/credential-requests", `{"credentials":["hetzner-cloud-k3n9x2ab"],"release":["github-main"]}`)
	if r.status != http.StatusCreated {
		t.Fatalf("change request = %d %s", r.status, r.body)
	}
	var asked struct {
		RequestID   string   `json:"request_id"`
		Credentials []string `json:"credentials"`
		Release     []string `json:"release"`
	}
	if err := json.Unmarshal([]byte(r.body), &asked); err != nil {
		t.Fatal(err)
	}
	if asked.RequestID == "" || len(asked.Credentials) != 1 || asked.Credentials[0] != "hetzner-cloud-k3n9x2ab" {
		t.Fatalf("asked = %+v", asked)
	}
	// Result while pending is asked.
	r = h.intakePost("POST", "/v1/credential-requests/result", `{"request_id":"`+asked.RequestID+`"}`)
	if r.status != http.StatusOK || !strings.Contains(r.body, `"state":"asked"`) {
		t.Fatalf("pending result = %d %s", r.status, r.body)
	}
	// Decide differently (did not add hetzner-cloud-k3n9x2ab): result is decided, matched=false.
	reqs := box.Requests()
	if len(reqs) != 1 {
		t.Fatalf("open requests = %d", len(reqs))
	}
	if err := box.DecideRequest(reqs[0].ID, h.tokenID, []string{"github-main"}); err != nil {
		t.Fatal(err)
	}
	r = h.intakePost("POST", "/v1/credential-requests/result", `{"request_id":"`+asked.RequestID+`"}`)
	if r.status != http.StatusOK || !strings.Contains(r.body, `"state":"decided"`) || !strings.Contains(r.body, `"matched":false`) {
		t.Fatalf("decided otherwise result = %d %s", r.status, r.body)
	}
}
