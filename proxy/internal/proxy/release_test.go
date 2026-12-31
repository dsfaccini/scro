package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestCredentialReleasesAndChangeRequests covers the refused
// POST /v1/credential-releases, GET /v1/setup-lines credentials list, and
// POST /v1/credential-requests for a release, a deletion and a change by ids
// (docs/design/credential-prompts.md §4, §5).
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

	// A release needs the person's tap: the route an older CLI calls refuses,
	// and scro key release opens a request that changes nothing by itself.
	r = h.intakePost("POST", "/v1/credential-releases", `{"credentials":["tailscale"]}`)
	if r.status != http.StatusConflict || !strings.Contains(r.body, `"approval_required"`) {
		t.Fatalf("release without approval = %d %s", r.status, r.body)
	}
	type askedBody struct {
		RequestID   string   `json:"request_id"`
		Credentials []string `json:"credentials"`
		Release     []string `json:"release"`
	}
	ask := func(body string) askedBody {
		t.Helper()
		r := h.intakePost("POST", "/v1/credential-requests", body)
		if r.status != http.StatusCreated && r.status != http.StatusOK {
			t.Fatalf("request %s = %d %s", body, r.status, r.body)
		}
		var out askedBody
		if err := json.Unmarshal([]byte(r.body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	result := func(id string) string {
		t.Helper()
		r := h.intakePost("POST", "/v1/credential-requests/result", `{"request_id":"`+id+`"}`)
		if r.status != http.StatusOK {
			t.Fatalf("result = %d %s", r.status, r.body)
		}
		return r.body
	}
	open := func() []byte {
		t.Helper()
		reqs := box.Requests()
		if len(reqs) != 1 {
			t.Fatalf("open requests = %d", len(reqs))
		}
		return reqs[0].ID
	}

	rel := ask(`{"release":["tailscale"]}`)
	if len(rel.Credentials) != 0 || len(rel.Release) != 1 || rel.Release[0] != "tailscale-p4m7c2xd" {
		t.Fatalf("release request = %+v", rel)
	}
	if body := result(rel.RequestID); !strings.Contains(body, `"state":"asked"`) {
		t.Fatalf("pending release = %s", body)
	}
	if !h.state.tokens[h.tokenID].MayUse("tailscale-p4m7c2xd") {
		t.Fatal("an undecided release took the credential off the token")
	}
	if err := box.RejectRequest(open()); err != nil {
		t.Fatal(err)
	}
	if body := result(rel.RequestID); !strings.Contains(body, `"state":"decided"`) || !strings.Contains(body, `"matched":false`) || !strings.Contains(body, `"rejected":true`) {
		t.Fatalf("rejected release = %s", body)
	}

	for body, want := range map[string]string{
		`{"release":["tailscal"]}`:                                  `"unknown_credential"`,
		`{"release":["hetzner-cloud"]}`:                             `"not_used"`,
		`{"delete":"nope","reason":"gone"}`:                         `"unknown_credential"`,
		`{"delete":"tailscale-p4m7c2xd"}`:                           `"bad_request"`,
		`{"reason":"no credential"}`:                                `"unknown_credential"`,
		`{"delete":"a","reason":"x","env":[]}`:                      `"bad_request"`,
		`{"delete":"tailscale-p4m7c2xd","reason":"two\u2028lines"}`: `"bad_request"`,
		`{"custom":{"hosts":["api.example.com"],"allow":[{"host":"api.example.com","methods":["GET"],"path":"/**"}],"inject":[{"host":"api.example.com","scheme":"bearer"}],"label":"Open\u202eAI"},"env":["EXAMPLE_API_KEY"]}`: `"bad_request"`,
		`{"delete":"tailscale-p4m7c2xd","reason":"two\nlines"}`:                       `"bad_request"`,
		`{"delete":"tailscale-p4m7c2xd","reason":"both","preset":"tailscale"}`:        `"bad_request"`,
		`{"delete":"tailscale-p4m7c2xd","reason":"both","release":["github-main"]}`:   `"bad_request"`,
		`{"delete":"tailscale-p4m7c2xd","reason":"` + strings.Repeat("x", 201) + `"}`: `"bad_request"`,
	} {
		if r := h.intakePost("POST", "/v1/credential-requests", body); r.status < 400 || !strings.Contains(r.body, want) {
			t.Errorf("%s = %d %s, want %s", body, r.status, r.body, want)
		}
	}

	// A delete request names any stored credential, and is answered once the
	// vault no longer holds it.
	del := ask(`{"delete":"hetzner-cloud-k3n9x2ab","reason":"the project ended"}`)
	if body := result(del.RequestID); !strings.Contains(body, `"state":"asked"`) {
		t.Fatalf("pending delete = %s", body)
	}
	if err := box.RejectRequest(open()); err != nil {
		t.Fatal(err)
	}
	if body := result(del.RequestID); !strings.Contains(body, `"state":"rejected"`) {
		t.Fatalf("rejected delete = %s", body)
	}
	// The same ask again reads the answer; another reason asks anew.
	first := del.RequestID
	if del = ask(`{"delete":"hetzner-cloud-k3n9x2ab","reason":"the project ended"}`); del.RequestID != first {
		t.Fatalf("a rejected delete was asked again as %s", del.RequestID)
	}
	del = ask(`{"delete":"hetzner-cloud-k3n9x2ab","reason":"the server is gone"}`)
	box.DecideDeleteRequests("hetzner-cloud-k3n9x2ab")
	if body := result(del.RequestID); !strings.Contains(body, `"state":"answered"`) {
		t.Fatalf("answered delete = %s", body)
	}

	// Locked, a release refuses as any request does.
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	if r := h.intakePost("POST", "/v1/credential-requests", `{"release":["tailscale-p4m7c2xd"]}`); r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, `"vault_locked"`) {
		t.Fatalf("locked release = %d %s", r.status, r.body)
	}
	h.state.mu.Lock()
	h.state.unlocked = true
	h.state.mu.Unlock()

	// By ids: a request decided otherwise is decided, matched=false.
	asked := ask(`{"credentials":["hetzner-cloud-k3n9x2ab"],"release":["github-main"]}`)
	if len(asked.Credentials) != 1 || asked.Credentials[0] != "hetzner-cloud-k3n9x2ab" {
		t.Fatalf("asked = %+v", asked)
	}
	if err := box.DecideRequest(open(), h.tokenID, []string{"github-main"}); err != nil {
		t.Fatal(err)
	}
	if body := result(asked.RequestID); !strings.Contains(body, `"state":"decided"`) || !strings.Contains(body, `"matched":false`) || strings.Contains(body, `"rejected"`) {
		t.Fatalf("decided otherwise result = %s", body)
	}
}

// TestCustomRequest covers scro key request custom: the proposal is checked
// before the person hears of it, the latest one is what waits, and it is
// answered once the token uses a credential with those names on those hosts.
func TestCustomRequest(t *testing.T) {
	t.Parallel()
	h, box, _ := newKeysHarness(t)
	body := func(edit map[string]any, env ...string) string {
		custom := map[string]any{
			"hosts": []string{"api.example.com"}, "label": "Example",
			"allow":  []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "path": "/v1/**"}},
			"inject": []map[string]any{{"host": "api.example.com", "scheme": "bearer"}},
		}
		for k, v := range edit {
			custom[k] = v
		}
		b, err := json.Marshal(map[string]any{"custom": custom, "env": env})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, bad := range map[string]string{
		"no name":             body(nil),
		"a refused name":      body(nil, "LD_PRELOAD"),
		"a host with a gate":  body(map[string]any{"hosts": []string{"api.github.com"}}, "EXAMPLE_API_KEY"),
		"a host with no rule": body(map[string]any{"hosts": []string{"api.example.com", "b.example.com"}}, "EXAMPLE_API_KEY"),
		"no injection":        body(map[string]any{"inject": []map[string]any{}}, "EXAMPLE_API_KEY"),
		"several values":      body(map[string]any{"inject": []map[string]any{{"host": "api.example.com", "scheme": "fields"}}}, "EXAMPLE_API_KEY"),
		"a label of lines":    body(map[string]any{"label": "a\nb"}, "EXAMPLE_API_KEY"),
		"an empty label":      body(map[string]any{"label": "   "}, "EXAMPLE_API_KEY"),
	} {
		if r := h.intakePost("POST", "/v1/credential-requests", bad); r.status != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, r.status, r.body)
		}
	}
	if n := len(box.Requests()); n != 0 {
		t.Fatalf("%d refused requests wait", n)
	}

	good := body(nil, "EXAMPLE_API_KEY")
	first := h.intakePost("POST", "/v1/credential-requests", good)
	again := h.intakePost("POST", "/v1/credential-requests", good)
	if first.status != http.StatusCreated || again.status != http.StatusOK {
		t.Fatalf("ask = %d, again = %d %s", first.status, again.status, again.body)
	}
	id := func(b string) string {
		var out struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal([]byte(b), &out); err != nil {
			t.Fatal(err)
		}
		return out.RequestID
	}
	if id(first.body) != id(again.body) {
		t.Fatal("the same proposal opened a second request")
	}
	// Other rules under the same name replace the request, with a new id.
	wider := h.intakePost("POST", "/v1/credential-requests", body(map[string]any{
		"allow": []map[string]any{{"host": "api.example.com", "methods": []string{"*"}, "path": "/**"}},
	}, "EXAMPLE_API_KEY"))
	if wider.status != http.StatusCreated || id(wider.body) == id(first.body) || len(box.Requests()) != 1 {
		t.Fatalf("wider = %d %s, %d open", wider.status, wider.body, len(box.Requests()))
	}
	resultOf := func(b string) result {
		return h.intakePost("POST", "/v1/credential-requests/result", `{"request_id":"`+id(b)+`"}`)
	}
	if r := resultOf(first.body); r.status != http.StatusNotFound {
		t.Fatalf("replaced request = %d %s", r.status, r.body)
	}
	// A credential with the name on another host does not answer it.
	give := func(cid, host string) {
		h.state.mu.Lock()
		defer h.state.mu.Unlock()
		h.state.creds = append(h.state.creds, store.Credential{
			ID: cid, Env: []string{"EXAMPLE_API_KEY"},
			Allow:  []allowlist.Rule{{Host: host, Methods: []string{"GET"}, Path: "/v1/**"}},
			Inject: []store.Injection{{Host: host, Scheme: store.SchemeBearer}},
		})
		tok := h.state.tokens[h.tokenID]
		tok.Credentials = append(tok.Credentials, cid)
		h.state.tokens[h.tokenID] = tok
	}
	give("custom-elsewhere", "other.example.com")
	if r := resultOf(wider.body); r.status != http.StatusOK || !strings.Contains(r.body, `"state":"asked"`) {
		t.Fatalf("another host answered it: %d %s", r.status, r.body)
	}
	give("custom-k3n9x2ab", "api.example.com")
	if r := resultOf(wider.body); r.status != http.StatusOK || !strings.Contains(r.body, `"state":"answered"`) || !strings.Contains(r.body, `"custom-k3n9x2ab"`) {
		t.Fatalf("answered = %d %s", r.status, r.body)
	}
	// Intra-segment glob (C-path-rule-globs) is accepted, and a custom request
	// decided without granting the asking token settles as decided/matched=false.
	globbed := h.intakePost("POST", "/v1/credential-requests", body(map[string]any{
		"allow": []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "path": "/v1/app-*"}},
	}, "OTHER_API_KEY"))
	if globbed.status != http.StatusCreated {
		t.Fatalf("intra-segment glob = %d %s", globbed.status, globbed.body)
	}
	globID, err := base64.RawURLEncoding.DecodeString(id(globbed.body))
	if err != nil {
		t.Fatal(err)
	}
	box.DecideCustomRequest(globID)
	if r := resultOf(globbed.body); r.status != http.StatusOK || !strings.Contains(r.body, `"state":"decided"`) || !strings.Contains(r.body, `"matched":false`) {
		t.Fatalf("decided without token = %d %s", r.status, r.body)
	}
	if r := h.intakePost("POST", "/v1/credential-requests", good); r.status != http.StatusConflict || !strings.Contains(r.body, `"has_credential"`) {
		t.Fatalf("ask with the key = %d %s", r.status, r.body)
	}
}
