package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/keybox"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// TestRequestRoutes: a credential request as scro request-key calls it,
// asked, asked again, answered once the token uses a credential of the
// preset; an offer of the preset answers it; nothing reaches the gate process.
func TestRequestRoutes(t *testing.T) {
	t.Parallel()
	h, _, pk := newKeysHarness(t)
	r := h.intakePost("POST", "/v1/credential-requests", `{"preset":"typesafe"}`)
	var asked struct {
		RequestID string `json:"request_id"`
		Title     string `json:"title"`
	}
	if err := json.Unmarshal([]byte(r.body), &asked); r.status != http.StatusCreated || err != nil || asked.Title != "TypeSafe" {
		t.Fatalf("request = %d %s", r.status, r.body)
	}
	id := bytes.Repeat([]byte{3}, keybox.IDSize)
	enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, "typesafe"), []byte("ts_live_x"))
	if err != nil {
		t.Fatal(err)
	}
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "typesafe", nil, enc, ct)); r.status != http.StatusCreated ||
		!strings.Contains(r.body, `"answers":{"request_id":"`+asked.RequestID+`","agent_id":"`+agentID+`"`) {
		t.Fatalf("an offer of the preset = %d %s", r.status, r.body)
	}
	// A request: asked, asked again, answered once the token uses a credential of the preset.
	if r := h.intakePost("POST", "/v1/credential-requests", `{"preset":"typesafe"}`); r.status != http.StatusOK || !strings.Contains(r.body, asked.RequestID) {
		t.Fatalf("request again = %d %s", r.status, r.body)
	}
	reqResult := `{"request_id":"` + asked.RequestID + `"}`
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); r.status != http.StatusOK || !strings.Contains(r.body, `"state":"asked"`) {
		t.Fatalf("request result = %d %s", r.status, r.body)
	}
	ts := presets.TypeSafe()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "typesafe-k3n9x2ab", Allow: ts.Allow, Deny: ts.Deny, Inject: ts.Inject, Env: []string{"TYPESAFE_API_KEY"}})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "typesafe-k3n9x2ab")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); r.status != http.StatusOK ||
		!strings.Contains(r.body, `"state":"answered","credential_id":"typesafe-k3n9x2ab","env":["TYPESAFE_API_KEY"]`) {
		t.Fatalf("answered request = %d %s", r.status, r.body)
	}
	intakeRefused(t, "a request for a preset the token uses", h.intakePost("POST", "/v1/credential-requests", `{"preset":"typesafe"}`), http.StatusConflict, "has_credential")

	h.mu.Lock()
	forwarded := len(h.agent)
	h.mu.Unlock()
	if forwarded != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("a request route reached the gate process: %d agent calls", forwarded)
	}
}

// TestRequestSecretPage: an ask with secret page params keeps the page the
// preset built from them, never the agent's text, and asking again names the
// page anew.
func TestRequestSecretPage(t *testing.T) {
	t.Parallel()
	h, box, _ := newKeysHarness(t)
	const params = `{"permissions":[{"key":"dns","type":"edit"},{"key":"82e64a83756745bbbb1c9c2701bf816b","type":"read"}]}`
	want, err := presets.Cloudflare().RequestSecretPage([]byte(params))
	if err != nil {
		t.Fatal(err)
	}
	r := h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare","secret_page":`+params+`}`)
	if r.status != http.StatusCreated {
		t.Fatalf("request = %d %s", r.status, r.body)
	}
	open := box.Requests()
	if len(open) != 1 || open[0].SecretPage != want || !strings.HasPrefix(want, "https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=") {
		t.Fatalf("requests = %+v, want the page %s", open, want)
	}
	if r := h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare"}`); r.status != http.StatusOK {
		t.Fatalf("request again = %d %s", r.status, r.body)
	}
	if open := box.Requests(); len(open) != 1 || open[0].SecretPage != "" {
		t.Fatalf("asked again with no params, requests = %+v", open)
	}
}

// TestRequestRouteRefusals: strict bodies, an unknown preset, secret page
// params the preset refuses, an unknown request, the method.
func TestRequestRouteRefusals(t *testing.T) {
	t.Parallel()
	h, box, _ := newKeysHarness(t)
	id := bytes.Repeat([]byte{2}, keybox.IDSize)
	tooLarge := `{"preset":"cloudflare","secret_page":{"permissions":[` + strings.TrimSuffix(strings.Repeat(`{"key":"`+strings.Repeat("a", 64)+`","type":"read"},`, 200), ",") + `]}}`
	for name, c := range map[string]struct {
		method, target, body string
		status               int
		code                 string
	}{
		"extra member":    {"POST", "/v1/credential-requests", `{"preset":"typesafe","x":1}`, 400, "bad_request"},
		"unknown preset":  {"POST", "/v1/credential-requests", `{"preset":"typesafee"}`, 400, "bad_request"},
		"page takes none": {"POST", "/v1/credential-requests", `{"preset":"typesafe","secret_page":{"permissions":[{"key":"dns","type":"edit"}]}}`, 400, "bad_request"},
		"null page":       {"POST", "/v1/credential-requests", `{"preset":"cloudflare","secret_page":null}`, 400, "bad_request"},
		"page not object": {"POST", "/v1/credential-requests", `{"preset":"cloudflare","secret_page":"https://evil.example/"}`, 400, "bad_request"},
		"page url":        {"POST", "/v1/credential-requests", `{"preset":"cloudflare","secret_page":{"url":"https://evil.example/"}}`, 400, "bad_request"},
		"bad type":        {"POST", "/v1/credential-requests", `{"preset":"cloudflare","secret_page":{"permissions":[{"key":"dns","type":"write"}]}}`, 400, "bad_request"},
		"bad key":         {"POST", "/v1/credential-requests", `{"preset":"cloudflare","secret_page":{"permissions":[{"key":"dns\"},{","type":"edit"}]}}`, 400, "bad_request"},
		"no permissions":  {"POST", "/v1/credential-requests", `{"preset":"cloudflare","secret_page":{"permissions":[]}}`, 400, "bad_request"},
		"over the bound":  {"POST", "/v1/credential-requests", tooLarge, 413, "too_large"},
		"unknown request": {"POST", "/v1/credential-requests/result", `{"request_id":"` + b64u(id) + `"}`, 404, "not_found"},
		"GET requests":    {"GET", "/v1/credential-requests", "", 405, "method_not_allowed"},
	} {
		intakeRefused(t, name, h.intakePost(c.method, c.target, c.body), c.status, c.code)
	}
	if open := box.Requests(); len(open) != 0 {
		t.Fatalf("a refused ask opened a request: %+v", open)
	}
}

// TestRequestRailwaySecond: a token that holds a Railway credential and asks
// for another key of the preset is told to ask with --env, as for any preset:
// the placeholder a request carries picks among Railway credentials
// (docs/design/railway.md §7.1).
func TestRequestRailwaySecond(t *testing.T) {
	t.Parallel()
	h, _, _ := newKeysHarness(t)
	rw := presets.Railway()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "railway-k3n9x2ab", Allow: rw.Allow, Deny: rw.Deny, Inject: rw.Inject, Gate: rw.Gate, Env: rw.Env})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "railway-k3n9x2ab")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	r := h.intakePost("POST", "/v1/credential-requests", `{"preset":"railway"}`)
	intakeRefused(t, "another Railway key", r, http.StatusConflict, "has_credential")
	if !strings.Contains(r.body, "for a second key of railway, ask with --env and names of its own") {
		t.Errorf("the refusal does not name --env: %s", r.body)
	}
	r = h.intakePost("POST", "/v1/credential-requests", `{"preset":"railway","env":["RAILWAY_API_TOKEN"]}`)
	intakeRefused(t, "a Railway key under the held name", r, http.StatusConflict, "has_credential")
}

// TestRequestNamed: a token that uses a credential of a preset asks for a
// second key of it under names of its own: the ask opens a request,
// an offer with other names does not answer it, one with its names does, and
// it is answered once the token uses a credential of the preset with those
// names. A name another credential of the token holds is refused, and so is
// an ask for names the token already has.
func TestRequestNamed(t *testing.T) {
	t.Parallel()
	h, _, pk := newKeysHarness(t)
	cf := presets.Cloudflare()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "cloudflare-ypaaqvqu", Allow: cf.Allow, Deny: cf.Deny, Inject: cf.Inject, Gate: cf.Gate, Env: cf.Env})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "cloudflare-ypaaqvqu")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	plain := h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare"}`)
	intakeRefused(t, "a second key with the preset's names", plain, http.StatusConflict, "has_credential")
	if !strings.Contains(plain.body, "ask with --env") {
		t.Errorf("the refusal does not name --env: %s", plain.body)
	}
	intakeRefused(t, "a name of the key it has", h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare","env":["CF_API_TOKEN"]}`), http.StatusConflict, "has_credential")
	ts := presets.TypeSafe()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "typesafe-k3n9x2ab", Allow: ts.Allow, Deny: ts.Deny, Inject: ts.Inject, Env: ts.Env})
	tok = h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "typesafe-k3n9x2ab")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	intakeRefused(t, "a name another credential holds", h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare","env":["TYPESAFE_API_KEY"]}`), http.StatusConflict, "name_taken")
	intakeRefused(t, "a refused name (C204)", h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare","env":["PATH"]}`), http.StatusBadRequest, "bad_request")
	r := h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare","env":["CLOUDFLARE_WORKERS_AI_API_TOKEN"]}`)
	var asked struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(r.body), &asked); r.status != http.StatusCreated || err != nil {
		t.Fatalf("a named request = %d %s", r.status, r.body)
	}
	seal := func(b byte) ([]byte, []byte, []byte) {
		id := bytes.Repeat([]byte{b}, keybox.IDSize)
		enc, ct, err := vault.SealToKey(pk, vault.OfferInfo(id, "cloudflare"), []byte("cf_x"))
		if err != nil {
			t.Fatal(err)
		}
		return id, enc, ct
	}
	id, enc, ct := seal(7)
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "cloudflare", nil, enc, ct)); r.status != http.StatusCreated || !strings.Contains(r.body, `"answers":null`) {
		t.Fatalf("an offer under the preset's names answers the named request: %d %s", r.status, r.body)
	}
	id, enc, ct = seal(8)
	if r := h.intakePost("POST", "/v1/credential-offers", offerJSON(id, "cloudflare", map[string]any{"env": []string{"CLOUDFLARE_WORKERS_AI_API_TOKEN"}}, enc, ct)); r.status != http.StatusCreated ||
		!strings.Contains(r.body, `"answers":{"request_id":"`+asked.RequestID+`"`) {
		t.Fatalf("an offer under the asked names = %d %s", r.status, r.body)
	}
	reqResult := `{"request_id":"` + asked.RequestID + `"}`
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); !strings.Contains(r.body, `"state":"asked"`) {
		t.Fatalf("the first key answers the named request: %d %s", r.status, r.body)
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "cloudflare-w8h3n6ka", Allow: cf.Allow, Deny: cf.Deny, Inject: cf.Inject, Gate: cf.Gate, Env: []string{"CLOUDFLARE_WORKERS_AI_API_TOKEN"}})
	tok = h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "cloudflare-w8h3n6ka")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); r.status != http.StatusOK ||
		!strings.Contains(r.body, `"state":"answered","credential_id":"cloudflare-w8h3n6ka","env":["CLOUDFLARE_WORKERS_AI_API_TOKEN"]`) {
		t.Fatalf("answered named request = %d %s", r.status, r.body)
	}
	intakeRefused(t, "names the token has", h.intakePost("POST", "/v1/credential-requests", `{"preset":"cloudflare","env":["CLOUDFLARE_WORKERS_AI_API_TOKEN"]}`), http.StatusConflict, "has_credential")
}

// TestNamesRequest: an agent asks for new placeholder names of a
// credential its token uses; the answer links the vault page's request; it
// is answered once the credential has exactly those names. A credential the
// token does not use, names it has, a name another credential holds and an
// empty list are refused; asking again names the names anew.
func TestNamesRequest(t *testing.T) {
	t.Parallel()
	h, _, _ := newKeysHarness(t)
	cf, ts := presets.Cloudflare(), presets.TypeSafe()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "cloudflare-ypaaqvqu", Allow: cf.Allow, Deny: cf.Deny, Inject: cf.Inject, Gate: cf.Gate, Env: cf.Env},
		store.Credential{ID: "typesafe-k3n9x2ab", Allow: ts.Allow, Deny: ts.Deny, Inject: ts.Inject, Env: ts.Env},
		store.Credential{ID: "cloudflare-w8h3n6ka", Allow: cf.Allow, Deny: cf.Deny, Inject: cf.Inject, Gate: cf.Gate, Env: []string{"OTHER_TOKEN"}})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "cloudflare-ypaaqvqu", "typesafe-k3n9x2ab")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	for name, c := range map[string]struct {
		body   string
		status int
		code   string
	}{
		"another token's credential": {`{"credential":"cloudflare-w8h3n6ka","env":["CF_WORKERS_AI_TOKEN"]}`, http.StatusNotFound, "unknown_credential"},
		"the names it has":           {`{"credential":"cloudflare-ypaaqvqu","env":["CF_API_TOKEN","CLOUDFLARE_API_TOKEN"]}`, http.StatusConflict, "has_names"},
		"a name another holds":       {`{"credential":"cloudflare-ypaaqvqu","env":["TYPESAFE_API_KEY"]}`, http.StatusConflict, "name_taken"},
		"no names":                   {`{"credential":"cloudflare-ypaaqvqu"}`, http.StatusBadRequest, "bad_request"},
		"a refused name (C204)":      {`{"credential":"cloudflare-ypaaqvqu","env":["PATH"]}`, http.StatusBadRequest, "bad_request"},
		"a preset beside it":         {`{"preset":"cloudflare","credential":"cloudflare-ypaaqvqu","env":["X_TOKEN"]}`, http.StatusBadRequest, "bad_request"},
	} {
		intakeRefused(t, name, h.intakePost("POST", "/v1/credential-requests", c.body), c.status, c.code)
	}
	r := h.intakePost("POST", "/v1/credential-requests", `{"credential":"cloudflare-ypaaqvqu","env":["CLOUDFLARE_API_TOKEN"]}`)
	var asked struct {
		RequestID string `json:"request_id"`
		URL       string `json:"url"`
	}
	if err := json.Unmarshal([]byte(r.body), &asked); r.status != http.StatusCreated || err != nil || asked.URL != "https://vault.example.com/#request="+asked.RequestID {
		t.Fatalf("names request = %d %s", r.status, r.body)
	}
	again := h.intakePost("POST", "/v1/credential-requests", `{"credential":"cloudflare-ypaaqvqu","env":["CLOUDFLARE_WORKERS_AI_API_TOKEN"]}`)
	if again.status != http.StatusOK || !strings.Contains(again.body, asked.RequestID) {
		t.Fatalf("asking again = %d %s", again.status, again.body)
	}
	reqResult := `{"request_id":"` + asked.RequestID + `"}`
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); !strings.Contains(r.body, `"state":"asked"`) {
		t.Fatalf("names request result = %d %s", r.status, r.body)
	}
	h.state.mu.Lock()
	for i, c := range h.state.creds {
		if c.ID == "cloudflare-ypaaqvqu" {
			h.state.creds[i].Env = []string{"CLOUDFLARE_WORKERS_AI_API_TOKEN"}
		}
	}
	h.state.mu.Unlock()
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); r.status != http.StatusOK ||
		!strings.Contains(r.body, `"state":"answered","credential_id":"cloudflare-ypaaqvqu","env":["CLOUDFLARE_WORKERS_AI_API_TOKEN"]`) {
		t.Fatalf("answered names request = %d %s", r.status, r.body)
	}
}

// TestRequestRules: scro key rules propose validates additive diffs, removals,
// --replace, and custom --host/--inject widening before opening a request,
// returns the vault #request= link, and marks answered once rules land.
func TestRequestRules(t *testing.T) {
	t.Parallel()
	h, box, _ := newKeysHarness(t)
	cf := presets.Cloudflare()
	customCred := store.Credential{
		ID:     "custom-abc12345",
		Allow:  []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/v1/**"}},
		Deny:   []allowlist.Rule{{Host: "api.example.com", Methods: []string{"*"}, Path: "/v1/tokens/**"}},
		Inject: []store.Injection{{Host: "api.example.com", Scheme: store.SchemeHeader, Name: "x-api-key"}},
		Env:    []string{"EXAMPLE_API_KEY"},
	}
	multiSchemeCustom := store.Credential{
		ID: "custom-multi999",
		Allow: []allowlist.Rule{
			{Host: "a.example.com", Methods: []string{"GET"}, Path: "/**"},
			{Host: "b.example.com", Methods: []string{"GET"}, Path: "/**"},
		},
		Deny: []allowlist.Rule{},
		Inject: []store.Injection{
			{Host: "a.example.com", Scheme: store.SchemeBearer},
			{Host: "b.example.com", Scheme: store.SchemeHeader, Name: "x-key"},
		},
		Env: []string{"MULTI_API_KEY"},
	}
	oa := presets.OpenAI()
	askOnlyPreset := store.Credential{
		ID:     "openai-askonly1",
		Allow:  nil,
		Ask:    oa.Allow,
		Deny:   oa.Deny,
		Inject: oa.Inject,
		Env:    oa.Env,
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		customCred,
		multiSchemeCustom,
		askOnlyPreset,
		store.Credential{ID: "cloudflare-ypaaqvqu", Allow: cf.Allow, Deny: cf.Deny, Inject: cf.Inject, Gate: cf.Gate, Env: cf.Env},
		store.Credential{ID: "custom-other111", Allow: customCred.Allow, Deny: customCred.Deny, Inject: customCred.Inject, Env: []string{"OTHER_API_KEY"}},
	)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(slices.Clone(tok.Credentials), "custom-abc12345", "custom-multi999", "openai-askonly1", "cloudflare-ypaaqvqu")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	for name, c := range map[string]struct {
		body   string
		status int
		code   string
	}{
		"another token's credential": {`{"credential":"custom-other111","rules":{"allow":[{"host":"api.example.com","methods":["POST"],"path":"/v1/items"}]}}`, http.StatusNotFound, "unknown_credential"},
		"empty rules proposal":       {`{"credential":"custom-abc12345","rules":{}}`, http.StatusBadRequest, "bad_request"},
		"replace with remove":        {`{"credential":"custom-abc12345","rules":{"replace":true,"allow":[{"host":"api.example.com","methods":["GET"],"path":"/v1/**"}],"remove_allow":[{"host":"api.example.com","methods":["GET"],"path":"/v1/**"}]}}`, http.StatusBadRequest, "bad_request"},
		"replace with no allow/ask":  {`{"credential":"custom-abc12345","rules":{"replace":true,"deny":[{"host":"api.example.com","methods":["*"],"path":"/v1/admin/**"}]}}`, http.StatusBadRequest, "bad_request"},
		"bad path":                   {`{"credential":"custom-abc12345","rules":{"allow":[{"host":"api.example.com","methods":["GET"],"path":"no-slash"}]}}`, http.StatusBadRequest, "bad_request"},
		"remove missing rule":        {`{"credential":"custom-abc12345","rules":{"remove_allow":[{"host":"api.example.com","methods":["DELETE"],"path":"/v1/nope"}]}}`, http.StatusBadRequest, "bad_request"},
		"new host without --host":    {`{"credential":"custom-abc12345","rules":{"allow":[{"host":"api2.example.com","methods":["GET"],"path":"/v1/**"}]}}`, http.StatusBadRequest, "bad_request"},
		"widen preset credential":    {`{"credential":"cloudflare-ypaaqvqu","rules":{"hosts":["api2.example.com"],"allow":[{"host":"api2.example.com","methods":["GET"],"path":"/v1/**"}]}}`, http.StatusBadRequest, "bad_request"},
		"widen ask-only preset":      {`{"credential":"openai-askonly1","rules":{"hosts":["api2.example.com"],"allow":[{"host":"api2.example.com","methods":["GET"],"path":"/v1/**"}]}}`, http.StatusBadRequest, "bad_request"},
		"inject on ask-only preset":  {`{"credential":"openai-askonly1","rules":{"inject":[{"host":"api.openai.com","scheme":"header","name":"x-api-key"}]}}`, http.StatusBadRequest, "bad_request"},
		"widen to gated host":        {`{"credential":"custom-abc12345","rules":{"hosts":["api.github.com"],"allow":[{"host":"api.github.com","methods":["GET"],"path":"/repos/**"}]}}`, http.StatusBadRequest, "bad_request"},
		"host without rule":          {`{"credential":"custom-abc12345","rules":{"hosts":["api2.example.com"],"allow":[{"host":"api.example.com","methods":["POST"],"path":"/v1/items"}]}}`, http.StatusBadRequest, "bad_request"},
		"ambiguous multi-scheme":     {`{"credential":"custom-multi999","rules":{"hosts":["c.example.com"],"allow":[{"host":"c.example.com","methods":["GET"],"path":"/v1/**"}]}}`, http.StatusBadRequest, "bad_request"},
		"already has rules":          {`{"credential":"custom-abc12345","rules":{"allow":[{"host":"api.example.com","methods":["GET"],"path":"/v1/**"}]}}`, http.StatusConflict, "has_rules"},
		"preset beside rules":        {`{"preset":"custom","credential":"custom-abc12345","rules":{"allow":[{"host":"api.example.com","methods":["POST"],"path":"/v1/items"}]}}`, http.StatusBadRequest, "bad_request"},
	} {
		intakeRefused(t, name, h.intakePost("POST", "/v1/credential-requests", c.body), c.status, c.code)
	}

	// Custom credential widening to a new host infers its shared header x-api-key injection.
	r := h.intakePost("POST", "/v1/credential-requests",
		`{"credential":"custom-abc12345","rules":{"hosts":["api2.example.com"],"allow":[{"host":"api2.example.com","methods":["GET"],"path":"/v2/**"}],"ask":[{"host":"api.example.com","methods":["POST"],"path":"/v1/jobs"}]}}`)
	var asked struct {
		RequestID string `json:"request_id"`
		URL       string `json:"url"`
	}
	if err := json.Unmarshal([]byte(r.body), &asked); r.status != http.StatusCreated || err != nil || asked.URL != "https://vault.example.com/#request="+asked.RequestID {
		t.Fatalf("rules request = %d %s", r.status, r.body)
	}
	open := box.Requests()
	if len(open) != 1 || !open[0].IsRules() || !slices.Equal(open[0].Rules.AddedHosts, []string{"api2.example.com"}) || len(open[0].Rules.Inject) != 2 || open[0].Rules.Inject[1].Scheme != store.SchemeHeader || open[0].Rules.Inject[1].Name != "x-api-key" {
		t.Fatalf("stored rules request = %+v", open)
	}
	// Asking again updates the existing open request (200) with same request_id.
	again := h.intakePost("POST", "/v1/credential-requests",
		`{"credential":"custom-abc12345","rules":{"hosts":["api2.example.com"],"allow":[{"host":"api2.example.com","methods":["GET"],"path":"/v2/**"}],"inject":[{"host":"api2.example.com","scheme":"bearer"}]}}`)
	if again.status != http.StatusOK || !strings.Contains(again.body, asked.RequestID) {
		t.Fatalf("rules request again = %d %s", again.status, again.body)
	}
	reqResult := `{"request_id":"` + asked.RequestID + `"}`
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); r.status != http.StatusOK || !strings.Contains(r.body, `"state":"asked"`) {
		t.Fatalf("pending rules request result = %d %s", r.status, r.body)
	}
	// Multi-scheme custom credential succeeds when --inject is given explicitly.
	rMulti := h.intakePost("POST", "/v1/credential-requests",
		`{"credential":"custom-multi999","rules":{"hosts":["c.example.com"],"allow":[{"host":"c.example.com","methods":["GET"],"path":"/v1/**"}],"inject":[{"host":"c.example.com","scheme":"bearer"}]}}`)
	if rMulti.status != http.StatusCreated {
		t.Fatalf("multi-scheme with explicit inject = %d %s", rMulti.status, rMulti.body)
	}
	// Committing matching rules via DecideRulesRequests answers the request.
	committedAllow := []allowlist.Rule{
		{Host: "api.example.com", Methods: []string{"GET"}, Path: "/v1/**"},
		{Host: "api2.example.com", Methods: []string{"GET"}, Path: "/v2/**"},
	}
	committedInject := []store.Injection{
		{Host: "api.example.com", Scheme: store.SchemeHeader, Name: "x-api-key"},
		{Host: "api2.example.com", Scheme: store.SchemeBearer},
	}
	box.DecideRulesRequests("custom-abc12345", committedAllow, nil, customCred.Deny, committedInject)
	if r := h.intakePost("POST", "/v1/credential-requests/result", reqResult); r.status != http.StatusOK ||
		!strings.Contains(r.body, `"state":"answered"`) || !strings.Contains(r.body, `"credential_id":"custom-abc12345"`) || !strings.Contains(r.body, `"matched":true`) {
		t.Fatalf("answered rules request = %d %s", r.status, r.body)
	}
}
