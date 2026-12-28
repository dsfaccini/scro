package proxy

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const anthropicAPI = "api.anthropic.com:443"

// credentialOf is a credential of preset p with id, as the vault page stores
// one.
func credentialOf(id string, p presets.Preset) store.Credential {
	return store.Credential{ID: id, Allow: p.Allow, Deny: p.Deny, Inject: p.Inject, Gate: p.Gate, Env: p.Env, Placeholder: p.PlaceholderValue() + "-" + id}
}

// setCredentials replaces the harness's stored credentials with creds.
func (h *harness) setCredentials(creds ...store.Credential) {
	h.state.mu.Lock()
	h.state.creds = creds
	h.state.mu.Unlock()
}

// TestCarriesOwnLogin: a request carries a login of its own on a host no
// credential gates when a login header holds a value that is no placeholder,
// and no login header holds a placeholder.
func TestCarriesOwnLogin(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	asked := store.Credential{
		ID:     "asked",
		Allow:  []allowlist.Rule{{Host: "asked.test", Methods: []string{"*"}, Path: "/**"}},
		Ask:    []allowlist.Rule{{Host: "asked.test", Methods: []string{"DELETE"}, Path: "/**"}},
		Inject: []store.Injection{{Host: "asked.test", Scheme: store.SchemeBearer}},
	}
	basic := func(user, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	}
	for _, tc := range []struct {
		name   string
		creds  []store.Credential
		host   string
		header http.Header
		want   bool
	}{
		{"own API key", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"X-Api-Key": {"sk-ant-api03-own"}}, true},
		{"own bearer", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Authorization": {"Bearer sk-ant-oat01-own"}}, true},
		// x-api-key is a preset's header on the host even when only a
		// credential that injects a bearer is stored.
		{"own API key beside a setup token", []store.Credential{credentialOf("claude-code-main", presets.ClaudeCode())}, anthropicAPI,
			http.Header{"X-Api-Key": {"sk-ant-api03-own"}}, true},
		{"own Basic password", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Authorization": {basic("x", "own-password")}}, true},
		{"placeholder key", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"X-Api-Key": {"scro-anthropic-main"}}, false},
		{"placeholder bearer", []store.Credential{credentialOf("claude-code-main", presets.ClaudeCode())}, anthropicAPI,
			http.Header{"Authorization": {"Bearer sk-ant-oat01-scro-claude-code-main"}}, false},
		{"placeholder Basic password", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Authorization": {basic("x", "scro")}}, false},
		{"placeholder Basic username", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Authorization": {basic("scro-custom-k3n9x2ab", "x")}}, false},
		// A placeholder holds "scro" as a word, or is a stored one; a real
		// token whose random part holds "scro" stays an own login.
		{"own key that holds scro", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"X-Api-Key": {"sk-ant-api03-xscrox-own"}}, true},
		{"placeholder of a credential no longer stored", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"X-Api-Key": {"scro-anthropic-gone"}}, false},
		{"placeholder made before the rename", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"X-Api-Key": {"cram"}}, false},
		{"placeholder beside another sign", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Authorization": {"Token token=scro"}}, false},
		{"preset placeholder of a credential stored without one", []store.Credential{{ID: "claude-code-old", Allow: presets.ClaudeCode().Allow, Inject: presets.ClaudeCode().Inject}}, anthropicAPI,
			http.Header{"Authorization": {"Bearer sk-ant-oat01-scro"}}, false},
		{"stored placeholder that holds scro inside a word", []store.Credential{func() store.Credential {
			c := credentialOf("anthropic-main", presets.Anthropic())
			c.Placeholder = "myscrokey"
			return c
		}()}, anthropicAPI, http.Header{"X-Api-Key": {"myscrokey"}}, false},
		// An empty header is no placeholder, though a credential stored
		// without one has an empty placeholder.
		{"own bearer beside an empty key header", []store.Credential{credentialOf("anthropic-main", presets.Anthropic()), {ID: "old", Allow: presets.OpenAI().Allow, Inject: presets.OpenAI().Inject}}, anthropicAPI,
			http.Header{"Authorization": {"Bearer sk-ant-oat01-own"}, "X-Api-Key": {""}}, true},
		{"own bearer beside a placeholder key", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Authorization": {"Bearer sk-ant-oat01-own"}, "X-Api-Key": {"scro-anthropic-main"}}, false},
		{"no login", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Anthropic-Version": {"2023-06-01"}}, false},
		{"empty bearer", []store.Credential{credentialOf("anthropic-main", presets.Anthropic())}, anthropicAPI,
			http.Header{"Authorization": {"Bearer "}}, false},
		{"no credential names the host", nil, anthropicAPI,
			http.Header{"X-Api-Key": {"sk-ant-api03-own"}}, false},
		{"a gate covers the host", []store.Credential{credentialOf("github-main", presets.GitHub())}, "api.github.com:443",
			http.Header{"Authorization": {"token ghp_own"}}, false},
		{"ask rules cover the host", []store.Credential{asked}, "asked.test:443",
			http.Header{"Authorization": {"Bearer own"}}, false},
	} {
		h.setCredentials(tc.creds...)
		if got := h.proxy.carriesOwnLogin(&http.Request{Header: tc.header}, tc.host); got != tc.want {
			t.Errorf("%s: carriesOwnLogin = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestPresetPlaceholdersAreWords: every placeholder a preset sets, and the
// default, holds placeholderWord, so a stale or another host's placeholder
// built from it stays on the credential path.
func TestPresetPlaceholdersAreWords(t *testing.T) {
	t.Parallel()
	values := []string{presets.DefaultPlaceholder}
	for _, p := range presets.All() {
		values = append(values, p.PlaceholderValue(), p.PlaceholderValue()+"-a1b2c3d4")
	}
	for _, v := range values {
		if !placeholderWord.MatchString(v) {
			t.Errorf("placeholder %q holds no scro word", v)
		}
	}
}

// TestUngatedHostTunnelsForOtherTokens: a host only credentials without a
// gate or ask rules name is terminated for a token that may use one of them
// and tunnelled for any other; a host a gate or ask rules cover is
// terminated for every token.
func TestUngatedHostTunnelsForOtherTokens(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	h.state.mu.Unlock()
	anthropic := credentialOf("anthropic-main", presets.Anthropic())
	asked := credentialOf("claude-code-main", presets.ClaudeCode())
	asked.Ask = []allowlist.Rule{{Host: "api.anthropic.com", Methods: []string{"POST"}, Path: "/v1/messages"}}
	route := func(tok store.Token, creds ...store.Credential) route {
		t.Helper()
		h.setCredentials(creds...)
		s, err := h.proxy.newSession(anthropicAPI, tok)
		if err != nil {
			t.Fatal(err)
		}
		return s.route
	}
	with, other := tok, tok
	with.Credentials = []string{"anthropic-main"}
	other.Credentials = []string{"github-main"}
	if r := route(with, anthropic); r != routeCredentialed {
		t.Errorf("a token with the credential: route %v", r)
	}
	if r := route(other, anthropic); r != routeTunnel {
		t.Errorf("a token without it: route %v", r)
	}
	if r := route(other, anthropic, asked); r != routeCredentialed {
		t.Errorf("a token without a credential where ask rules cover the host: route %v", r)
	}
}

// TestOwnLoginGoesUntouched: on a host no credential gates, a request with a
// login of its own reaches the upstream with that login and the client's
// headers, outside the allow rules too, with no gate asked and with the
// vault locked; a placeholder still gets the vaulted secret.
func TestOwnLoginGoesUntouched(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.mu.Lock()
	creds := slices.DeleteFunc(h.state.creds, func(c store.Credential) bool { return c.Gate != "" || c.ID == "github-alt" })
	h.state.mu.Unlock()
	h.setCredentials(creds...)
	send := func(path, auth string) upstreamHit {
		t.Helper()
		n := len(h.hits())
		conn, br := h.terminated(h.ghHost)
		r := raw(t, conn, br, "GET "+path+" HTTP/1.1\r\nHost: "+h.ghHost+"\r\nAuthorization: "+auth+
			"\r\nX-Custom: kept\r\nConnection: X-Drop\r\nX-Drop: 1\r\nTe: trailers\r\nProxy-Authorization: Basic eDp5\r\n\r\n")
		hits := h.hits()
		if r.status != http.StatusOK || len(hits) != n+1 {
			t.Fatalf("GET %s: status %d %q, upstream saw %d", path, r.status, r.body, len(hits)-n)
		}
		return hits[n]
	}
	for _, locked := range []bool{false, true} {
		h.state.mu.Lock()
		h.state.unlocked = !locked
		h.state.mu.Unlock()
		// /repos/o/r/hooks/1 is a deny rule's, and /elsewhere no allow rule's.
		for _, path := range []string{"/user", "/repos/o/r/hooks/1", "/elsewhere"} {
			got := send(path, "token own-login")
			if got.header.Get("Authorization") != "token own-login" || got.header.Get("X-Custom") != "kept" {
				t.Fatalf("locked %v, GET %s: upstream got another login or lost X-Custom", locked, path)
			}
			for _, name := range []string{"X-Drop", "Te", "Proxy-Authorization", "Connection"} {
				if got.header.Get(name) != "" {
					t.Fatalf("locked %v, GET %s: upstream got %s", locked, path, name)
				}
			}
		}
	}
	if len(h.authorizeCalls()) != 0 {
		t.Fatal("an own login asked the gate")
	}
	h.state.mu.Lock()
	h.state.unlocked = true
	h.state.mu.Unlock()
	main := creds[slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == "github-main" })]
	if got := send("/user", "token "+presets.PlaceholderOf(main)); got.header.Get("Authorization") != "token "+string(h.secretMain) {
		t.Fatal("a placeholder did not get the vaulted secret")
	}
	// While unlocked, a token whose record MAC fails on an open connection
	// reaches nothing.
	n := len(h.hits())
	conn, br := h.terminated(h.ghHost)
	h.state.mu.Lock()
	h.state.badMAC[h.tokenID] = true
	h.state.mu.Unlock()
	if r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\nAuthorization: token own-login\r\n\r\n"); r.status != http.StatusForbidden || len(h.hits()) != n {
		t.Fatalf("a token whose MAC fails: status %d, upstream saw %d", r.status, len(h.hits())-n)
	}
}

// TestOwnLoginOnAnEphemeralToken: an own login goes upstream under an
// ephemeral token too. A login header that carries the ephemeral token itself
// never does. A vault lock ends the token, so an own login on a connection
// still open is refused.
func TestOwnLoginOnAnEphemeralToken(t *testing.T) {
	t.Parallel()
	h, ephTok, et := newEphemeralHarness(t)
	h.state.mu.Lock()
	creds := slices.DeleteFunc(h.state.creds, func(c store.Credential) bool { return c.Gate != "" || c.ID == "github-alt" })
	tok := et.Token
	tok.Credentials = []string{"github-main"}
	h.state.tokens[tok.ID] = tok
	h.state.mu.Unlock()
	h.setCredentials(creds...)
	h.token = ephTok
	conn, br := h.terminatedAs(h.ghHost, tok.AgentID)
	get := func(auth string) result {
		t.Helper()
		return raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\nAuthorization: "+auth+"\r\n\r\n")
	}
	for auth, want := range map[string]string{"token own-login": "token own-login", "token " + ephTok: "token " + string(h.secretMain)} {
		n := len(h.hits())
		r := get(auth)
		hits := h.hits()
		if r.status != http.StatusOK || len(hits) != n+1 {
			t.Fatalf("unlocked: status %d, upstream saw %d", r.status, len(hits)-n)
		}
		if hits[n].header.Get("Authorization") != want {
			t.Fatal("unlocked: upstream got another login")
		}
	}
	h.state.mu.Lock()
	h.state.unlocked = false
	delete(h.state.tokens, tok.ID)
	h.state.mu.Unlock()
	n := len(h.hits())
	if r := get("token own-login"); r.status != http.StatusForbidden || !strings.Contains(r.body, "exchange a new JWT") || len(h.hits()) != n {
		t.Fatalf("locked: status %d %q, upstream saw %d", r.status, r.body, len(h.hits())-n)
	}
}
