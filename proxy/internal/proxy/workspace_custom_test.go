package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// addCustom stores yt-main, a credential of no preset on www.googleapis.com
// with the scheme inj names, beside whatever the harness's token holds.
func addCustom(h *harness, path string, inj store.Injection) {
	inj.Host = workspace.APIHost
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "yt-main", Placeholder: "scro-yt-main",
		Allow:  []allowlist.Rule{{Host: workspace.APIHost, Methods: []string{"*"}, Path: path}},
		Deny:   []allowlist.Rule{{Host: workspace.APIHost, Methods: []string{"DELETE"}, Path: "/**"}},
		Inject: []store.Injection{inj}})
	h.state.secrets["yt-main"] = []byte("test-custom-secret")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "yt-main")
	h.state.tokens[h.tokenID] = tok
}

// TestCustomCredentialOnWorkspaceHost: a credential of no preset stored on
// www.googleapis.com attaches there as on any host, alone and beside a
// credential of either Google gate.
func TestCustomCredentialOnWorkspaceHost(t *testing.T) {
	t.Parallel()
	bearer := store.Injection{Scheme: store.SchemeBearer}
	key := store.Injection{Scheme: store.SchemeHeader, Name: "x-goog-api-key"}
	for name, c := range map[string]struct {
		harness func(*testing.T) (*harness, *googleUpstream)
		only    bool
	}{
		"alone":                    {newGoogleHarness, true},
		"beside gcp":               {newGoogleHarness, false},
		"beside gcp and Workspace": {newWorkspaceHarness, false},
	} {
		for _, r := range []struct {
			name, method, target, auth, header, want string
			inj                                      store.Injection
		}{
			{"bearer", "GET", "/youtube/v3/videos", "scro-yt-main", "Authorization", "Bearer test-custom-secret", bearer},
			{"key with no Authorization", "GET", "/youtube/v3/videos", "", "X-Goog-Api-Key", "test-custom-secret", key},
			{"batch", "POST", "/batch/youtube/v3", "scro-yt-main", "Authorization", "Bearer test-custom-secret", bearer},
			{"Drive v2", "GET", "/drive/v2/files", "scro-yt-main", "Authorization", "Bearer test-custom-secret", bearer},
			{"Drive v3", "GET", "/drive/v3/files", "scro-yt-main", "Authorization", "Bearer test-custom-secret", bearer},
			{"an upload session", "PUT", "/upload/drive/v3/files?upload_id=x", "scro-yt-main", "Authorization", "Bearer test-custom-secret", bearer},
		} {
			t.Run(name+"/"+r.name, func(t *testing.T) {
				h, up := c.harness(t)
				if c.only {
					h.state.mu.Lock()
					tok := h.state.tokens[h.tokenID]
					tok.Credentials = nil
					h.state.tokens[h.tokenID] = tok
					h.state.mu.Unlock()
				}
				addCustom(h, "/**", r.inj)
				if got := h.awsDo(workspace.APIHost, wsRequest(r.method, r.target, r.auth, "", "")); got.status != http.StatusOK {
					t.Fatalf("%d %s", got.status, got.body)
				}
				if hits := up.received(); len(hits) != 1 || hits[0].header.Get(r.header) != r.want || len(h.authorizeCalls()) != 0 {
					t.Fatalf("upstream got %+v", hits)
				}
				// The credential's own deny rule still refuses.
				got := h.awsDo(workspace.APIHost, wsRequest("DELETE", "/youtube/v3/videos", "scro-yt-main", "", ""))
				if got.status != http.StatusForbidden && got.status != http.StatusUnauthorized || len(up.received()) != 1 {
					t.Fatalf("a denied request: %d %s", got.status, got.body)
				}
				if c.only && strings.Contains(got.body, "Workspace") {
					t.Fatalf("a token with no Workspace credential reads about one: %s", got.body)
				}
			})
		}
	}
}

// TestWorkspacePlaceholderBesideCustom: a Google Workspace placeholder takes
// the gate googleworkspace whatever another credential's rules cover.
func TestWorkspacePlaceholderBesideCustom(t *testing.T) {
	t.Parallel()
	h, up := newWorkspaceHarness(t)
	addCustom(h, "/**", store.Injection{Scheme: store.SchemeBearer})
	if r := h.awsDo(workspace.APIHost, wsRequest("GET", "/drive/v3/files", wsPlaceholder, "", "")); r.status != http.StatusOK {
		t.Fatalf("drive: %d %s", r.status, r.body)
	}
	if hits := apiHits(up); len(hits) != 1 || !strings.HasPrefix(hits[0].header.Get("Authorization"), "Bearer ya29.workspace-") || len(h.authorizeCalls()) != 1 {
		t.Fatalf("upstream got %+v", hits)
	}
	checkGoogleRefusal(t, h.awsDo(workspace.APIHost, wsRequest("GET", "/youtube/v3/videos", wsPlaceholder, "", "")), refWorkspacePath)
}

// TestCustomAskRulesKeepWorkspaceHostTerminated: ask rules on a Google
// Workspace host refuse a token that may not use their credential, as on any
// host.
func TestCustomAskRulesKeepWorkspaceHostTerminated(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	addCustom(h, "/**", store.Injection{Scheme: store.SchemeBearer})
	h.state.mu.Lock()
	c := &h.state.creds[len(h.state.creds)-1]
	c.Ask, c.Allow = c.Allow, nil
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = nil
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	if r := h.awsDo(workspace.APIHost, wsRequest("GET", "/youtube/v3/videos", "", "", "")); r.status != http.StatusForbidden || len(up.received()) != 0 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}
