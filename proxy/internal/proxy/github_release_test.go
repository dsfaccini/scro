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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

type ghReleaseUpstream struct {
	mu      sync.Mutex
	hits    []upstreamHit
	handler func(w http.ResponseWriter, r *http.Request)
}

func (up *ghReleaseUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	up.mu.Lock()
	up.hits = append(up.hits, upstreamHit{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
	fn := up.handler
	up.mu.Unlock()
	if fn != nil {
		fn(w, r)
		return
	}
	w.Header().Set("Location", "https://release-assets.githubusercontent.com/github-production-release-asset-123/456?sp=r&sig=SUPER_SECRET_SIGNED_PARAM")
	w.Header().Set("Set-Cookie", "_gh_sess=secret-cookie; HttpOnly")
	w.WriteHeader(http.StatusFound)
	io.WriteString(w, "<html>redirecting</html>")
}

func (up *ghReleaseUpstream) received() []upstreamHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]upstreamHit(nil), up.hits...)
}

func newGitHubReleaseHarness(t *testing.T, opts ...func(*Config)) (*harness, *ghReleaseUpstream) {
	t.Helper()
	upCA := sharedUpstreamCA(t)
	up := &ghReleaseUpstream{}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	allOpts := append([]func(*Config){func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{"github.com": netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	}}, opts...)
	h := newHarness(t, allOpts...)
	gh := presets.GitHub()
	h.state.creds = []store.Credential{{
		ID:          "github-main",
		Allow:       gh.Allow,
		Deny:        gh.Deny,
		Inject:      gh.Inject,
		Gate:        gh.Gate,
		Env:         gh.Env,
		Placeholder: "scro-github-main",
	}}
	h.state.secrets["github-main"] = []byte("ghp_real_vaulted_secret_token")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = []string{"github-main"}
	h.state.tokens[h.tokenID] = tok
	return h, up
}

func TestPublicGitHubReleaseRedirect(t *testing.T) {
	t.Parallel()

	t.Run("302 and 307 redirects work anonymously without vaulted credential, Authorization, or Cookie and scrub signed query from logs", func(t *testing.T) {
		for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
			h, up := newGitHubReleaseHarness(t)
			wantLoc := "https://release-assets.githubusercontent.com/github-production-release-asset-123/456?sp=r&sv=2025-01-01&sig=TOP_SECRET_SIGNED_TOKEN_987"
			up.handler = func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", wantLoc)
				w.Header().Set("Set-Cookie", "_gh_sess=do-not-forward")
				w.WriteHeader(code)
				io.WriteString(w, "<html><body>redirect</body></html>")
			}

			conn, br := h.terminated("github.com:443")
			defer conn.Close()
			r := raw(t, conn, br,
				"GET /Acme/Tool/releases/download/v1.2.3/tool_linux_amd64.tar.gz HTTP/1.1\r\n"+
					"Host: github.com\r\n"+
					"Authorization: Bearer client-auth-must-not-forward\r\n"+
					"Cookie: user_session=client-cookie-must-not-forward\r\n"+
					"User-Agent: curl/8.10.0\r\n"+
					"Accept: */*\r\n\r\n")

			if r.status != code {
				t.Fatalf("status=%d: got %d, body=%q", code, r.status, r.body)
			}
			if got := r.header.Get("Location"); got != wantLoc {
				t.Fatalf("status=%d: Location = %q, want %q", code, got, wantLoc)
			}
			if got := r.header.Get("Set-Cookie"); got != "" {
				t.Fatalf("status=%d: Set-Cookie must be stripped, got %q", code, got)
			}
			if r.body != "" {
				t.Fatalf("status=%d: expected empty redirect body, got %q", code, r.body)
			}
			if h.state.opens != 0 {
				t.Fatalf("status=%d: vaulted credential was opened %d times, want 0", code, h.state.opens)
			}
			if len(h.authorizeCalls()) != 0 {
				t.Fatalf("status=%d: gate was called %d times, want 0", code, len(h.authorizeCalls()))
			}
			hits := up.received()
			if len(hits) != 1 {
				t.Fatalf("status=%d: upstream hits = %d, want 1", code, len(hits))
			}
			if hits[0].header.Get("Authorization") != "" {
				t.Errorf("status=%d: Authorization leaked upstream: %q", code, hits[0].header.Get("Authorization"))
			}
			if hits[0].header.Get("Cookie") != "" {
				t.Errorf("status=%d: Cookie leaked upstream: %q", code, hits[0].header.Get("Cookie"))
			}
			if hits[0].header.Get("User-Agent") != "curl/8.10.0" {
				t.Errorf("status=%d: User-Agent = %q, want curl/8.10.0", code, hits[0].header.Get("User-Agent"))
			}
			logs := h.logs.String()
			if !strings.Contains(logs, "public GitHub release redirect to https://"+presets.ReleaseAssetsHost) {
				t.Errorf("status=%d: logs missing static redirect reason: %s", code, logs)
			}
			for _, secret := range []string{
				"github-production-release-asset-123/456",
				"TOP_SECRET_SIGNED_TOKEN_987",
				"sig=",
				"sp=r",
				"sv=2025-01-01",
				"client-auth-must-not-forward",
				"client-cookie-must-not-forward",
			} {
				if strings.Contains(logs, secret) {
					t.Errorf("status=%d: logs leaked %q: %s", code, secret, logs)
				}
			}
		}
	})

	t.Run("works while vault is locked and for tokens without a GitHub credential", func(t *testing.T) {
		h, _ := newGitHubReleaseHarness(t)
		h.state.setUnlocked(false)
		tok := h.state.tokens[h.tokenID]
		tok.Credentials = nil
		h.state.tokens[h.tokenID] = tok

		conn, br := h.terminated("github.com:443")
		defer conn.Close()
		r := raw(t, conn, br, "GET /acme/tool/releases/download/v1.0.0%2Bbuild1/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n")
		if r.status != http.StatusFound {
			t.Fatalf("locked/no-gh-cred status = %d, want 302; body = %q", r.status, r.body)
		}
		if h.state.opens != 0 {
			t.Fatalf("opens = %d, want 0", h.state.opens)
		}
	})

	t.Run("blocked agent is still denied", func(t *testing.T) {
		bl := &testBlocks{}
		h, up := newGitHubReleaseHarness(t, func(c *Config) { c.Blocks = bl })
		bl.set(agentID, "", time.Now().Add(time.Hour))

		conn, br := h.terminated("github.com:443")
		defer conn.Close()
		r := raw(t, conn, br, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n")
		if r.status != http.StatusForbidden {
			t.Fatalf("blocked status = %d, want 403; body = %q", r.status, r.body)
		}
		if len(up.received()) != 0 {
			t.Fatalf("blocked request reached upstream")
		}
	})

	t.Run("rejects non-redirect and wrong-host or malformed redirects without logging signed query params", func(t *testing.T) {
		cases := []struct {
			name      string
			status    int
			locations []string
		}{
			{"200 ok", http.StatusOK, nil},
			{"404 not found", http.StatusNotFound, nil},
			{"301 moved permanently", http.StatusMovedPermanently, []string{"https://release-assets.githubusercontent.com/a/b?sig=SECRET_301"}},
			{"303 see other", http.StatusSeeOther, []string{"https://release-assets.githubusercontent.com/a/b?sig=SECRET_303"}},
			{"308 permanent redirect", http.StatusPermanentRedirect, []string{"https://release-assets.githubusercontent.com/a/b?sig=SECRET_308"}},
			{"missing location", http.StatusFound, nil},
			{"duplicate location", http.StatusFound, []string{"https://release-assets.githubusercontent.com/a/b", "https://release-assets.githubusercontent.com/c/d"}},
			{"http scheme", http.StatusFound, []string{"http://release-assets.githubusercontent.com/a/b?sig=SECRET_HTTP"}},
			{"relative location", http.StatusFound, []string{"/login?token=SECRET_REL"}},
			{"objects host", http.StatusFound, []string{"https://objects.githubusercontent.com/a/b?sig=SECRET_OBJECTS"}},
			{"subdomain host", http.StatusFound, []string{"https://sub.release-assets.githubusercontent.com/a/b?sig=SECRET_SUB"}},
			{"lookalike suffix", http.StatusFound, []string{"https://release-assets.githubusercontent.com.evil.example/a/b?sig=SECRET_EVIL"}},
			{"non-443 port", http.StatusFound, []string{"https://release-assets.githubusercontent.com:8443/a/b?sig=SECRET_PORT"}},
			{"userinfo", http.StatusFound, []string{"https://user:pass@release-assets.githubusercontent.com/a/b?sig=SECRET_USER"}},
			{"fragment", http.StatusFound, []string{"https://release-assets.githubusercontent.com/a/b?sig=SECRET_FRAG#x"}},
			{"bare trailing fragment", http.StatusFound, []string{"https://release-assets.githubusercontent.com/a/b#"}},
			{"trailing dot host", http.StatusFound, []string{"https://release-assets.githubusercontent.com./a/b?sig=SECRET_DOT"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h, up := newGitHubReleaseHarness(t)
				up.handler = func(w http.ResponseWriter, r *http.Request) {
					for _, loc := range tc.locations {
						w.Header().Add("Location", loc)
					}
					w.WriteHeader(tc.status)
					io.WriteString(w, "nope")
				}
				conn, br := h.terminated("github.com:443")
				defer conn.Close()
				r := raw(t, conn, br, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n")
				if r.status != http.StatusForbidden {
					t.Fatalf("status = %d, want 403; body = %q", r.status, r.body)
				}
				if !strings.Contains(r.body, "scro:") || !strings.Contains(r.body, presets.ReleaseAssetsHost) {
					t.Fatalf("body = %q, want scro refusal naming %s", r.body, presets.ReleaseAssetsHost)
				}
				logs := h.logs.String()
				if strings.Contains(logs, "SECRET_") || strings.Contains(logs, "sig=") {
					t.Errorf("rejection logs leaked signed query string: %s", logs)
				}
			})
		}
		// Also test validateGitHubReleaseRedirect directly for raw backslash / control chars that net/http's client rejects earlier.
		for _, badLoc := range []string{
			`https://release-assets.githubusercontent.com\@evil.example/a/b?sig=SECRET_BS`,
			"https://release-assets.githubusercontent.com/a/b\r\nX-Injected: 1",
		} {
			resp := &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {badLoc}}}
			if _, detail, ok := validateGitHubReleaseRedirect(resp); ok || strings.Contains(detail, "SECRET_") {
				t.Errorf("validateGitHubReleaseRedirect(%q) = ok:%v detail:%q, want rejected without secret", badLoc, ok, detail)
			}
		}
	})

	t.Run("rejects non-matching routes, methods, queries, bodies, and traversal; keeps git smart HTTP gated", func(t *testing.T) {
		h, up := newGitHubReleaseHarness(t)
		up.handler = func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, "git-ok")
		}

		badRequests := []struct {
			name       string
			method     string
			rawReq     string
			wantStatus int
		}{
			{"POST release download", http.MethodPost, "POST /acme/tool/releases/download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", http.StatusForbidden},
			{"HEAD release download", http.MethodHead, "HEAD /acme/tool/releases/download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"GET with query", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz?foo=1 HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"GET with bare ?", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz? HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"GET with body", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\nContent-Length: 4\r\n\r\nbody", http.StatusBadRequest},
			{"latest download route", http.MethodGet, "GET /acme/tool/releases/latest/download/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"archive route", http.MethodGet, "GET /acme/tool/archive/refs/tags/v1.0.0.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"extra segment", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz/extra HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"trailing slash", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz/ HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"double slash", http.MethodGet, "GET /acme/tool/releases//download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"dotdot segment", http.MethodGet, "GET /acme/tool/releases/download/../tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"encoded slash", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/a%2fb HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"encoded dot", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/%2e%2e HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"uppercase Releases", http.MethodGet, "GET /acme/tool/Releases/download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\n\r\n", http.StatusForbidden},
			{"method override", http.MethodGet, "GET /acme/tool/releases/download/v1.0.0/tool.tar.gz HTTP/1.1\r\nHost: github.com\r\nX-HTTP-Method-Override: POST\r\n\r\n", http.StatusBadRequest},
		}
		for _, tc := range badRequests {
			conn, br := h.terminated("github.com:443")
			if _, err := io.WriteString(conn, tc.rawReq); err != nil {
				t.Fatal(err)
			}
			r := readResult(t, br, tc.method)
			conn.Close()
			if r.status != tc.wantStatus {
				t.Errorf("%s: status = %d, want %d; body = %q", tc.name, r.status, tc.wantStatus, r.body)
			}
		}
		if len(up.received()) != 0 {
			t.Fatalf("none of the rejected requests should reach upstream, got %d hits", len(up.received()))
		}

		// Git smart HTTP still goes through the GitHub gate and attaches the vaulted token.
		conn, br := h.terminated("github.com:443")
		defer conn.Close()
		r := raw(t, conn, br, "GET /acme/tool.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: github.com\r\n\r\n")
		if r.status != http.StatusOK {
			t.Fatalf("git info/refs status = %d, want 200; body = %q", r.status, r.body)
		}
		if len(h.authorizeCalls()) != 1 {
			t.Fatalf("git info/refs authorizeCalls = %d, want 1", len(h.authorizeCalls()))
		}
		if h.state.opens != 1 {
			t.Fatalf("git info/refs opens = %d, want 1", h.state.opens)
		}
		hits := up.received()
		if len(hits) != 1 || !strings.HasPrefix(hits[0].header.Get("Authorization"), "Basic ") {
			t.Fatalf("git info/refs upstream Authorization missing Basic credential: %+v", hits)
		}
	})

	t.Run("GET /v1/setup-lines gates release-assets.githubusercontent.com behind X-Scro-No-Proxy-Hosts: 1 and omits it on stored credential overlap", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.Keys = testKeys{}; c.CAHash = "a1b2c3d4" })
		readLines := func(extraHeader string) []string {
			t.Helper()
			conn, br := h.terminated(agentHostName + ":443")
			defer conn.Close()
			r := raw(t, conn, br, "GET /v1/setup-lines HTTP/1.1\r\nHost: "+agentHostName+"\r\n"+extraHeader+"\r\n")
			if r.status != http.StatusOK {
				t.Fatalf("GET /v1/setup-lines status = %d, body = %q", r.status, r.body)
			}
			var out struct {
				Lines []string `json:"lines"`
			}
			if err := json.Unmarshal([]byte(r.body), &out); err != nil {
				t.Fatalf("unmarshal setup-lines: %v", err)
			}
			return out.Lines
		}
		hasNoProxyEntry := func(lines []string, entry string) bool {
			for _, l := range lines {
				if strings.HasPrefix(l, "export NO_PROXY=") {
					return strings.Contains(","+strings.TrimPrefix(l, "export NO_PROXY=")+",", ","+entry+",")
				}
			}
			return false
		}
		// Already-released CLIs send no opt-in header and must not receive hyphenated NO_PROXY hostnames.
		if legacyLines := readLines(""); hasNoProxyEntry(legacyLines, presets.ReleaseAssetsHost) {
			t.Fatalf("expected %s omitted without opt-in header: %q", presets.ReleaseAssetsHost, legacyLines)
		}
		// Updated CLIs send X-Scro-No-Proxy-Hosts: 1 and receive release-assets.githubusercontent.com.
		lines := readLines(noProxyHostsHeader + ": 1\r\n")
		if !hasNoProxyEntry(lines, presets.ReleaseAssetsHost) {
			t.Fatalf("expected %s in setup-lines NO_PROXY with opt-in header: %q", presets.ReleaseAssetsHost, lines)
		}

		// A legacy stored credential on a subdomain omits release-assets.githubusercontent.com even with opt-in.
		h.state.creds = append(h.state.creds, store.Credential{
			ID:     "legacy-cdn",
			Allow:  []allowlist.Rule{{Host: "sub." + presets.ReleaseAssetsHost, Methods: []string{"GET"}, Path: "/**"}},
			Deny:   []allowlist.Rule{},
			Inject: []store.Injection{{Host: "sub." + presets.ReleaseAssetsHost, Scheme: store.SchemeBearer}},
		})
		lines = readLines(noProxyHostsHeader + ": 1\r\n")
		if hasNoProxyEntry(lines, presets.ReleaseAssetsHost) {
			t.Fatalf("expected %s omitted when a stored credential overlaps it: %q", presets.ReleaseAssetsHost, lines)
		}
	})
}
