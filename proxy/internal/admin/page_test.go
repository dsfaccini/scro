package admin_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
)

func (e *env) get(path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func checkSecurityHeaders(t *testing.T, path string, rec *httptest.ResponseRecorder) {
	t.Helper()
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "worker-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("%s: CSP %q lacks %q", path, csp, want)
		}
	}
	if strings.Contains(csp, "unsafe") || strings.Contains(csp, "http") || strings.Contains(csp, "*") {
		t.Errorf("%s: CSP %q allows inline code or another origin", path, csp)
	}
	for k, want := range map[string]string{
		"Referrer-Policy":        "no-referrer",
		"X-Content-Type-Options": "nosniff",
		"X-Robots-Tag":           "noindex, nofollow",
		"Cache-Control":          "no-store",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s: %s = %q, want %q", path, k, got, want)
		}
	}
}

func TestPageServedWithSecurityHeaders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := e.get("/")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("GET / = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	checkSecurityHeaders(t, "/", rec)
	page := rec.Body.String()
	if !strings.Contains(page, "No agent needs this code.") {
		t.Error("the setup section lacks its warning")
	}
	// Every asset the page references is served with its content type.
	refs := regexp.MustCompile(`(?:src|href)="(/assets/[^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(refs) < 2 {
		t.Fatalf("page references %d assets, want the script and the stylesheet", len(refs))
	}
	for _, m := range refs {
		a := e.get(m[1])
		if a.Code != http.StatusOK || a.Header().Get("Content-Type") == "" || a.Body.Len() == 0 {
			t.Errorf("GET %s = %d %q", m[1], a.Code, a.Header().Get("Content-Type"))
		}
		checkSecurityHeaders(t, m[1], a)
	}
	if a := e.get("/favicon.svg"); a.Code != http.StatusOK || a.Header().Get("Content-Type") != "image/svg+xml" || a.Body.Len() == 0 {
		t.Errorf("GET /favicon.svg = %d %q", a.Code, a.Header().Get("Content-Type"))
	} else {
		checkSecurityHeaders(t, "/favicon.svg", a)
	}
	if a := e.get("/assets/vault.js"); a.Code != http.StatusOK || a.Header().Get("Content-Type") != "text/javascript; charset=utf-8" {
		t.Errorf("GET /assets/vault.js = %d %q", a.Code, a.Header().Get("Content-Type"))
	}
	for _, p := range []string{"/assets/missing.js", "/assets/..%2fpage.go", "/index.html", "/assets/"} {
		if a := e.get(p); a.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, a.Code)
		}
	}
	checkSecurityHeaders(t, "/v1/status", e.get("/v1/status"))
}

func TestRobotsTxt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := e.get("/robots.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/plain; charset=utf-8", got)
	}
	if got := rec.Body.String(); got != "User-agent: *\nDisallow: /\n" {
		t.Errorf("body = %q, want User-agent: *\\nDisallow: /\\n", got)
	}
	checkSecurityHeaders(t, "/robots.txt", rec)
}

// The page preloads every module app.js reaches through its imports, so the
// browser fetches them beside app.js instead of a round trip after it.
func TestPagePreloadsEveryModule(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := e.get("/").Body.String()
	preloaded := map[string]bool{}
	for _, m := range regexp.MustCompile(`<link rel="modulepreload" href="/assets/([^"]+)">`).FindAllStringSubmatch(page, -1) {
		preloaded[m[1]] = true
	}
	imports := regexp.MustCompile(`(?m)(?:^import|^\} from| from) "\./([^"]+)"`)
	reached := map[string]bool{}
	queue := []string{"app.js"}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		src := e.get("/assets/" + name)
		if src.Code != http.StatusOK {
			t.Fatalf("GET /assets/%s = %d", name, src.Code)
		}
		for _, m := range imports.FindAllStringSubmatch(src.Body.String(), -1) {
			if !reached[m[1]] {
				reached[m[1]] = true
				queue = append(queue, m[1])
			}
		}
	}
	if len(reached) == 0 {
		t.Fatal("app.js imports no module")
	}
	for name := range reached {
		if !preloaded[name] {
			t.Errorf("app.js imports %s, which the page does not preload", name)
		}
	}
	for name := range preloaded {
		if !reached[name] {
			t.Errorf("the page preloads %s, which app.js does not import", name)
		}
	}
}

func (e *env) getWith(path, acceptEncoding string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Accept-Encoding", acceptEncoding)
	e.h.ServeHTTP(rec, req)
	return rec
}

// The page and its assets go out gzipped to a browser that takes gzip, the
// same bytes once decompressed; API answers never do.
func TestPageAssetsGzipped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, p := range []string{"/", "/assets/app.js", "/assets/style.css", "/assets/vault.js"} {
		plain := e.get(p)
		if plain.Header().Get("Content-Encoding") != "" {
			t.Errorf("GET %s without Accept-Encoding: Content-Encoding %q", p, plain.Header().Get("Content-Encoding"))
		}
		z := e.getWith(p, "gzip, deflate, br")
		if z.Code != http.StatusOK || z.Header().Get("Content-Encoding") != "gzip" || z.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatalf("GET %s with gzip = %d, Content-Encoding %q, Vary %q", p, z.Code, z.Header().Get("Content-Encoding"), z.Header().Get("Vary"))
		}
		checkSecurityHeaders(t, p, z)
		if z.Header().Get("Content-Length") != strconv.Itoa(z.Body.Len()) {
			t.Errorf("GET %s: Content-Length %q, body %d bytes", p, z.Header().Get("Content-Length"), z.Body.Len())
		}
		zr, err := gzip.NewReader(z.Body)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, err := io.ReadAll(zr)
		if err != nil || !bytes.Equal(body, plain.Body.Bytes()) {
			t.Errorf("GET %s: the gzipped body does not decompress to the plain one (%v)", p, err)
		}
		if z.Body.Len()*2 > len(body) {
			t.Errorf("GET %s: gzipped %d bytes of %d", p, z.Body.Len(), len(body))
		}
	}
	for _, ae := range []string{"", "identity", "br", "gzip;q=0", "*;q=0"} {
		if got := e.getWith("/assets/app.js", ae).Header().Get("Content-Encoding"); got != "" {
			t.Errorf("Accept-Encoding %q: Content-Encoding %q, want none", ae, got)
		}
	}
	for _, ae := range []string{"GZIP", "*", "br;q=1, gzip;q=0.5"} {
		if got := e.getWith("/assets/app.js", ae).Header().Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Accept-Encoding %q: Content-Encoding %q, want gzip", ae, got)
		}
	}
	for _, p := range []string{"/v1/status", "/v1/presets", "/v1/credentials"} {
		if got := e.getWith(p, "gzip").Header().Get("Content-Encoding"); got != "" {
			t.Errorf("GET %s: Content-Encoding %q, want none on an API answer", p, got)
		}
	}
}

func TestPresetsRoute(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := e.get("/v1/presets")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/presets = %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET /v1/presets Cache-Control = %q, want no-store", cc)
	}
	checkSecurityHeaders(t, "/v1/presets", rec)
	var got struct {
		Presets []json.RawMessage `json:"presets"`
	}
	all := presets.All()
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Presets) != len(all) {
		t.Fatalf("presets = %s", rec.Body.String())
	}
	for i, p := range all {
		ask := p.Ask
		if ask == nil {
			ask = []allowlist.Rule{}
		}
		view := map[string]any{"name": p.Name, "title": p.Title, "allow": p.Allow, "ask": ask, "deny": p.Deny, "inject": p.Inject, "env": p.Env, "placeholder": p.PlaceholderValue(), "setup": append([]string{}, p.Setup...), "host_env": append([]string{}, p.HostEnv...), "gate": p.Gate, "secret_page": p.SecretPage, "host_params": hostParams(p)}
		// A preset with no mint note serves none.
		if len(p.MintNotes) > 0 {
			view["mint_notes"] = p.MintNotes
		}
		want, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		_ = json.Unmarshal(got.Presets[i], &a)
		_ = json.Unmarshal(want, &b)
		ga, _ := json.Marshal(a)
		gb, _ := json.Marshal(b)
		if string(ga) != string(gb) {
			t.Fatalf("GET /v1/presets entry %d returned\n%s\nwant\n%s", i, ga, gb)
		}
		// The vault page reads a mint note by these names.
		if p.Name == "openai" && !strings.Contains(string(got.Presets[i]), `"mint_notes":[{"method":"POST","host":"api.openai.com","path":"/v1/realtime/client_secrets","kind":"capped","seconds":600},`) {
			t.Errorf("GET /v1/presets openai mint notes: %s", got.Presets[i])
		}
	}
}

func hostParams(p presets.Preset) map[string]string {
	if p.HostParams == nil {
		return map[string]string{}
	}
	return p.HostParams
}

// GET /v1/status lists the gates as a sorted array, [] without a gate
// process, and carries no authorizers or authorizer_dashboards member.
func TestStatusGates(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		gates []string
		want  string
	}{{nil, `[]`}, {[]string{"second", "github"}, `["github","second"]`}} {
		e := newEnvWith(t, tt.gates)
		e.setUp()
		_, got := e.do("GET", "/v1/status", nil)
		gates, err := json.Marshal(got["gates"])
		if err != nil || string(gates) != tt.want {
			t.Errorf("gates %v: status gates = %s, want %s", tt.gates, got["gates"], tt.want)
		}
		for _, gone := range []string{"authorizers", "authorizer_dashboards"} {
			if _, ok := got[gone]; ok {
				t.Errorf("status carries %s", gone)
			}
		}
	}
}

// The vault origin publishes no related-origins list, so no other origin
// can use the vault's RP ID (C3), and its CSP lets no page start a worker.
func TestNoWebAuthnRelatedOrigins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, path := range []string{"/.well-known/webauthn", "/.well-known/webauthn/"} {
		rec := e.get(path)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, rec.Code)
		}
		checkSecurityHeaders(t, path, rec)
	}
	if !strings.Contains(admin.ContentSecurityPolicy, "worker-src 'none'") {
		t.Fatalf("CSP %q lets a page start a worker", admin.ContentSecurityPolicy)
	}
}

// GET /v1/status reports SCRO_PROXY_UI_ORIGIN, "" when unset.
func TestStatusUIOrigin(t *testing.T) {
	t.Parallel()
	for _, ui := range []string{"", "https://scro.example.com"} {
		e := newEnv(t)
		e.uiOrigin = ui
		e.open()
		var got map[string]json.RawMessage
		if err := json.Unmarshal(e.get("/v1/status").Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if want, _ := json.Marshal(ui); string(got["ui_origin"]) != string(want) {
			t.Errorf("ui_origin = %s, want %s", got["ui_origin"], want)
		}
	}
}

// providerKeyPages are the only other origins the page names: links, opened in
// a new tab, to where each imported key is replaced (D136). Nothing is loaded
// from them.
var providerKeyPages = map[string]bool{
	"https://platform.openai.com":      true,
	"https://platform.claude.com":      true,
	"https://code.claude.com":          true,
	"https://console.cloud.google.com": true,
	"https://myaccount.google.com":     true,
	"https://console.groq.com":         true,
	"https://console.mistral.ai":       true,
	"https://dashboard.cohere.com":     true,
	"https://openrouter.ai":            true,
	"https://huggingface.co":           true,
	"https://platform.deepseek.com":    true,
	"https://cloud.cerebras.ai":        true,
	"https://app.fireworks.ai":         true,
	"https://api.together.ai":          true,
	"https://deepinfra.com":            true,
	"https://platform.kimi.ai":         true,
	"https://console.x.ai":             true,
	"https://z.ai":                     true,
	"https://platform.minimax.io":      true,
	"https://console.typesafe.ai":      true,
	"https://refuseless.com":           true,
	"https://www.orcarouter.ai":        true,
	"https://logfire.pydantic.dev":     true,
	"https://app.tavily.com":           true,
	"https://tinify.com":               true,
	"https://app.pinecone.io":          true,
	"https://console.aws.amazon.com":   true,
	"https://elevenlabs.io":            true,
	"https://dash.cloudflare.com":      true,
	"https://console.hetzner.com":      true,
	"https://login.tailscale.com":      true,
	"https://railway.com":              true,
	"https://fly.io":                   true,
	"https://api.slack.com":            true,
	"https://my.vultr.com":             true,
	"https://e2b.dev":                  true,
	"https://polar.sh":                 true,
	"https://sandbox.polar.sh":         true,
	"https://fal.ai":                   true,
	"https://vercel.com":               true,
	"https://app.planetscale.com":      true,
	"https://app.scrapecreators.com":   true,
	"https://www.agent37.com":          true,
	"https://fish.audio":               true,
	"https://console.scaleway.com":     true,
	"https://dev.meta.ai":              true,
	"https://www.npmjs.com":            true,
	"https://pypi.org":                 true,
	"https://test.pypi.org":            true,
	"https://crates.io":                true,
	// How each provider limits a key to the vault egress IPs.
	"https://developers.cloudflare.com": true,
	"https://docs.aws.amazon.com":       true,
	"https://docs.npmjs.com":            true,
	"https://docs.vultr.com":            true,
}

// docsOrigin is the one other origin index.html names: the help's link, opened
// in a new tab, to docs/how-it-works.md. Nothing is loaded from it.
const docsOrigin = "https://github.com"

// pullLink is the one place app.js names GitHub: the link to the signed pull
// request, opened in a new tab (C-sentence-approval-form). Nothing is loaded from it.
const pullLink = "href: `https://github.com/${targets.repo}/pull/${targets.pr}`, target: \"_blank\", rel: \"noopener noreferrer\""

// The page loads nothing from another origin and runs no inline code, so the
// CSP above holds without exceptions.
func TestAssetsSelfContained(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir("assets")
	if err != nil {
		t.Fatal(err)
	}
	external := regexp.MustCompile(`(?i)(?:\b[a-z][a-z0-9+.-]*:)?//[a-z0-9-]+(?:\.[a-z0-9-]+)+`)
	everywhere := regexp.MustCompile(`(?i)@import|url\(|\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|\beval\(|new Function|\.toJSON\(`)
	inHTML := regexp.MustCompile(`(?i)\son[a-z]+\s*=|\sstyle\s*=|<style`)
	scriptTag := regexp.MustCompile(`(?i)<script[^>]*>`)
	for _, ent := range entries {
		data, err := os.ReadFile(filepath.Join("assets", ent.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if ent.Name() == "app.js" {
			if n := bytes.Count(data, []byte(pullLink)); n != 1 {
				t.Errorf("app.js holds the pull request link %d times, want 1", n)
			}
			data = bytes.Replace(data, []byte(pullLink), nil, 1)
		}
		for _, m := range external.FindAll(data, -1) {
			named := ent.Name() == "app.js" && providerKeyPages[string(m)] ||
				ent.Name() == "index.html" && string(m) == docsOrigin ||
				ent.Name() == "favicon.svg" && string(m) == "http://www.w3.org"
			if !named {
				t.Errorf("%s holds %q", ent.Name(), m)
			}
		}
		if m := everywhere.Find(data); m != nil {
			t.Errorf("%s holds %q", ent.Name(), m)
		}
		if filepath.Ext(ent.Name()) != ".html" {
			continue
		}
		if m := inHTML.Find(data); m != nil {
			t.Errorf("%s holds %q", ent.Name(), m)
		}
		for _, loc := range scriptTag.FindAllIndex(data, -1) {
			tag := string(data[loc[0]:loc[1]])
			if !strings.Contains(tag, ` src="/assets/`) || !strings.HasPrefix(string(data[loc[1]:]), "</script>") {
				t.Errorf("%s: %q is not an empty script tag loading a page asset", ent.Name(), tag)
			}
		}
	}
}

// A vault that enforces known devices refuses a read without the device's proof, and one refused read ends the
// page's load. So the page must know every route behind readers and approvalReaders.
func TestPageSignsEveryProtectedRead(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("admin.go")
	if err != nil {
		t.Fatal(err)
	}
	app := newEnv(t).get("/assets/app.js").Body.String()
	_, body, found := strings.Cut(app, "function isProtectedVaultPath(")
	if !found {
		t.Fatal("app.js lacks isProtectedVaultPath")
	}
	body, _, _ = strings.Cut(body, "\n}\n")
	literal := regexp.MustCompile(`return /(.+)/\.test\(pathname\);`).FindStringSubmatch(body)
	if literal == nil {
		t.Fatal("isProtectedVaultPath returns no path pattern")
	}
	signed := regexp.MustCompile(strings.ReplaceAll(literal[1], `\/`, "/"))
	routes := regexp.MustCompile(`HandleFunc\("([A-Z]+) ([^"]+)", h\.(?:readers|approvalReaders)\(`).FindAllStringSubmatch(string(source), -1)
	if len(routes) < 20 {
		t.Fatalf("found %d protected routes in admin.go, want at least 20", len(routes))
	}
	for _, route := range routes {
		method, path := route[1], route[2]
		// The function names this one route apart: its siblings take no proof.
		if method == "GET" && path == "/v1/passkey-offers" {
			continue
		}
		if !signed.MatchString(path) {
			t.Errorf("the vault page sends %s %s without the device's proof", method, path)
		}
	}
}
