package admin

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// assets is the vault page: plain HTML, CSS and JavaScript modules, no build
// step and nothing loaded from another origin.
//
//go:embed assets
var assets embed.FS

// ContentSecurityPolicy is sent on every admin response, page and API alike.
// No inline script or style, no other origin, no framing, and no worker, so
// nothing registers a service worker on the vault's RP ID (C3).
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"connect-src 'self'; worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'"

var assetTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".svg":  "image/svg+xml",
}

// gzipped holds each page asset compressed once, at startup. The page and its
// assets are the same bytes for everyone and hold no secret, so their
// compressed length tells an observer nothing. API answers stay uncompressed:
// one that carries a minted token could leak it through its length.
var gzipped = func() map[string][]byte {
	out := map[string][]byte{}
	entries, err := fs.ReadDir(assets, "assets")
	if err != nil {
		return out
	}
	for _, e := range entries {
		data, err := assets.ReadFile("assets/" + e.Name())
		if err != nil {
			continue
		}
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if _, err := zw.Write(data); err != nil || zw.Close() != nil {
			continue
		}
		out[e.Name()] = buf.Bytes()
	}
	return out
}()

// acceptsGzip reports whether the request's Accept-Encoding takes gzip: a
// gzip or * member whose q is not 0.
func acceptsGzip(r *http.Request) bool {
	for _, member := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(member, ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "gzip" && name != "*" {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(p), "q="); ok {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					q = f
				}
			}
		}
		if q > 0 {
			return true
		}
	}
	return false
}

func setSecurityHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex, nofollow")
}

const robotsTxt = "User-agent: *\nDisallow: /\n"

func (h *Handler) robots(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(robotsTxt)))
	_, _ = w.Write([]byte(robotsTxt))
}

func (h *Handler) page(w http.ResponseWriter, r *http.Request) {
	h.serveAsset(w, r, "index.html")
}

func (h *Handler) favicon(w http.ResponseWriter, r *http.Request) {
	h.serveAsset(w, r, "favicon.svg")
}

func (h *Handler) asset(w http.ResponseWriter, r *http.Request) {
	h.serveAsset(w, r, r.PathValue("name"))
}

// serveAsset sends a page asset gzipped when the request takes gzip. Nothing
// caches the page, so a phone loads it whole before every passkey tap, and on
// a slow link its size is most of the wait.
func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	contentType, ok := assetTypes[path.Ext(name)]
	data, err := assets.ReadFile("assets/" + name)
	if !ok || err != nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "no such page asset"})
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Vary", "Accept-Encoding")
	if z, ok := gzipped[name]; ok && acceptsGzip(r) {
		w.Header().Set("Content-Encoding", "gzip")
		data = z
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

type presetView struct {
	Name string `json:"name"`
	// Title is the preset's display name.
	Title  string            `json:"title"`
	Allow  []allowlist.Rule  `json:"allow"`
	Ask    []allowlist.Rule  `json:"ask"`
	Deny   []allowlist.Rule  `json:"deny"`
	Inject []store.Injection `json:"inject"`
	Env    []string          `json:"env"`
	// Placeholder is the value the setup lines give each placeholder name;
	// Setup are the preset's own setup lines (D163).
	Placeholder string `json:"placeholder"`
	// PlaceholderFormat is set when a preset defaults to a non-default
	// placeholder format such as "jwt".
	PlaceholderFormat string   `json:"placeholder_format,omitempty"`
	Setup             []string `json:"setup"`
	// HostEnv names the variables whose base URL host the .env import puts in
	// place of the preset's hosts.
	HostEnv []string `json:"host_env"`
	// Gate is the gate the preset's credentials carry, "" for none (C4).
	Gate string `json:"gate"`
	// SecretPage is the provider's page that creates the secret, "" for none.
	SecretPage string `json:"secret_page"`
	// HostParams maps each host param the preset's host templates hold to
	// the pattern its value matches, {} for none: the page fills them in.
	HostParams map[string]string `json:"host_params"`
	// MintNotes are the preset's routes that answer a secret which works
	// without scro, left out for none: the page warns of each
	// (docs/design/websocket.md §8.3).
	MintNotes []presets.MintNote `json:"mint_notes,omitempty"`
}

// presetList serves GET /v1/presets: the templates the page fills a
// credential.put from. A preset holds no secret.
func (h *Handler) presetList(w http.ResponseWriter, _ *http.Request) {
	views := []presetView{}
	for _, p := range presets.All() {
		params := p.HostParams
		if params == nil {
			params = map[string]string{}
		}
		views = append(views, presetView{p.Name, p.Title, p.Allow, nonNilRules(p.Ask), p.Deny, p.Inject, nonNilStrings(p.Env), p.PlaceholderValue(), p.PlaceholderFormat, nonNilStrings(p.Setup), nonNilStrings(p.HostEnv), p.Gate, p.SecretPage, params, p.MintNotes})
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": views})
}
