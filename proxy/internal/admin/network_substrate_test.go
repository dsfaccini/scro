package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
)

func TestStatusNetworkSubstrateOmittedWhenUnset(t *testing.T) {
	e := newEnv(t)
	p, _ := e.setUp()
	e.unlock(p, 3600)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: e.readCookie})
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode status JSON: %v", err)
	}
	if _, present := raw["network_substrate"]; present {
		t.Fatalf("expected network_substrate to be omitted when unset, got %s", string(raw["network_substrate"]))
	}
}

func TestStatusNetworkSubstrateRedactsProxyUserinfoAndHidesFromBootstrap(t *testing.T) {
	proxyURL, err := url.Parse("https://corp-user:supersecretpass@proxy.corp.internal:8443?proxy_token=leak#frag")
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	caInfo := &admin.UpstreamCAInfo{
		Label:     "corp-root-ca.pem",
		CertCount: 2,
		SHA256:    strings.Repeat("a", 64),
	}
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}

	e := fixtureEnv(t, []string{"github", "aws"})
	e.upstreamCA = caInfo
	e.upstreamProxyURL = proxyURL
	e.jwksAllowCIDRs = cidrs
	e.open()
	p, _ := e.setUp()
	e.unlock(p, 3600)

	// Unauthenticated bootstrapView must not expose corporate network metadata.
	savedCookie := e.readCookie
	e.readCookie = ""
	unauth := httptest.NewRecorder()
	e.h.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	e.readCookie = savedCookie
	if unauth.Code != http.StatusOK {
		t.Fatalf("unauth status = %d", unauth.Code)
	}
	if strings.Contains(unauth.Body.String(), "network_substrate") || strings.Contains(unauth.Body.String(), "supersecretpass") {
		t.Fatalf("bootstrap status leaked corporate network substrate: %s", unauth.Body.String())
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: e.readCookie})
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("auth status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"corp-user", "supersecretpass", "@proxy.corp.internal", "proxy_token", "leak", "#frag"} {
		if strings.Contains(body, secret) {
			t.Fatalf("status JSON leaked proxy userinfo %q: %s", secret, body)
		}
	}

	var parsed struct {
		NetworkSubstrate *admin.NetworkSubstrate `json:"network_substrate"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode status JSON: %v", err)
	}
	sub := parsed.NetworkSubstrate
	if sub == nil {
		t.Fatalf("expected network_substrate in authenticated status JSON; body=%s readCookieSet=%v", body, e.readCookie != "")
	}
	if sub.UpstreamProxyURL != "https://proxy.corp.internal:8443" {
		t.Fatalf("upstream_proxy_url = %q, want redacted URL", sub.UpstreamProxyURL)
	}
	if sub.UpstreamCA == nil || sub.UpstreamCA.Label != "corp-root-ca.pem" || sub.UpstreamCA.CertCount != 2 || sub.UpstreamCA.SHA256 != caInfo.SHA256 {
		t.Fatalf("upstream_ca = %+v, want %+v", sub.UpstreamCA, caInfo)
	}
	if len(sub.JWKSAllowCIDRs) != 1 || sub.JWKSAllowCIDRs[0] != "10.20.0.0/16" {
		t.Fatalf("jwks_allow_cidrs = %v, want [10.20.0.0/16]", sub.JWKSAllowCIDRs)
	}
}
