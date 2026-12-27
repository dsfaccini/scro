package keycheck_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/keycheck"
	"github.com/dsfaccini/scro/proxy/internal/presets"
)

func newTestChecker(t *testing.T, handler http.Handler) (*keycheck.Checker, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "keycheck-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"api.github.com", "api.cloudflare.com", "api.openai.com", "api.anthropic.com", "api.refuseless.com", "api.orcarouter.ai", "api.vultr.com", "api.e2b.app", "slack.com", "api.polar.sh", "sts.amazonaws.com", "evil.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	addr := srv.Listener.Addr().String()
	c := keycheck.New(keycheck.Options{
		UpstreamRoots: pool,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		Now: func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) },
	})
	return c, srv.Close
}

func TestGitHub(t *testing.T) {
	c, closeSrv := newTestChecker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") == "token ghp_good" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"login":"octocat"}`))
			return
		}
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
	}))
	defer closeSrv()

	ok := c.Check(context.Background(), keycheck.Input{Preset: "github", Secret: []byte("ghp_good")})
	if ok.Status != keycheck.StatusOK || ok.Summary != "Valid for GitHub user octocat." {
		t.Fatalf("valid github = %+v", ok)
	}
	bad := c.Check(context.Background(), keycheck.Input{Preset: "github", Secret: []byte("ghp_bad")})
	if bad.Status != keycheck.StatusFailed || !strings.Contains(bad.Summary, "401") {
		t.Fatalf("bad github = %+v", bad)
	}
}

func TestCloudflareWorkersAI(t *testing.T) {
	c, closeSrv := newTestChecker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/client/v4/accounts":
			if auth == "Bearer cf_user_only" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000}]}`))
				return
			}
			if auth == "Bearer cf_bad" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000}]}`))
				return
			}
			if auth == "Bearer cf_multi" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","name":"Acme"},{"id":"9a7806061c88ada191ed06f989cc3dac","name":"Staging"}]}`))
				return
			}
			if auth == "Bearer cf_truncated" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","name":"Acme"}],"result_info":{"total_count":2}}`))
				return
			}
			if auth == "Bearer cf_multi_malformed" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","name":"Acme"},{"id":"not-32-hex","name":"Other"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4","name":"Acme"}]}`))
		case "/client/v4/accounts/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4/tokens/verify":
			_, _ = w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
		case "/client/v4/user/tokens/verify":
			if auth == "Bearer cf_user_only" {
				_, _ = w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000}]}`))
		case "/client/v4/accounts/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4/ai/models/search":
			if auth == "Bearer cf_no_ai" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer closeSrv()

	aiPage, err := presets.Cloudflare().RequestSecretPage([]byte(`{"permissions":[{"key":"workers_ai","type":"read"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	good := c.Check(context.Background(), keycheck.Input{Preset: "cloudflare", Secret: []byte("cf_good"), SecretPage: aiPage})
	if good.Status != keycheck.StatusOK || !strings.Contains(good.Summary, "Acme") || !strings.Contains(good.Summary, "Workers AI") {
		t.Fatalf("good cloudflare = %+v", good)
	}
	if len(good.Accounts) != 1 || good.Accounts[0].ID != "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4" || good.Accounts[0].Name != "Acme" {
		t.Fatalf("good cloudflare accounts = %+v", good.Accounts)
	}

	// Missing Workers AI permission fails and names Workers AI + code 10000, still reporting its account.
	noAI := c.Check(context.Background(), keycheck.Input{Preset: "cloudflare", Secret: []byte("cf_no_ai"), Env: []string{"CLOUDFLARE_WORKERS_AI_API_TOKEN"}})
	if noAI.Status != keycheck.StatusFailed || !strings.Contains(noAI.Summary, "Workers AI") || !strings.Contains(noAI.Summary, "code 10000") || len(noAI.Accounts) != 1 {
		t.Fatalf("noAI cloudflare = %+v", noAI)
	}

	// Multi-account token returns all accounts; truncated single-item page clears Accounts.
	multi := c.Check(context.Background(), keycheck.Input{Preset: "cloudflare", Secret: []byte("cf_multi")})
	if multi.Status != keycheck.StatusOK || len(multi.Accounts) != 2 {
		t.Fatalf("multi cloudflare = %+v", multi)
	}
	trunc := c.Check(context.Background(), keycheck.Input{Preset: "cloudflare", Secret: []byte("cf_truncated")})
	if trunc.Status != keycheck.StatusOK || len(trunc.Accounts) != 0 {
		t.Fatalf("truncated cloudflare = %+v", trunc)
	}
	multiMalformed := c.Check(context.Background(), keycheck.Input{Preset: "cloudflare", Secret: []byte("cf_multi_malformed")})
	if multiMalformed.Status != keycheck.StatusOK || len(multiMalformed.Accounts) != 0 {
		t.Fatalf("multi malformed cloudflare = %+v", multiMalformed)
	}

	// User-owned token verified via /user/tokens/verify.
	userTok := c.Check(context.Background(), keycheck.Input{Preset: "cloudflare", Secret: []byte("cf_user_only")})
	if userTok.Status != keycheck.StatusOK || len(userTok.Accounts) != 0 {
		t.Fatalf("user cloudflare = %+v", userTok)
	}

	// Invalid token fails with no accounts.
	bad := c.Check(context.Background(), keycheck.Input{Preset: "cloudflare", Secret: []byte("cf_bad")})
	if bad.Status != keycheck.StatusFailed || !strings.Contains(bad.Summary, "code 10000") || len(bad.Accounts) != 0 {
		t.Fatalf("bad cloudflare = %+v", bad)
	}
}

func TestSimpleAndAWSAndUnchecked(t *testing.T) {
	redirectFollowed := false
	c, closeSrv := newTestChecker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "api.openai.com" && r.URL.Path == "/v1/models":
			if r.Header.Get("Authorization") == "Bearer sk-good" {
				_, _ = w.Write([]byte(`{"data":[]}`))
				return
			}
			if r.Header.Get("Authorization") == "Bearer sk-redir" {
				http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case r.Host == "evil.example":
			redirectFollowed = true
			w.WriteHeader(http.StatusOK)
		case r.Host == "api.anthropic.com" && r.URL.Path == "/v1/models":
			if r.Header.Get("x-api-key") == "sk-ant-good" && r.Header.Get("anthropic-version") == "2023-06-01" {
				_, _ = w.Write([]byte(`{"data":[]}`))
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case r.Host == "api.refuseless.com" && r.URL.Path == "/v1/credits":
			if r.Header.Get("Authorization") == "Bearer abl_good" {
				_, _ = w.Write([]byte(`{"object":"credits","available":0}`))
				return
			}
			http.Error(w, `{"error":{"code":"invalid_key"}}`, http.StatusUnauthorized)
		case r.Host == "api.orcarouter.ai" && r.URL.Path == "/v1/models":
			if r.Header.Get("Authorization") == "Bearer sk-orca-good" {
				_, _ = w.Write([]byte(`{"data":[]}`))
				return
			}
			http.Error(w, `{"error":{"message":"Invalid API key"}}`, http.StatusUnauthorized)
		case r.Host == "api.vultr.com" && r.URL.Path == "/v2/account":
			if r.Header.Get("Authorization") == "Bearer vultr-good" {
				_, _ = w.Write([]byte(`{"account":{"name":"test"}}`))
				return
			}
			http.Error(w, `{"error":"Invalid API token.","status":401}`, http.StatusUnauthorized)
		case r.Host == "api.e2b.app" && r.URL.Path == "/v2/sandboxes" && r.URL.RawQuery == "limit=1":
			switch r.Header.Get("X-API-Key") {
			case "e2b_good":
				_, _ = w.Write([]byte(`[]`))
				return
			case "e2b_redir":
				http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
				return
			}
			http.Error(w, `{"code":401,"message":"Invalid API key"}`, http.StatusUnauthorized)
		case r.Host == "api.polar.sh" && r.URL.Path == "/v1/organizations/" && r.URL.RawQuery == "limit=1":
			switch r.Header.Get("Authorization") {
			case "Bearer polar_oat_good":
				_, _ = w.Write([]byte(`{"items":[]}`))
			case "Bearer polar_oat_noscope":
				http.Error(w, `{"error":"insufficient_scope"}`, http.StatusForbidden)
			default:
				http.Error(w, `{"error":"invalid_token"}`, http.StatusUnauthorized)
			}
		case r.Host == "sts.amazonaws.com" && r.Method == http.MethodPost:
			if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/") {
				_, _ = w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer closeSrv()

	if res := c.Check(context.Background(), keycheck.Input{Preset: "openai", Secret: []byte("sk-good")}); res.Status != keycheck.StatusOK {
		t.Fatalf("openai good = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "openai", Secret: []byte("sk-bad")}); res.Status != keycheck.StatusFailed {
		t.Fatalf("openai bad = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "openai", Secret: []byte("sk-redir")}); res.Status != keycheck.StatusFailed || redirectFollowed {
		t.Fatalf("openai redirect = %+v, followed=%v", res, redirectFollowed)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "anthropic", Secret: []byte("sk-ant-good")}); res.Status != keycheck.StatusOK {
		t.Fatalf("anthropic good = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "refuseless", Secret: []byte("abl_good")}); res.Status != keycheck.StatusOK {
		t.Fatalf("refuseless good = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "refuseless", Secret: []byte("abl_bad")}); res.Status != keycheck.StatusFailed {
		t.Fatalf("refuseless bad = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "orcarouter", Secret: []byte("sk-orca-good")}); res.Status != keycheck.StatusOK {
		t.Fatalf("orcarouter good = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "orcarouter", Secret: []byte("sk-orca-bad")}); res.Status != keycheck.StatusFailed {
		t.Fatalf("orcarouter bad = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "vultr", Secret: []byte("vultr-good")}); res.Status != keycheck.StatusOK {
		t.Fatalf("vultr good = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "vultr", Secret: []byte("vultr-bad")}); res.Status != keycheck.StatusFailed {
		t.Fatalf("vultr bad = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "e2b", Secret: []byte("e2b_good")}); res.Status != keycheck.StatusOK {
		t.Fatalf("e2b good = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "e2b", Secret: []byte("e2b_bad")}); res.Status != keycheck.StatusFailed {
		t.Fatalf("e2b bad = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "e2b", Secret: []byte("e2b_redir")}); res.Status != keycheck.StatusFailed || redirectFollowed {
		t.Fatalf("e2b redirect = %+v, followed=%v", res, redirectFollowed)
	}
	// A valid Polar token without organizations:read answers 403.
	for secret, want := range map[string]keycheck.Status{"polar_oat_good": keycheck.StatusOK, "polar_oat_noscope": keycheck.StatusOK, "polar_oat_bad": keycheck.StatusFailed} {
		if res := c.Check(context.Background(), keycheck.Input{Preset: "polar", Secret: []byte(secret)}); res.Status != want {
			t.Fatalf("%s = %+v", secret, res)
		}
	}
	awsSecret := []byte("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	if res := c.Check(context.Background(), keycheck.Input{Preset: "aws", Secret: awsSecret}); res.Status != keycheck.StatusOK || !strings.Contains(res.Summary, "123456789012") {
		t.Fatalf("aws good = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "typesafe", Secret: []byte("ts_any")}); res.Status != keycheck.StatusNotChecked {
		t.Fatalf("typesafe = %+v", res)
	}
	if res := c.Check(context.Background(), keycheck.Input{Preset: "custom", Secret: []byte("any")}); res.Status != keycheck.StatusNotChecked {
		t.Fatalf("custom = %+v", res)
	}
}

// TestSlack: Slack answers 200 for a token it refuses, so ok decides; a token
// of the wrong kind is never sent.
func TestSlack(t *testing.T) {
	sent := 0
	c, closeSrv := newTestChecker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent++
		switch {
		case r.Host != "slack.com" || r.URL.Path != "/api/auth.test" || r.URL.RawQuery != "":
			http.NotFound(w, r)
		case strings.HasSuffix(r.Header.Get("Authorization"), "-good"):
			_, _ = w.Write([]byte(`{"ok":true,"team":"Example","user":"dev-bot","bot_id":"B0EXAMPLE1"}`))
		default:
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
		}
	}))
	defer closeSrv()
	for _, tt := range []struct {
		preset, secret string
		want           keycheck.Result
		sends          int
	}{
		{"slack", "xoxb-1-good", keycheck.Result{Status: keycheck.StatusOK, Summary: "Valid for dev-bot in the Slack workspace Example."}, 1},
		{"slack-user", "xoxp-1-good", keycheck.Result{Status: keycheck.StatusOK, Summary: "Valid for dev-bot in the Slack workspace Example."}, 1},
		{"slack", "xoxb-1-bad", keycheck.Result{Status: keycheck.StatusFailed, Summary: "Slack refused the token (invalid_auth)."}, 1},
		{"slack", "xoxp-1-good", keycheck.Result{Status: keycheck.StatusFailed, Summary: "Not a Slack bot token: a bot token starts with xoxb-."}, 0},
		{"slack-user", "xoxe.xoxp-1-good", keycheck.Result{Status: keycheck.StatusFailed, Summary: "Not a Slack user token: a rotating token expires after 12 hours; use an app with token rotation off."}, 0},
	} {
		sent = 0
		got := c.Check(context.Background(), keycheck.Input{Preset: tt.preset, Secret: []byte(tt.secret)})
		if got.Status != tt.want.Status || got.Summary != tt.want.Summary || sent != tt.sends {
			t.Errorf("%s %s: %+v after %d requests, want %+v after %d", tt.preset, tt.secret, got, sent, tt.want, tt.sends)
		}
	}
}
