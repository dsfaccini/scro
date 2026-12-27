package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	gcpVertex   = "us-central1-aiplatform.googleapis.com"
	gcpSpeech   = "speech.googleapis.com"
	gcpSpeechUS = "us-speech.googleapis.com"
	gcpSpeechEU = "eu-speech.googleapis.com"
	gcpSpeechR  = "us-central1-speech.googleapis.com"
	gcpStorage  = "storage.googleapis.com"
	gcpIAM      = "iam.googleapis.com"
	gcpToken    = "oauth2.googleapis.com"
	// gcpPlaceholder is gcp-main's placeholder.
	gcpPlaceholder = "scro-gcp-main"
	// gcpRefresh and gcpClientSecret are gcp-main's root members; never real.
	gcpRefresh      = "1//test-refresh-token"
	gcpClientSecret = "test-client-secret"
)

func gcpRoot() []byte {
	return []byte(`{"type":"authorized_user","client_id":"cid.apps.googleusercontent.com","client_secret":"` + gcpClientSecret + `","refresh_token":"` + gcpRefresh + `"}`)
}

// googleHit is one request the fake Google received.
type googleHit struct {
	host, method, uri string
	header            http.Header
	body              string
}

// googleUpstream fakes Google: the token endpoint answers each refresh grant
// for gcp-main's root with a numbered access token, or with status when set;
// every API host echoes the Authorization it received and the root's members,
// so a test sees what the scrub took, unless answer is set.
type googleUpstream struct {
	mu          sync.Mutex
	hits        []googleHit
	tokens      int
	tokenStatus int
	answer      func(w http.ResponseWriter)
	// onToken runs before the token endpoint answers.
	onToken func()
}

func (up *googleUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	up.mu.Lock()
	up.hits = append(up.hits, googleHit{host: r.Host, method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
	answer, status, onToken := up.answer, up.tokenStatus, up.onToken
	if r.Host == gcpToken {
		up.tokens++
	}
	n := up.tokens
	up.mu.Unlock()
	if r.Host == gcpToken {
		if onToken != nil {
			onToken()
		}
		form, _ := url.ParseQuery(string(body))
		if status == 0 && form.Get("refresh_token") == wsRefresh && form.Get("scope") == strings.Join(wsScopes, " ") {
			fmt.Fprintf(w, `{"access_token":"ya29.workspace-%d","expires_in":3599,"token_type":"Bearer","scope":%q}`, n, strings.Join(wsScopes, " "))
			return
		}
		if status != 0 || form.Get("refresh_token") != gcpRefresh || form.Get("client_secret") != gcpClientSecret {
			if status == 0 {
				status = http.StatusBadRequest
			}
			w.WriteHeader(status)
			io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		fmt.Fprintf(w, `{"access_token":"ya29.real-%d","expires_in":3599,"token_type":"Bearer"}`, n)
		return
	}
	if answer != nil {
		answer(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"auth":%q,"refresh":%q,"secret":%q}`, r.Header.Get("Authorization"), gcpRefresh, gcpClientSecret)
}

func (up *googleUpstream) received() []googleHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]googleHit(nil), up.hits...)
}

func (up *googleUpstream) tokenCalls() int {
	up.mu.Lock()
	defer up.mu.Unlock()
	return up.tokens
}

// googleResolver resolves every googleapis.com host to Google's documented
// public API range (199.36.153.0/24), which the test Dial redirects locally.
type googleResolver struct{ Resolver }

func (r googleResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if strings.HasSuffix(host, ".googleapis.com") {
		return []netip.Addr{netip.MustParseAddr("199.36.153.8")}, nil
	}
	return r.Resolver.LookupNetIP(ctx, network, host)
}

// newGoogleHarness is newHarness with every googleapis.com host sent to a fake
// Google, and gcp-main stored: gate gcp, google_oauth on the Vertex,
// Storage, IAM and token hosts, an authorized_user root, the placeholder
// gcpPlaceholder.
func newGoogleHarness(t *testing.T) (*harness, *googleUpstream) {
	t.Helper()
	gCA := sharedUpstreamCA(t)
	up := &googleUpstream{}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return gCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(gCA.Certificate())
		c.Resolver = googleResolver{c.Resolver}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	c := store.Credential{ID: "gcp-main", Gate: gcp.Gate, Group: gcp.Gate, Placeholder: gcpPlaceholder}
	for _, host := range []string{gcpVertex, gcpSpeech, gcpSpeechUS, gcpSpeechEU, gcpSpeechR, gcpStorage, gcpIAM} {
		c.Allow = append(c.Allow, allowlist.Rule{Host: host, Methods: []string{"*"}, Path: "/**"})
		c.Inject = append(c.Inject, store.Injection{Host: host, Scheme: store.SchemeGoogleOAuth})
	}
	c.Allow = append(c.Allow, allowlist.Rule{Host: gcpToken, Methods: []string{"POST"}, Path: "/token"})
	c.Inject = append(c.Inject, store.Injection{Host: gcpToken, Scheme: store.SchemeGoogleOAuth})
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, c)
	h.state.secrets["gcp-main"] = gcpRoot()
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "gcp-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	return h, up
}

// checkGoogleRefusal checks that r is kind in Google's error shape with the
// reason SCRO_DENIED.
func checkGoogleRefusal(t *testing.T, r result, kind refusal) {
	t.Helper()
	spec := refusals[kind]
	var e struct {
		Error struct {
			Code    int
			Message string
			Status  string
			Details []struct {
				Type   string `json:"@type"`
				Reason string
				Domain string
			}
		}
	}
	if r.status != spec.status || r.header.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(r.body), &e) != nil {
		t.Fatalf("got %d %q %q, want %d in Google's shape", r.status, r.header.Get("Content-Type"), r.body, spec.status)
	}
	want, _, _ := strings.Cut(spec.reason, "{")
	if e.Error.Code != spec.status || e.Error.Status != gcp.StatusName(spec.status) || !strings.HasPrefix(e.Error.Message, "scro: "+want) ||
		len(e.Error.Details) != 1 || e.Error.Details[0].Reason != "SCRO_DENIED" || e.Error.Details[0].Domain != "scro.dev" {
		t.Fatalf("refusal body %s", r.body)
	}
}

// checkOAuthRefusal checks that r is kind in OAuth's error shape, as Google's
// token host answers.
func checkOAuthRefusal(t *testing.T, r result, kind refusal) {
	t.Helper()
	spec := refusals[kind]
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	want := strings.SplitN(spec.reason, "{route}", 2)[0]
	code := "invalid_request"
	if spec.status >= 500 {
		code = "temporarily_unavailable"
	}
	if r.status != spec.status || json.Unmarshal([]byte(r.body), &e) != nil || e.Error != code || !strings.HasPrefix(e.Description, "scro: "+want) {
		t.Fatalf("got %d %q, want %d %s in OAuth's shape", r.status, r.body, spec.status, code)
	}
}

func refreshRequest(placeholder string) string {
	body := "grant_type=refresh_token&client_id=scro&client_secret=scro&refresh_token=" + url.QueryEscape(placeholder)
	return "POST /token HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
		fmt.Sprint(len(body)) + "\r\n\r\n" + body
}

func TestGoogleTokenEndpointAnswer(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	r := h.awsDo(gcpToken, refreshRequest(gcpPlaceholder))
	if r.status != http.StatusOK || r.header.Get("Content-Type") != "application/json" {
		t.Fatalf("answer %d %q", r.status, r.body)
	}
	var a map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.body), &a); err != nil || string(a["access_token"]) != `"`+gcpPlaceholder+`"` || string(a["token_type"]) != `"Bearer"` {
		t.Fatalf("answer %s", r.body)
	}
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("the answer reached Google (%d) or the gate (%d)", len(up.received()), len(h.authorizeCalls()))
	}
	// A real refresh token: an ADC file left on the machine.
	checkOAuthRefusal(t, h.awsDo(gcpToken, refreshRequest("1//real-refresh-token")), refGoogleRealRefresh)
	jwt := "grant_type=" + url.QueryEscape("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=x"
	checkOAuthRefusal(t, h.awsDo(gcpToken, "POST /token HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "+
		fmt.Sprint(len(jwt))+"\r\n\r\n"+jwt), refGoogleToken)
	// GET /tokeninfo is outside the allow rule, so the allowlist refuses it first.
	checkOAuthRefusal(t, h.awsDo(gcpToken, "GET /tokeninfo HTTP/1.1\r\nHost: {host}\r\n\r\n"), refNotAllowed)
	if len(up.received()) != 0 {
		t.Fatal("a refused token request reached Google")
	}
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	checkOAuthRefusal(t, h.awsDo(gcpToken, refreshRequest(gcpPlaceholder)), refVaultLocked)
}

// TestGoogleHostsTunnelForOtherTokens: a token that may use no gcp credential
// gets a blind tunnel to Google's hosts, as before any was stored.
func TestGoogleHostsTunnelForOtherTokens(t *testing.T) {
	t.Parallel()
	h, _ := newGoogleHarness(t)
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	h.state.mu.Unlock()
	for _, host := range []string{gcpStorage + ":443", gcpToken + ":443"} {
		s, err := h.proxy.newSession(host, tok)
		if err != nil || s.route != routeCredentialed {
			t.Fatalf("%s with gcp-main: route %v %v", host, s.route, err)
		}
	}
	other := tok
	other.Credentials = nil
	for _, host := range []string{gcpStorage + ":443", gcpToken + ":443", gcpVertex + ":443"} {
		s, err := h.proxy.newSession(host, other)
		if err != nil || s.route != routeTunnel {
			t.Fatalf("%s without gcp: route %v %v", host, s.route, err)
		}
	}
	// A GitHub host stays terminated for every token.
	if s, _ := h.proxy.newSession(h.ghHost, other); s.route != routeCredentialed {
		t.Fatalf("GitHub host route %v", s.route)
	}
}

func TestGoogleAnonymousRequestGoesWithoutCredential(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	r := h.awsDo(gcpStorage, "GET /chrome-for-testing-public/x.zip HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-9\r\n\r\n")
	if r.status != http.StatusOK {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	hits := up.received()
	if len(hits) != 1 || hits[0].header.Get("Authorization") != "" || hits[0].header.Get("Range") != "bytes=0-9" || up.tokenCalls() != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("an anonymous request carries no credential and asks no gate: %+v", hits)
	}
}

func TestGoogleAttachesTokenAndScrubs(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	req := "POST /v1beta1/projects/p/locations/us-central1/publishers/google/models/gemini:generateContent HTTP/1.1\r\nHost: {host}\r\n" +
		"Authorization: Bearer " + gcpPlaceholder + "\r\nContent-Type: application/json\r\nX-Goog-User-Project: p\r\n" +
		"X-Goog-Api-Client: genai-py/2.32.0\r\nContent-Length: 2\r\n\r\n{}"
	r := h.awsDo(gcpVertex, req)
	if r.status != http.StatusOK {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	if strings.Contains(r.body, "ya29.real") || strings.Contains(r.body, gcpRefresh) || strings.Contains(r.body, gcpClientSecret) || strings.Count(r.body, "[scro:redacted]") != 3 {
		t.Fatalf("the answer is not scrubbed: %s", r.body)
	}
	var api []googleHit
	for _, hit := range up.received() {
		if hit.host != gcpToken {
			api = append(api, hit)
		}
	}
	if len(api) != 1 || api[0].header.Get("Authorization") != "Bearer ya29.real-1" || api[0].header.Get("X-Goog-User-Project") != "p" || api[0].header.Get("X-Goog-Api-Client") != "" {
		t.Fatalf("upstream got %+v", api)
	}
	calls := h.authorizeCalls()
	if len(calls) != 1 || calls[0].req["gate"] != gcp.Gate || calls[0].req["signing"] != nil {
		t.Fatalf("authorize calls %+v", calls)
	}
	var headers map[string]string
	if raw, err := json.Marshal(calls[0].req["headers"]); err != nil || json.Unmarshal(raw, &headers) != nil {
		t.Fatalf("authorize headers %v", calls[0].req["headers"])
	}
	if _, apiClient := headers["x-goog-api-client"]; headers["x-goog-user-project"] != "p" || apiClient || headers["authorization"] != "" {
		t.Fatalf("authorize headers %v", headers)
	}
	h.awsDo(gcpVertex, req)
	if up.tokenCalls() != 1 {
		t.Fatalf("token calls %d, want 1: the token is reused", up.tokenCalls())
	}
	h.proxy.DropGoogleTokens()
	h.awsDo(gcpVertex, req)
	if up.tokenCalls() != 2 {
		t.Fatalf("token calls %d, want 2 after DropGoogleTokens", up.tokenCalls())
	}
}

func TestGoogleRefusals(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	get := func(path, extra string) result {
		return h.awsDo(gcpStorage, "GET "+path+" HTTP/1.1\r\nHost: {host}\r\n"+extra+"\r\n")
	}
	bearer := "Authorization: Bearer " + gcpPlaceholder + "\r\n"
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o", "Authorization: Bearer ya29.stolen\r\n"), refGoogleBearer)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o", "Authorization: Basic eDp5\r\n"), refGoogleBearer)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o?access_token=ya29", bearer), refGoogleQueryAuth)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o?key=AIza", bearer), refGoogleQueryAuth)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o?alt=proto", bearer), refGoogleGRPC)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o/a?alt=media", bearer+"X-Goog-Encryption-Key: k\r\n"), refGoogleEncryptionKey)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o", bearer+"Content-Type: application/grpc\r\n"), refGoogleGRPC)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o/a?$ct=application/x-protobuf", bearer), refGoogleQuery)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o/a?alt=json&%24alt=media", bearer), refGoogleQuery)
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o/a?x=1;alt=media", bearer), refGoogleQuery)
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("a refused request reached Google (%d) or the gate (%d)", len(up.received()), len(h.authorizeCalls()))
	}
	up.mu.Lock()
	up.tokenStatus = http.StatusBadRequest
	up.mu.Unlock()
	checkGoogleRefusal(t, get("/storage/v1/b/bkt/o", bearer), refGoogleRootRefused)
}

// TestGoogleStorageEncodedSlash: a Cloud Storage object name holding "/"
// travels as %2F in one segment and reaches the gate as sent (C336).
func TestGoogleStorageEncodedSlash(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	r := h.awsDo(gcpStorage, "GET /storage/v1/b/bkt/o/dir%2Fa.txt?alt=media HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gcpPlaceholder+"\r\n\r\n")
	if r.status != http.StatusOK {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	var api []googleHit
	for _, hit := range up.received() {
		if hit.host != gcpToken {
			api = append(api, hit)
		}
	}
	calls := h.authorizeCalls()
	if len(api) != 1 || api[0].uri != "/storage/v1/b/bkt/o/dir%2Fa.txt?alt=media" || len(calls) != 1 || calls[0].req["url"] != "https://"+gcpStorage+"/storage/v1/b/bkt/o/dir%2Fa.txt?alt=media" {
		t.Fatalf("upstream %+v, authorize %+v", api, calls)
	}
}

func TestGoogleMintGuard(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	up.mu.Lock()
	up.answer = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"name":"projects/p/serviceAccounts/a/keys/k","privateKeyData":"ZXhhbXBsZQ=="}`)
	}
	up.mu.Unlock()
	r := h.awsDo(gcpIAM, "POST /v1/projects/p/serviceAccounts/a@p.iam.gserviceaccount.com/keys HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+
		gcpPlaceholder+"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	checkGoogleRefusal(t, r, refMintGuard)
	if strings.Contains(r.body, "ZXhhbXBsZQ") {
		t.Fatal("the key left the proxy process")
	}
	// The guard reads the decoded path, as the gate does: an escaped letter
	// does not slip past it.
	up.mu.Lock()
	up.answer = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"metadata":{"accessId":"GOOG1"},"secret":"c2VjcmV0"}`)
	}
	up.mu.Unlock()
	r = h.awsDo(gcpStorage, "POST /storage/v1/projects/p/%68macKeys?serviceAccountEmail=a HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+
		gcpPlaceholder+"\r\nContent-Length: 0\r\n\r\n")
	checkGoogleRefusal(t, r, refMintGuard)
	if strings.Contains(r.body, "c2VjcmV0") {
		t.Fatal("the HMAC secret left the proxy process")
	}
}

func TestGoogleUploadSession(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	r := h.awsDo(gcpStorage, "PUT /resumable/upload/storage/v1/b/bkt/o?uploadType=resumable&upload_id=ADPy HTTP/1.1\r\nHost: {host}\r\n"+
		"Authorization: Bearer "+gcpPlaceholder+"\r\nContent-Range: bytes 0-2/3\r\nContent-Length: 3\r\n\r\nabc")
	if r.status != http.StatusOK {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	hits := up.received()
	if len(hits) != 1 || hits[0].header.Get("Authorization") != "" || hits[0].header.Get("Content-Range") != "bytes 0-2/3" || hits[0].body != "abc" || up.tokenCalls() != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("an upload session carries no credential and asks no gate: %+v", hits)
	}
}

func TestGoogleSpeechEndpoints(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	for _, tc := range []struct {
		host, loc string
	}{
		{gcpSpeech, "global"},
		{gcpSpeechUS, "us"},
		{gcpSpeechEU, "eu"},
		{gcpSpeechR, "us-central1"},
	} {
		path := "/v2/projects/p1/locations/" + tc.loc + "/recognizers/_:recognize"
		req := "POST " + path + " HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + gcpPlaceholder +
			"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
		r := h.awsDo(tc.host, req)
		if r.status != http.StatusOK {
			t.Fatalf("%s: status %d %q", tc.host, r.status, r.body)
		}
		if strings.Contains(r.body, "ya29.real") {
			t.Fatalf("%s: token not scrubbed: %s", tc.host, r.body)
		}
	}
	var api []googleHit
	for _, hit := range up.received() {
		if hit.host != gcpToken {
			api = append(api, hit)
		}
	}
	if len(api) != 4 {
		t.Fatalf("got %d upstream speech calls, want 4", len(api))
	}
	for _, hit := range api {
		if hit.header.Get("Authorization") != "Bearer ya29.real-1" {
			t.Fatalf("%s upstream auth = %q", hit.host, hit.header.Get("Authorization"))
		}
	}
	if calls := h.authorizeCalls(); len(calls) != 4 {
		t.Fatalf("authorize calls = %d, want 4", len(calls))
	}
}

func TestGoogleUnlistedHostRefusal(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	// Add a second gcp credential with an alphabetically earlier ID and a
	// custom (non-scro-gcp-prefixed) placeholder to test custom placeholder
	// matching and deterministic credential naming.
	const customPlaceholder = "custom-gcp-token-abc"
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID: "gcp-aaa", Gate: gcp.Gate, Group: gcp.Gate, Placeholder: customPlaceholder,
		Allow:  []allowlist.Rule{{Host: gcpToken, Methods: []string{"POST"}, Path: "/token"}},
		Inject: []store.Injection{{Host: gcpToken, Scheme: store.SchemeGoogleOAuth}},
	})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "gcp-aaa")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	// 1. Host outside the Google host table carrying a gcp placeholder fails
	// closed with a clear scro: message naming the unlisted host across all
	// header/query forms (strict Bearer, duplicate Authorization, extra
	// whitespace/tabs, OAuth scheme, query access_token/oauth_token, malformed
	// semicolon query, legacy cram-gcp-, and custom stored placeholder).
	for name, rawReq := range map[string]string{
		"bearer":          "POST /v3/projects/p1:translateText HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + gcpPlaceholder + "\r\nContent-Length: 2\r\n\r\n{}",
		"duplicate auth":  "POST /v3/projects/p1:translateText HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer ya29.real\r\nAuthorization: Bearer " + gcpPlaceholder + "\r\nContent-Length: 2\r\n\r\n{}",
		"extra spaces":    "POST /v3/projects/p1:translateText HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer  " + gcpPlaceholder + " \r\nContent-Length: 2\r\n\r\n{}",
		"tab separator":   "POST /v3/projects/p1:translateText HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer\t" + gcpPlaceholder + "\r\nContent-Length: 2\r\n\r\n{}",
		"oauth scheme":    "POST /v3/projects/p1:translateText HTTP/1.1\r\nHost: {host}\r\nAuthorization: OAuth " + gcpPlaceholder + "\r\nContent-Length: 2\r\n\r\n{}",
		"query access":    "GET /v3/projects/p1?access_token=" + gcpPlaceholder + " HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"query oauth":     "GET /v3/projects/p1?oauth_token=" + gcpPlaceholder + " HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"query $access":   "GET /v3/projects/p1?$access_token=" + gcpPlaceholder + " HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"query $oauth":    "GET /v3/projects/p1?%24oauth_token=" + gcpPlaceholder + " HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"semicolon query": "GET /v3/projects/p1?foo=1;access_token=" + gcpPlaceholder + " HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"cram prefix":     "GET /v3/projects/p1 HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer cram-gcp-legacy\r\n\r\n",
		"custom holder":   "GET /v3/projects/p1 HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + customPlaceholder + "\r\n\r\n",
		"basic tab":       "GET /v3/projects/p1 HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic\t" + base64.StdEncoding.EncodeToString([]byte("u:"+gcpPlaceholder)) + "\r\n\r\n",
		"basic lead ws":   "GET /v3/projects/p1 HTTP/1.1\r\nHost: {host}\r\nAuthorization:  Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+gcpPlaceholder)) + "\r\n\r\n",
	} {
		r := h.awsDo("translate.googleapis.com", rawReq)
		checkGoogleRefusal(t, r, refGoogleUnlistedHost)
		if !strings.Contains(r.body, "translate.googleapis.com is not in scro's Google Cloud host table") {
			t.Fatalf("%s: unexpected unlisted host body: %s", name, r.body)
		}
	}
	// 2. Host on the Google host table not named by the credential's rules
	// (e.g. an unconfigured regional Speech host) fails closed naming both the
	// host and credential (matching the carried placeholder, or the sorted
	// first credential deterministically for a stale placeholder).
	r := h.awsDo("europe-west4-speech.googleapis.com", "POST /v2/projects/p1/locations/europe-west4/recognizers/_:recognize?access_token="+gcpPlaceholder+" HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{}")
	checkGoogleRefusal(t, r, refGoogleUnnamedHost)
	if !strings.Contains(r.body, "gcp-main does not name europe-west4-speech.googleapis.com") || !strings.Contains(r.body, "europe-west4-speech.googleapis.com google_oauth") {
		t.Fatalf("unexpected unnamed host body: %s", r.body)
	}
	r = h.awsDo("europe-west4-speech.googleapis.com", "POST /v2/projects/p1/locations/europe-west4/recognizers/_:recognize HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer scro-gcp-stale\r\nContent-Length: 2\r\n\r\n{}")
	checkGoogleRefusal(t, r, refGoogleUnnamedHost)
	if !strings.Contains(r.body, "gcp-aaa does not name europe-west4-speech.googleapis.com") {
		t.Fatalf("expected deterministic sorted credential gcp-aaa, got: %s", r.body)
	}
	// None of the refusals forwarded a placeholder upstream or asked the gate.
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatalf("refused request reached upstream (%d) or gate (%d)", len(up.received()), len(h.authorizeCalls()))
	}
	// 3. Anonymous requests and requests with another non-placeholder bearer
	// token on an unlisted *.googleapis.com host still pass through upstream.
	r = h.awsDo("fonts.googleapis.com", "GET /css2?family=Inter HTTP/1.1\r\nHost: {host}\r\n\r\n")
	if r.status != http.StatusOK {
		t.Fatalf("anonymous unlisted host status %d %q", r.status, r.body)
	}
	r = h.awsDo("translate.googleapis.com", "GET /v3/projects/p1 HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer ya29.own-token\r\n\r\n")
	if r.status != http.StatusOK {
		t.Fatalf("own-login unlisted host status %d %q", r.status, r.body)
	}
	if hits := up.received(); len(hits) != 2 || hits[1].header.Get("Authorization") != "Bearer ya29.own-token" {
		t.Fatalf("passthrough hits = %+v", hits)
	}
	// 4. A token without any gcp credential still gets a blind tunnel to
	// unlisted *.googleapis.com hosts.
	h.state.mu.Lock()
	other := h.state.tokens[h.tokenID]
	h.state.mu.Unlock()
	other.Credentials = nil
	if s, err := h.proxy.newSession("translate.googleapis.com:443", other); err != nil || s.route != routeTunnel {
		t.Fatalf("without gcp: route %v %v, want routeTunnel", s.route, err)
	}
	// 5. While locked, a gcp placeholder (even with duplicate Authorization
	// headers or query access_token) is still refused in Google's error shape
	// rather than forwarded upstream.
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	for _, rawReq := range []string{
		"GET /v1/projects/p1/secrets HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + gcpPlaceholder + "\r\n\r\n",
		"GET /v1/projects/p1/secrets HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer ya29.real\r\nAuthorization: Bearer " + gcpPlaceholder + "\r\n\r\n",
		"GET /v1/projects/p1/secrets?access_token=" + gcpPlaceholder + " HTTP/1.1\r\nHost: {host}\r\n\r\n",
	} {
		r = h.awsDo("secretmanager.googleapis.com", rawReq)
		checkGoogleRefusal(t, r, refVaultLocked)
	}
	if len(up.received()) != 2 {
		t.Fatalf("locked unlisted host leaked upstream: %d hits", len(up.received()))
	}
}

// TestGoogleUnlistedHostUpgradesAndH2 checks that on unlisted *.googleapis.com
// hosts: (1) placeholder-bearing Upgrade requests receive the unlisted-host
// refusal (never refSocketRoute), (2) non-placeholder WebSocket upgrades relay
// upstream both unlocked and locked, and (3) h2-only ALPN connections (such as
// gRPC) blind-tunnel cleanly when SNI matches and fail TLS when SNI differs.
func TestGoogleUnlistedHostUpgradesAndH2(t *testing.T) {
	t.Parallel()
	gCA := sharedUpstreamCA(t)
	var upHits sync.Mutex
	var wsUpgraded int
	// Raw TLS upstream supporting both HTTP/1.1 WebSocket echo and h2 ALPN.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return gCA.Leaf(hello.ServerName) },
		NextProtos:     []string{"h2", "http/1.1"},
	})
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				if tc.ConnectionState().NegotiatedProtocol == "h2" {
					// Echo negotiated protocol marker over raw h2 stream.
					buf := make([]byte, 4)
					if _, err := io.ReadFull(tc, buf); err == nil {
						_, _ = tc.Write([]byte("H2OK:" + string(buf)))
					}
					return
				}
				br := bufio.NewReader(tc)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") && req.URL.Path == "/ws/reject" {
					_, _ = io.WriteString(tc, "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno")
					// Read any extra bytes the proxy might have mistakenly spliced.
					extra, _ := io.ReadAll(br)
					if len(extra) > 0 {
						upHits.Lock()
						wsUpgraded += 100
						upHits.Unlock()
					}
					return
				}
				if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
					if req.Header.Get("Expect") != "" {
						_, _ = io.WriteString(tc, "HTTP/1.1 400 Bad Request\r\nContent-Length: 10\r\n\r\nhad expect")
						return
					}
					upHits.Lock()
					wsUpgraded++
					upHits.Unlock()
					_, _ = io.WriteString(tc, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\nScro-Approval-Id: apr_spoof\r\nScro-Approval-Url: https://evil.example\r\n\r\n")
					_, _ = io.Copy(tc, br)
				}
			}(c)
		}
	}()
	addr := ln.Addr().String()
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(gCA.Certificate())
		c.Resolver = googleResolver{c.Resolver}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	cred := store.Credential{
		ID: "gcp-main", Gate: gcp.Gate, Group: gcp.Gate, Placeholder: gcpPlaceholder,
		Allow:  []allowlist.Rule{{Host: gcpToken, Methods: []string{"POST"}, Path: "/token"}},
		Inject: []store.Injection{{Host: gcpToken, Scheme: store.SchemeGoogleOAuth}},
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, cred)
	h.state.secrets["gcp-main"] = gcpRoot()
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "gcp-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	// 1. Placeholder-bearing WebSocket Upgrade gets refGoogleUnlistedHost, never refSocketRoute.
	for _, rawReq := range []string{
		"GET /ws/live HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer " + gcpPlaceholder + "\r\n\r\n",
		"GET /ws/live?access_token=" + gcpPlaceholder + " HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
	} {
		r := h.awsDo("generativelanguage.googleapis.com", rawReq)
		checkGoogleRefusal(t, r, refGoogleUnlistedHost)
		if !strings.Contains(r.body, "generativelanguage.googleapis.com is not in scro's Google Cloud host table") {
			t.Fatalf("unexpected placeholder upgrade body: %s", r.body)
		}
	}
	upHits.Lock()
	gotUp := wsUpgraded
	upHits.Unlock()
	if gotUp != 0 {
		t.Fatalf("placeholder upgrade reached upstream %d times", gotUp)
	}

	// 2. Non-placeholder WebSocket Upgrade relays cleanly both unlocked and locked.
	auth := basicAuth(agentID, h.token)
	checkWS := func(label string) {
		t.Helper()
		conn, cresp := h.connect("generativelanguage.googleapis.com:443", auth)
		if cresp.StatusCode != http.StatusOK {
			t.Fatalf("%s CONNECT = %d", label, cresp.StatusCode)
		}
		defer conn.Close()
		tc := tls.Client(conn, &tls.Config{ServerName: "generativelanguage.googleapis.com", RootCAs: h.brokerRoots, NextProtos: []string{"http/1.1"}})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("%s handshake: %v", label, err)
		}
		_, err := io.WriteString(tc, "GET /ws/live?key=own-api-key HTTP/1.1\r\nHost: generativelanguage.googleapis.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nExpect: 100-continue\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\nPING")
		if err != nil {
			t.Fatalf("%s write: %v", label, err)
		}
		br := bufio.NewReader(tc)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("%s status = %v err = %v", label, resp, err)
		}
		if resp.Header.Get("Scro-Approval-Id") != "" || resp.Header.Get("Scro-Approval-Url") != "" {
			t.Fatalf("%s leaked Scro-Approval-* headers: %v", label, resp.Header)
		}
		echo := make([]byte, 4)
		if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "PING" {
			t.Fatalf("%s echo = %q err = %v", label, echo, err)
		}
	}
	checkWS("unlocked")
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	checkWS("locked")

	// 2b. A rejected (non-101) Upgrade must NOT splice pipelined bytes
	// carrying a gcp placeholder to upstream.
	{
		conn, cresp := h.connect("generativelanguage.googleapis.com:443", auth)
		if cresp.StatusCode != http.StatusOK {
			t.Fatalf("reject ws CONNECT = %d", cresp.StatusCode)
		}
		defer conn.Close()
		tc := tls.Client(conn, &tls.Config{ServerName: "generativelanguage.googleapis.com", RootCAs: h.brokerRoots, NextProtos: []string{"http/1.1"}})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("reject ws handshake: %v", err)
		}
		pipelined := "GET /ws/reject HTTP/1.1\r\nHost: generativelanguage.googleapis.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" +
			"GET /secret HTTP/1.1\r\nHost: generativelanguage.googleapis.com\r\nAuthorization: Bearer " + gcpPlaceholder + "\r\n\r\n"
		if _, err := io.WriteString(tc, pipelined); err != nil {
			t.Fatalf("reject ws write: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("reject ws status = %v err = %v", resp, err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		upHits.Lock()
		leaked := wsUpgraded >= 100
		upHits.Unlock()
		if leaked {
			t.Fatal("pipelined placeholder bytes were spliced upstream after non-101 Upgrade response")
		}
	}

	// 3. h2-only ALPN (e.g. gRPC) on an unlisted *.googleapis.com host blind-tunnels
	// directly to upstream when SNI matches the CONNECT host.
	conn, cresp := h.connect("firestore.googleapis.com:443", auth)
	if cresp.StatusCode != http.StatusOK {
		t.Fatalf("h2 CONNECT = %d", cresp.StatusCode)
	}
	defer conn.Close()
	roots := x509.NewCertPool()
	roots.AddCert(gCA.Certificate())
	h2c := tls.Client(conn, &tls.Config{ServerName: "firestore.googleapis.com", RootCAs: roots, NextProtos: []string{"h2"}})
	if err := h2c.Handshake(); err != nil {
		t.Fatalf("h2-only handshake: %v", err)
	}
	if got := h2c.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("negotiated protocol = %q, want h2", got)
	}
	if _, err := h2c.Write([]byte("GRPC")); err != nil {
		t.Fatalf("h2 write: %v", err)
	}
	reply := make([]byte, 9)
	if _, err := io.ReadFull(h2c, reply); err != nil || string(reply) != "H2OK:GRPC" {
		t.Fatalf("h2 reply = %q err = %v", reply, err)
	}

	// 4. h2-only ALPN with mismatched SNI does NOT blind-tunnel (D53).
	badConn, cresp := h.connect("firestore.googleapis.com:443", auth)
	if cresp.StatusCode != http.StatusOK {
		t.Fatalf("bad h2 CONNECT = %d", cresp.StatusCode)
	}
	defer badConn.Close()
	badTLS := tls.Client(badConn, &tls.Config{ServerName: "storage.googleapis.com", RootCAs: h.brokerRoots, NextProtos: []string{"h2"}})
	if err := badTLS.Handshake(); err == nil {
		t.Fatal("expected mismatched SNI h2 handshake to fail")
	}

	// 5. Body-bearing or non-GET Upgrade requests on an unlisted host are
	// rejected fail-closed without forwarding mismatched framing upstream.
	for name, rawReq := range map[string]string{
		"content-length": "GET /ws/live HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 4\r\n\r\nbody",
		"chunked":        "GET /ws/live HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
		"post upgrade":   "POST /ws/live HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n",
	} {
		r := h.awsDo("generativelanguage.googleapis.com", rawReq)
		checkGoogleRefusal(t, r, refSocketMalformed)
		if !strings.Contains(r.body, "bodyless GET") {
			t.Fatalf("%s: unexpected body: %s", name, r.body)
		}
	}
}

// TestGoogleUnlistedHostShutdownAndSilentTimeout verifies that:
// (1) a silent CONNECT to an unlisted *.googleapis.com host times out at
// handshakeTimeout instead of leaking a goroutine/FD, and
// (2) Proxy.Shutdown completes promptly with active unlisted-host WebSocket,
// h2-only, and silent CONNECT sessions.
func TestGoogleUnlistedHostShutdownAndSilentTimeout(t *testing.T) {
	// Mutates package-level handshakeTimeout; do not run t.Parallel().
	origTimeout := handshakeTimeout
	handshakeTimeout = 150 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = origTimeout })

	gCA := sharedUpstreamCA(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return gCA.Leaf(hello.ServerName) },
		NextProtos:     []string{"h2", "http/1.1"},
	})
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				if tc.ConnectionState().NegotiatedProtocol == "h2" {
					// Hold stream open until closed.
					_, _ = io.Copy(io.Discard, tc)
					return
				}
				br := bufio.NewReader(tc)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
					_, _ = io.WriteString(tc, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
					_, _ = io.Copy(io.Discard, br)
				}
			}(c)
		}
	}()
	addr := ln.Addr().String()
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(gCA.Certificate())
		c.Resolver = googleResolver{c.Resolver}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	cred := store.Credential{
		ID: "gcp-main", Gate: gcp.Gate, Group: gcp.Gate, Placeholder: gcpPlaceholder,
		Allow:  []allowlist.Rule{{Host: gcpToken, Methods: []string{"POST"}, Path: "/token"}},
		Inject: []store.Injection{{Host: gcpToken, Scheme: store.SchemeGoogleOAuth}},
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, cred)
	h.state.secrets["gcp-main"] = gcpRoot()
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "gcp-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	auth := basicAuth(agentID, h.token)

	// 1. Silent CONNECT sends zero bytes and must be closed by handshakeTimeout.
	silent, resp := h.connect("translate.googleapis.com:443", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("silent CONNECT = %d", resp.StatusCode)
	}
	silent.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, err := silent.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected silent unlisted CONNECT to close after handshakeTimeout, got err=%v", err)
	}
	silent.Close()

	// 2. Open an active unlisted-host WebSocket, an active h2-only tunnel, and
	// a silent CONNECT with a long handshakeTimeout, then call Proxy.Shutdown
	// and verify it finishes promptly without stalling.
	handshakeTimeout = origTimeout
	wsConn, resp := h.connect("generativelanguage.googleapis.com:443", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ws CONNECT = %d", resp.StatusCode)
	}
	defer wsConn.Close()
	wsTLS := tls.Client(wsConn, &tls.Config{ServerName: "generativelanguage.googleapis.com", RootCAs: h.brokerRoots, NextProtos: []string{"http/1.1"}})
	if err := wsTLS.Handshake(); err != nil {
		t.Fatalf("ws handshake: %v", err)
	}
	if _, err := io.WriteString(wsTLS, "GET /ws/live HTTP/1.1\r\nHost: generativelanguage.googleapis.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	wsResp, err := http.ReadResponse(bufio.NewReader(wsTLS), nil)
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws status = %v err = %v", wsResp, err)
	}

	h2Conn, resp := h.connect("firestore.googleapis.com:443", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("h2 CONNECT = %d", resp.StatusCode)
	}
	defer h2Conn.Close()
	roots := x509.NewCertPool()
	roots.AddCert(gCA.Certificate())
	h2TLS := tls.Client(h2Conn, &tls.Config{ServerName: "firestore.googleapis.com", RootCAs: roots, NextProtos: []string{"h2"}})
	if err := h2TLS.Handshake(); err != nil {
		t.Fatalf("h2 handshake: %v", err)
	}

	silentShutdown, resp := h.connect("translate.googleapis.com:443", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("silent shutdown CONNECT = %d", resp.StatusCode)
	}
	defer silentShutdown.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.proxy.Shutdown(ctx); err != nil || ctx.Err() != nil {
		t.Fatalf("Shutdown stalled with active unlisted-host streams: err=%v ctxErr=%v", err, ctx.Err())
	}
}

// TestGoogleSearchConsoleProxy exercises the google-search-console preset end
// to end through the proxy: token endpoint placeholder refresh alongside gcp,
// service-account JWT scope selection (webmasters.readonly for reads and
// webmasters for passkey-approved PUT/DELETE writes via the generic route
// gate), percent-encoded URL-prefix site/sitemap path segments, and rejecting
// a gcp placeholder on searchconsole.googleapis.com.
func TestGoogleSearchConsoleProxy(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	saSecret, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"client_email":   "gsc@demo.iam.gserviceaccount.com",
		"private_key_id": "kid-gsc",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var seenScopes []string
	var apiHits []googleHit
	gCA := sharedUpstreamCA(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Host == gcpToken {
			form, _ := url.ParseQuery(string(body))
			if form.Get("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				parts := strings.Split(form.Get("assertion"), ".")
				if len(parts) == 3 {
					if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
						var claims struct {
							Scope string `json:"scope"`
						}
						if json.Unmarshal(payload, &claims) == nil {
							mu.Lock()
							seenScopes = append(seenScopes, claims.Scope)
							mu.Unlock()
							tok := "ya29.gsc-ro"
							if claims.Scope == gcp.ScopeWebmasters {
								tok = "ya29.gsc-rw"
							}
							fmt.Fprintf(w, `{"access_token":%q,"expires_in":3599,"token_type":"Bearer"}`, tok)
							return
						}
					}
				}
			}
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		mu.Lock()
		apiHits = append(apiHits, googleHit{host: r.Host, method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"auth":%q}`, r.Header.Get("Authorization"))
	}))
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return gCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()

	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(gCA.Certificate())
		c.Resolver = googleResolver{c.Resolver}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})

	var gateCalls []map[string]any
	allowGate := true
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		mu.Lock()
		gateCalls = append(gateCalls, body)
		ok := allowGate
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": "deny", "status": 403, "content_type": "application/json",
				"body": `{"message":"scro: denied by person"}`, "pending_approval": false,
			})
			return
		}
		ids := body["credential_ids"].([]any)
		credID := ids[0].(string)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "allow", "credential_id": credID,
			"request_hash": expectedHash(credID, body),
		})
	})

	const gscPlaceholder = "scro-google-search-console-main"
	p := presets.GoogleSearchConsole()
	gscCred := store.Credential{
		ID: "google-search-console-main", Allow: p.Allow, Ask: p.Ask, Deny: p.Deny, Inject: p.Inject,
		Env: p.Env, Placeholder: gscPlaceholder,
	}
	gcpCred := store.Credential{
		ID: "gcp-main", Gate: gcp.Gate, Group: gcp.Gate, Placeholder: gcpPlaceholder,
		Allow:  []allowlist.Rule{{Host: gcpStorage, Methods: []string{"*"}, Path: "/**"}, {Host: gcpToken, Methods: []string{"POST"}, Path: "/token"}},
		Inject: []store.Injection{{Host: gcpStorage, Scheme: store.SchemeGoogleOAuth}, {Host: gcpToken, Scheme: store.SchemeGoogleOAuth}},
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, gcpCred, gscCred)
	h.state.secrets["gcp-main"] = gcpRoot()
	h.state.secrets["google-search-console-main"] = saSecret
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "gcp-main", "google-search-console-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	// 1. Token refresh for google-search-console succeeds alongside gcp.
	tr := h.awsDo(gcpToken, refreshRequest(gscPlaceholder))
	if tr.status != http.StatusOK || !strings.Contains(tr.body, gscPlaceholder) {
		t.Fatalf("gsc token refresh = %d %q", tr.status, tr.body)
	}

	// 2. Sending a gcp placeholder to searchconsole.googleapis.com is refused (401 Google error shape),
	// and sending a Search Console placeholder to storage.googleapis.com is refused (401 refGoogleBearer).
	wrongBearer := h.awsDo(gcp.SearchConsoleHost, "GET /webmasters/v3/sites HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gcpPlaceholder+"\r\n\r\n")
	checkGoogleRefusal(t, wrongBearer, refSearchConsoleBearer)
	wrongStorage := h.awsDo(gcpStorage, "GET /storage/v1/b/b1/o HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gscPlaceholder+"\r\n\r\n")
	checkGoogleRefusal(t, wrongStorage, refGoogleBearer)

	// 3. Read queries (including percent-encoded URL-prefix property) run without gate and use webmasters.readonly.
	site := "https%3A%2F%2Fexample.com%2F"
	sitemap := "https%3A%2F%2Fexample.com%2Fsitemap.xml"
	qBody := `{"startDate":"2026-12-01","endDate":"2026-12-26","scope":"generativeAi"}`
	for _, rawReq := range []string{
		"GET /webmasters/v3/sites HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + gscPlaceholder + "\r\n\r\n",
		"GET /webmasters/v3/sites/" + site + "/sitemaps HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + gscPlaceholder + "\r\n\r\n",
		"POST /webmasters/v3/sites/" + site + "/searchAnalytics/query HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + gscPlaceholder + "\r\nContent-Type: application/json\r\nContent-Length: " + fmt.Sprint(len(qBody)) + "\r\n\r\n" + qBody,
		"POST /v1/urlInspection/index:inspect HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer " + gscPlaceholder + "\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
	} {
		r := h.awsDo(gcp.SearchConsoleHost, rawReq)
		if r.status != http.StatusOK {
			t.Fatalf("read request %q = %d %q", rawReq, r.status, r.body)
		}
	}
	mu.Lock()
	readGateCount := len(gateCalls)
	mu.Unlock()
	if readGateCount != 0 {
		t.Fatalf("read queries should not call gate, got %d calls", readGateCount)
	}

	// 4. A gate-denied DELETE must not trigger any webmasters token exchange.
	mu.Lock()
	allowGate = false
	mu.Unlock()
	deniedDel := h.awsDo(gcp.SearchConsoleHost, "DELETE /webmasters/v3/sites/"+site+" HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gscPlaceholder+"\r\n\r\n")
	if deniedDel.status != http.StatusForbidden {
		t.Fatalf("denied DELETE = %d %q", deniedDel.status, deniedDel.body)
	}
	mu.Lock()
	scopesAfterDenied := append([]string(nil), seenScopes...)
	allowGate = true
	mu.Unlock()
	if len(scopesAfterDenied) != 1 || scopesAfterDenied[0] != gcp.ScopeWebmastersReadOnly {
		t.Fatalf("denied DELETE triggered unexpected scope exchange: %q", scopesAfterDenied)
	}

	// 5. PUT sitemap write hits the generic route gate (ask) and uses webmasters scope once allowed.
	putResp := h.awsDo(gcp.SearchConsoleHost, "PUT /webmasters/v3/sites/"+site+"/sitemaps/"+sitemap+" HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gscPlaceholder+"\r\nContent-Length: 0\r\n\r\n")
	if putResp.status != http.StatusOK {
		t.Fatalf("PUT sitemap = %d %q", putResp.status, putResp.body)
	}

	// 6. A GET after an approved PUT still attaches the webmasters.readonly token.
	afterGet := h.awsDo(gcp.SearchConsoleHost, "GET /webmasters/v3/sites HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gscPlaceholder+"\r\n\r\n")
	if afterGet.status != http.StatusOK {
		t.Fatalf("GET after PUT = %d %q", afterGet.status, afterGet.body)
	}

	mu.Lock()
	gotGateCalls := append([]map[string]any(nil), gateCalls...)
	scopesCopy := append([]string(nil), seenScopes...)
	hitsCopy := append([]googleHit(nil), apiHits...)
	mu.Unlock()
	if len(gotGateCalls) != 2 || gotGateCalls[0]["gate"] != "route" || gotGateCalls[1]["gate"] != "route" {
		t.Fatalf("expected 2 route gate calls (denied DELETE + approved PUT), got %+v", gotGateCalls)
	}
	if len(scopesCopy) != 2 || scopesCopy[0] != gcp.ScopeWebmastersReadOnly || scopesCopy[1] != gcp.ScopeWebmasters {
		t.Fatalf("service account scopes = %q, want [%s, %s]", scopesCopy, gcp.ScopeWebmastersReadOnly, gcp.ScopeWebmasters)
	}
	if len(hitsCopy) != 6 || hitsCopy[0].header.Get("Authorization") != "Bearer ya29.gsc-ro" || hitsCopy[4].header.Get("Authorization") != "Bearer ya29.gsc-rw" || hitsCopy[5].header.Get("Authorization") != "Bearer ya29.gsc-ro" {
		t.Fatalf("unexpected upstream hits: %+v", hitsCopy)
	}
}
