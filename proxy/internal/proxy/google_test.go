package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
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

// googleResolver resolves every googleapis.com host to loopback.
type googleResolver struct{ Resolver }

func (r googleResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if strings.HasSuffix(host, ".googleapis.com") {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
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
	// 1. Host outside the Google host table carrying a gcp placeholder fails
	// closed with a clear scro: message naming the unlisted host.
	r := h.awsDo("translate.googleapis.com", "POST /v3/projects/p1:translateText HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gcpPlaceholder+"\r\nContent-Length: 2\r\n\r\n{}")
	checkGoogleRefusal(t, r, refGoogleUnlistedHost)
	if !strings.Contains(r.body, "translate.googleapis.com is not in scro's Google Cloud host table") {
		t.Fatalf("unexpected unlisted host body: %s", r.body)
	}
	// 2. Host on the Google host table not named by the credential's rules
	// (e.g. an unconfigured regional Speech host) fails closed naming both the
	// host and credential.
	r = h.awsDo("europe-west4-speech.googleapis.com", "POST /v2/projects/p1/locations/europe-west4/recognizers/_:recognize HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gcpPlaceholder+"\r\nContent-Length: 2\r\n\r\n{}")
	checkGoogleRefusal(t, r, refGoogleUnnamedHost)
	if !strings.Contains(r.body, "gcp-main does not name europe-west4-speech.googleapis.com") {
		t.Fatalf("unexpected unnamed host body: %s", r.body)
	}
	// Neither refusal forwarded the placeholder upstream or asked the gate.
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
	// 5. While locked, a gcp placeholder on an unlisted host is still refused
	// in Google's error shape rather than forwarded upstream.
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	r = h.awsDo("secretmanager.googleapis.com", "GET /v1/projects/p1/secrets HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+gcpPlaceholder+"\r\n\r\n")
	checkGoogleRefusal(t, r, refVaultLocked)
	if len(up.received()) != 2 {
		t.Fatalf("locked unlisted host leaked upstream: %d hits", len(up.received()))
	}
}
