package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	seamSecret  = "seam-secret-0123456789abcdef0123456789"
	otherSecret = "other-secret-0123456789abcdef0123456789ab"
	credSecret  = "ghp_vaultedSecretValue0123456789"
	listedQuery = "query($id: ID!) { node(id: $id) { ... on PullRequest { title } } }"
	apiHost     = "api.example.com"
)

type fakeState struct {
	mu       sync.Mutex
	creds    []store.Credential
	retired  []string
	tokens   []store.Token
	trusts   []store.JWTTrust
	unlocked bool
	opens    int
	// secrets holds a credential's secret by id; credSecret for any other.
	secrets map[string]string
}

func (f *fakeState) Tokens() []store.Token {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.Token(nil), f.tokens...)
}

func (f *fakeState) JWTTrusts() []store.JWTTrust {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.JWTTrust(nil), f.trusts...)
}

func (f *fakeState) openCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opens
}

type fakeAudit struct {
	mu      sync.Mutex
	entries []audit.Entry
	fail    bool
}

func (f *fakeAudit) Append(e audit.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("disk full")
	}
	f.entries = append(f.entries, e)
	return nil
}

func (f *fakeAudit) records() []audit.Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.Entry(nil), f.entries...)
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (f *fakeState) Credentials() []store.Credential {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.Credential(nil), f.creds...)
}

func (f *fakeState) IsCredentialRetired(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.retired, id)
}

func (f *fakeState) OpenSecret(c store.Credential) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens++
	if !f.unlocked {
		return nil, proxy.ErrVaultLocked
	}
	if s, ok := f.secrets[c.ID]; ok {
		return []byte(s), nil
	}
	return []byte(credSecret), nil
}

type seen struct {
	method, path, rawQuery, auth, userAgent, contentType string
	body                                                 []byte
}

// fakePasskeys is the passkey list the admin handler last verified.
type fakePasskeys struct {
	mu   sync.Mutex
	list []store.Passkey
	ok   bool
	// enrolled is the passkey a known iPhone is paired with.
	enrolled []byte
}

func (f *fakePasskeys) IOSDeviceEnrolled(id []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(id) > 0 && bytes.Equal(id, f.enrolled)
}

func (f *fakePasskeys) VerifiedPasskeys() ([]store.Passkey, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.list, f.ok
}

func (f *fakePasskeys) set(list []store.Passkey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list, f.ok = list, true
}

type harness struct {
	h          *Handler
	state      *fakeState
	passkeys   *fakePasskeys
	vaultState *fakeVaultState
	audit      *fakeAudit
	clock      *fakeClock
	logs       *bytes.Buffer
	// aws fakes every host of the sigv4 host table (aws_test.go).
	aws *awsUpstream
	// notices are the offers and requests the notice read lists, and
	// passkeyOffers its passkey offer.
	notices       *fakeNotices
	passkeyOffers *fakePasskeyOffers
	// records are the request records the request record read answers for.
	records *requests.Table
	mu      sync.Mutex
	seen    []seen
}

func (hs *harness) upstreamHits() []seen {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return append([]seen(nil), hs.seen...)
}

func (hs *harness) serveUpstream(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	hs.mu.Lock()
	hs.seen = append(hs.seen, seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("User-Agent"), r.Header.Get("Content-Type"), body})
	hs.mu.Unlock()
	switch r.URL.Path {
	case "/repos/o/r":
		w.Header().Set("Location", "https://api.example.com/repos/o/r2")
		w.WriteHeader(http.StatusFound)
	case "/repos/o/r/pulls/2":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Etag", `"`+r.Header.Get("Authorization")+`"`)
		w.Header().Set("Set-Cookie", "session=abc")
		w.Write([]byte(`{"echo":"` + r.Header.Get("Authorization") + `"}`))
	case "/repos/o/r/pulls/3":
		// An encoding the transport did not ask for, so it does not decode it.
		w.Header().Set("Content-Encoding", "br")
		w.Write([]byte("not brotli " + r.Header.Get("Authorization")))
	default:
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}
}

var t0 = time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)

// newHarness takes extra SCRO_PROXY_ variables, such as a fetch budget. Besides
// the github gate, which the GitHub preset names, it serves a second gate,
// other, with fetch paths of its own; github-stray carries a gate with no
// settings. The gate aws has the fetch lists of awsFetchEnv, and every
// amazonaws.com and azure.com host dials the fake AWS upstream.
func newHarness(t *testing.T, env ...string) *harness {
	t.Helper()
	hs := &harness{logs: &bytes.Buffer{}, audit: &fakeAudit{}, clock: &fakeClock{now: t0}, passkeys: &fakePasskeys{}, vaultState: &fakeVaultState{}, aws: &awsUpstream{}, notices: &fakeNotices{}, passkeyOffers: &fakePasskeyOffers{}}
	hs.records = requests.New(hs.clock.Now, 0)
	up := httptest.NewTLSServer(http.HandlerFunc(hs.serveUpstream))
	t.Cleanup(up.Close)
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	awsAddr := startAWSUpstream(t, hs.aws, roots)

	sum := sha256.Sum256([]byte(listedQuery))
	cfg, err := config.Parse(append([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_URL=http://127.0.0.1:9",
		"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
		"SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*,/repos/*/*/pulls/*,/repos/*/*/actions/**,/graphql",
		"SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + hex.EncodeToString(sum[:]),
	}, append(awsFetchEnv, env...)...))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Gates["other"] = config.Gate{ID: "other", FetchPaths: []string{"/repos/*/*"}, FetchGetPerMinute: config.DefaultFetchGetPerMinute}
	rules := func(host string) ([]allowlist.Rule, []store.Injection) {
		return []allowlist.Rule{{Host: host, Methods: []string{"*"}, Path: "/**"}},
			[]store.Injection{{Host: host, Scheme: store.SchemeToken}}
	}
	allow, inject := rules(apiHost)
	downAllow, downInject := rules("down.example.com")
	hs.state = &fakeState{unlocked: true, creds: []store.Credential{
		{
			ID: "github-ro", Gate: "github", Ciphertext: []byte("sealed github-ro"),
			Allow:  append(allow, downAllow...),
			Deny:   []allowlist.Rule{{Host: apiHost, Methods: []string{"*"}, Path: "/repos/*/*/actions/secrets/**"}},
			Inject: append(inject, downInject...),
		},
		{ID: "github-other", Gate: "other", Allow: allow, Inject: inject},
		{ID: "github-stray", Gate: "stray", Allow: allow, Inject: inject},
		{ID: "github-none", Allow: allow, Inject: inject},
		{ID: "other-sigv4", Gate: "other", Allow: allow, Inject: []store.Injection{{Host: apiHost, Scheme: store.SchemeSigV4}}},
	}, secrets: map[string]string{}}
	addAWSCredentials(hs.state)
	upAddr := up.Listener.Addr().String()
	hs.h, err = New(Config{
		Credentials:   hs.state,
		Tokens:        hs.state,
		Notices:       hs.notices,
		PasskeyOffers: hs.passkeyOffers,
		Vault:         hs.state,
		Passkeys:      hs.passkeys,
		VaultStates:   hs.vaultState,
		Requests:      hs.records,
		Audit:         hs.audit,
		SeamSecret:    cfg.GateProcess.SeamSecret,
		Gates:         cfg.Gates,
		Now:           hs.clock.Now,
		Logger:        slog.New(slog.NewTextHandler(hs.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		UpstreamRoots: roots,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if strings.HasPrefix(address, "down.") {
				return nil, errors.New("connection refused by down.example.com")
			}
			var d net.Dialer
			if strings.HasSuffix(address, ".amazonaws.com:443") || strings.HasSuffix(address, ".azure.com:443") {
				return d.DialContext(ctx, network, awsAddr)
			}
			return d.DialContext(ctx, network, upAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

func fetchBody(cred, method, url, body string) string {
	m := map[string]string{"credential_id": cred, "method": method, "url": url}
	if body != "" {
		m["body_b64"] = base64.RawURLEncoding.EncodeToString([]byte(body))
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func (hs *harness) do(t *testing.T, secret, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	hs.h.ServeHTTP(w, r)
	return w
}

func decode(t *testing.T, w *httptest.ResponseRecorder) (response, []byte) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", w.Code, w.Body)
	}
	var resp response
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	body, err := base64.RawURLEncoding.DecodeString(resp.BodyB64)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func graphQLBody(query string) string {
	b, _ := json.Marshal(map[string]string{"query": query})
	return string(b)
}

func TestAllowedGet(t *testing.T) {
	hs := newHarness(t)
	w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", ""))
	resp, body := decode(t, w)
	if resp.Status != 200 || string(body) != `{"ok":true}` || resp.Headers["content-type"] != "application/json" {
		t.Fatalf("response %+v body %s", resp, body)
	}
	if want := (store.Credential{Ciphertext: []byte("sealed github-ro")}).Stamp(); resp.CredentialStamp != want {
		t.Fatalf("credential_stamp %q, want the opened record's %q", resp.CredentialStamp, want)
	}
	hits := hs.upstreamHits()
	if len(hits) != 1 || hits[0].auth != "token "+credSecret || hits[0].path != "/repos/o/r/pulls/1" || hits[0].rawQuery != "" || hits[0].userAgent != userAgent {
		t.Fatalf("upstream saw %+v", hits)
	}
}

func TestAllowedPost(t *testing.T) {
	hs := newHarness(t)
	sent := `{"query":` + quoted(listedQuery) + `,"variables":{"id":"PR_1","n":3},"operationName":null}`
	resp, body := decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", sent)))
	if resp.Status != 200 || string(body) != `{"ok":true}` {
		t.Fatalf("response %+v body %s", resp, body)
	}
	hits := hs.upstreamHits()
	if len(hits) != 1 || hits[0].method != "POST" || string(hits[0].body) != sent || hits[0].contentType != "application/json" || hits[0].auth != "token "+credSecret {
		t.Fatalf("upstream saw %+v", hits)
	}
}

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestRefused(t *testing.T) {
	q := quoted(listedQuery)
	cases := []struct {
		name, secret, body string
		status             int
	}{
		{"get outside fetch paths", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/user", ""), 403},
		{"get denied by deny rule", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/actions/secrets/X", ""), 403},
		{"get graphql", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/graphql", ""), 403},
		{"get graphql suffix", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/GraphQL.json", ""), 403},
		{"get graphql query string", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/graphql?query=mutation%7Bx%7D", ""), 403},
		{"get query string", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1?page=2", ""), 403},
		{"get bare question mark", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1?", ""), 403},
		{"get with body", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", "x"), 400},
		{"get http", seamSecret, fetchBody("github-ro", "GET", "http://api.example.com/repos/o/r/pulls/1", ""), 400},
		{"get not normal form", seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1#x", ""), 400},
		{"get host outside allowlist", seamSecret, fetchBody("github-ro", "GET", "https://evil.example.com/repos/o/r/pulls/1", ""), 403},
		{"post graphql query string", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql?query=mutation%7Bx%7D", graphQLBody(listedQuery)), 403},
		{"post graphql bare question mark", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql?", graphQLBody(listedQuery)), 403},
		{"post outside graphql", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/repos/o/r/forks", graphQLBody(listedQuery)), 403},
		{"post unlisted query", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", graphQLBody("mutation { deleteRepository }")), 403},
		{"post QUERY alongside query", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":"mutation { x }","QUERY":`+q+`}`), 400},
		{"post duplicate query", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":"mutation { x }","query":`+q+`}`), 400},
		{"post duplicate query listed last", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":`+q+`,"query":"mutation { x }"}`), 400},
		{"post Query alone", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"Query":`+q+`}`), 400},
		{"post unknown key", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":`+q+`,"extensions":{}}`), 400},
		{"post nested duplicate", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":`+q+`,"variables":{"a":1,"a":2}}`), 400},
		{"post float variable", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":`+q+`,"variables":{"a":1.5}}`), 400},
		{"post variables not object", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":`+q+`,"variables":"x"}`), 400},
		{"post array body", seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `[{"query":`+q+`}]`), 400},
		{"other method", seamSecret, fetchBody("github-ro", "DELETE", "https://api.example.com/repos/o/r", ""), 403},
		{"lowercase method", seamSecret, fetchBody("github-ro", "get", "https://api.example.com/repos/o/r", ""), 403},
		{"wrong secret", "not-the-secret-0123456789abcdef0123456789", fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", ""), 401},
		{"no secret", "", fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", ""), 401},
		{"secret that is not the seam secret", otherSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", ""), 401},
		{"credential with no gate", seamSecret, fetchBody("github-none", "GET", "https://api.example.com/repos/o/r/pulls/1", ""), 403},
		{"credential whose gate has no settings", seamSecret, fetchBody("github-stray", "GET", "https://api.example.com/repos/o/r", ""), 403},
		// The other gate's fetch paths do not hold the github gate's pulls glob.
		{"get outside the credential's gate's paths", seamSecret, fetchBody("github-other", "GET", "https://api.example.com/repos/o/r/pulls/1", ""), 403},
		{"post outside the credential's gate's queries", seamSecret, fetchBody("github-other", "POST", "https://api.example.com/graphql", graphQLBody(listedQuery)), 403},
		{"unknown credential", seamSecret, fetchBody("nope", "GET", "https://api.example.com/repos/o/r/pulls/1", ""), 403},
		{"retired credential", seamSecret, fetchBody("github-retired", "GET", "https://api.example.com/repos/o/r/pulls/1", ""), 403},
		// A sigv4 injection signs only for a host of the sigv4 host table.
		{"sigv4 credential", seamSecret, fetchBody("other-sigv4", "GET", "https://api.example.com/repos/o/r", ""), 403},
		{"envelope unknown field", seamSecret, `{"credential_id":"github-ro","method":"GET","url":"https://api.example.com/repos/o/r","headers":{}}`, 400},
		{"envelope duplicate field", seamSecret, `{"credential_id":"github-other","credential_id":"github-ro","method":"GET","url":"https://api.example.com/repos/o/r"}`, 400},
		{"envelope padded base64", seamSecret, `{"credential_id":"github-ro","method":"POST","url":"https://api.example.com/graphql","body_b64":"e30="}`, 400},
	}
	wantCode := map[string]string{
		"get outside fetch paths":               "fetch_path_refused",
		"get denied by deny rule":               "allowlist_refused",
		"get graphql":                           "fetch_path_refused",
		"get query string":                      "fetch_path_refused",
		"get host outside allowlist":            "allowlist_refused",
		"post unlisted query":                   "fetch_query_refused",
		"credential with no gate":               "credential_without_gate",
		"credential whose gate has no settings": "gate_not_configured",
		"unknown credential":                    "credential_unknown",
		"retired credential":                    "credential_retired",
		"sigv4 credential":                      "allowlist_refused",
	}
	unauthenticated := map[string]bool{"wrong secret": true, "no secret": true, "secret that is not the seam secret": true}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hs := newHarness(t)
			hs.state.retired = []string{"github-retired"}
			w := hs.do(t, c.secret, c.body)
			if w.Code != c.status {
				t.Fatalf("status %d, want %d, body %s", w.Code, c.status, w.Body)
			}
			if hits := hs.upstreamHits(); len(hits) != 0 {
				t.Fatalf("upstream was contacted: %+v", hits)
			}
			if n := len(hs.audit.records()); n != 0 || hs.state.openCount() != 0 {
				t.Fatalf("refused request wrote %d audit records and opened %d secrets", n, hs.state.openCount())
			}
			var gotErr errorBody
			if err := json.Unmarshal(w.Body.Bytes(), &gotErr); err != nil {
				t.Fatalf("decode error body %s: %v", w.Body, err)
			}
			if c.name == "get query string" && (gotErr.Error != "a fetch GET URL carries no query string" || gotErr.Code != "fetch_path_refused") {
				t.Fatalf("body %s", w.Body)
			}
			if want, ok := wantCode[c.name]; ok && gotErr.Code != want {
				t.Fatalf("code = %q, want %q (body %s)", gotErr.Code, want, w.Body)
			}
			if unauthenticated[c.name] {
				if b := w.Body.String(); b != `{"error":"unauthorized"}`+"\n" {
					t.Fatalf("unauthenticated failure carries detail: %s", b)
				}
			}
		})
	}
}

func TestLockedVault(t *testing.T) {
	hs := newHarness(t)
	hs.state.unlocked = false
	w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", ""))
	var gotErr errorBody
	if err := json.Unmarshal(w.Body.Bytes(), &gotErr); err != nil || w.Code != http.StatusServiceUnavailable || gotErr.Code != "vault_locked" || len(hs.upstreamHits()) != 0 {
		t.Fatalf("status %d, code %q, hits %d", w.Code, gotErr.Code, len(hs.upstreamHits()))
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	hs := newHarness(t)
	resp, _ := decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r", "")))
	if resp.Status != http.StatusFound || resp.Headers["location"] != "https://api.example.com/repos/o/r2" {
		t.Fatalf("response %+v", resp)
	}
	if hits := hs.upstreamHits(); len(hits) != 1 {
		t.Fatalf("upstream saw %d requests", len(hits))
	}
}

func TestSecretScrubbed(t *testing.T) {
	hs := newHarness(t)
	resp, body := decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/2", "")))
	if strings.Contains(string(body), credSecret) || !strings.Contains(string(body), proxy.Redacted) {
		t.Fatalf("body %s", body)
	}
	if strings.Contains(resp.Headers["etag"], credSecret) || !strings.Contains(resp.Headers["etag"], proxy.Redacted) {
		t.Fatalf("etag %q", resp.Headers["etag"])
	}
	if _, ok := resp.Headers["set-cookie"]; ok {
		t.Fatal("set-cookie passed the header filter")
	}
}

func TestUpstreamError(t *testing.T) {
	hs := newHarness(t)
	w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://down.example.com/repos/o/r/pulls/1", ""))
	if w.Code != http.StatusBadGateway || w.Body.String() != `{"error":"upstream request failed"}`+"\n" {
		t.Fatalf("status %d body %s", w.Code, w.Body)
	}
	if strings.Contains(hs.logs.String(), credSecret) {
		t.Fatalf("log carries the secret: %s", hs.logs)
	}
}

func TestSecretNeverInLogs(t *testing.T) {
	hs := newHarness(t)
	q := quoted(listedQuery)
	bodies := []struct{ secret, body string }{
		{seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/2", "")},
		{seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/2?token=querysecret", "")},
		{seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":`+q+`}`)},
		{seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", `{"query":"mutation { x }","QUERY":`+q+`}`)},
		{otherSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", "")},
		{"wrong-" + seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", "")},
	}
	for _, b := range bodies {
		hs.do(t, b.secret, b.body)
	}
	logs := hs.logs.String()
	for _, banned := range []string{credSecret, seamSecret, otherSecret, "querysecret", "PullRequest", "mutation"} {
		if strings.Contains(logs, banned) {
			t.Fatalf("log carries %q:\n%s", banned, logs)
		}
	}
	for _, want := range []string{"gate=github", "credential=github-ro", "method=GET", "host=api.example.com:443", "path=/repos/o/r/pulls/2", "status=200"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log lacks %q:\n%s", want, logs)
		}
	}
}

func TestRoute(t *testing.T) {
	hs := newHarness(t)
	for _, c := range []struct {
		method, path string
		status       int
	}{{"GET", Path, 405}, {"POST", "/v1/other", 404}} {
		w := httptest.NewRecorder()
		hs.h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.status {
			t.Fatalf("%s %s: status %d", c.method, c.path, w.Code)
		}
	}
}

func TestUndecodedContentEncodingIs502(t *testing.T) {
	hs := newHarness(t)
	w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/3", ""))
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), credSecret) {
		t.Fatalf("status %d body %s", w.Code, w.Body)
	}
}

func TestInjectedWireFormScrubbed(t *testing.T) {
	t.Run("token", func(t *testing.T) {
		hs := newHarness(t)
		resp, body := decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/2", "")))
		if string(body) != `{"echo":"`+proxy.Redacted+`"}` || resp.Headers["etag"] != `"`+proxy.Redacted+`"` {
			t.Fatalf("body %s etag %q", body, resp.Headers["etag"])
		}
	})
	t.Run("basic", func(t *testing.T) {
		hs := newHarness(t)
		hs.state.mu.Lock()
		hs.state.creds[0].Inject = []store.Injection{{Host: apiHost, Scheme: store.SchemeBasic, Name: "x-access-token"}}
		hs.state.mu.Unlock()
		wire := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + credSecret))
		resp, body := decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/2", "")))
		if hs.upstreamHits()[0].auth != "Basic "+wire {
			t.Fatal("basic injection not attached")
		}
		if string(body) != `{"echo":"Basic `+proxy.Redacted+`"}` || resp.Headers["etag"] != `"Basic `+proxy.Redacted+`"` {
			t.Fatalf("body %s etag %q", body, resp.Headers["etag"])
		}
	})
}

func TestGetAudited(t *testing.T) {
	hs := newHarness(t)
	hs.clock.Advance(5 * time.Second)
	decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", "")))
	decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", graphQLBody(listedQuery))))
	recs := hs.audit.records()
	if len(recs) != 1 {
		t.Fatalf("audit records = %+v, want one fetch.get and none for the POST", recs)
	}
	e := recs[0]
	// No subresource member: stored records and vectors stay valid.
	want := `{"credential_id":"github-ro","gate":"github","host":"api.example.com:443","kind":"fetch.get","path":"/repos/o/r/pulls/1"}`
	if e.Kind != audit.KindFetchGet || !e.Time.Equal(t0.Add(5*time.Second)) || string(e.Action) != want ||
		e.PasskeyID != nil || e.Nonce != nil || e.Assertion != nil || e.Duration != 0 {
		t.Fatalf("audit record = %+v action %s", e, e.Action)
	}
}

func TestAuditFailureFailsClosed(t *testing.T) {
	hs := newHarness(t)
	hs.audit.fail = true
	w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", ""))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"audit log unavailable"}`+"\n" {
		t.Fatalf("status %d body %s", w.Code, w.Body)
	}
	if len(hs.upstreamHits()) != 0 || hs.state.openCount() != 0 {
		t.Fatalf("upstream hits %d, secret opens %d", len(hs.upstreamHits()), hs.state.openCount())
	}
	// A POST writes no record, so it does not depend on the audit log.
	decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", graphQLBody(listedQuery))))
}

func TestFetchBudget(t *testing.T) {
	hs := newHarness(t, "SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=2")
	get := func(cred string, secret string) *httptest.ResponseRecorder {
		return hs.do(t, secret, fetchBody(cred, "GET", "https://api.example.com/repos/o/r", ""))
	}
	exhausted := func(wantRetry int) {
		t.Helper()
		hits, opens, recs := len(hs.upstreamHits()), hs.state.openCount(), len(hs.audit.records())
		w := get("github-ro", seamSecret)
		if w.Code != http.StatusTooManyRequests || w.Body.String() != `{"error":"fetch GET budget exhausted","code":"budget_spent"}`+"\n" ||
			w.Header().Get("Retry-After") != strconv.Itoa(wantRetry) {
			t.Fatalf("status %d retry-after %q body %s, want 429 after %d s", w.Code, w.Header().Get("Retry-After"), w.Body, wantRetry)
		}
		if len(hs.upstreamHits()) != hits || hs.state.openCount() != opens || len(hs.audit.records()) != recs {
			t.Fatal("an exhausted budget reached upstream, opened the secret or wrote an audit record")
		}
	}
	for range 2 {
		decode(t, get("github-ro", seamSecret))
	}
	exhausted(30)
	// Another gate has its own bucket, and fetch POSTs are not budgeted.
	decode(t, get("github-other", seamSecret))
	decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "POST", "https://api.example.com/graphql", graphQLBody(listedQuery))))
	hs.clock.Advance(29 * time.Second)
	exhausted(1)
	hs.clock.Advance(time.Second)
	decode(t, get("github-ro", seamSecret))
	exhausted(30)
	// A long pause refills to the capacity, not beyond.
	hs.clock.Advance(time.Hour)
	for range 2 {
		decode(t, get("github-ro", seamSecret))
	}
	exhausted(30)
	if n := len(hs.audit.records()); n != 6 {
		t.Fatalf("audit records = %d, want one per charged fetch GET (6)", n)
	}
}

func TestBudgetRetryAfter(t *testing.T) {
	for _, c := range []struct {
		wait time.Duration
		want int64
	}{{0, 1}, {time.Nanosecond, 1}, {time.Second, 1}, {time.Second + 1, 2}, {30 * time.Second, 30}} {
		if got := retryAfterSeconds(c.wait); got != c.want {
			t.Errorf("retryAfterSeconds(%s) = %d, want %d", c.wait, got, c.want)
		}
	}
}

func TestNewRejectsMissingBudget(t *testing.T) {
	state := &fakeState{}
	records := requests.New(nil, 0)
	_, err := New(Config{Credentials: state, Tokens: state, Vault: state, Audit: &fakeAudit{}, Passkeys: &fakePasskeys{}, VaultStates: &fakeVaultState{}, Requests: records, Gates: map[string]config.Gate{"x": {ID: "x"}}})
	if err == nil {
		t.Fatal("New accepted a gate with no fetch budget")
	}
	if _, err := New(Config{Credentials: state, Tokens: state, Vault: state, Passkeys: &fakePasskeys{}, VaultStates: &fakeVaultState{}, Requests: records}); err == nil {
		t.Fatal("New accepted a config with no audit log")
	}
	if _, err := New(Config{Credentials: state, Tokens: state, Vault: state, Audit: &fakeAudit{}, VaultStates: &fakeVaultState{}, Requests: records}); err == nil {
		t.Fatal("New accepted a config with no passkey list")
	}
	if _, err := New(Config{Credentials: state, Tokens: state, Vault: state, Audit: &fakeAudit{}, Passkeys: &fakePasskeys{}, Requests: records}); err == nil {
		t.Fatal("New accepted a config with no vault state")
	}
	if _, err := New(Config{Credentials: state, Vault: state, Audit: &fakeAudit{}, Passkeys: &fakePasskeys{}, VaultStates: &fakeVaultState{}, Requests: records}); err == nil {
		t.Fatal("New accepted a config with no tokens")
	}
	if _, err := New(Config{Credentials: state, Tokens: state, Vault: state, Audit: &fakeAudit{}, Passkeys: &fakePasskeys{}, VaultStates: &fakeVaultState{}}); err == nil {
		t.Fatal("New accepted a config with no request records")
	}
}

// TestNoGateProcess: without a gate process there is no seam secret, and
// every fetch is refused 401 before anything else, an empty bearer included.
func TestNoGateProcess(t *testing.T) {
	hs := newHarness(t)
	cfg := hs.h.cfg
	cfg.SeamSecret = config.Secret{}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hs.h = h
	for _, secret := range []string{seamSecret, "", " "} {
		w := hs.do(t, secret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", ""))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("bearer %q: status %d, want 401", secret, w.Code)
		}
	}
	if len(hs.upstreamHits()) != 0 || hs.state.openCount() != 0 || len(hs.audit.records()) != 0 {
		t.Fatal("a fetch without a gate process reached upstream, opened a secret or wrote an audit record")
	}
}

// The mint guard buffers up to the fetch listener's bound
// (docs/design/aws-proxy.md §8).
func TestMintGuardBound(t *testing.T) {
	if proxy.MintGuardMaxBytes != DefaultMaxResponseBytes {
		t.Fatalf("mint guard bound %d, fetch bound %d", proxy.MintGuardMaxBytes, DefaultMaxResponseBytes)
	}
}

type staticFetchResolver map[string][]netip.Addr

func (r staticFetchResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := r[host]
	if !ok {
		return nil, errors.New("unknown host")
	}
	return addrs, nil
}

func TestFetchDialRefusesBlockedEndpoint(t *testing.T) {
	hs := newHarness(t)
	blocked := proxy.NewEndpointBlocker([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:3000"),
	}, nil)
	var dialed []string
	cfg := hs.h.cfg
	cfg.BlockedEndpoints = blocked
	cfg.Resolver = staticFetchResolver{
		"gate.local": {netip.MustParseAddr("127.0.0.1")},
		"ok.local":   {netip.MustParseAddr("127.0.0.1")},
	}
	cfg.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tr := h.upstream.Transport.(*http.Transport)
	if _, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:3000"); err == nil {
		t.Fatal("expected blocked IP literal to be refused")
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "[::ffff:127.0.0.1]:3000"); err == nil {
		t.Fatal("expected blocked mapped IPv6 literal to be refused")
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "gate.local:3000"); err == nil {
		t.Fatal("expected blocked resolved hostname to be refused")
	}
	if len(dialed) != 0 {
		t.Fatalf("unexpected dial attempts to blocked endpoints: %v", dialed)
	}
	c, err := tr.DialContext(context.Background(), "tcp", "ok.local:9443")
	if err != nil {
		t.Fatalf("expected unblocked endpoint to dial, got %v", err)
	}
	_ = c.Close()
	if !slices.Equal(dialed, []string{"127.0.0.1:9443"}) {
		t.Fatalf("unexpected dialed list: %v", dialed)
	}
}

func TestFetchMultiEncodingScrubbed(t *testing.T) {
	hs := newHarness(t)
	special := "ghp_ab/cd+ef gh&12345"
	hs.state.mu.Lock()
	hs.state.secrets["github-ro"] = special
	hs.state.mu.Unlock()

	pctUpper := strings.ReplaceAll(strings.ReplaceAll(special, "/", "%2F"), "+", "%2B")
	pctUpper = strings.ReplaceAll(strings.ReplaceAll(pctUpper, " ", "%20"), "&", "%26")
	b64Off2 := base64.StdEncoding.EncodeToString(append([]byte{0x33, 0x44}, []byte(special)...))
	core2 := base64.RawStdEncoding.EncodeToString(append([]byte{0x33, 0x44}, []byte(special)...))
	core2 = core2[3 : len(core2)-1]
	if (2+len(special))%3 == 0 {
		core2 = base64.RawStdEncoding.EncodeToString(append([]byte{0x33, 0x44}, []byte(special)...))[3:]
	}

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", pctUpper)
		io.WriteString(w, `{"p":"`+pctUpper+`","b":"`+b64Off2+`"}`)
	}))
	t.Cleanup(up.Close)
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	hs.h.upstream = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	resp, body := decode(t, hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/1", "")))
	if resp.Headers["etag"] != proxy.Redacted {
		t.Fatalf("etag = %q, want %q", resp.Headers["etag"], proxy.Redacted)
	}
	if strings.Contains(string(body), pctUpper) || strings.Contains(string(body), core2) || strings.Count(string(body), proxy.Redacted) != 2 {
		t.Fatalf("body = %q", body)
	}
}
