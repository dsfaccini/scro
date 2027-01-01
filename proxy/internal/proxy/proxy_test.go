package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	agentID       = "laptop-claude"
	seamSecret    = "seam-secret-0123456789abcdef0123456789"
	agentHostName = "scro.agent"
)

// fakeState implements Tokens, Credentials and Vault.
type fakeState struct {
	mu       sync.Mutex
	tokens   map[string]store.Token
	creds    []store.Credential
	secrets  map[string][]byte
	unlocked bool
	// lockedBy is what LockedBy names while locked.
	lockedBy string
	badMAC   map[string]bool
	opens    int
	binds    int
}

// Bind binds a waiting token as the admin handler does, once (C159).
func (f *fakeState) Bind(id string, addr netip.Addr) (store.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tokens[id]
	if !ok {
		return store.Token{}, errors.New("unknown token")
	}
	if t.BindFirstUse {
		p, err := store.FirstUsePrefix(addr)
		if err != nil {
			return store.Token{}, err
		}
		t.BindFirstUse, t.SourceCIDRs, t.BoundAt = false, []netip.Prefix{p}, time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		f.tokens[id] = t
		f.binds++
	}
	return t, nil
}

func (f *fakeState) Token(id string) (store.Token, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tokens[id]
	if !ok {
		return store.Token{}, false, errors.New("unknown token")
	}
	if !f.unlocked {
		return t, false, nil
	}
	if f.badMAC[id] {
		return store.Token{}, false, errors.New("record MAC")
	}
	return t, true, nil
}

func (f *fakeState) Credentials() []store.Credential {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.Credential(nil), f.creds...)
}

func (f *fakeState) Agents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.tokens))
	for _, t := range f.tokens {
		ids = append(ids, t.CanonicalAgentID())
	}
	return slices.Compact(slices.Sorted(slices.Values(ids)))
}

func (f *fakeState) Unlocked() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unlocked
}

func (f *fakeState) LockedBy() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unlocked {
		return ""
	}
	return f.lockedBy
}

func (f *fakeState) OpenSecret(c store.Credential) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.unlocked {
		return nil, ErrVaultLocked
	}
	if f.badMAC[c.ID] {
		return nil, errors.New("record MAC")
	}
	f.opens++
	return append([]byte(nil), f.secrets[c.ID]...), nil
}

func (f *fakeState) setUnlocked(v bool) {
	f.mu.Lock()
	f.unlocked = v
	f.mu.Unlock()
}

// syncBuffer collects log output from several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type fakeResolver map[string]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

type upstreamHit struct {
	method, uri string
	header      http.Header
	body        string
}

type authorizeCall struct {
	auth string
	req  map[string]any
}

type agentCall struct {
	method, uri string
	header      http.Header
	body        string
}

type harness struct {
	t           *testing.T
	state       *fakeState
	proxy       *Proxy
	proxyAddr   string
	brokerRoots *x509.CertPool
	logs        *syncBuffer
	ghHost      string // api.github.com:{port}
	token       string
	tokenID     string
	secretMain  []byte
	secretAlt   []byte
	secretGated []byte
	secretAcme  []byte
	secretAlice []byte
	authzURL    string

	mu        sync.Mutex
	now       time.Time
	upHits    []upstreamHit
	authCalls []authorizeCall
	agent     []agentCall
	authorize func(w http.ResponseWriter, r *http.Request, req map[string]any)
	// events serves /repos/o/r/events when set.
	events func(w http.ResponseWriter)
	// socket serves the paths under /socket/ when set.
	socket http.HandlerFunc
	// upstream overrides the default upstream handler when set.
	upstream http.HandlerFunc
}

func (h *harness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *harness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

func (h *harness) hits() []upstreamHit {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]upstreamHit(nil), h.upHits...)
}

func (h *harness) authorizeCalls() []authorizeCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]authorizeCall(nil), h.authCalls...)
}

func newSecret(prefix string) []byte {
	return []byte(prefix + randomID())
}

// allowAuthorize answers allow for the first candidate with the request hash
// the proxy process expects.
func allowAuthorize(w http.ResponseWriter, r *http.Request, req map[string]any) {
	ids, _ := req["credential_ids"].([]any)
	id := ""
	if len(ids) > 0 {
		id, _ = ids[0].(string)
	}
	allowAs(id)(w, r, req)
}

// allowAs answers allow for credential id with the request hash the proxy process
// expects for it.
func allowAs(id string) func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
	return func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
		json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "credential_id": id, "request_hash": expectedHash(id, req)})
	}
}

// expectedHash is the request hash over req for credential id.
func expectedHash(id string, req map[string]any) string {
	headers := map[string]string{}
	if hm, ok := req["headers"].(map[string]any); ok {
		for k, v := range hm {
			if s, ok := v.(string); ok {
				headers[k] = s
			}
		}
	}
	method, _ := req["method"].(string)
	u, _ := req["url"].(string)
	sha, _ := req["body_sha256"].(string)
	if streamed, _ := req["body_streamed"].(bool); streamed {
		sha = gate.StreamedBodySHA256
	}
	return gate.RequestHash(id, method, u, headers, sha)
}

func newHarness(t *testing.T, opts ...func(*Config)) *harness {
	t.Helper()
	h := &harness{t: t, now: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC), logs: &syncBuffer{}, authorize: allowAuthorize}

	upstreamCA := sharedUpstreamCA(t)
	upLeaf, err := upstreamCA.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(h.serveUpstream))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{*upLeaf}}
	up.StartTLS()
	t.Cleanup(up.Close)
	_, upPort, _ := net.SplitHostPort(up.Listener.Addr().String())
	h.ghHost = "api.github.com:" + upPort
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upstreamCA.Certificate())

	authz := httptest.NewServer(http.HandlerFunc(h.serveGateProcess))
	t.Cleanup(authz.Close)
	h.authzURL = authz.URL
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_URL=" + authz.URL,
		"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
		"SCRO_PROXY_AGENT_HOST=" + agentHostName,
	})
	if err != nil {
		t.Fatal(err)
	}

	brokerCA := sharedBrokerCA(t)
	h.brokerRoots = x509.NewCertPool()
	h.brokerRoots.AddCert(brokerCA.Certificate())

	id, sec, err := store.NewTokenSecret()
	if err != nil {
		t.Fatal(err)
	}
	h.token, h.tokenID = store.FormatToken(id, sec), id
	h.secretMain, h.secretAlt, h.secretGated = newSecret("ghp_main_"), newSecret("ghp_alt_"), newSecret("ghp_gated_")
	rule := func(path string) allowlist.Rule {
		return allowlist.Rule{Host: h.ghHost, Methods: []string{"*"}, Path: path}
	}
	h.state = &fakeState{
		unlocked: true,
		badMAC:   map[string]bool{},
		tokens: map[string]store.Token{id: {
			ID: id, AgentID: agentID, SecretHash: store.HashSecret(sec),
			Credentials: []string{"github-main", "github-alt", "github-gated", "github-acme", "github-alice", "github-other"},
			ExpiresAt:   h.now.Add(time.Hour),
		}},
		creds: []store.Credential{
			{
				ID:     "github-main",
				Allow:  []allowlist.Rule{rule("/repos/**"), rule("/overlap/**"), rule("/redirect"), rule("/echo"), rule("/user"), rule("/half-grouped/**")},
				Deny:   []allowlist.Rule{rule("/repos/*/*/hooks/**")},
				Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeToken}},
			},
			{
				ID:     "github-alt",
				Allow:  []allowlist.Rule{rule("/overlap/**")},
				Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeBearer}},
			},
			{
				ID:     "github-gated",
				Allow:  []allowlist.Rule{rule("/gated/**"), rule("/graphql"), rule("/*/*/git-receive-pack")},
				Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeToken}},
				Gate:   "github",
			},
			// github-alice comes first in state order; candidates are sorted by id.
			{
				ID:         "github-alice",
				Ciphertext: []byte("sealed alice"),
				Allow:      []allowlist.Rule{rule("/grouped/**"), rule("/alice-only/**")},
				Inject:     []store.Injection{{Host: h.ghHost, Scheme: store.SchemeToken}},
				Gate:       "github",
				Group:      "github",
			},
			{
				ID:         "github-acme",
				Ciphertext: []byte("sealed acme"),
				Allow:      []allowlist.Rule{rule("/grouped/**"), rule("/half-grouped/**"), rule("/two-groups/**")},
				Inject:     []store.Injection{{Host: h.ghHost, Scheme: store.SchemeToken}},
				Gate:       "github",
				Group:      "github",
			},
			{
				ID:     "github-other",
				Allow:  []allowlist.Rule{rule("/two-groups/**")},
				Inject: []store.Injection{{Host: h.ghHost, Scheme: store.SchemeToken}},
				Gate:   "github",
				Group:  "other",
			},
		},
	}
	h.secretAcme, h.secretAlice = newSecret("ghp_acme_"), newSecret("ghp_alice_")
	h.state.secrets = map[string][]byte{"github-main": h.secretMain, "github-alt": h.secretAlt, "github-gated": h.secretGated,
		"github-acme": h.secretAcme, "github-alice": h.secretAlice, "github-other": newSecret("ghp_other_")}

	pc := Config{
		CA: brokerCA, Tokens: h.state, Credentials: h.state, Vault: h.state,
		Agents:        h.state.Agents,
		TLS:           true,
		GateProcess:   cfg.GateProcess,
		GateTimeout:   time.Minute,
		Now:           h.clock,
		Logger:        slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		UpstreamRoots: upRoots,
		Resolver:      fakeResolver{"api.github.com": netip.MustParseAddr("127.0.0.1"), "public.test": netip.MustParseAddr("127.0.0.1")},
	}
	for _, o := range opts {
		o(&pc)
	}
	p, err := New(pc)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(l)
	t.Cleanup(func() { p.Close() })
	h.proxy, h.proxyAddr = p, l.Addr().String()
	t.Cleanup(h.checkLogs)
	return h
}

// checkLogs fails the test if any log line carries a secret, a token, a query
// string or a header value.
func (h *harness) checkLogs() {
	logs := h.logs.String()
	for name, s := range map[string]string{
		"main secret": string(h.secretMain), "alt secret": string(h.secretAlt), "gated secret": string(h.secretGated),
		"acme secret": string(h.secretAcme), "alice secret": string(h.secretAlice),
		"machine token": h.token, "seam secret": seamSecret,
		"query string": "q=private-query", "header value": "ua-private-value",
	} {
		if strings.Contains(logs, s) {
			h.t.Errorf("logs contain the %s", name)
		}
	}
}

func (h *harness) serveUpstream(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.upHits = append(h.upHits, upstreamHit{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
	upstream := h.upstream
	h.mu.Unlock()
	if upstream != nil {
		upstream(w, r)
		return
	}
	switch r.URL.Path {
	case "/redirect":
		w.Header().Set("Location", "https://"+h.ghHost+"/repos/o/r/elsewhere")
		w.WriteHeader(http.StatusFound)
	case "/echo":
		auth := r.Header.Get("Authorization")
		w.Header().Set("X-Echo", "before "+auth+" after")
		fmt.Fprintf(w, "you sent: %s; again: %s", auth, auth)
	case "/repos/o/r/gzip":
		// Gzip whether asked or not: with Range the transport asks for none.
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		fmt.Fprintf(zw, "you sent: %s", r.Header.Get("Authorization"))
		zw.Close()
	case "/repos/o/r/events":
		h.mu.Lock()
		events := h.events
		h.mu.Unlock()
		events(w)
	default:
		h.mu.Lock()
		socket := h.socket
		h.mu.Unlock()
		if socket != nil && strings.HasPrefix(r.URL.Path, "/socket/") {
			socket(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}
}

func (h *harness) serveGateProcess(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if strings.HasPrefix(r.URL.Path, "/v1/agent/") {
		h.mu.Lock()
		h.agent = append(h.agent, agentCall{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
		h.mu.Unlock()
		io.WriteString(w, "agent ok")
		return
	}
	if r.URL.Path != "/v1/authorize" {
		http.NotFound(w, r)
		return
	}
	var req map[string]any
	json.Unmarshal(body, &req)
	h.mu.Lock()
	h.authCalls = append(h.authCalls, authorizeCall{auth: r.Header.Get("Authorization"), req: req})
	respond := h.authorize
	h.mu.Unlock()
	respond(w, r, req)
}

func (h *harness) setAuthorize(f func(w http.ResponseWriter, r *http.Request, req map[string]any)) {
	h.mu.Lock()
	h.authorize = f
	h.mu.Unlock()
}

// bufConn reads from a bufio.Reader that may hold bytes already read off conn.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// connect opens a TLS connection to the proxy listener and sends CONNECT with
// the given Proxy-Authorization (none when empty).
func (h *harness) connect(target, proxyAuth string) (net.Conn, *http.Response) {
	h.t.Helper()
	conn, err := tls.Dial("tcp", h.proxyAddr, &tls.Config{RootCAs: h.brokerRoots})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { conn.Close() })
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if proxyAuth != "" {
		req += "Proxy-Authorization: " + proxyAuth + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		h.t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		h.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return bufConn{Conn: conn, r: br}, resp
}

// terminated connects with the valid token and does TLS with the proxy CA.
func (h *harness) terminated(target string) (*tls.Conn, *bufio.Reader) {
	return h.terminatedAs(target, agentID)
}

func (h *harness) terminatedAs(target, user string) (*tls.Conn, *bufio.Reader) {
	h.t.Helper()
	conn, resp := h.connect(target, basicAuth(user, h.token))
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("CONNECT %s as %q = %d", target, user, resp.StatusCode)
	}
	name, _, _ := net.SplitHostPort(target)
	tc := tls.Client(conn, &tls.Config{RootCAs: h.brokerRoots, ServerName: name})
	if err := tc.Handshake(); err != nil {
		h.t.Fatal(err)
	}
	return tc, bufio.NewReader(tc)
}

type result struct {
	status int
	header http.Header
	body   string
}

func readResult(t *testing.T, br *bufio.Reader, method string) result {
	t.Helper()
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return result{status: resp.StatusCode, header: resp.Header, body: string(body)}
}

// raw writes raw request bytes and reads one response.
func raw(t *testing.T, conn net.Conn, br *bufio.Reader, req string) result {
	t.Helper()
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	return readResult(t, br, http.MethodGet)
}

// do sends one request built by net/http over an open terminated connection.
func do(t *testing.T, conn net.Conn, br *bufio.Reader, method, url string, header http.Header, body string) result {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	return readResult(t, br, method)
}

func (h *harness) get(path string, header http.Header) result {
	h.t.Helper()
	conn, br := h.terminated(h.ghHost)
	return do(h.t, conn, br, http.MethodGet, "https://"+h.ghHost+path, header, "")
}

func TestAllowPathInjectsAndForwardsOnlyForwardedHeaders(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(h.ghHost)
	hdr := http.Header{
		"Accept":               {"application/vnd.github+json"},
		"User-Agent":           {"ua-private-value"},
		"X-Github-Api-Version": {"2022-11-28"},
		"Authorization":        {"token scro-placeholder"},
		"Cookie":               {"session=abc"},
		"X-Custom":             {"smuggled"},
		"Proxy-Authorization":  {basicAuth(agentID, h.token)},
	}
	r := do(t, conn, br, http.MethodPost, "https://"+h.ghHost+"/repos/o/r/issues?q=private-query", hdr, `{"title":"x"}`)
	if r.status != 200 || r.body != `{"ok":true}` {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	hits := h.hits()
	if len(hits) != 1 {
		t.Fatalf("upstream hits %d", len(hits))
	}
	got := hits[0]
	if got.uri != "/repos/o/r/issues?q=private-query" || got.method != "POST" || got.body != `{"title":"x"}` {
		t.Errorf("upstream saw %s %s %q", got.method, got.uri, got.body)
	}
	if a := got.header.Get("Authorization"); a != "token "+string(h.secretMain) {
		t.Errorf("upstream Authorization not the injected token")
	}
	allowed := map[string]bool{"Accept": true, "User-Agent": true, "X-Github-Api-Version": true, "Authorization": true,
		"Content-Length": true, "Accept-Encoding": true}
	for name := range got.header {
		if !allowed[name] {
			t.Errorf("upstream saw header %s", name)
		}
	}
	if got.header.Get("User-Agent") != "ua-private-value" {
		t.Errorf("user-agent not forwarded")
	}
}

// TestProviderHeadersOnlyWithoutGate: provider headers reach upstream for a
// credential with no gate; with a gate, neither upstream nor the gate sees
// them, so the seam's header set is unchanged (D23).
func TestProviderHeadersOnlyWithoutGate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	provider := http.Header{
		"Anthropic-Version":           {"2023-06-01"},
		"Openai-Project":              {"proj_1"},
		"X-Goog-Upload-Offset":        {"0"},
		"Http-Referer":                {"https://app.example"},
		"X-Hf-Bill-To":                {"org"},
		"Typesafe-Danger-Zone-Images": {"true"},
	}
	r := h.get("/repos/o/r", provider)
	if r.status != 200 {
		t.Fatalf("no gate: %d %q", r.status, r.body)
	}
	for name, v := range provider {
		if got := h.hits()[0].header.Get(name); got != v[0] {
			t.Errorf("upstream %s = %q, want %q", name, got, v[0])
		}
	}

	conn, br := h.terminated(h.ghHost)
	r = do(t, conn, br, http.MethodPut, "https://"+h.ghHost+"/gated/merge", provider, "")
	if r.status != 200 {
		t.Fatalf("gate: %d %q", r.status, r.body)
	}
	for name := range provider {
		if _, ok := h.hits()[1].header[name]; ok {
			t.Errorf("upstream saw %s on a credential with a gate", name)
		}
	}
	if hm, _ := h.authorizeCalls()[0].req["headers"].(map[string]any); len(hm) != 1 || hm["user-agent"] == nil {
		t.Errorf("authorize headers %v", h.authorizeCalls()[0].req["headers"])
	}

	conn, br = h.terminated(h.ghHost)
	r = raw(t, conn, br, "GET /repos/o/r HTTP/1.1\r\nHost: "+h.ghHost+"\r\nAnthropic-Version: a\r\nanthropic-version: b\r\n\r\n")
	if r.status != 400 {
		t.Fatalf("duplicate provider header: %d", r.status)
	}
}

// TestNoCredentialHeaderForwarded: neither list names a header that carries a
// credential.
func TestNoCredentialHeaderForwarded(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	h.Set("TypeSafe-Danger-Zone-Images", "true")
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Goog-Api-Key", "Api-Key"} {
		h.Set(name, "secret")
	}
	fwd, err := forwarded(h, extraHeaders("", false, false, false))
	if err != nil || len(fwd) != 1 || fwd["typesafe-danger-zone-images"] != "true" {
		t.Fatalf("forwarded = %v, %v", fwd, err)
	}
}

func TestNoUserAgentAddsNone(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(h.ghHost)
	r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n")
	if r.status != 200 {
		t.Fatalf("status %d", r.status)
	}
	if ua, ok := h.hits()[0].header["User-Agent"]; ok {
		t.Errorf("upstream saw User-Agent %q", ua)
	}
}

func TestUserAgentLinesJoined(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(h.ghHost)
	r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\nUser-Agent: pydantic-ai/1\r\nuser-agent: google-genai-sdk/2\r\n\r\n")
	if r.status != 200 {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	if ua := h.hits()[0].header.Values("User-Agent"); len(ua) != 1 || ua[0] != "pydantic-ai/1 google-genai-sdk/2" {
		t.Errorf("upstream User-Agent %q", ua)
	}
}

func TestKeepAliveCallsGatePerRequest(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(h.ghHost)
	for i := 0; i < 2; i++ {
		r := do(t, conn, br, http.MethodPut, "https://"+h.ghHost+"/gated/merge", http.Header{"Content-Type": {"application/json"}}, fmt.Sprintf(`{"n":%d}`, i))
		if r.status != 200 {
			t.Fatalf("request %d: %d %q", i, r.status, r.body)
		}
	}
	calls := h.authorizeCalls()
	if len(calls) != 2 {
		t.Fatalf("authorize calls %d, want 2", len(calls))
	}
	c := calls[1]
	if c.auth != "Bearer "+seamSecret {
		t.Error("authorize call not authenticated with the seam secret")
	}
	if c.req["agent_addr"] != "127.0.0.1" {
		t.Errorf("agent_addr %v, want the client address 127.0.0.1", c.req["agent_addr"])
	}
	if c.req["gate"] != "github" || c.req["agent_id"] != agentID || !sameIDs(c.req["credential_ids"], "github-gated") || c.req["method"] != "PUT" ||
		c.req["url"] != "https://"+h.ghHost+"/gated/merge" || c.req["body_sha256"] != gate.BodySHA256([]byte(`{"n":1}`)) {
		t.Errorf("authorize request %v", c.req)
	}
	if hm, _ := c.req["headers"].(map[string]any); len(hm) != 2 || hm["content-type"] != "application/json" || hm["user-agent"] != "Go-http-client/1.1" {
		t.Errorf("authorize headers %v", c.req["headers"])
	}
	if len(h.hits()) != 2 {
		t.Errorf("upstream hits %d", len(h.hits()))
	}
}

// Each authorize call leaves a request record for the vault page: every
// member of the call but the body and the credential stamps, held while the
// gate holds the call (docs/seam.md §5).
func TestAuthorizeKeepsRequestRecord(t *testing.T) {
	t.Parallel()
	table := requests.New(nil, 0)
	h := newHarness(t, func(c *Config) { c.Requests = table })
	var held requests.Entry
	h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
		held, _ = table.Lookup(req["request_id"].(string))
		allowAuthorize(w, r, req)
	})
	conn, br := h.terminated(h.ghHost)
	r := do(t, conn, br, http.MethodPut, "https://"+h.ghHost+"/gated/Merge?q=private-query", http.Header{"User-Agent": {"ua-private-value"}}, `{"n":1}`)
	if r.status != 200 {
		t.Fatalf("request: %d %q", r.status, r.body)
	}
	c := h.authorizeCalls()[0].req
	if held.State != requests.Held || held.RequestID != c["request_id"] || held.URL != c["url"] || held.URL != "https://"+h.ghHost+"/gated/Merge?q=private-query" ||
		held.AgentAddr != "127.0.0.1" || held.AgentID != agentID || held.Gate != "github" || held.Method != "PUT" ||
		held.BodyHMAC != gate.BodyHMAC(gate.BodyKey(seamSecret), gate.BodySHA256([]byte(`{"n":1}`))) || held.BodyTruncated || held.Headers["user-agent"] != "ua-private-value" ||
		!slices.Equal(held.CredentialIDs, []string{"github-gated"}) {
		t.Fatalf("record during the call: %+v, call %v", held, c)
	}
	// An allowed call leaves the table: no pending approval needs its record.
	if after, ok := table.Lookup(held.RequestID); ok {
		t.Fatalf("record after an allow: %v", after.State)
	}
}

func TestDenyPassesThroughVerbatim(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		io.WriteString(w, `{"decision":"deny","status":451,"content_type":"application/problem+json","body":"{\"title\":\"no\"}","pending_approval":false}`)
	})
	conn, br := h.terminated(h.ghHost)
	r := do(t, conn, br, http.MethodPost, "https://"+h.ghHost+"/gated/x", nil, "body")
	if r.status != 451 || r.header.Get("Content-Type") != "application/problem+json" || r.body != `{"title":"no"}` {
		t.Fatalf("got %d %q %q", r.status, r.header.Get("Content-Type"), r.body)
	}
	if len(h.hits()) != 0 || h.state.opens != 0 {
		t.Fatal("upstream contacted or credential opened after deny")
	}
	// The connection stays usable after a deny.
	r = do(t, conn, br, http.MethodGet, "https://"+h.ghHost+"/user", nil, "")
	if r.status != 200 {
		t.Fatalf("after deny: %d", r.status)
	}
}

// TestClientGoneCancelsAuthorize checks D120: a client that closes its
// connection during the authorize call aborts that call, and nothing goes
// upstream or opens a credential afterwards.
func TestClientGoneCancelsAuthorize(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	received, aborted := make(chan struct{}), make(chan struct{})
	h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
		close(received)
		select {
		case <-r.Context().Done():
			close(aborted)
		case <-time.After(10 * time.Second):
		}
		allowAuthorize(w, r, req)
	})
	conn, _ := h.terminated(h.ghHost)
	if _, err := io.WriteString(conn, "PUT /gated/merge HTTP/1.1\r\nHost: "+h.ghHost+"\r\nContent-Length: 2\r\n\r\n{}"); err != nil {
		t.Fatal(err)
	}
	<-received
	conn.Close()
	select {
	case <-aborted:
	case <-time.After(5 * time.Second):
		t.Fatal("authorize call not aborted after the client closed the connection")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(h.logs.String(), `decision=abandoned`) {
		if time.Now().After(deadline) {
			t.Fatalf("no abandoned log line: %s", h.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(h.hits()) != 0 || h.state.opens != 0 {
		t.Fatal("upstream contacted or credential opened for a client that left")
	}
}

func TestGateFailuresFailClosed(t *testing.T) {
	t.Parallel()
	cases := map[string]func(w http.ResponseWriter, r *http.Request, req map[string]any){
		"status 500": func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { w.WriteHeader(500) },
		"bad json":   func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { io.WriteString(w, "{") },
		"truncated allow response": func(w http.ResponseWriter, r *http.Request, req map[string]any) {
			w.Header().Set("Content-Length", "4096")
			allowAuthorize(w, r, req)
		},
		"no hash": func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			io.WriteString(w, `{"decision":"allow"}`)
		},
		"wrong hash": func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "credential_id": "github-gated",
				"request_hash": gate.RequestHash("github-gated", "PUT", req["url"].(string), map[string]string{}, gate.BodySHA256(nil))})
		},
		"no credential_id": func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "request_hash": expectedHash("github-gated", req)})
		},
		"non-candidate credential_id": allowAs("github-main"),
		"timeout":                     func(w http.ResponseWriter, r *http.Request, _ map[string]any) { <-r.Context().Done() },
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(c *Config) {
				if name == "timeout" {
					c.GateTimeout = 50 * time.Millisecond
				}
			})
			h.setAuthorize(respond)
			conn, br := h.terminated(h.ghHost)
			r := do(t, conn, br, http.MethodPost, "https://"+h.ghHost+"/gated/x", http.Header{"Accept": {"*/*"}}, "payload")
			if r.status != http.StatusServiceUnavailable {
				t.Fatalf("status %d, want 503", r.status)
			}
			if len(h.authorizeCalls()) != 1 {
				t.Fatalf("authorize calls %d", len(h.authorizeCalls()))
			}
			if len(h.hits()) != 0 || h.state.opens != 0 {
				t.Fatal("upstream contacted or credential opened")
			}
		})
	}
}

// TestNoGateProcessFailsClosed: without a gate process, a credential with a
// gate is refused with 503 and a credential without one still works.
func TestNoGateProcessFailsClosed(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(c *Config) { c.GateProcess = nil })
	r := h.get("/gated/x", nil)
	if r.status != http.StatusServiceUnavailable || len(h.hits()) != 0 || h.state.opens != 0 ||
		!strings.Contains(r.body, "the proxy process has no gate process configured") {
		t.Fatalf("status %d %q, hits %d", r.status, r.body, len(h.hits()))
	}
	if len(h.authorizeCalls()) != 0 {
		t.Fatal("gate process called")
	}
	if r := h.get("/user", nil); r.status != http.StatusOK {
		t.Fatalf("credential without a gate: %d %q", r.status, r.body)
	}
}

func TestLockedVault(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.setUnlocked(false)
	for _, path := range []string{"/gated/x", "/user"} {
		r := h.get(path, nil)
		if r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, "vault locked") {
			t.Fatalf("%s: %d %q", path, r.status, r.body)
		}
	}
	if len(h.authorizeCalls()) != 0 || len(h.hits()) != 0 || h.state.opens != 0 {
		t.Fatal("gate process, upstream or vault reached while locked")
	}
}

func TestVaultLocksBeforeOpen(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
		h.state.setUnlocked(false)
		allowAuthorize(w, r, req)
	})
	r := h.get("/gated/x", nil)
	if r.status != http.StatusServiceUnavailable || len(h.hits()) != 0 {
		t.Fatalf("status %d hits %d", r.status, len(h.hits()))
	}
}

func TestRecordMACFailure(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.badMAC["github-main"] = true
	if r := h.get("/user", nil); r.status != http.StatusServiceUnavailable || len(h.hits()) != 0 {
		t.Fatalf("credential MAC failure: %d, hits %d", r.status, len(h.hits()))
	}
	delete(h.state.badMAC, "github-main")
	conn, br := h.terminated(h.ghHost)
	h.state.mu.Lock()
	h.state.badMAC[h.tokenID] = true
	h.state.mu.Unlock()
	if r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n"); r.status != http.StatusForbidden {
		t.Fatalf("token MAC failure on an open connection: %d", r.status)
	}
	if _, resp := h.connect(h.ghHost, basicAuth(agentID, h.token)); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("token MAC failure at CONNECT: %d", resp.StatusCode)
	}
	if len(h.hits()) != 0 {
		t.Fatal("upstream contacted")
	}
}

func TestLockedTokenReachesOnlyBlindTunnels(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.setUnlocked(false)
	// CONNECT itself succeeds with an unverified token; every request inside is 503.
	conn, br := h.terminated(agentHostName + ":443")
	r := raw(t, conn, br, "GET /v1/agent/ping HTTP/1.1\r\nHost: "+agentHostName+"\r\n\r\n")
	if r.status != http.StatusServiceUnavailable {
		t.Fatalf("agent host while locked: %d", r.status)
	}
	if len(h.agent) != 0 {
		t.Fatal("agent call forwarded while locked")
	}
}

func TestCapabilityToken(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	otherID, otherSecret, _ := store.NewTokenSecret()
	cases := map[string]string{
		"missing":        "",
		"not basic":      "Bearer " + h.token,
		"malformed":      basicAuth(agentID, "scro_nope"),
		"unknown":        basicAuth(agentID, store.FormatToken(otherID, otherSecret)),
		"wrong secret":   basicAuth(agentID, store.FormatToken(h.tokenID, otherSecret)),
		"wrong username": basicAuth("someone-else", h.token),
	}
	// The 407 body is the text gate/docs/getting-started.md and the agent skill quote.
	refused := func(t *testing.T, resp *http.Response) {
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") != `Basic realm="scro"` ||
			string(body) != "scro: machine token missing, unknown or expired; if it is an ephemeral token, exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT)\n" {
			t.Fatalf("got %d %q %q", resp.StatusCode, resp.Header.Get("Proxy-Authenticate"), body)
		}
	}
	for name, auth := range cases {
		t.Run(name, func(t *testing.T) {
			_, resp := h.connect(h.ghHost, auth)
			refused(t, resp)
		})
	}
	// C179: an expired token whose agent id and secret match is told so, with
	// its expiry and the next step; any other credentials keep the text above.
	t.Run("expired", func(t *testing.T) {
		h.advance(2 * time.Hour)
		defer h.advance(-2 * time.Hour)
		_, resp := h.connect(h.ghHost, basicAuth(agentID, h.token))
		body, _ := io.ReadAll(resp.Body)
		want := "scro: machine token expired at " + h.state.tokens[h.tokenID].ExpiresAt.UTC().Format("2006-01-02 15:04") +
			" UTC; ask the person to renew it on the vault page\n"
		if resp.StatusCode != http.StatusProxyAuthRequired || string(body) != want {
			t.Fatalf("got %d %q, want %q", resp.StatusCode, body, want)
		}
		if !strings.Contains(h.logs.String(), "reason=expired") {
			t.Fatalf("the log does not name the expiry:\n%s", h.logs.String())
		}
		for name, auth := range map[string]string{
			"wrong secret":   basicAuth(agentID, store.FormatToken(h.tokenID, otherSecret)),
			"wrong username": basicAuth("someone-else", h.token),
		} {
			_, resp := h.connect(h.ghHost, auth)
			t.Run(name, func(t *testing.T) { refused(t, resp) })
		}
	})
	t.Run("source cidr", func(t *testing.T) {
		h.state.mu.Lock()
		tok := h.state.tokens[h.tokenID]
		tok.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
		h.state.tokens[h.tokenID] = tok
		h.state.mu.Unlock()
		_, resp := h.connect(h.ghHost, basicAuth(agentID, h.token))
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	if len(h.hits()) != 0 {
		t.Fatal("upstream contacted")
	}
}

// refusal sends CONNECT with auth and returns the status and the body of the answer.
func (h *harness) refusal(auth string) (int, string) {
	h.t.Helper()
	conn, err := tls.Dial("tcp", h.proxyAddr, &tls.Config{RootCAs: h.brokerRoots})
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT "+h.ghHost+" HTTP/1.1\r\nHost: "+h.ghHost+"\r\nProxy-Authorization: "+auth+"\r\n\r\n"); err != nil {
		h.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		h.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (h *harness) setToken(edit func(*store.Token)) {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	tok := h.state.tokens[h.tokenID]
	edit(&tok)
	h.state.tokens[h.tokenID] = tok
}

// C159: a token that waits for its first use binds to the address of its first
// CONNECT that carries its secret and agent id, while the vault is unlocked,
// and then works from that address only.
func TestFirstUseBinds(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setToken(func(tok *store.Token) { tok.BindFirstUse = true })
	_, otherSecret, _ := store.NewTokenSecret()

	// A wrong secret or agent id binds nothing.
	if code, _ := h.refusal(basicAuth(agentID, store.FormatToken(h.tokenID, otherSecret))); code != http.StatusProxyAuthRequired {
		t.Fatalf("wrong secret = %d", code)
	}
	if code, _ := h.refusal(basicAuth("someone-else", h.token)); code != http.StatusProxyAuthRequired {
		t.Fatalf("wrong machine name = %d", code)
	}
	// While locked the record does not verify, so nothing binds and the token is refused.
	h.state.setUnlocked(false)
	code, body := h.refusal(basicAuth(agentID, h.token))
	if code != http.StatusProxyAuthRequired || strings.TrimSpace(body) != firstUseRefusal {
		t.Fatalf("locked first use = %d %q", code, body)
	}
	h.state.setUnlocked(true)
	if h.state.binds != 0 {
		t.Fatalf("binds before the first use = %d", h.state.binds)
	}

	if _, resp := h.connect(h.ghHost, basicAuth(agentID, h.token)); resp.StatusCode != http.StatusOK {
		t.Fatalf("first use = %d", resp.StatusCode)
	}
	if _, resp := h.connect(h.ghHost, basicAuth(agentID, h.token)); resp.StatusCode != http.StatusOK {
		t.Fatalf("second use = %d", resp.StatusCode)
	}
	h.state.mu.Lock()
	bound := h.state.tokens[h.tokenID]
	binds := h.state.binds
	h.state.mu.Unlock()
	if binds != 1 || bound.BindFirstUse || len(bound.SourceCIDRs) != 1 || bound.SourceCIDRs[0].String() != "127.0.0.1/32" {
		t.Fatalf("after the first use: binds %d, token %+v", binds, bound)
	}

	// Bound elsewhere, as a first use from another machine would: refused, and the 407 says why.
	h.setToken(func(tok *store.Token) { tok.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")} })
	code, body = h.refusal(basicAuth(agentID, h.token))
	if code != http.StatusProxyAuthRequired || strings.TrimSpace(body) != addressRefusal || !strings.Contains(h.logs.String(), `reason=source_cidrs`) {
		t.Fatalf("other address = %d %q", code, body)
	}
}

// TestRetryAfter407OnSameConnection is libcurl's anyauth: a CONNECT without
// credentials, then the retry with them on the connection the 407 kept open.
func TestRetryAfter407OnSameConnection(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, resp := h.connect(h.ghHost, "")
	if resp.StatusCode != http.StatusProxyAuthRequired || resp.Close || resp.Header.Get("Proxy-Authenticate") != `Basic realm="scro"` {
		t.Fatalf("first CONNECT = %d close=%v %q", resp.StatusCode, resp.Close, resp.Header.Get("Proxy-Authenticate"))
	}
	bc := conn.(bufConn)
	retry := func(auth string) *http.Response {
		t.Helper()
		if _, err := io.WriteString(conn, "CONNECT "+h.ghHost+" HTTP/1.1\r\nHost: "+h.ghHost+"\r\nProxy-Authorization: "+auth+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bc.r, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := retry(basicAuth(agentID, h.token)); resp.StatusCode != http.StatusOK {
		t.Fatalf("retry with the token = %d", resp.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: h.brokerRoots, ServerName: "api.github.com"})
	if r := do(t, tc, bufio.NewReader(tc), http.MethodGet, "https://"+h.ghHost+"/user", nil, ""); r.status != 200 {
		t.Fatalf("GET /user after the retry = %d", r.status)
	}

	// A second refusal on the same connection closes it.
	conn, _ = h.connect(h.ghHost, "")
	bc = conn.(bufConn)
	resp = retry(basicAuth(agentID, "scro_nope"))
	io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusProxyAuthRequired || !resp.Close {
		t.Fatalf("second refusal = %d close=%v", resp.StatusCode, resp.Close)
	}
	if _, err := bc.r.ReadByte(); err != io.EOF {
		t.Fatalf("connection after the second refusal: %v, want EOF", err)
	}
	if n := len(h.hits()); n != 1 {
		t.Fatalf("upstream saw %d requests, want 1", n)
	}
}

func TestTokenExpiresDuringKeepAlive(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(h.ghHost)
	if r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n"); r.status != 200 {
		t.Fatalf("first: %d", r.status)
	}
	h.advance(2 * time.Hour)
	if r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n"); r.status != http.StatusForbidden {
		t.Fatalf("after expiry: %d", r.status)
	}
	if len(h.hits()) != 1 {
		t.Fatalf("upstream hits %d", len(h.hits()))
	}
}

func TestMatching(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for path, want := range map[string]string{
		"/orgs/x":              "no credential allows GET /orgs/x: no allow rule matches",
		"/repos/o/r/hooks/1":   "no credential allows GET /repos/o/r/hooks/1: a deny rule matches; this route is not available through the proxy process",
		"/overlap/a":           "several credentials match GET /overlap/a and they are not one credential group",
		"/half-grouped/a":      "not one credential group",
		"/two-groups/a":        "not one credential group",
		"/repos/o/%2e%2e/user": "no credential allows",
	} {
		r := h.get(path, nil)
		if r.status != http.StatusForbidden || !strings.Contains(r.body, want) {
			t.Errorf("%s: %d %q", path, r.status, r.body)
		}
	}
	if len(h.hits()) != 0 || h.state.opens != 0 {
		t.Fatal("upstream contacted or credential opened")
	}
}

func TestTokenCredentialListResolvesOverlap(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = []string{"github-alt"}
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	if r := h.get("/overlap/a", nil); r.status != 200 {
		t.Fatalf("status %d", r.status)
	}
	if a := h.hits()[0].header.Get("Authorization"); a != "Bearer "+string(h.secretAlt) {
		t.Fatal("wrong credential attached")
	}
}

func TestParsingRejections(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	cases := map[string]struct {
		req    string
		status int
	}{
		"cl+te":         {"POST /repos/o/r HTTP/1.1\r\nHost: " + h.ghHost + "\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400},
		"cl+te case":    {"POST /repos/o/r HTTP/1.1\r\nHost: " + h.ghHost + "\r\ntransfer-encoding: chunked\r\ncontent-length: 5\r\n\r\n0\r\n\r\n", 400},
		"dup forwarded": {"GET /repos/o/r HTTP/1.1\r\nHost: " + h.ghHost + "\r\nAccept: a\r\naccept: b\r\n\r\n", 400},
		"absolute form": {"GET https://" + h.ghHost + "/repos/o/r HTTP/1.1\r\nHost: " + h.ghHost + "\r\n\r\n", 400},
		"host mismatch": {"GET /repos/o/r HTTP/1.1\r\nHost: evil.example\r\n\r\n", 421},
		"port mismatch": {"GET /repos/o/r HTTP/1.1\r\nHost: api.github.com\r\n\r\n", 421},
		"bad expect":    {"GET /repos/o/r HTTP/1.1\r\nHost: " + h.ghHost + "\r\nExpect: magic\r\n\r\n", 417},
		"fragment":      {"GET /repos/o/r#frag HTTP/1.1\r\nHost: " + h.ghHost + "\r\n\r\n", 403},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			conn, br := h.terminated(h.ghHost)
			if r := raw(t, conn, br, c.req); r.status != c.status {
				t.Fatalf("status %d, want %d (%q)", r.status, c.status, r.body)
			}
		})
	}
	if len(h.hits()) != 0 || h.state.opens != 0 {
		t.Fatal("upstream contacted or credential opened")
	}
}

func TestChunkedBodyIsBufferedAndSentWithLength(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(h.ghHost)
	r := raw(t, conn, br, "POST /repos/o/r HTTP/1.1\r\nHost: "+h.ghHost+"\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n")
	if r.status != http.StatusContinue {
		t.Fatalf("status %d, want 100", r.status)
	}
	if r := raw(t, conn, br, "5\r\nhello\r\n0\r\n\r\n"); r.status != 200 {
		t.Fatalf("status %d", r.status)
	}
	got := h.hits()[0]
	if got.body != "hello" || got.header.Get("Content-Length") != "5" {
		t.Fatalf("upstream body %q length %q", got.body, got.header.Get("Content-Length"))
	}
}

func TestRedirectReturnedNotFollowed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	r := h.get("/redirect", nil)
	if r.status != http.StatusFound || r.header.Get("Location") != "https://"+h.ghHost+"/repos/o/r/elsewhere" {
		t.Fatalf("got %d %q", r.status, r.header.Get("Location"))
	}
	if len(h.hits()) != 1 {
		t.Fatalf("upstream hits %d, want 1", len(h.hits()))
	}
}

func TestScrubsSecretFromResponse(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	r := h.get("/echo", nil)
	if r.status != 200 {
		t.Fatalf("status %d", r.status)
	}
	for _, s := range []string{r.body, r.header.Get("X-Echo")} {
		if strings.Contains(s, string(h.secretMain)) || !strings.Contains(s, Redacted) {
			t.Fatalf("not scrubbed: %q", s)
		}
	}
}

// An HTTP/1.0 client gets its body unchunked, intact and scrubbed, a wire form
// split across two upstream writes included: Response.Write then copies the
// body through bufio.Writer.ReadFrom, which a flush during the read corrupts
// unless writeUpstream hides it.
func TestHTTP10BodyIntact(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	secret := string(h.secretMain)
	h.mu.Lock()
	h.events = func(w http.ResponseWriter) {
		io.WriteString(w, "line one\nx token "+secret[:6])
		w.(http.Flusher).Flush()
		time.Sleep(20 * time.Millisecond)
		io.WriteString(w, secret[6:]+" end\n")
	}
	h.mu.Unlock()
	for path, want := range map[string]string{
		"/user":             `{"ok":true}`,
		"/echo":             "you sent: " + Redacted + "; again: " + Redacted,
		"/repos/o/r/events": "line one\nx " + Redacted + " end\n",
	} {
		conn, br := h.terminated(h.ghHost)
		if r := raw(t, conn, br, "GET "+path+" HTTP/1.0\r\nHost: "+h.ghHost+"\r\n\r\n"); r.status != 200 || r.body != want {
			t.Errorf("%s: %d %q, want %q", path, r.status, r.body, want)
		}
	}
}

func TestAgentHost(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(agentHostName + ":443")
	r := raw(t, conn, br, "POST /v1/agent/requests?x=1 HTTP/1.1\r\nHost: "+agentHostName+"\r\nContent-Type: application/json\r\n"+
		"X-Scro-Agent-Id: forged\r\nX-Scro-Agent-Addr: 203.0.113.66\r\nX-Scro-Agent-Credentials: github:forged\r\nX-Scro-Signature: forged\r\nAuthorization: Bearer agent\r\nContent-Length: 2\r\n\r\n{}")
	if r.status != 200 || r.body != "agent ok" {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	h.mu.Lock()
	calls := append([]agentCall(nil), h.agent...)
	h.mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("agent calls %d", len(calls))
	}
	c := calls[0]
	if c.uri != "/v1/agent/requests?x=1" || c.body != "{}" {
		t.Errorf("gate process saw %s %q", c.uri, c.body)
	}
	ts := c.header.Get("X-Scro-Timestamp")
	if c.header.Get("X-Scro-Agent-Id") != agentID || ts != fmt.Sprint(h.clock().Unix()) {
		t.Errorf("machine name %q timestamp %q", c.header.Get("X-Scro-Agent-Id"), ts)
	}
	if v := c.header.Values("X-Scro-Agent-Addr"); len(v) != 1 || v[0] != "127.0.0.1" {
		t.Errorf("agent addr %v, want the client's 127.0.0.1 and not the forged value", v)
	}
	wantCreds := AgentCredentials(h.state.tokens[h.tokenID], h.state.creds)
	if v := c.header.Values("X-Scro-Agent-Credentials"); len(v) != 1 || v[0] != wantCreds {
		t.Errorf("agent credentials %v, want %q and not the forged value", v, wantCreds)
	}
	if got, want := c.header.Get("X-Scro-Signature"), AgentSignature(seamSecret, agentID, "", "127.0.0.1", wantCreds, ts, "POST", "/v1/agent/requests?x=1", []byte("{}")); got != want {
		t.Errorf("signature %q, want %q", got, want)
	}
	if v := c.header.Values("X-Scro-Signature"); len(v) != 1 {
		t.Errorf("signature values %v", v)
	}
	if c.header.Get("Authorization") != "" {
		t.Error("client Authorization reached the gate process")
	}

	for _, path := range []string{"/v1/authorize", "/v1/agent", "/v1/agent/../authorize", "/V1/AGENT/x", "/v1/agent/%2e%2e/x"} {
		conn, br := h.terminated(agentHostName + ":443")
		if r := raw(t, conn, br, "GET "+path+" HTTP/1.1\r\nHost: "+agentHostName+"\r\n\r\n"); r.status != http.StatusForbidden {
			t.Errorf("%s: %d", path, r.status)
		}
	}
	if len(h.authorizeCalls()) != 0 {
		t.Fatal("agent host reached /v1/authorize")
	}
}

func TestAgentHostRelaysBodyAfterHeaders(t *testing.T) {
	t.Parallel()
	const reply = `{"approvals":[]}`
	sendBody := make(chan struct{})
	gateServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
		// Wait until the client gets the headers through the proxy before
		// allowing the Gate to send any body bytes.
		select {
		case <-sendBody:
			io.WriteString(w, reply)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(gateServer.Close)
	gateURL, err := url.Parse(gateServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) { c.GateProcess.URL = gateURL })
	conn, br := h.terminated(agentHostName + ":443")
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET /v1/agent/approvals HTTP/1.1\r\nHost: "+agentHostName+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	close(sendBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approval list status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != reply {
		t.Fatalf("approval list body = %q, error = %v, want %q", body, err, reply)
	}
}

// TestAgentSignatureVector pins the v3 agent signature construction of
// docs/formats.md; the expected values were computed outside Go.
func TestAgentSignatureVector(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		instance, addr, creds, want string
	}{
		{"", "203.0.113.7", "github:github-a1b2c3d4", "b6ab04aec6e645a0e52d33ea7ff3fc7bd05f4fb838a0c2faded94fa84c82f366"},
		{"", "2001:db8::7", "", "8eabbcb78fd16fdf45ce15a806b5a9b931aa7c48bd9e3e25de6c087ea6b7c418"},
		{"jwt:ci:repo:acme/web:pull_request", "203.0.113.7", "github:github-a1b2c3d4", "c1770d5ca396cf63adeaaea87d6c8675f16b01b0bb344b7bf018cdfe4008e535"},
	} {
		if got := AgentSignature("s3cret-s3cret-s3cret-s3cret-s3cret", "laptop", tc.instance, tc.addr, tc.creds, "1700000000", "POST", "/v1/agent/x?y=1", []byte("{}")); got != tc.want {
			t.Errorf("%s (%q): signature %s, want %s", tc.addr, tc.creds, got, tc.want)
		}
	}
}

func TestSNIMismatchAbortsHandshake(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, resp := h.connect(h.ghHost, basicAuth(agentID, h.token))
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: h.brokerRoots, ServerName: "evil.example"})
	if err := tc.Handshake(); err == nil {
		t.Fatal("handshake with a different SNI succeeded")
	}
}

func startEcho(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

func TestBlindTunnel(t *testing.T) {
	t.Parallel()
	echo := startEcho(t)
	_, echoPort, _ := net.SplitHostPort(echo)
	loopbackIsPublic := func(c *Config) {
		c.IsPublic = func(a netip.Addr) bool { return a.IsLoopback() || PublicAddr(a) }
		c.InterfaceAddrs = func() ([]netip.Addr, error) { return nil, nil }
	}

	t.Run("public address works", func(t *testing.T) {
		h := newHarness(t, loopbackIsPublic)
		conn, resp := h.connect("public.test:"+echoPort, basicAuth(agentID, h.token))
		if resp.StatusCode != 200 {
			t.Fatalf("CONNECT = %d", resp.StatusCode)
		}
		io.WriteString(conn, "ping")
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("echo %q %v", buf, err)
		}
	})
	t.Run("loopback refused", func(t *testing.T) {
		h := newHarness(t)
		for _, target := range []string{echo, "public.test:" + echoPort, "[::1]:" + echoPort, "unresolvable.test:443"} {
			if _, resp := h.connect(target, basicAuth(agentID, h.token)); resp.StatusCode == 200 {
				t.Errorf("%s: tunnel allowed", target)
			}
		}
	})
	t.Run("own listener refused", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.IsPublic = func(netip.Addr) bool { return true } })
		if _, resp := h.connect(h.proxyAddr, basicAuth(agentID, h.token)); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("gate process refused", func(t *testing.T) {
		h := newHarness(t, loopbackIsPublic)
		target := strings.TrimPrefix(h.authzURL, "http://")
		if _, resp := h.connect(target, basicAuth(agentID, h.token)); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("tunnel needs a token", func(t *testing.T) {
		h := newHarness(t, loopbackIsPublic)
		if _, resp := h.connect("public.test:"+echoPort, ""); resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
}

func TestPublicAddr(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]bool{
		"140.82.112.6": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "224.0.0.1": false, "0.0.0.0": false,
		"255.255.255.255": false, "::1": false, "::": false, "fe80::1": false, "fd00::1": false,
		"::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false, "2002:a00:1::": false,
		"ff02::1": false, "192.0.2.1": false, "198.18.0.1": false,
		"168.63.129.16": false, "168.63.129.15": true, "168.63.129.17": true, "161.26.0.1": false, "161.25.255.255": true,
		"161.27.0.0": true, "166.8.0.1": false, "166.11.255.255": false, "166.7.255.255": true, "166.12.0.0": true,
		"::10.0.0.1": false, "::ffff:0:10.0.0.1": false, "3fff::1": false, "5f00::1": false, "100:0:0:1::1": false,
	} {
		if got := PublicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("PublicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestProxyListenerOnlyCONNECT(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, err := tls.Dial("tcp", h.proxyAddr, &tls.Config{RootCAs: h.brokerRoots})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := raw(t, conn, bufio.NewReader(conn), "GET http://"+h.ghHost+"/user HTTP/1.1\r\nHost: "+h.ghHost+"\r\nProxy-Authorization: "+basicAuth(agentID, h.token)+"\r\n\r\n")
	if r.status != http.StatusMethodNotAllowed || len(h.hits()) != 0 {
		t.Fatalf("got %d", r.status)
	}
}

func TestPlainTCPListener(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(c *Config) { c.TLS = false })
	conn, err := net.Dial("tcp", h.proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "CONNECT "+h.ghHost+" HTTP/1.1\r\nHost: "+h.ghHost+"\r\nProxy-Authorization: "+basicAuth(agentID, h.token)+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT %v %v", resp, err)
	}
}

func TestInject(t *testing.T) {
	t.Parallel()
	secret := []byte("s3cret")
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		inj    store.Injection
		header string
		want   string
	}{
		{store.Injection{Scheme: store.SchemeBearer}, "Authorization", "Bearer s3cret"},
		{store.Injection{Scheme: store.SchemeToken}, "Authorization", "token s3cret"},
		{store.Injection{Scheme: store.SchemeKey}, "Authorization", "Key s3cret"},
		{store.Injection{Scheme: store.SchemeBasic, Name: "x-access-token"}, "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:s3cret"))},
		{store.Injection{Scheme: store.SchemeHeader, Name: "x-api-key"}, "X-Api-Key", "s3cret"},
	}
	for _, c := range cases {
		r, _ := http.NewRequest("GET", "https://api.example.com/", nil)
		r.Header.Set("Authorization", "token placeholder")
		r.Header.Set("Cookie", "a=b")
		r.Header.Set("X-Api-Key", "placeholder")
		if sig, err := Inject(r, c.inj, secret, now); err != nil || sig != "" {
			t.Fatalf("%s: %q %v", c.inj.Scheme, sig, err)
		}
		if got := r.Header.Get(c.header); got != c.want {
			t.Errorf("%s: %s = %q", c.inj.Scheme, c.header, got)
		}
		if r.Header.Get("Cookie") != "" || len(r.Header.Values("Authorization")) > 1 {
			t.Errorf("%s: client credential kept", c.inj.Scheme)
		}
	}
	awsSecret := []byte("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	sigV4 := store.Injection{Scheme: store.SchemeSigV4}
	for name, c := range map[string]struct {
		inj    store.Injection
		secret []byte
		url    string
		header http.Header
	}{
		"unknown scheme":          {store.Injection{Scheme: "query", Name: "key"}, secret, "", nil},
		"basic no name":           {store.Injection{Scheme: store.SchemeBasic}, secret, "", nil},
		"header bad name":         {store.Injection{Scheme: store.SchemeHeader, Name: "Host"}, secret, "", nil},
		"empty secret":            {store.Injection{Scheme: store.SchemeToken}, nil, "", nil},
		"newline secret":          {store.Injection{Scheme: store.SchemeToken}, []byte("a\r\nX-Evil: 1"), "", nil},
		"sigv4, no key pair":      {sigV4, secret, awsIAM, nil},
		"sigv4, temporary key":    {sigV4, []byte("ASIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), awsIAM, nil},
		"sigv4 off the table":     {sigV4, awsSecret, "api.example.com", nil},
		"sigv4, a header twice":   {sigV4, awsSecret, awsIAM, http.Header{"Content-Type": {"a", "b"}}},
		"sigv4, a tab in a value": {sigV4, awsSecret, awsIAM, http.Header{"Content-Type": {"a\tb"}}},
		"sigv4, aws-chunked":      {sigV4, awsSecret, awsS3, http.Header{"X-Amz-Trailer": {"x-amz-checksum-crc32"}}},
	} {
		if c.url == "" {
			c.url = "api.example.com"
		}
		r, _ := http.NewRequest("POST", "https://"+c.url+"/", strings.NewReader("x"))
		maps.Copy(r.Header, c.header)
		r.Header.Set("Authorization", "token placeholder")
		if _, err := Inject(r, c.inj, c.secret, now); err == nil {
			t.Errorf("%s: no error", name)
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("%s: a failed injection left a credential", name)
		}
	}
}

// TestInjectSigV4 signs the request as it will be sent, after dropping the
// client's own signing headers, and returns the signature in Authorization;
// only S3 gets x-amz-content-sha256, the body's hash.
func TestInjectSigV4(t *testing.T) {
	t.Parallel()
	secret := []byte("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	const body = "Action=GetRole&Version=2010-05-08&RoleName=r"
	sum := sha256.Sum256([]byte(body))
	for _, c := range []struct{ url, scope, contentSHA256 string }{
		{"https://" + awsIAM + "/", "20261023/us-east-1/iam/aws4_request", ""},
		{"https://" + awsS3 + "/b/k", "20261023/us-east-1/s3/aws4_request", hex.EncodeToString(sum[:])},
	} {
		r, _ := http.NewRequest("POST", c.url, strings.NewReader(body))
		for _, name := range []string{"Authorization", "X-Amz-Date", "X-Amz-Security-Token", "X-Amz-Content-Sha256"} {
			r.Header.Set(name, "placeholder")
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		sig, err := Inject(r, store.Injection{Scheme: store.SchemeSigV4}, secret, now)
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		auth := r.Header.Get("Authorization")
		if len(sig) != 64 || !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/"+c.scope+", SignedHeaders=") ||
			!strings.HasSuffix(auth, ", Signature="+sig) || r.Header.Get("X-Amz-Date") != "20261023T120000Z" || r.Header.Get("X-Amz-Security-Token") != "" {
			t.Errorf("%s: %q, x-amz-date %q, signature %q", c.url, auth, r.Header.Get("X-Amz-Date"), sig)
		}
		if got := r.Header.Get("X-Amz-Content-Sha256"); got != c.contentSHA256 {
			t.Errorf("%s: x-amz-content-sha256 %q, want %q", c.url, got, c.contentSHA256)
		}
		if b, _ := io.ReadAll(r.Body); string(b) != body {
			t.Errorf("%s: signing consumed the body: %q", c.url, b)
		}
	}
}

func TestScrubReaderAcrossReads(t *testing.T) {
	t.Parallel()
	secret := []byte("ghp_abcdefghijklmnop")
	in := "start " + string(secret) + " middle " + string(secret) + string(secret) + " end ghp_abc"
	red := newRedactor(secret)
	defer red.Clear()
	for _, size := range []int{1, 2, 3, 7, 1 << 10} {
		r := newScrubReader(&chunkReader{data: []byte(in), size: size}, red)
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		want := strings.ReplaceAll(in, string(secret), Redacted)
		if string(out) != want {
			t.Errorf("size %d: %q", size, out)
		}
	}
}

type chunkReader struct {
	data []byte
	size int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(c.size, len(p), len(c.data))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestMethodMustBeExactUppercase(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for _, c := range []struct{ target, host, path string }{
		{h.ghHost, h.ghHost, "/repos/o/r/pulls/1/reviews"},
		{agentHostName + ":443", agentHostName, "/v1/agent/requests"},
	} {
		for _, method := range []string{"post", "Post", "pOST", "get", "PROPFIND", "TRACE", "CONNECT"} {
			conn, br := h.terminated(c.target)
			r := raw(t, conn, br, method+" "+c.path+" HTTP/1.1\r\nHost: "+c.host+"\r\nContent-Length: 2\r\n\r\n{}")
			if r.status != http.StatusBadRequest {
				t.Errorf("%s %s: status %d, want 400", method, c.target, r.status)
			}
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
				t.Errorf("%s %s: connection left open", method, c.target)
			}
		}
	}
	h.mu.Lock()
	agentCalls := len(h.agent)
	h.mu.Unlock()
	if len(h.hits()) != 0 || len(h.authorizeCalls()) != 0 || agentCalls != 0 || h.state.opens != 0 {
		t.Fatal("a refused method reached upstream, the gate process or the vault")
	}
}

func TestBlindTunnelRefusesSelfAddrs(t *testing.T) {
	t.Parallel()
	echo := startEcho(t)
	_, echoPort, _ := net.SplitHostPort(echo)
	resolver := fakeResolver{"public.test": netip.MustParseAddr("127.0.0.1"), "vault.example.com": netip.MustParseAddr("127.0.0.1")}
	withSelf := func(prefixes ...string) func(c *Config) {
		return func(c *Config) {
			c.IsPublic = func(a netip.Addr) bool { return a.IsLoopback() || PublicAddr(a) }
			c.InterfaceAddrs = func() ([]netip.Addr, error) { return nil, nil }
			c.Resolver = resolver
			for _, p := range prefixes {
				c.SelfAddrs = append(c.SelfAddrs, netip.MustParsePrefix(p))
			}
		}
	}

	// D100: a self address is refused on every port, by name or literal.
	h := newHarness(t, withSelf("10.9.0.0/16", "127.0.0.0/30"))
	for _, target := range []string{"public.test:" + echoPort, "public.test:443", echo, "[::ffff:127.0.0.1]:" + echoPort} {
		if _, resp := h.connect(target, basicAuth(agentID, h.token)); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", target, resp.StatusCode)
		}
	}

	// A host that merely shares an address with the admin origin's name (a CDN
	// in front of the vault page) is not refused for that.
	h = newHarness(t, withSelf("127.0.0.2/32"))
	conn, resp := h.connect("public.test:"+echoPort, basicAuth(agentID, h.token))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("host sharing the admin origin's address: got %d, want 200", resp.StatusCode)
	}
	io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
}

func TestUndecodedContentEncodingIs502(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// Without Range the transport asks for gzip and decodes it; the scrub sees plaintext.
	r := h.get("/repos/o/r/gzip", nil)
	if r.status != 200 || r.header.Get("Content-Encoding") != "" || !strings.HasPrefix(r.body, "you sent: ") ||
		strings.Contains(r.body, string(h.secretMain)) || !strings.Contains(r.body, Redacted) {
		t.Fatalf("decoded: %d %q %q", r.status, r.header.Get("Content-Encoding"), r.body)
	}
	// With Range the transport asks for none, so the gzip body arrives encoded.
	r = h.get("/repos/o/r/gzip", http.Header{"Range": {"bytes=0-100"}})
	if r.status != http.StatusBadGateway {
		t.Fatalf("encoded: status %d, want 502", r.status)
	}
	if strings.Contains(r.body, string(h.secretMain)) {
		t.Fatal("502 body carries the secret")
	}
}

func TestScrubsInjectedWireForm(t *testing.T) {
	t.Parallel()
	t.Run("token", func(t *testing.T) {
		h := newHarness(t)
		r := h.get("/echo", nil)
		if want := "you sent: " + Redacted + "; again: " + Redacted; r.body != want {
			t.Fatalf("body %q, want %q", r.body, want)
		}
		if got, want := r.header.Get("X-Echo"), "before "+Redacted+" after"; got != want {
			t.Fatalf("X-Echo %q, want %q", got, want)
		}
	})
	t.Run("basic", func(t *testing.T) {
		h := newHarness(t)
		h.state.mu.Lock()
		h.state.creds[0].Inject = []store.Injection{{Host: h.ghHost, Scheme: store.SchemeBasic, Name: "x-access-token"}}
		h.state.mu.Unlock()
		wire := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + string(h.secretMain)))
		r := h.get("/echo", nil)
		if h.hits()[0].header.Get("Authorization") != "Basic "+wire {
			t.Fatal("basic injection not attached")
		}
		for _, s := range []string{r.body, r.header.Get("X-Echo")} {
			if strings.Contains(s, wire) || !strings.Contains(s, "Basic "+Redacted) {
				t.Fatalf("basic value not scrubbed: %q", s)
			}
		}
	})
}

func TestWireForms(t *testing.T) {
	t.Parallel()
	secret := []byte("s3cret")
	for scheme, want := range map[store.Scheme][]string{
		store.SchemeBearer: {"Bearer s3cret", "s3cret"},
		store.SchemeToken:  {"token s3cret", "s3cret"},
		store.SchemeKey:    {"Key s3cret", "s3cret"},
		store.SchemeBasic:  {base64.StdEncoding.EncodeToString([]byte("x-access-token:s3cret")), "s3cret"},
		store.SchemeHeader: {"s3cret"},
		// Not a key pair: the whole secret.
		store.SchemeSigV4: {"s3cret"},
	} {
		got := WireForms(store.Injection{Scheme: scheme, Name: "x-access-token"}, secret, "")
		if !slices.EqualFunc(got, want, func(g []byte, w string) bool { return string(g) == w }) {
			t.Errorf("%s: %q, want %q", scheme, got, want)
		}
	}
	// sigv4: the signature, the secret access key, the access key id, longest first.
	sig := strings.Repeat("ab", 32)
	got := WireForms(store.Injection{Scheme: store.SchemeSigV4}, []byte("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), sig)
	want := []string{sig, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AKIAIOSFODNN7EXAMPLE"}
	if !slices.EqualFunc(got, want, func(g []byte, w string) bool { return string(g) == w }) {
		t.Errorf("sigv4: %q", got)
	}
	got = WireForms(store.Injection{Scheme: store.SchemeSigV4}, []byte("AKIAIOSFODNN7EXAMPLE:"+strings.Repeat("k", 70)), sig)
	if len(got) != 3 || string(got[0]) != strings.Repeat("k", 70) || string(got[1]) != sig {
		t.Errorf("sigv4 with a long secret access key: %q", got)
	}
}

// sameIDs reports whether a decoded JSON array holds exactly ids in order.
func sameIDs(v any, ids ...string) bool {
	got, ok := v.([]any)
	if !ok || len(got) != len(ids) {
		return false
	}
	for i, id := range ids {
		if got[i] != id {
			return false
		}
	}
	return true
}

func TestCredentialGroupGatePicks(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setAuthorize(allowAs("github-alice"))
	r := h.get("/grouped/x", nil)
	if r.status != 200 {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	calls := h.authorizeCalls()
	if len(calls) != 1 || !sameIDs(calls[0].req["credential_ids"], "github-acme", "github-alice") {
		t.Fatalf("authorize calls %d, credential_ids %v", len(calls), calls[0].req["credential_ids"])
	}
	if _, ok := calls[0].req["credential_id"]; ok {
		t.Error("authorize request carries credential_id")
	}
	// Each candidate's stamp is that of its stored record.
	stamps := map[string]any{}
	for _, c := range h.state.Credentials() {
		if c.Group == "github" {
			stamps[c.ID] = c.Stamp()
		}
	}
	got, _ := calls[0].req["credential_stamps"].(map[string]any)
	if !maps.Equal(got, stamps) || len(stamps) != 2 || stamps["github-acme"] == stamps["github-alice"] {
		t.Errorf("credential_stamps %v, want %v", calls[0].req["credential_stamps"], stamps)
	}
	hits := h.hits()
	if len(hits) != 1 || hits[0].header.Get("Authorization") != "token "+string(h.secretAlice) {
		t.Fatal("upstream did not see the chosen credential's secret")
	}
	if !strings.Contains(h.logs.String(), "credential=github-alice ") {
		t.Errorf("log does not name the chosen credential: %s", h.logs.String())
	}
}

func TestCredentialGroupOneMatchSendsOneCandidate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if r := h.get("/alice-only/x", nil); r.status != 200 {
		t.Fatalf("status %d %q", r.status, r.body)
	}
	if calls := h.authorizeCalls(); len(calls) != 1 || !sameIDs(calls[0].req["credential_ids"], "github-alice") {
		t.Fatalf("credential_ids %v", calls[0].req["credential_ids"])
	}
	if h.hits()[0].header.Get("Authorization") != "token "+string(h.secretAlice) {
		t.Fatal("wrong credential attached")
	}
}

func TestCredentialGroupAllowFailuresFailClosed(t *testing.T) {
	t.Parallel()
	cases := map[string]func(w http.ResponseWriter, r *http.Request, req map[string]any){
		"non-candidate": allowAs("github-main"),
		"no credential_id": func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "request_hash": expectedHash("github-acme", req)})
		},
		"hash over the other candidate": func(w http.ResponseWriter, _ *http.Request, req map[string]any) {
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "credential_id": "github-alice", "request_hash": expectedHash("github-acme", req)})
		},
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.setAuthorize(respond)
			r := h.get("/grouped/x", nil)
			if r.status != http.StatusServiceUnavailable {
				t.Fatalf("status %d, want 503", r.status)
			}
			if len(h.hits()) != 0 || h.state.opens != 0 {
				t.Fatal("upstream contacted or credential opened")
			}
		})
	}
}

// TestDeny200ShapesRelayed: a deny with status 200 in a deny shape reaches the
// agent as the gate wrote it; upstream is not contacted (D111).
func TestDeny200ShapesRelayed(t *testing.T) {
	t.Parallel()
	report := "000eunpack ok\n" + "002cng refs/heads/main scro: needs approval\n" + "0000"
	for name, tc := range map[string]struct{ path, contentType, body string }{
		"graphql": {"/graphql", "application/json", `{"errors":[{"message":"scro: needs approval"}]}`},
		"git":     {"/o/r.git/git-receive-pack", "application/x-git-receive-pack-result", report},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
				json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 200, "content_type": tc.contentType, "body": tc.body, "pending_approval": false})
			})
			conn, br := h.terminated(h.ghHost)
			r := do(t, conn, br, http.MethodPost, "https://"+h.ghHost+tc.path, nil, "request")
			if r.status != 200 || r.header.Get("Content-Type") != tc.contentType || r.body != tc.body {
				t.Fatalf("got %d %q %q", r.status, r.header.Get("Content-Type"), r.body)
			}
			if len(h.hits()) != 0 || h.state.opens != 0 {
				t.Fatal("upstream contacted or credential opened after deny")
			}
		})
	}
}

func TestDeny200OutsideShapesFailsClosed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		io.WriteString(w, `{"decision":"deny","status":200,"content_type":"application/json","body":"{\"errors\":[{\"message\":\"no\"}]}","pending_approval":false}`)
	})
	conn, br := h.terminated(h.ghHost)
	if r := do(t, conn, br, http.MethodPost, "https://"+h.ghHost+"/gated/x", nil, "request"); r.status != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", r.status)
	}
	if len(h.hits()) != 0 || h.state.opens != 0 {
		t.Fatal("upstream contacted or credential opened")
	}
}

// TestRefusalsAreJSON: every refusal kind the proxy process produces is JSON with
// the kind's status, names the proxy process, and never carries the query string;
// a POST to /graphql gets the GraphQL error shape with status 200 (D115).
func TestRefusalsAreJSON(t *testing.T) {
	t.Parallel()
	type tc struct {
		kind  refusal
		host  string // CONNECT host; "" is the GitHub host
		req   string // raw request; {host} becomes the Host value
		setup func(h *harness)
		after func(h *harness) // after the CONNECT
	}
	get := func(path string) string { return "GET " + path + "?q=private-query HTTP/1.1\r\nHost: {host}\r\n\r\n" }
	cases := map[string]tc{
		"header too large": {kind: refHeaderTooLarge, req: "GET /user?q=private-query HTTP/1.1\r\nHost: {host}\r\nX-Big: " + strings.Repeat("a", maxHeaderBytes) + "\r\n\r\n"},
		"cl and te":        {kind: refLengthAndChunked, req: "POST /repos/o/r?q=private-query HTTP/1.1\r\nHost: {host}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		"malformed":        {kind: refMalformedRequest, req: "GET\r\n\r\n"},
		"method":           {kind: refMethod, req: "get /user?q=private-query HTTP/1.1\r\nHost: {host}\r\n\r\n"},
		"absolute form":    {kind: refTargetForm, req: "GET https://{host}/user?q=private-query HTTP/1.1\r\nHost: {host}\r\n\r\n"},
		"host mismatch":    {kind: refHostMismatch, req: "GET /user?q=private-query HTTP/1.1\r\nHost: evil.example\r\n\r\n"},
		"expect":           {kind: refExpect, req: "GET /user?q=private-query HTTP/1.1\r\nHost: {host}\r\nExpect: magic\r\n\r\n"},
		"vault locked":     {kind: refVaultLocked, req: get("/user"), setup: func(h *harness) { h.state.setUnlocked(false) }},
		// A lock by a restart or a window end says so, so the agent waits and sends the request again; a person lock says stop (Q4).
		"vault locked by the start": {kind: refVaultRestarted, req: get("/user"), setup: func(h *harness) {
			h.state.setUnlocked(false)
			h.state.mu.Lock()
			h.state.lockedBy = "start"
			h.state.mu.Unlock()
		}},
		"vault locked by an upgrade": {kind: refVaultRestarted, req: get("/user"), setup: func(h *harness) {
			h.state.setUnlocked(false)
			h.state.mu.Lock()
			h.state.lockedBy = "upgrade"
			h.state.mu.Unlock()
		}},
		"vault locked by window end": {kind: refVaultWindowEnded, req: get("/user"), setup: func(h *harness) {
			h.state.setUnlocked(false)
			h.state.mu.Lock()
			h.state.lockedBy = "window"
			h.state.mu.Unlock()
		}},
		"vault locked by passkey": {kind: refVaultPersonLocked, req: get("/user"), setup: func(h *harness) {
			h.state.setUnlocked(false)
			h.state.mu.Lock()
			h.state.lockedBy = "passkey"
			h.state.mu.Unlock()
		}},
		"vault locked locally": {kind: refVaultPersonLocked, req: get("/user"), setup: func(h *harness) {
			h.state.setUnlocked(false)
			h.state.mu.Lock()
			h.state.lockedBy = "local"
			h.state.mu.Unlock()
		}},
		"token invalid": {kind: refTokenInvalid, req: get("/user"), after: func(h *harness) {
			h.state.mu.Lock()
			h.state.badMAC[h.tokenID] = true
			h.state.mu.Unlock()
		}},
		// C179: a token that expired after its connection opened.
		"token expired":                 {kind: refTokenExpired, req: get("/user"), after: func(h *harness) { h.advance(2 * time.Hour) }},
		"not allowed":                   {kind: refNotAllowed, req: get("/orgs/x")},
		"deny rule":                     {kind: refDenyRule, req: get("/repos/o/r/hooks/1")},
		"several":                       {kind: refSeveralCredentials, req: get("/overlap/a")},
		"no gate process":               {kind: refGateNotConfigured, req: get("/gated/x"), setup: func(h *harness) { h.proxy.gate = nil }},
		"dup header":                    {kind: refDuplicateHeader, req: "GET /user?q=private-query HTTP/1.1\r\nHost: {host}\r\nAccept: a\r\nAccept: b\r\n\r\n"},
		"method override":               {kind: refMethodOverride, req: "POST /repos/o/r/issues/1/comments?q=private-query HTTP/1.1\r\nHost: {host}\r\nX-HTTP-Method-Override: DELETE\r\nContent-Length: 2\r\n\r\n{}"},
		"method override x-http-method": {kind: refMethodOverride, req: "POST /repos/o/r?q=private-query HTTP/1.1\r\nHost: {host}\r\nx-http-method: DELETE\r\nContent-Length: 2\r\n\r\n{}"},
		"method override empty value":   {kind: refMethodOverride, req: "GET /user?q=private-query HTTP/1.1\r\nHost: {host}\r\nX-Method-Override:\r\n\r\n"},
		"method override agent host":    {kind: refMethodOverride, host: agentHostName + ":443", req: "POST /v1/agent/x?q=private-query HTTP/1.1\r\nHost: {host}\r\nX-HTTP-Method-Override: DELETE\r\nContent-Length: 2\r\n\r\n{}"},
		"body too large":                {kind: refBodyTooLarge, req: "POST /repos/o/r?q=private-query HTTP/1.1\r\nHost: {host}\r\nContent-Length: 10\r\n\r\n0123456789", setup: func(h *harness) { h.proxy.cfg.MaxBodyBytes = 4 }},
		"body budget":                   {kind: refBodyBudget, req: "POST /repos/o/r?q=private-query HTTP/1.1\r\nHost: {host}\r\nContent-Length: 10\r\n\r\n0123456789", setup: func(h *harness) { h.proxy.bodies = newBodyBudget(4) }},
		"gate unavailable": {kind: refGateUnavailable, req: get("/gated/x"), setup: func(h *harness) {
			h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { w.WriteHeader(500) })
		}},
		"credential unavailable": {kind: refCredentialUnavailable, req: get("/user"), setup: func(h *harness) {
			h.state.mu.Lock()
			h.state.badMAC["github-main"] = true
			h.state.mu.Unlock()
		}},
		"upstream encoding": {kind: refUpstreamEncoding, req: "GET /repos/o/r/gzip?q=private-query HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-\r\n\r\n"},
		"agent path":        {kind: refAgentPath, host: agentHostName + ":443", req: "GET /v1/authorize?q=private-query HTTP/1.1\r\nHost: {host}\r\n\r\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if c.setup != nil {
				c.setup(h)
			}
			target := c.host
			if target == "" {
				target = h.ghHost
			}
			hostHeader := target
			if c.host != "" {
				hostHeader = agentHostName
			}
			conn, br := h.terminated(target)
			if c.after != nil {
				c.after(h)
			}
			r := raw(t, conn, br, strings.ReplaceAll(c.req, "{host}", hostHeader))
			if r.status != refusals[c.kind].status || r.header.Get("Content-Type") != "application/json" {
				t.Fatalf("got %d %q, want %d application/json (%q)", r.status, r.header.Get("Content-Type"), refusals[c.kind].status, r.body)
			}
			var body map[string]string
			dec := json.NewDecoder(strings.NewReader(r.body))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil || len(body) != 1 {
				t.Fatalf("body %q is not {\"message\": …}: %v", r.body, err)
			}
			msg := body["message"]
			// The reason up to its first value, such as {route}.
			want, _, _ := strings.Cut(refusals[c.kind].reason, "{")
			if !strings.HasPrefix(msg, "scro: "+want) || !strings.Contains(msg, "; ") {
				t.Errorf("message %q, want the %q reason", msg, refusals[c.kind].reason)
			}
			if strings.Contains(msg, "private-query") || strings.Contains(h.logs.String(), "private-query") {
				t.Error("the query string reached the refusal or the log")
			}
		})
	}

	t.Run("graphql shape", func(t *testing.T) {
		h := newHarness(t)
		h.state.setUnlocked(false)
		conn, br := h.terminated(h.ghHost)
		r := do(t, conn, br, http.MethodPost, "https://"+h.ghHost+"/graphql?q=private-query", nil, `{"query":"{ viewer { login } }"}`)
		var body struct {
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := json.Unmarshal([]byte(r.body), &body); err != nil || r.status != 200 || r.header.Get("Content-Type") != "application/json" ||
			len(body.Errors) != 1 || !strings.HasPrefix(body.Errors[0].Message, "scro: vault locked; ") || strings.Contains(r.body, `"data"`) {
			t.Fatalf("got %d %q %q", r.status, r.header.Get("Content-Type"), r.body)
		}
	})
}

// TestGitRefusalIsPlainText: a refusal on a git smart HTTP route is
// text/plain, which git prints as "remote:" lines (D123).
func TestGitRefusalIsPlainText(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/o/r.git/info/refs?service=git-upload-pack", "/o/r.git/git-upload-pack", "/o/r.git/git-receive-pack"} {
		h := newHarness(t)
		h.state.setUnlocked(false)
		conn, br := h.terminated(h.ghHost)
		method := http.MethodPost
		if strings.Contains(path, "info/refs") {
			method = http.MethodGet
		}
		r := do(t, conn, br, method, "https://"+h.ghHost+path, nil, "")
		if r.status != http.StatusServiceUnavailable || r.header.Get("Content-Type") != "text/plain; charset=utf-8" ||
			!strings.HasPrefix(r.body, "scro: vault locked; ") || !strings.HasSuffix(r.body, "\n") {
			t.Errorf("%s: got %d %q %q", path, r.status, r.header.Get("Content-Type"), r.body)
		}
	}
}

// TestRefusalTable: every refusal kind has a status and a reason that says
// what to do.
func TestRefusalTable(t *testing.T) {
	t.Parallel()
	for kind := refHeaderTooLarge; kind <= refGitHubReleaseRedirect; kind++ {
		spec, ok := refusals[kind]
		hasNextStep := strings.Contains(spec.reason, "; ") || strings.Contains(spec.reason, ". ")
		if !ok || spec.status < 400 || !hasNextStep || spec.logAs == "" {
			t.Errorf("refusal %d: %+v", kind, spec)
		}
	}
	if len(refusals) != int(refGitHubReleaseRedirect)+1 {
		t.Errorf("table has %d kinds, constants %d", len(refusals), refGitHubReleaseRedirect+1)
	}
}

// TestSkillProxyMessages: each phrase the agent skill quotes from a proxy
// message, in SKILL.md's table "Act on every proxy message" and in
// references/proxy-messages.md, is in a refusal reason, a lifetime cap or SIP call
// reason, a lost Polar answer, a deny note refusal, a carried socket's close reason or a 407 text,
// so a reworded message fails here, not in an agent that no longer recognizes
// it. A phrase with "…" holds its parts in that order.
func TestSkillProxyMessages(t *testing.T) {
	t.Parallel()
	skill, err := os.ReadFile("../../../gate/skills/scro/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(skill), "\n## Act on every proxy message\n")
	if !ok {
		t.Fatal(`SKILL.md has no section "Act on every proxy message"`)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	reference, err := os.ReadFile("../../../gate/skills/scro/references/proxy-messages.md")
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{tokenRefusal, addressRefusal, firstUseRefusal, keyProofRefusal, tunnelRateLimitRefusal, expiredMessage(time.Now()), upgradeNoticeMessage("v0.10.1")}
	for _, spec := range refusals {
		texts = append(texts, spec.reason)
	}
	texts = append(texts, polar.LostAnswer("/v1/refunds"))
	for _, reason := range lifetimeCapReasons {
		texts = append(texts, reason)
	}
	texts = append(texts, lifetimeCapQuery, lifetimeCapType)
	for _, reason := range sipCallReasons {
		texts = append(texts, reason)
	}
	texts = append(texts, sipCallQuery, sipCallType, denyNoteMessage("GET /v1/x", presets.DenyNote{Why: "why", Instead: "instead"}), awsInvalidAcceptReason, awsInvalidContentTypeReason)
	for _, c := range socketCloses {
		texts = append(texts, c.reason)
	}
	for _, c := range ephemeralCloses {
		texts = append(texts, c.reason)
	}
	holds := func(text string, parts []string) bool {
		for _, part := range parts {
			_, rest, ok := strings.Cut(text, strings.TrimSpace(part))
			if !ok {
				return false
			}
			text = rest
		}
		return true
	}
	quoted := regexp.MustCompile("`([^`]+)`")
	for _, table := range []struct{ name, text string }{
		{`SKILL.md "Act on every proxy message"`, section},
		{"references/proxy-messages.md", string(reference)},
	} {
		n := 0
		for _, line := range strings.Split(table.text, "\n") {
			cells := strings.Split(line, "|")
			if len(cells) < 3 || cells[0] != "" {
				continue
			}
			for _, m := range quoted.FindAllStringSubmatch(cells[1], -1) {
				n++
				parts := strings.Split(m[1], "…")
				if !slices.ContainsFunc(texts, func(text string) bool { return holds(text, parts) }) {
					t.Errorf("%s quotes %q, which no refusal reason or 407 text holds", table.name, m[1])
				}
			}
		}
		if n == 0 {
			t.Fatalf("%s quotes no phrase", table.name)
		}
	}
}

// setPlaceholder sets the placeholder of the stored credential id.
func (h *harness) setPlaceholder(id, placeholder string) {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	for i := range h.state.creds {
		if h.state.creds[i].ID == id {
			h.state.creds[i].Placeholder = placeholder
		}
	}
}

// TestPlaceholderPicksCredential: of several matching credentials with no
// gate, the one whose placeholder the request carries where its injection
// would put its secret is attached; one match is attached whatever the
// request carries; a match with a gate keeps D106, and the placeholder never
// reaches upstream or the log (docs/design/import-and-mint.md §1).
func TestPlaceholderPicksCredential(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// github-main injects token, github-alt bearer; both allow /overlap/**.
	h.setPlaceholder("github-main", "ph-main-7f3a")
	h.setPlaceholder("github-alt", "ph-alt-9c1d")
	h.setPlaceholder("github-acme", "ph-acme-2b8e")
	for _, tc := range []struct {
		name, path string
		auth       []string
		want       string // the Authorization upstream sees; "" for a 403
	}{
		{"token scheme", "/overlap/a", []string{"token ph-main-7f3a"}, "token " + string(h.secretMain)},
		{"scheme word in any case", "/overlap/a", []string{"TOKEN  ph-main-7f3a"}, "token " + string(h.secretMain)},
		{"bearer scheme", "/overlap/a", []string{"Bearer ph-alt-9c1d"}, "Bearer " + string(h.secretAlt)},
		{"another scheme word", "/overlap/a", []string{"Bearer ph-main-7f3a"}, ""},
		{"basic is not token", "/overlap/a", []string{basicAuth("x", "ph-main-7f3a")}, ""},
		{"none", "/overlap/a", nil, ""},
		{"unknown", "/overlap/a", []string{"token scro"}, ""},
		{"two values", "/overlap/a", []string{"token ph-main-7f3a", "token ph-main-7f3a"}, ""},
		// One match is attached whatever the request carries.
		{"one match", "/user", []string{"Bearer ph-alt-9c1d"}, "token " + string(h.secretMain)},
		// github-acme carries a gate: no pick, as D106 leaves it.
		{"a match with a gate", "/half-grouped/a", []string{"token ph-main-7f3a"}, ""},
	} {
		hits := len(h.hits())
		r := h.get(tc.path, http.Header{"Authorization": tc.auth})
		if tc.want == "" {
			if r.status != http.StatusForbidden || !strings.Contains(r.body, "several credentials match") || len(h.hits()) != hits {
				t.Errorf("%s: %d %q, want 403 several credentials match", tc.name, r.status, r.body)
			}
			continue
		}
		if r.status != http.StatusOK || len(h.hits()) != hits+1 {
			t.Errorf("%s: %d %q", tc.name, r.status, r.body)
			continue
		}
		if got := h.hits()[hits].header.Values("Authorization"); len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: upstream saw another credential", tc.name)
		}
	}
	// The group path is unchanged: the gate sees both members.
	if r := h.get("/grouped/a", http.Header{"Authorization": {"token ph-acme-2b8e"}}); r.status != http.StatusOK {
		t.Fatalf("grouped: %d %q", r.status, r.body)
	}
	if ids := h.authorizeCalls()[0].req["credential_ids"]; !reflect.DeepEqual(ids, []any{"github-acme", "github-alice"}) {
		t.Fatalf("grouped candidates = %v", ids)
	}
	for _, hit := range h.hits() {
		if strings.Contains(fmt.Sprint(hit.header), "ph-") {
			t.Fatal("a placeholder reached upstream")
		}
	}
	if strings.Contains(h.logs.String(), "ph-") {
		t.Fatal("a placeholder reached the log")
	}
}

// TestCarried: where each injection scheme reads the placeholder.
func TestCarried(t *testing.T) {
	t.Parallel()
	basic := store.Injection{Scheme: store.SchemeBasic, Name: "api"}
	header := store.Injection{Scheme: store.SchemeHeader, Name: "x-api-key"}
	bearer := store.Injection{Scheme: store.SchemeBearer}
	for _, tc := range []struct {
		inj    store.Injection
		header http.Header
		want   string
		ok     bool
	}{
		{bearer, http.Header{"Authorization": {"Bearer p"}}, "p", true},
		{bearer, http.Header{"Authorization": {"bearer   p"}}, "p", true},
		{bearer, http.Header{"Authorization": {"Bearerp"}}, "", false},
		{bearer, http.Header{"Authorization": {"token p"}}, "", false},
		{bearer, http.Header{}, "", false},
		{store.Injection{Scheme: store.SchemeToken}, http.Header{"Authorization": {"Token p"}}, "p", true},
		{store.Injection{Scheme: store.SchemeKey}, http.Header{"Authorization": {"Key p"}}, "p", true},
		{store.Injection{Scheme: store.SchemeKey}, http.Header{"Authorization": {"key   p"}}, "p", true},
		{store.Injection{Scheme: store.SchemeKey}, http.Header{"Authorization": {"Bearer p"}}, "", false},
		{basic, http.Header{"Authorization": {basicAuth("anyone", "p:q")}}, "p:q", true},
		{basic, http.Header{"Authorization": {"basic " + base64.StdEncoding.EncodeToString([]byte("api:p"))}}, "p", true},
		{basic, http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("no-colon"))}}, "", false},
		{basic, http.Header{"Authorization": {"Basic !!"}}, "", false},
		{basic, http.Header{"Authorization": {"Bearer p"}}, "", false},
		{header, http.Header{"X-Api-Key": {"p"}}, "p", true},
		{header, http.Header{"X-Api-Key": {"p", "p"}}, "", false},
		{header, http.Header{"Authorization": {"Bearer p"}}, "", false},
		{store.Injection{Scheme: store.SchemeHeader, Name: "Authorization"}, http.Header{"Authorization": {"p"}}, "p", true},
		{store.Injection{Scheme: store.SchemeSigV4}, http.Header{"Authorization": {"AWS4-HMAC-SHA256 p"}}, "", false},
	} {
		if got, ok := carried(tc.header, tc.inj); got != tc.want || ok != tc.ok {
			t.Errorf("carried(%v, %s) = %q, %v, want %q, %v", tc.header, tc.inj.Scheme, got, ok, tc.want, tc.ok)
		}
	}
}

// TestUnlistedGoogleConnectLimitAndHostGuard proves that unlisted *.googleapis.com
// CONNECTs for a GCP-enabled token share the per-caller blind-tunnel rate limit
// and enforce Config.CheckTunnelHost before TLS termination and DNS resolution,
// while listed GCP API hosts remain exempt.
func TestUnlistedGoogleConnectLimitAndHostGuard(t *testing.T) {
	t.Parallel()
	const (
		blockedHost = "blocked-unlisted.googleapis.com"
		listedHost  = gcpStorage
		burst       = 2
	)
	res := &countingResolver{addr: netip.MustParseAddr("199.36.153.8")}
	var hostCheckCalls atomic.Int64
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = res
		cfg.Dial = pipeDial
		cfg.TunnelRatePerMin = 60
		cfg.TunnelBurst = burst
		cfg.CheckTunnelHost = func(hostName, _ string) error {
			hostCheckCalls.Add(1)
			if hostName == blockedHost {
				return errors.New("unlisted google host is not allowed")
			}
			return nil
		}
	})
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "gcp-limit",
		Gate:        gcp.Gate,
		Group:       gcp.Gate,
		Placeholder: gcpPlaceholder,
		Allow: []allowlist.Rule{
			{Host: listedHost, Methods: []string{"*"}, Path: "/**"},
			{Host: gcpToken, Methods: []string{"POST"}, Path: "/token"},
		},
		Inject: []store.Injection{
			{Host: listedHost, Scheme: store.SchemeGoogleOAuth},
			{Host: gcpToken, Scheme: store.SchemeGoogleOAuth},
		},
	})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "gcp-limit")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	auth := basicAuth(agentID, h.token)

	// 1. Pre-TLS CheckTunnelHost refuses blocked unlisted *.googleapis.com with 403 and zero DNS.
	c, r := h.connect(blockedHost+":443", auth)
	body, _ := io.ReadAll(r.Body)
	c.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked unlisted google CONNECT = %d, want 403", r.StatusCode)
	}
	if !strings.HasPrefix(string(body), "scro:") {
		t.Fatalf("blocked unlisted google body = %q, want scro: prefix", string(body))
	}
	if got := res.calls.Load(); got != 0 {
		t.Fatalf("blocked unlisted google emitted %d DNS queries, want 0", got)
	}
	if got := hostCheckCalls.Load(); got != 1 {
		t.Fatalf("CheckTunnelHost calls = %d, want 1", got)
	}

	// 2. Remaining burst (burst - 1) unlisted *.googleapis.com CONNECTs succeed.
	for i := range burst - 1 {
		c, r := h.connect(fmt.Sprintf("unlisted-%d.googleapis.com:443", i), auth)
		c.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("unlisted google CONNECT %d = %d, want 200", i, r.StatusCode)
		}
	}

	// 3. Past burst, unlisted *.googleapis.com returns 429 + Retry-After with zero DNS and before CheckTunnelHost.
	dnsBefore := res.calls.Load()
	checksBefore := hostCheckCalls.Load()
	c, r = h.connect("flood-unlisted.googleapis.com:443", auth)
	body, _ = io.ReadAll(r.Body)
	c.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("flood unlisted google CONNECT = %d, want 429", r.StatusCode)
	}
	if got := strings.TrimSpace(string(body)); got != tunnelRateLimitRefusal {
		t.Fatalf("429 body = %q, want %q", got, tunnelRateLimitRefusal)
	}
	if ra, err := strconv.Atoi(r.Header.Get("Retry-After")); err != nil || ra < 1 {
		t.Fatalf("Retry-After = %q (err=%v), want positive integer", r.Header.Get("Retry-After"), err)
	}
	if got := res.calls.Load(); got != dnsBefore {
		t.Fatalf("rate-limited unlisted google emitted %d DNS queries, want 0", got-dnsBefore)
	}
	if got := hostCheckCalls.Load(); got != checksBefore {
		t.Fatalf("rate-limited unlisted google called CheckTunnelHost %d times, want 0", got-checksBefore)
	}

	// 4. Listed GCP API hosts remain exempt from tunnelLimits and CheckTunnelHost.
	for i := range 5 {
		c, r := h.connect(listedHost+":443", auth)
		c.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("listed GCP CONNECT %d = %d, want 200", i, r.StatusCode)
		}
	}
	if got := hostCheckCalls.Load(); got != checksBefore {
		t.Fatalf("listed GCP CONNECT called CheckTunnelHost %d times, want 0", got-checksBefore)
	}
}

// TestConnectTunnelLimitRouteMatrix verifies every session route/flag combination
// that can invoke dialTunnel enforces tunnelLimits.allow before DNS or dial on
// every branch (routeTunnel, unnamedVault, unlistedGoogle, routeMCPEnroll).
func TestConnectTunnelLimitRouteMatrix(t *testing.T) {
	t.Parallel()
	const (
		namedVault   = "named-matrix.vault.azure.net"
		unnamedVault = "random-matrix.vault.azure.net"
		mcpEnroll    = "mcp-matrix.enroll.example"
	)
	cases := []struct {
		name          string
		target        string
		wantRoute     route
		wantUnnamed   bool
		wantUnlisted  bool
		wantHostCheck bool
		setup         func(h *harness)
	}{
		{
			name:          "routeTunnel",
			target:        "plain-matrix.example:443",
			wantRoute:     routeTunnel,
			wantHostCheck: true,
		},
		{
			name:          "unnamedVault",
			target:        unnamedVault + ":443",
			wantRoute:     routeCredentialed,
			wantUnnamed:   true,
			wantHostCheck: true,
		},
		{
			name:          "unlistedGoogle",
			target:        "unlisted-matrix.googleapis.com:443",
			wantRoute:     routeCredentialed,
			wantUnlisted:  true,
			wantHostCheck: true,
		},
		{
			name:      "routeMCPEnroll",
			target:    mcpEnroll + ":443",
			wantRoute: routeMCPEnroll,
			setup: func(h *harness) {
				if _, _, err := h.proxy.oauth.Intents.Add(h.tokenID, mcpEnroll+":443"); err != nil {
					t.Fatalf("oauth.Intents.Add: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := &countingResolver{addr: netip.MustParseAddr("93.184.216.34")}
			var dialCalls atomic.Int64
			var hostCheckCalls atomic.Int64
			h := newHarness(t, func(cfg *Config) {
				cfg.Resolver = res
				cfg.TunnelRatePerMin = 60
				cfg.TunnelBurst = 1
				cfg.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialCalls.Add(1)
					return pipeDial(ctx, network, addr)
				}
				cfg.CheckTunnelHost = func(hostName, _ string) error {
					hostCheckCalls.Add(1)
					return nil
				}
			})
			h.state.mu.Lock()
			h.state.creds = append(h.state.creds,
				store.Credential{
					ID:     "azure-matrix",
					Gate:   azure.Gate,
					Allow:  []allowlist.Rule{{Host: namedVault, Methods: []string{"*"}, Path: "/**"}},
					Inject: []store.Injection{{Host: namedVault, Scheme: store.SchemeAzureOAuth}},
				},
				store.Credential{
					ID:          "gcp-matrix",
					Gate:        gcp.Gate,
					Group:       gcp.Gate,
					Placeholder: gcpPlaceholder,
					Allow:       []allowlist.Rule{{Host: gcpStorage, Methods: []string{"*"}, Path: "/**"}},
					Inject:      []store.Injection{{Host: gcpStorage, Scheme: store.SchemeGoogleOAuth}},
				},
			)
			tok := h.state.tokens[h.tokenID]
			tok.Credentials = append(tok.Credentials, "azure-matrix", "gcp-matrix")
			h.state.tokens[h.tokenID] = tok
			h.state.mu.Unlock()
			if tc.setup != nil {
				tc.setup(h)
			}

			// Confirm the target maps to the exact expected session route/flags.
			sess, err := h.proxy.newSession(tc.target, tok)
			if err != nil {
				t.Fatalf("newSession(%s): %v", tc.target, err)
			}
			if sess.route != tc.wantRoute || sess.unnamedVault != tc.wantUnnamed || sess.unlistedGoogle != tc.wantUnlisted {
				t.Fatalf("session(%s) = (route=%v unnamed=%v unlisted=%v), want (%v %v %v)",
					tc.target, sess.route, sess.unnamedVault, sess.unlistedGoogle,
					tc.wantRoute, tc.wantUnnamed, tc.wantUnlisted)
			}

			auth := basicAuth(agentID, h.token)
			// 1. First CONNECT consumes the single burst token (burst=1).
			c, r := h.connect(tc.target, auth)
			c.Close()
			if r.StatusCode != http.StatusOK {
				t.Fatalf("first CONNECT(%s) = %d, want 200", tc.target, r.StatusCode)
			}
			if tc.wantHostCheck && hostCheckCalls.Load() < 1 {
				t.Fatalf("first CONNECT(%s) did not invoke CheckTunnelHost", tc.target)
			}

			// 2. Second CONNECT on the same route MUST hit tunnelLimits and return
			// 429 + Retry-After with zero additional DNS lookups, dial calls, or host checks.
			dnsBefore := res.calls.Load()
			dialBefore := dialCalls.Load()
			checksBefore := hostCheckCalls.Load()
			c, r = h.connect(tc.target, auth)
			c.Close()
			if r.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("second CONNECT(%s) = %d, want 429", tc.target, r.StatusCode)
			}
			if ra, err := strconv.Atoi(r.Header.Get("Retry-After")); err != nil || ra < 1 {
				t.Fatalf("second CONNECT(%s) Retry-After = %q (err=%v), want positive integer", tc.target, r.Header.Get("Retry-After"), err)
			}
			if got := res.calls.Load(); got != dnsBefore {
				t.Fatalf("rate-limited CONNECT(%s) emitted %d DNS queries, want 0", tc.target, got-dnsBefore)
			}
			if got := dialCalls.Load(); got != dialBefore {
				t.Fatalf("rate-limited CONNECT(%s) called Dial %d times, want 0", tc.target, got-dialBefore)
			}
			if got := hostCheckCalls.Load(); got != checksBefore {
				t.Fatalf("rate-limited CONNECT(%s) called CheckTunnelHost %d times, want 0", tc.target, got-checksBefore)
			}
		})
	}
}

func TestCallerEffectiveWorkspaceID(t *testing.T) {
	var c caller
	if got := c.effectiveWorkspaceID(); got != gate.DefaultWorkspaceID {
		t.Fatalf("empty caller effectiveWorkspaceID() = %q, want %q", got, gate.DefaultWorkspaceID)
	}
	c.workspaceID = "checkout"
	if got := c.effectiveWorkspaceID(); got != "checkout" {
		t.Fatalf("effectiveWorkspaceID() = %q, want %q", got, "checkout")
	}
}
