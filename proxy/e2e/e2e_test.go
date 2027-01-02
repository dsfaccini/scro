//go:build e2e

// Package e2e runs the real gh and git binaries through the proxy process. TestGH
// starts the proxy process in-process through server.Run with test hooks that send
// api.github.com and github.com to a fake GitHub; TestBinary runs the built
// binary as a process. The binary
// has no hook that redirects an upstream host (DECISIONS.md D85).
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	ghPath  = "/usr/bin/gh"
	gitPath = "/usr/bin/git"
	rpID    = "vault.example.com"
	origin  = "https://vault.example.com"
	agentID = "e2e-agent"
	credID  = "github-main"

	agentHost = "scro.agent"
	// listedQuery is in SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES; unlistedQuery is not.
	listedQuery   = "query($n: Int!) { repository(owner: \"o\", name: \"r\") { pullRequest(number: $n) { title } } }"
	unlistedQuery = "query { viewer { login } }"
	// refSHA is the commit the fake smart-HTTP endpoint advertises.
	refSHA = "1111111111111111111111111111111111111111"
)

// allowedUpstreamHeaders is docs/ARCHITECTURE.md "Forwarded headers", plus what the
// proxy itself sets upstream: the injection and gzip (D59).
var allowedUpstreamHeaders = map[string]bool{
	"accept": true, "content-type": true, "content-encoding": true, "user-agent": true,
	"x-github-api-version": true, "graphql-features": true, "git-protocol": true,
	"if-match": true, "if-none-match": true, "if-modified-since": true, "range": true,
	"authorization": true, "accept-encoding": true, "content-length": true,
}

var binPath string

func TestMain(m *testing.M) {
	if addr := os.Getenv("SCRO_E2E_TCP_BRIDGE"); addr != "" {
		os.Exit(runSSHE2EBridge(addr))
	}
	dir, err := os.MkdirTemp("", "scro-proxy-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binPath = filepath.Join(dir, "scro-proxy")
	build := exec.Command("go", "build", "-o", binPath, "../cmd/scro-proxy")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build scro: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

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

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// waitFor polls cond until it holds or the deadline passes. The proxy process and gh
// are separate goroutines or processes; there is no event to wait on.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// fakeGitHub is api.github.com for the test.
type fakeGitHub struct {
	mu   sync.Mutex
	hits []hit
}

type hit struct {
	method, path string
	header       http.Header
	body         string
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	g.mu.Lock()
	g.hits = append(g.hits, hit{r.Method, r.URL.Path, r.Header.Clone(), string(body)})
	g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	switch {
	case r.Method == "GET" && ownerRepoPath.MatchString(r.URL.Path):
		// Echoes the attached credential so the test sees the scrub.
		owner := ownerRepoPath.FindStringSubmatch(r.URL.Path)[1]
		json.NewEncoder(w).Encode(map[string]string{"full_name": owner + "/r", "echo": r.Header.Get("Authorization")})
	case r.Method == "POST" && r.URL.Path == "/repos/o/r/issues":
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"number":7,"title":"from e2e"}`)
	case r.Method == "POST" && r.URL.Path == "/graphql":
		io.WriteString(w, `{"data":{"viewer":{"login":"octocat"}}}`)
	case r.Host == "github.com" && r.Method == "GET" && r.URL.Path == "/o/r.git/info/refs" && r.URL.RawQuery == "service=git-receive-pack":
		// An empty repository that takes report-status over side-band-64k.
		w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
		io.WriteString(w, pktLine("# service=git-receive-pack\n")+"0000"+
			pktLine(strings.Repeat("0", 40)+" capabilities^{}\x00report-status side-band-64k delete-refs ofs-delta agent=fake-github\n")+"0000")
	case r.Host == "github.com" && r.Method == "GET" && r.URL.Path == "/o/r.git/info/refs" && r.URL.RawQuery == "service=git-upload-pack":
		// A minimal protocol v0 smart-HTTP advertisement.
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		io.WriteString(w, pktLine("# service=git-upload-pack\n")+"0000"+
			pktLine(refSHA+" HEAD\x00symref=HEAD:refs/heads/main agent=fake-github\n")+
			pktLine(refSHA+" refs/heads/main\n")+"0000")
	default:
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"message":"Not Found"}`)
	}
}

// ownerRepoPath is /repos/{owner}/r.
var ownerRepoPath = regexp.MustCompile(`^/repos/([a-z0-9-]+)/r$`)

// pktLine frames s as a git pkt-line.
func pktLine(s string) string {
	return fmt.Sprintf("%04x%s", len(s)+4, s)
}

func (g *fakeGitHub) find(method, path string) []hit {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []hit
	for _, h := range g.hits {
		if h.method == method && h.path == path {
			out = append(out, h)
		}
	}
	return out
}

const (
	denyBody = `{"message":"scro: merging needs an approval","documentation_url":"https://scro.example/approvals"}`
	// deniedMutation is a GraphQL request the fake gate process denies in the
	// GraphQL error shape; a push is denied in the git push rejection shape (D111).
	deniedMutation = "mutation { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"
	graphQLDenyMsg = "scro: merging needs an approval"
	pushDenyMsg    = "scro: pushing needs an approval"
)

// fakeGateProcess runs the github gate only, and denies a call for another
// gate the way scro does. It allows everything except merging pull request 1,
// which it denies the way scro does. It picks the credential the way scro
// does for a credential group: one candidate is the answer; among several,
// the one named github-{owner} for a /repos/{owner}/… path, else it denies.
type fakeGateProcess struct {
	secret     string
	mu         sync.Mutex
	calls      []string
	candidates [][]string
	stamps     []map[string]string
	agentAddrs []string
	requestIDs []string
	agents     []agentCall
}

// agentCall is one /v1/agent/ request and whether its signature verified.
type agentCall struct {
	agentID   string
	agentAddr string
	verified  bool
}

func (a *fakeGateProcess) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/v1/agent/") {
		a.serveAgent(w, r)
		return
	}
	if r.Method != "POST" || r.URL.Path != "/v1/authorize" || r.Header.Get("Authorization") != "Bearer "+a.secret {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		RequestID        string            `json:"request_id"`
		Gate             string            `json:"gate"`
		CredentialIDs    []string          `json:"credential_ids"`
		CredentialStamps map[string]string `json:"credential_stamps"`
		Method           string            `json:"method"`
		URL              string            `json:"url"`
		Headers          map[string]string `json:"headers"`
		BodySHA256       string            `json:"body_sha256"`
		BodyB64          string            `json:"body_b64"`
		AgentAddr        string            `json:"agent_addr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	preview, _ := base64.RawURLEncoding.DecodeString(req.BodyB64)
	a.mu.Lock()
	a.calls = append(a.calls, req.Method+" "+req.URL)
	a.candidates = append(a.candidates, req.CredentialIDs)
	a.stamps = append(a.stamps, req.CredentialStamps)
	a.agentAddrs = append(a.agentAddrs, req.AgentAddr)
	a.requestIDs = append(a.requestIDs, req.RequestID)
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if req.Gate != "github" {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "text/plain", "body": "scro: this gate process runs no gate " + req.Gate, "pending_approval": false})
		return
	}
	chosen := pickCredential(req.CredentialIDs, req.URL)
	if chosen == "" || req.Method == "PUT" && req.URL == "https://api.github.com/repos/o/r/pulls/1/merge" {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "application/json", "body": denyBody, "pending_approval": false})
		return
	}
	if req.Method == "POST" && req.URL == "https://api.github.com/graphql" && bytes.Contains(preview, []byte("mergePullRequest")) {
		body, _ := json.Marshal(map[string]any{"errors": []map[string]string{{"message": graphQLDenyMsg}}})
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 200, "content_type": "application/json", "body": string(body), "pending_approval": false})
		return
	}
	if req.Method == "POST" && strings.HasSuffix(req.URL, "/git-receive-pack") {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 200,
			"content_type": "application/x-git-receive-pack-result", "body": pushRejection(preview, pushDenyMsg), "pending_approval": false})
		return
	}
	json.NewEncoder(w).Encode(map[string]string{
		"decision":      "allow",
		"credential_id": chosen,
		"request_hash":  gate.RequestHash(chosen, req.Method, req.URL, req.Headers, req.BodySHA256),
	})
}

// pushRejection rejects every ref in a receive-pack request body with reason,
// as report-status inside side-band-64k when the client asked for it in its
// first command, plain otherwise.
func pushRejection(body []byte, reason string) string {
	report := pktLine("unpack ok\n")
	sideBand := false
	for first := true; len(body) >= 4; first = false {
		var n int
		fmt.Sscanf(string(body[:4]), "%04x", &n)
		if n < 4 || n > len(body) {
			break
		}
		line, caps, _ := strings.Cut(string(body[4:n]), "\x00")
		if first {
			sideBand = strings.Contains(caps, "side-band-64k")
		}
		if f := strings.Fields(line); len(f) == 3 {
			report += pktLine("ng " + f[2] + " " + reason + "\n")
		}
		body = body[n:]
	}
	report += "0000"
	if !sideBand {
		return report
	}
	return pktLine("\x01"+report) + "0000"
}

// pickCredential returns the one candidate, or among several the one named
// github-{owner} for an https://api.github.com/repos/{owner}/… URL, or "".
func pickCredential(candidates []string, rawURL string) string {
	if len(candidates) == 1 {
		return candidates[0]
	}
	rest, ok := strings.CutPrefix(rawURL, "https://api.github.com/repos/")
	if !ok {
		return ""
	}
	owner, _, _ := strings.Cut(rest, "/")
	for _, c := range candidates {
		if c == "github-"+owner {
			return c
		}
	}
	return ""
}

// serveAgent trusts the agent id only when the signature verifies, as scro does.
func (a *fakeGateProcess) serveAgent(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	id, addr, creds, ts := r.Header.Get("X-Scro-Agent-Id"), r.Header.Get("X-Scro-Agent-Addr"), r.Header.Get("X-Scro-Agent-Credentials"), r.Header.Get("X-Scro-Timestamp")
	want := proxy.AgentSignature(a.secret, id, r.Header.Get("X-Scro-Instance-Id"), addr, creds, ts, r.Method, r.URL.RequestURI(), body)
	ok := len(r.Header.Values("X-Scro-Signature")) == 1 && r.Header.Get("X-Scro-Signature") == want &&
		len(r.Header.Values("X-Scro-Agent-Addr")) == 1 && len(r.Header.Values("X-Scro-Agent-Credentials")) == 1
	a.mu.Lock()
	a.agents = append(a.agents, agentCall{agentID: id, agentAddr: addr, verified: ok})
	a.mu.Unlock()
	if !ok {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"agent": id})
}

// fakeClock is the proxy process's clock. Expiry is applied when the vault state is
// read, so Advance needs no timers to fire.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(time.Duration, func()) func() bool { return func() bool { return true } }

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// adminClient drives the admin API the way the vault page does, with softpasskey.
type adminClient struct {
	t    *testing.T
	base string
	auth *softpasskey.Authenticator
	// readCookie is the read cookie the last tap set, sent with every
	// request as the vault page's browser sends it.
	readCookie *http.Cookie
}

func (c *adminClient) do(method, path string, body any) (int, []byte) {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, r)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.readCookie != nil {
		req.AddCookie(c.readCookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, k := range resp.Cookies() {
		if k.Name == admin.ReadCookieName {
			c.readCookie = &http.Cookie{Name: k.Name, Value: k.Value}
		}
	}
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (c *adminClient) status() map[string]any {
	c.t.Helper()
	code, body := c.do("GET", "/v1/status", nil)
	var out map[string]any
	if code != http.StatusOK || json.Unmarshal(body, &out) != nil {
		c.t.Fatalf("GET /v1/status = %d %s", code, body)
	}
	return out
}

// act asks for a challenge over action, signs it with signer (and possessor),
// and posts the action with extra members.
func (c *adminClient) act(action map[string]any, signer, possessor *softpasskey.Credential, extra map[string]any) map[string]any {
	c.t.Helper()
	code, body := c.do("POST", "/v1/challenges", map[string]any{"action": action})
	var issued webauthn.Issued
	if code != http.StatusOK || json.Unmarshal(body, &issued) != nil {
		c.t.Fatalf("challenge for %v = %d %s", action["kind"], code, body)
	}
	req := map[string]any{"action": action, "nonce": issued.Nonce}
	if signer != nil {
		as, err := signer.Assert(issued.Challenge)
		if err != nil {
			c.t.Fatal(err)
		}
		req["assertion"] = as
	}
	if possessor != nil {
		as, err := possessor.Assert(issued.Challenge)
		if err != nil {
			c.t.Fatal(err)
		}
		req["possession"] = as
	}
	for k, v := range extra {
		req[k] = v
	}
	code, body = c.do("POST", "/v1/actions", req)
	var out map[string]any
	if code != http.StatusOK || json.Unmarshal(body, &out) != nil {
		c.t.Fatalf("%v = %d %s", action["kind"], code, body)
	}
	return out
}

// passkey is a software passkey plus what the vault page derives for it.
type passkey struct {
	cred    *softpasskey.Credential
	reg     webauthn.Registration
	salt    []byte
	wrapped []byte
	prf     []byte
}

// setUp runs vault.setup with setupCode and returns the passkey and the vault key.
func (c *adminClient) setUp(setupCode string) (passkey, []byte) {
	c.t.Helper()
	vaultKey := softpasskey.NewVaultKey()
	cred, reg, err := c.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		c.t.Fatal(err)
	}
	p := passkey{cred: cred, reg: reg, salt: softpasskey.NewPRFSalt()}
	p.prf = cred.PRF(p.salt)
	if p.wrapped, err = softpasskey.WrapWithPRF(p.prf, vaultKey); err != nil {
		c.t.Fatal(err)
	}
	check, err := vault.SealVaultCheck(vaultKey)
	if err != nil {
		c.t.Fatal(err)
	}
	// The vault page MACs the first passkey record with the vault key (D76),
	// with the BE flag of its registration (C280).
	macKey, err := vault.NewMACKey(vaultKey)
	if err != nil {
		c.t.Fatal(err)
	}
	be := webauthn.BackupEligible(reg.AuthenticatorData)
	macMsg, err := store.Passkey{CredentialID: cred.ID, Name: "e2e phone", PublicKey: reg.PublicKey, Alg: reg.Alg,
		PRFSalt: p.salt, WrappedVaultKey: p.wrapped, BackupEligible: &be}.MACMessage()
	if err != nil {
		c.t.Fatal(err)
	}
	passkeyMAC, _ := macKey.RecordMAC(macMsg)
	c.act(map[string]any{
		"kind":              admin.KindVaultSetup,
		"credential_id":     webauthn.Base64URL(cred.ID),
		"name":              "e2e phone",
		"public_key":        webauthn.Base64URL(reg.PublicKey),
		"alg":               reg.Alg,
		"prf_salt":          webauthn.Base64URL(p.salt),
		"wrapped_vault_key": webauthn.Base64URL(p.wrapped),
		"vault_check":       webauthn.Base64URL(check),
	}, nil, cred, map[string]any{"registration": reg, "setup_code": setupCode, "passkey_mac": webauthn.Base64URL(passkeyMAC)})
	return p, vaultKey
}

func (c *adminClient) unlock(p passkey, seconds int) {
	c.t.Helper()
	key, err := softpasskey.UnwrapWithPRF(p.prf, p.wrapped)
	if err != nil {
		c.t.Fatal(err)
	}
	c.act(map[string]any{"kind": admin.KindVaultUnlock, "duration_s": seconds}, p.cred, nil,
		map[string]any{"vault_key": webauthn.Base64URL(key)})
}

var setupCodePattern = regexp.MustCompile(`"setup_code":"([A-Z2-7]{26})"`)

func setupCodes(logs string) []string {
	var out []string
	for _, m := range setupCodePattern.FindAllStringSubmatch(logs, -1) {
		out = append(out, m[1])
	}
	return out
}

// ghRun runs the real gh with the agent machine's environment.
type ghRun struct {
	t       *testing.T
	caFile  string
	home    string
	outputs *strings.Builder
}

func (g *ghRun) run(proxyURL string, args ...string) (stdout, stderr string, err error) {
	g.t.Helper()
	cmd := exec.Command(ghPath, args...)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + g.home,
		"XDG_CONFIG_HOME=" + filepath.Join(g.home, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(g.home, ".cache"),
		"XDG_STATE_HOME=" + filepath.Join(g.home, ".state"),
		"XDG_DATA_HOME=" + filepath.Join(g.home, ".data"),
		"HTTPS_PROXY=" + proxyURL,
		"SSL_CERT_FILE=" + g.caFile,
		"GH_TOKEN=scro",
		"GH_CONFIG_DIR=" + filepath.Join(g.home, "gh"),
		"GH_NO_UPDATE_NOTIFIER=1",
		"GH_PROMPT_DISABLED=1",
		"GH_SPINNER_DISABLED=1",
		"NO_COLOR=1",
	}
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		g.t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		cmd.Process.Kill()
		g.t.Fatalf("gh %v timed out", args)
	}
	g.outputs.WriteString(o.String())
	g.outputs.WriteString(e.String())
	g.t.Logf("gh %s\nstdout: %s\nstderr: %s", strings.Join(args, " "), o.String(), e.String())
	return o.String(), e.String(), err
}

func TestGH(t *testing.T) {
	if _, err := os.Stat(ghPath); err != nil {
		t.Skipf("the real gh binary is not at %s; install GitHub CLI to run this test", ghPath)
	}
	tmp := t.TempDir()

	// Fake GitHub: a TLS server with leaves for api.github.com and github.com
	// from its own CA.
	upstreamCA, err := ca.LoadOrCreate(filepath.Join(tmp, "upstream-ca"), nil)
	if err != nil {
		t.Fatal(err)
	}
	apiLeaf, err := upstreamCA.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	webLeaf, err := upstreamCA.Leaf("github.com")
	if err != nil {
		t.Fatal(err)
	}
	gh := &fakeGitHub{}
	ghSrv := httptest.NewUnstartedServer(gh)
	ghSrv.TLS = &tls.Config{Certificates: []tls.Certificate{*apiLeaf, *webLeaf}}
	ghSrv.StartTLS()
	defer ghSrv.Close()
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstreamCA.Certificate())

	authz := &fakeGateProcess{secret: "seam-" + randomHex(24)}
	authzSrv := httptest.NewServer(authz)
	defer authzSrv.Close()

	listedSum := sha256.Sum256([]byte(listedQuery))
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + filepath.Join(tmp, "data"),
		"SCRO_PROXY_VAULT_ORIGIN=" + origin,
		"SCRO_PROXY_GATE_URL=" + authzSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + authz.secret,
		"SCRO_PROXY_AGENT_HOST=" + agentHost,
		"SCRO_PROXY_VAULT_TRUSTED_PROXY=127.0.0.1",
		// The node subtest names the proxy listener localhost, which the leaf
		// for a client without SNI then carries.
		"SCRO_PROXY_PROXY_HOSTS=localhost",
		"SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*",
		"SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=" + hex.EncodeToString(listedSum[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"

	ghAddr := ghSrv.Listener.Addr().String()
	var dialer net.Dialer
	clock := &fakeClock{now: time.Now()}
	logs := &syncBuffer{}
	ready := make(chan server.Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, cfg, server.Options{
			UpstreamRoots: upstreamRoots,
			Resolver: resolver{
				"api.github.com": netip.MustParseAddr("192.0.2.10"),
				"github.com":     netip.MustParseAddr("192.0.2.11"),
			},
			// Both GitHub hosts lead to the fake GitHub: through their resolved
			// address from the proxy, by name from the fetch listener.
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				switch address {
				case "192.0.2.10:443", "192.0.2.11:443", "api.github.com:443":
					address = ghAddr
				}
				return dialer.DialContext(ctx, network, address)
			},
			Clock: clock,
			Log:   logs,
			Ready: func(a server.Addrs) { ready <- a },
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}()
	var addrs server.Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("Run returned before ready: %v", err)
	}

	c := &adminClient{t: t, base: "http://" + addrs.Admin.String(), auth: softpasskey.New(rpID, origin)}
	codes := setupCodes(logs.String())
	if len(codes) != 1 {
		t.Fatalf("setup codes in the log = %d, want 1", len(codes))
	}
	first, vaultKey := c.setUp(codes[0])
	c.unlock(first, 3600)

	secret := "ghp_" + randomHex(18)
	ciphertext, err := vault.SealCredential(vaultKey, credID, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(ciphertext)
	// The credential stamp of the stored ciphertext.
	stamp := hex.EncodeToString(sum[:16])
	preset := presets.GitHub()
	c.act(map[string]any{
		"kind":              admin.KindCredentialPut,
		"id":                credID,
		"ciphertext_sha256": hex.EncodeToString(sum[:]),
		"allow":             preset.Allow,
		"deny":              preset.Deny,
		"inject":            preset.Inject,
		"gate":              "github",
		"group":             "",
		"env":               []string{"GH_TOKEN"},
	}, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ciphertext)})
	minted := c.act(map[string]any{
		"kind":         admin.KindTokenMint,
		"agent_id":     agentID,
		"credentials":  []string{credID},
		"ttl_s":        3600,
		"source_cidrs": []string{"127.0.0.1/32"},
	}, first.cred, nil, nil)
	token, _ := minted["token"].(string)
	if !strings.HasPrefix(token, "scro_") {
		t.Fatalf("token.mint = %v", minted)
	}

	code, caPEM := c.do("GET", "/v1/ca.pem", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/ca.pem = %d", code)
	}
	caFile := filepath.Join(tmp, "proxy-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	_, proxyPort, err := net.SplitHostPort(addrs.Proxy.String())
	if err != nil {
		t.Fatal(err)
	}
	proxyURL := fmt.Sprintf("https://%s:%s@127.0.0.1:%s", agentID, token, proxyPort)
	outputs := &strings.Builder{}
	g := &ghRun{t: t, caFile: caFile, home: filepath.Join(tmp, "home"), outputs: outputs}

	t.Run("read", func(t *testing.T) {
		out, errOut, err := g.run(proxyURL, "api", "-H", "X-Private-Note: e2e-private-header", "repos/o/r")
		if err != nil {
			t.Fatalf("gh api repos/o/r: %v\n%s%s", err, out, errOut)
		}
		if !strings.Contains(out, `"full_name":"o/r"`) || !strings.Contains(out, proxy.Redacted) {
			t.Fatalf("gh output = %s, want the repo with the echoed credential scrubbed", out)
		}
		hits := gh.find("GET", "/repos/o/r")
		if len(hits) != 1 {
			t.Fatalf("fake GitHub saw %d GET /repos/o/r", len(hits))
		}
		if got := hits[0].header.Get("Authorization"); got != "token "+secret {
			t.Errorf("upstream Authorization is not the injected credential")
		}
		authz.mu.Lock()
		stamps := authz.stamps[len(authz.stamps)-1]
		authz.mu.Unlock()
		if len(stamps) != 1 || stamps[credID] != stamp {
			t.Errorf("authorize credential_stamps = %v, want %s: %s", stamps, credID, stamp)
		}
		for name := range hits[0].header {
			if !allowedUpstreamHeaders[strings.ToLower(name)] {
				t.Errorf("upstream saw client header %s outside the forwarded set", name)
			}
		}
	})

	// curl checks the proxy listener only against --proxy-cacert or a hashed
	// directory, so the setup lines give it SSL_CERT_DIR holding the proxy CA
	// under its subject hash, which GET /v1/status serves (C202).
	t.Run("curl", func(t *testing.T) {
		curlPath, err := exec.LookPath("curl")
		if err != nil {
			t.Skip("curl is not on PATH")
		}
		hash, _ := c.status()["ca_hash"].(string)
		// As the setup command lays it out: certs links to certs.<hash>.
		certs := filepath.Join(tmp, "certs")
		if err := os.MkdirAll(certs+"."+hash, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(certs+"."+hash, hash+".0"), caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("certs."+hash, certs); err != nil {
			t.Fatal(err)
		}
		curl := func(env ...string) (string, int) {
			cmd := exec.Command(curlPath, "-sS", "--max-time", "20", "https://api.github.com/repos/o/r")
			cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Join(tmp, "home"), "HTTPS_PROXY=" + proxyURL, "SSL_CERT_FILE=" + caFile}, env...)
			out, err := cmd.CombinedOutput()
			t.Logf("curl %v: %v\n%s", env, err, out)
			return string(out), cmd.ProcessState.ExitCode()
		}
		before := len(gh.find("GET", "/repos/o/r"))
		if _, code := curl(); code == 0 {
			t.Fatal("curl reached the proxy listener without SSL_CERT_DIR")
		}
		out, code := curl("SSL_CERT_DIR=" + certs)
		if code != 0 || !strings.Contains(out, `"full_name":"o/r"`) || len(gh.find("GET", "/repos/o/r")) != before+1 {
			t.Fatalf("curl with SSL_CERT_DIR: exit %d, %s", code, out)
		}
	})

	// With NODE_USE_ENV_PROXY=1, Node's fetch and https module send through
	// HTTPS_PROXY. The https module connects to the TLS proxy without SNI, so
	// it checks the proxy host against the leaf for a client without SNI
	// (C203). Node reads the variable from 22.21 and 24.0, its https module
	// from 22.21 and 24.5.
	t.Run("node", func(t *testing.T) {
		nodePath, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node is not on PATH")
		}
		v, err := exec.Command(nodePath, "-p", "process.versions.node").Output()
		if err != nil {
			t.Fatal(err)
		}
		var major, minor int
		fmt.Sscanf(string(v), "%d.%d", &major, &minor)
		if !(major == 22 && minor >= 21 || major == 24 && minor >= 5 || major >= 25) {
			t.Skipf("node %s reads no NODE_USE_ENV_PROXY for both fetch and https", strings.TrimSpace(string(v)))
		}
		script := `const https = require("node:https");
const url = "https://api.github.com/repos/o/r";
const viaHttps = () => new Promise((ok, fail) => https.get(url, (res) => { let b = ""; res.on("data", (d) => (b += d)); res.on("end", () => ok(res.statusCode + " " + b.trim())); }).on("error", fail));
(async () => {
  const res = await fetch(url);
  console.log("fetch " + res.status + " " + (await res.text()).trim());
  console.log("https " + (await viaHttps()));
})().catch((e) => { console.error(e); process.exit(1); });`
		before := len(gh.find("GET", "/repos/o/r"))
		cmd := exec.Command(nodePath, "-e", script)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Join(tmp, "home"), "NODE_USE_ENV_PROXY=1", "NODE_EXTRA_CA_CERTS=" + caFile,
			"HTTPS_PROXY=" + fmt.Sprintf("https://%s:%s@localhost:%s", agentID, token, proxyPort)}
		// Node 22 warns on stderr that the proxy agent is experimental.
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		t.Logf("node %s: %s%s", strings.TrimSpace(string(v)), out, stderr.String())
		if err != nil {
			t.Fatalf("node: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) != 2 {
			t.Fatalf("node printed %d lines, want 2", len(lines))
		}
		for _, line := range lines {
			via, rest, _ := strings.Cut(line, " ")
			if !strings.HasPrefix(rest, "200 ") || !strings.Contains(rest, `"full_name":"o/r"`) || !strings.Contains(rest, proxy.Redacted) {
				t.Errorf("%s did not answer the repo through the proxy: %s", via, rest)
			}
		}
		if n := len(gh.find("GET", "/repos/o/r")) - before; n != 2 {
			t.Fatalf("fake GitHub saw %d new GET /repos/o/r, want 2", n)
		}
	})

	t.Run("denied write", func(t *testing.T) {
		out, errOut, err := g.run(proxyURL, "api", "-X", "PUT", "repos/o/r/pulls/1/merge")
		if err == nil {
			t.Fatalf("denied merge succeeded: %s", out)
		}
		if !strings.Contains(out, "scro: merging needs an approval") || !strings.Contains(errOut, "HTTP 403") {
			t.Fatalf("gh output = %q / %q, want the gate's 403 and body", out, errOut)
		}
		if len(gh.find("PUT", "/repos/o/r/pulls/1/merge")) != 0 {
			t.Fatal("the denied write reached GitHub")
		}
	})

	t.Run("allowed write", func(t *testing.T) {
		out, errOut, err := g.run(proxyURL, "api", "-X", "POST", "repos/o/r/issues", "-f", "title=from e2e")
		if err != nil {
			t.Fatalf("gh api POST issues: %v\n%s%s", err, out, errOut)
		}
		hits := gh.find("POST", "/repos/o/r/issues")
		if len(hits) != 1 || !strings.Contains(hits[0].body, `"title":"from e2e"`) {
			t.Fatalf("fake GitHub saw %+v", hits)
		}
	})

	t.Run("graphql", func(t *testing.T) {
		out, errOut, err := g.run(proxyURL, "api", "graphql", "-f", "query=query { viewer { login } }")
		if err != nil {
			t.Fatalf("gh api graphql: %v\n%s%s", err, out, errOut)
		}
		if !strings.Contains(out, "octocat") || len(gh.find("POST", "/graphql")) != 1 {
			t.Fatalf("gh api graphql output = %s", out)
		}
	})

	// Two owners' tokens in one credential group: the gate picks per
	// request (D106).
	groupSecrets := map[string]string{"github-alice": "ghp_" + randomHex(18), "github-acme": "ghp_" + randomHex(18)}
	t.Run("credential group", func(t *testing.T) {
		for _, id := range []string{"github-alice", "github-acme"} {
			ct, err := vault.SealCredential(vaultKey, id, []byte(groupSecrets[id]))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(ct)
			c.act(map[string]any{
				"kind":              admin.KindCredentialPut,
				"id":                id,
				"ciphertext_sha256": hex.EncodeToString(sum[:]),
				"allow":             preset.Allow,
				"deny":              preset.Deny,
				"inject":            preset.Inject,
				"gate":              "github",
				"group":             "github",
				"env":               []string{},
			}, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ct)})
		}
		groupToken, _ := c.act(map[string]any{
			"kind":         admin.KindTokenMint,
			"agent_id":     agentID,
			"credentials":  []string{"github-alice", "github-acme"},
			"ttl_s":        3600,
			"source_cidrs": []string{"127.0.0.1/32"},
		}, first.cred, nil, nil)["token"].(string)
		groupProxy := fmt.Sprintf("https://%s:%s@127.0.0.1:%s", agentID, groupToken, proxyPort)
		for _, owner := range []string{"alice", "acme"} {
			out, errOut, err := g.run(groupProxy, "api", "repos/"+owner+"/r")
			if err != nil || !strings.Contains(out, `"full_name":"`+owner+`/r"`) {
				t.Fatalf("gh api repos/%s/r: %v\n%s%s", owner, err, out, errOut)
			}
			hits := gh.find("GET", "/repos/"+owner+"/r")
			if len(hits) != 1 || hits[0].header.Get("Authorization") != "token "+groupSecrets["github-"+owner] {
				t.Fatalf("fake GitHub saw %d GET /repos/%s/r, want one with github-%s attached", len(hits), owner, owner)
			}
		}
		authz.mu.Lock()
		last := authz.candidates[len(authz.candidates)-1]
		authz.mu.Unlock()
		if strings.Join(last, ",") != "github-acme,github-alice" {
			t.Fatalf("authorize credential_ids = %v, want both members sorted", last)
		}
		if !strings.Contains(logs.String(), `"credential":"github-acme"`) {
			t.Error("broker log does not name the chosen credential")
		}
	})

	t.Run("denied graphql", func(t *testing.T) {
		before := len(gh.find("POST", "/graphql"))
		out, errOut, err := g.run(proxyURL, "api", "graphql", "-f", "query="+deniedMutation)
		if err == nil {
			t.Fatalf("denied mutation succeeded: %s", out)
		}
		if !strings.Contains(out+errOut, graphQLDenyMsg) {
			t.Fatalf("gh output = %q / %q, want the gate's GraphQL error", out, errOut)
		}
		if len(gh.find("POST", "/graphql")) != before {
			t.Fatal("the denied mutation reached GitHub")
		}
	})

	t.Run("fetch", func(t *testing.T) {
		fetch := func(secret, method, target, body string) (int, map[string]any) {
			t.Helper()
			env := map[string]string{"credential_id": credID, "method": method, "url": target}
			if body != "" {
				env["body_b64"] = base64.RawURLEncoding.EncodeToString([]byte(body))
			}
			raw, _ := json.Marshal(env)
			req, _ := http.NewRequest("POST", "http://"+addrs.Fetch.String()+"/v1/fetch", bytes.NewReader(raw))
			req.Header.Set("Authorization", "Bearer "+secret)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var out map[string]any
			json.NewDecoder(resp.Body).Decode(&out)
			return resp.StatusCode, out
		}
		upstreamBody := func(out map[string]any) string {
			b64, _ := out["body_b64"].(string)
			b, _ := base64.RawURLEncoding.DecodeString(b64)
			return string(b)
		}
		graphQL := func(q string) string {
			b, _ := json.Marshal(map[string]any{"query": q, "variables": map[string]int{"n": 1}})
			return string(b)
		}

		code, out := fetch(authz.secret, "GET", "https://api.github.com/repos/o/r", "")
		if body := upstreamBody(out); code != 200 || out["status"] != float64(200) ||
			!strings.Contains(body, `"full_name":"o/r"`) || !strings.Contains(body, proxy.Redacted) || strings.Contains(body, secret) {
			t.Fatalf("fetch GET = %d %v %s", code, out, body)
		}
		if out["credential_stamp"] != stamp {
			t.Fatalf("fetch credential_stamp = %v, want %s", out["credential_stamp"], stamp)
		}
		_, auditBody := c.do("GET", "/v1/audit?limit=1", nil)
		var tail struct {
			Records []map[string]any `json:"records"`
		}
		json.Unmarshal(auditBody, &tail)
		if len(tail.Records) != 1 || tail.Records[0]["kind"] != "fetch.get" || tail.Records[0]["passkey_id"] != nil {
			t.Fatalf("last audit record = %s, want fetch.get with no passkey id", auditBody)
		}
		if a, _ := tail.Records[0]["action"].(map[string]any); a["gate"] != "github" || a["authorizer"] != nil || a["credential_id"] != credID ||
			a["host"] != "api.github.com:443" || a["path"] != "/repos/o/r" {
			t.Fatalf("fetch.get action = %v", a)
		}
		if code, out := fetch(authz.secret, "GET", "https://api.github.com/repos/o/r?page=2", ""); code != http.StatusForbidden {
			t.Fatalf("fetch GET with a query string = %d %v, want 403", code, out)
		}
		before := len(gh.find("POST", "/graphql"))
		code, out = fetch(authz.secret, "POST", "https://api.github.com/graphql", graphQL(listedQuery))
		if code != 200 || out["status"] != float64(200) || !strings.Contains(upstreamBody(out), "octocat") {
			t.Fatalf("fetch listed query = %d %v", code, out)
		}
		if code, out := fetch(authz.secret, "POST", "https://api.github.com/graphql", graphQL(unlistedQuery)); code != http.StatusForbidden {
			t.Fatalf("fetch unlisted query = %d %v, want 403", code, out)
		}
		if code, out := fetch("wrong-"+authz.secret, "GET", "https://api.github.com/repos/o/r", ""); code != http.StatusUnauthorized {
			t.Fatalf("fetch with a wrong secret = %d %v, want 401", code, out)
		}
		if n := len(gh.find("POST", "/graphql")); n != before+1 {
			t.Fatalf("fake GitHub saw %d fetch GraphQL requests, want 1", n-before)
		}
	})

	t.Run("agent host", func(t *testing.T) {
		proxyU, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(caPEM)
		client := &http.Client{Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyU),
			TLSClientConfig: &tls.Config{RootCAs: roots},
		}}
		req, _ := http.NewRequest("POST", "https://"+agentHost+"/v1/agent/requests?wait=1", strings.NewReader(`{"intent":"merge o/r#1"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Scro-Agent-Id", "forged")
		req.Header.Set("X-Scro-Agent-Addr", "203.0.113.66")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), agentID) {
			t.Fatalf("agent host = %d %s", resp.StatusCode, body)
		}
		authz.mu.Lock()
		calls := append([]agentCall(nil), authz.agents...)
		authz.mu.Unlock()
		if len(calls) != 1 || !calls[0].verified || calls[0].agentID != agentID || calls[0].agentAddr != "127.0.0.1" {
			t.Fatalf("gate process saw %+v, want one verified call from %s at 127.0.0.1", calls, agentID)
		}
	})

	// runGitEnv runs the real git in dir with the agent machine's environment,
	// with git's default proxy auth method anyauth unless extra sets another.
	runGitEnv := func(t *testing.T, timeout time.Duration, extra []string, dir string, args ...string) (string, string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, gitPath, args...)
		cmd.Dir = dir
		cmd.WaitDelay = 2 * time.Second
		cmd.Env = append([]string{
			"PATH=/usr/bin:/bin",
			"HOME=" + filepath.Join(tmp, "home"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=e2e", "GIT_AUTHOR_EMAIL=e2e@example.com",
			"GIT_COMMITTER_NAME=e2e", "GIT_COMMITTER_EMAIL=e2e@example.com",
			"HTTPS_PROXY=" + proxyURL,
			"GIT_PROXY_SSL_CAINFO=" + caFile,
			"GIT_SSL_CAINFO=" + caFile,
		}, extra...)
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		err := cmd.Run()
		outputs.WriteString(o.String())
		outputs.WriteString(e.String())
		t.Logf("git %s\nstdout: %s\nstderr: %s", strings.Join(args, " "), o.String(), e.String())
		return o.String(), e.String(), err
	}
	// runGit sends the capability token on the first CONNECT, as the setup lines do.
	runGit := func(t *testing.T, dir string, args ...string) (string, string, error) {
		t.Helper()
		return runGitEnv(t, 60*time.Second, []string{"GIT_HTTP_PROXY_AUTHMETHOD=basic"}, dir, args...)
	}

	t.Run("git", func(t *testing.T) {
		if _, err := os.Stat(gitPath); err != nil {
			t.Skipf("the real git binary is not at %s", gitPath)
		}
		out, _, err := runGit(t, tmp, "ls-remote", "https://github.com/o/r.git")
		if err != nil {
			t.Fatalf("git ls-remote: %v", err)
		}
		if !strings.Contains(out, refSHA+"\trefs/heads/main") {
			t.Fatalf("git ls-remote output = %q, want refs/heads/main at %s", out, refSHA)
		}
		hits := gh.find("GET", "/o/r.git/info/refs")
		if len(hits) != 1 {
			t.Fatalf("fake GitHub saw %d info/refs requests", len(hits))
		}
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+secret))
		if hits[0].header.Get("Authorization") != want {
			t.Error("git smart HTTP did not carry Basic x-access-token with the credential")
		}
	})

	t.Run("git anyauth", func(t *testing.T) {
		if _, err := os.Stat(gitPath); err != nil {
			t.Skipf("the real git binary is not at %s", gitPath)
		}
		before := len(gh.find("GET", "/o/r.git/info/refs"))
		start := time.Now()
		out, _, err := runGitEnv(t, 15*time.Second, nil, tmp, "ls-remote", "https://github.com/o/r.git")
		if err != nil {
			t.Fatalf("git ls-remote with anyauth after %s: %v", time.Since(start), err)
		}
		if !strings.Contains(out, refSHA+"\trefs/heads/main") {
			t.Fatalf("git ls-remote output = %q, want refs/heads/main at %s", out, refSHA)
		}
		if n := len(gh.find("GET", "/o/r.git/info/refs")) - before; n != 1 {
			t.Fatalf("fake GitHub saw %d new info/refs requests", n)
		}
	})

	t.Run("denied push", func(t *testing.T) {
		if _, err := os.Stat(gitPath); err != nil {
			t.Skipf("the real git binary is not at %s", gitPath)
		}
		repo := filepath.Join(tmp, "push-repo")
		if err := os.MkdirAll(repo, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"init", "-q"}, {"commit", "-q", "--allow-empty", "-m", "e2e"}} {
			if _, errOut, err := runGit(t, repo, args...); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, errOut)
			}
		}
		_, errOut, err := runGit(t, repo, "push", "https://github.com/o/r.git", "HEAD:refs/heads/feature")
		if err == nil {
			t.Fatal("denied push succeeded")
		}
		if !strings.Contains(errOut, "! [remote rejected] HEAD -> feature ("+pushDenyMsg+")") {
			t.Fatalf("git push stderr = %q, want the gate's rejection", errOut)
		}
		if len(gh.find("POST", "/o/r.git/git-receive-pack")) != 0 {
			t.Fatal("the denied push reached GitHub")
		}
	})

	t.Run("deny rule", func(t *testing.T) {
		out, errOut, err := g.run(proxyURL, "api", "-X", "POST", "user/keys", "-f", "key=ssh-ed25519 AAAA")
		if err == nil {
			t.Fatalf("POST user/keys succeeded: %s", out)
		}
		if want := "scro: no credential allows POST /user/keys: a deny rule matches; this route is not available through the proxy process"; !strings.Contains(out+errOut, want) {
			t.Fatalf("gh output = %q / %q, want %q", out, errOut, want)
		}
		if len(gh.find("POST", "/user/keys")) != 0 {
			t.Fatal("POST /user/keys reached GitHub")
		}
	})

	t.Run("wrong token", func(t *testing.T) {
		wrong := fmt.Sprintf("https://%s:%s@127.0.0.1:%s", agentID, token[:len(token)-4]+"AAAA", proxyPort)
		out, errOut, err := g.run(wrong, "api", "repos/o/r")
		if err == nil {
			t.Fatalf("gh with a wrong token succeeded: %s", out)
		}
		if !strings.Contains(errOut, "407") && !strings.Contains(errOut, "Proxy Authentication Required") {
			t.Fatalf("gh stderr = %q, want 407", errOut)
		}
	})

	t.Run("token renew", func(t *testing.T) {
		short := c.act(map[string]any{
			"kind":         admin.KindTokenMint,
			"agent_id":     agentID,
			"credentials":  []string{credID},
			"ttl_s":        60,
			"source_cidrs": []string{"127.0.0.1/32"},
		}, first.cred, nil, nil)
		shortToken, _ := short["token"].(string)
		shortURL := fmt.Sprintf("https://%s:%s@127.0.0.1:%s", agentID, shortToken, proxyPort)
		clock.Advance(61 * time.Second)
		out, errOut, err := g.run(shortURL, "api", "repos/o/r")
		if err == nil {
			t.Fatalf("gh with an expired token succeeded: %s", out)
		}
		if !strings.Contains(errOut, "407") && !strings.Contains(errOut, "Proxy Authentication Required") {
			t.Fatalf("gh stderr = %q, want 407", errOut)
		}
		// Renewal keeps the token, so the same proxy URL works again.
		renewed := c.act(map[string]any{"kind": admin.KindTokenRenew, "id": short["id"], "ttl_s": 3600}, first.cred, nil, nil)
		if renewed["id"] != short["id"] {
			t.Fatalf("token.renew = %v", renewed)
		}
		if out, errOut, err := g.run(shortURL, "api", "repos/o/r"); err != nil {
			t.Fatalf("gh with the renewed token: %v\n%s%s", err, out, errOut)
		}
	})

	// C159: a token minted to bind at its first use binds to the address of
	// gh's first connection, then refuses another address; audit verify
	// below reads the token.bind record.
	t.Run("bind at first use", func(t *testing.T) {
		m := c.act(map[string]any{
			"kind":           admin.KindTokenMint,
			"agent_id":       agentID,
			"credentials":    []string{credID},
			"ttl_s":          3600,
			"source_cidrs":   []string{},
			"bind_first_use": true,
		}, first.cred, nil, nil)
		fuToken, _ := m["token"].(string)
		fuID, _ := m["id"].(string)
		view := func() map[string]any {
			_, body := c.do("GET", "/v1/tokens", nil)
			var list struct {
				Tokens []map[string]any `json:"tokens"`
			}
			if err := json.Unmarshal(body, &list); err != nil {
				t.Fatal(err)
			}
			for _, tok := range list.Tokens {
				if tok["id"] == fuID {
					return tok
				}
			}
			t.Fatalf("GET /v1/tokens lacks %s", fuID)
			return nil
		}
		if v := view(); v["bind_first_use"] != true {
			t.Fatalf("before the first use: %v", v)
		}
		fuURL := fmt.Sprintf("https://%s:%s@127.0.0.1:%s", agentID, fuToken, proxyPort)
		if out, errOut, err := g.run(fuURL, "api", "repos/o/r"); err != nil {
			t.Fatalf("gh with a token that binds at its first use: %v\n%s%s", err, out, errOut)
		}
		if v := view(); v["bind_first_use"] != false || fmt.Sprint(v["source_cidrs"]) != "[127.0.0.1/32]" || v["bound_at"] == nil {
			t.Fatalf("after the first use: %v", v)
		}
		if out, errOut, err := g.run(fuURL, "api", "repos/o/r"); err != nil {
			t.Fatalf("gh from the bound address: %v\n%s%s", err, out, errOut)
		}
		// Another loopback address is another machine to the proxy listener.
		// Linux routes all of 127.0.0.0/8 to lo; a host without 127.0.0.2 skips this part.
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: 5 * time.Second}
		raw, err := dialer.Dial("tcp", addrs.Proxy.String())
		if err != nil {
			t.Logf("no 127.0.0.2 on this host, other address not checked: %v", err)
			return
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(caPEM)
		conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
		defer conn.Close()
		auth := base64.StdEncoding.EncodeToString([]byte(agentID + ":" + fuToken))
		io.WriteString(conn, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusProxyAuthRequired || !strings.Contains(string(body), "not valid from this address") {
			t.Fatalf("CONNECT from 127.0.0.2 = %d %q", resp.StatusCode, body)
		}
	})

	t.Run("locked", func(t *testing.T) {
		if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the local lock", func() bool { return c.status()["vault"] == "locked" })
		before := len(gh.find("GET", "/repos/o/r"))
		out, errOut, err := g.run(proxyURL, "api", "repos/o/r")
		if err == nil {
			t.Fatalf("gh succeeded with the vault locked: %s", out)
		}
		if !strings.Contains(errOut, "HTTP 503") || !strings.Contains(errOut, "scro: vault locked: the person locked the vault") {
			t.Fatalf("gh stderr = %q, want HTTP 503 and the proxy process's reason", errOut)
		}
		if len(gh.find("GET", "/repos/o/r")) != before {
			t.Fatal("a request reached GitHub with the vault locked")
		}
		// A refused POST /graphql has the GraphQL error shape, so gh prints it (D115).
		graphQLBefore := len(gh.find("POST", "/graphql"))
		out, errOut, err = g.run(proxyURL, "api", "graphql", "-f", "query=query { viewer { login } }")
		if err == nil {
			t.Fatalf("gh api graphql succeeded with the vault locked: %s", out)
		}
		if !strings.Contains(errOut, "scro: vault locked: the person locked the vault") || strings.Contains(errOut, "invalid character") {
			t.Fatalf("gh api graphql output = %q / %q, want the proxy process's reason", out, errOut)
		}
		if len(gh.find("POST", "/graphql")) != graphQLBefore {
			t.Fatal("a GraphQL request reached GitHub with the vault locked")
		}
		// git prints a text/plain error body as "remote:" lines (D123).
		if _, err := os.Stat(gitPath); err == nil {
			_, errOut, err := runGit(t, tmp, "ls-remote", "https://github.com/o/r.git")
			if err == nil || !strings.Contains(errOut, "remote: scro: vault locked: the person locked the vault") {
				t.Fatalf("git ls-remote with the vault locked: err %v, stderr %q, want the proxy process's reason", err, errOut)
			}
		}
		_, body := c.do("GET", "/v1/audit?limit=1", nil)
		var tail struct {
			Records []map[string]any `json:"records"`
		}
		json.Unmarshal(body, &tail)
		if len(tail.Records) != 1 || tail.Records[0]["kind"] != "vault.lock" || tail.Records[0]["passkey_id"] != nil {
			t.Fatalf("last audit record = %s, want vault.lock with no passkey id", body)
		}
	})

	t.Run("window expiry", func(t *testing.T) {
		c.unlock(first, 60)
		if c.status()["vault"] != "unlocked" {
			t.Fatal("unlock did not open a window")
		}
		clock.Advance(61 * time.Second)
		before := len(gh.find("GET", "/repos/o/r"))
		out, errOut, err := g.run(proxyURL, "api", "repos/o/r")
		if err == nil {
			t.Fatalf("gh succeeded after the window expired: %s", out)
		}
		if !strings.Contains(errOut, "HTTP 503") || !strings.Contains(errOut, "scro: vault locked: its unlock window ended") {
			t.Fatalf("gh stderr = %q, want HTTP 503 and window-ended reason", errOut)
		}
		if len(gh.find("GET", "/repos/o/r")) != before {
			t.Fatal("a request reached GitHub after the window expired")
		}
		_, body := c.do("GET", "/v1/audit?limit=1", nil)
		var tail struct {
			Records []map[string]any `json:"records"`
		}
		json.Unmarshal(body, &tail)
		if len(tail.Records) != 1 || tail.Records[0]["kind"] != "vault.expire" {
			t.Fatalf("last audit record = %s, want vault.expire", body)
		}
	})

	t.Run("audit verify", func(t *testing.T) {
		cmd := exec.Command(binPath, "audit", "verify")
		cmd.Env = []string{"SCRO_PROXY_DATA_DIR=" + cfg.DataDir}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("scro-proxy audit verify: %v\n%s", err, out)
		}
	})

	t.Run("agent_addr", func(t *testing.T) {
		authz.mu.Lock()
		addrs := append([]string(nil), authz.agentAddrs...)
		authz.mu.Unlock()
		if len(addrs) == 0 {
			t.Fatal("no authorize calls")
		}
		for _, a := range addrs {
			if a != "127.0.0.1" {
				t.Fatalf("authorize agent_addr = %q, want the agent's 127.0.0.1", a)
			}
		}
	})

	// The vault listener serves a denied authorize call's request record by
	// its id, answered once the call returned, with the viewer's address from
	// the trusted proxy's X-Forwarded-For; an allowed call's record left the
	// table when the call returned (docs/seam.md §5).
	t.Run("request record", func(t *testing.T) {
		authz.mu.Lock()
		ids, calls := append([]string(nil), authz.requestIDs...), append([]string(nil), authz.calls...)
		authz.mu.Unlock()
		denied := slices.Index(calls, "PUT https://api.github.com/repos/o/r/pulls/1/merge")
		allowed := slices.Index(calls, "GET https://api.github.com/repos/o/r")
		if denied < 0 || allowed < 0 {
			t.Fatalf("no denied or no allowed authorize call among %q", calls)
		}
		if code, _ := c.do("GET", "/v1/requests/"+ids[allowed], nil); code != http.StatusNotFound {
			t.Fatalf("an allowed call's record = %d, want 404", code)
		}
		id, call := ids[denied], calls[denied]
		req, _ := http.NewRequest("GET", c.base+"/v1/requests/"+id, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.23")
		req.AddCookie(c.readCookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var rec map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&rec); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/requests/%s = %d %v", id, resp.StatusCode, err)
		}
		if rec["method"].(string)+" "+rec["url"].(string) != call || rec["held"] != false || rec["agent_id"] != agentID ||
			rec["agent_addr"] != "127.0.0.1" || rec["viewer_addr"] != "198.51.100.23" {
			t.Fatalf("request record = %v, want the call %q", rec, call)
		}
		if code, _ := c.do("GET", "/v1/requests/req_AAAAAAAAAAAAAAAAAAAAAA", nil); code != http.StatusNotFound {
			t.Fatalf("an unknown request id = %d, want 404", code)
		}
	})

	t.Run("no leaks", func(t *testing.T) {
		// The vault key as raw bytes, hex, base64 and base64url, the form the vault page sends.
		vaultKeys := map[string]string{"vault key": string(vaultKey), "vault key in hex": hex.EncodeToString(vaultKey),
			"vault key in base64": base64.RawStdEncoding.EncodeToString(vaultKey), "vault key in base64url": base64.RawURLEncoding.EncodeToString(vaultKey)}
		inLog := map[string]string{"fake GitHub token": secret, "machine token": token, "seam secret": authz.secret, "header value": "e2e-private-header",
			"alice token": groupSecrets["github-alice"], "acme token": groupSecrets["github-acme"]}
		maps.Copy(inLog, vaultKeys)
		l := logs.String()
		for name, s := range inLog {
			if strings.Contains(l, s) {
				t.Errorf("broker log contains the %s", name)
			}
		}
		// No file in the data dir holds the vault key or a fake GitHub token.
		onDisk := map[string]string{"fake GitHub token": secret, "alice token": groupSecrets["github-alice"], "acme token": groupSecrets["github-acme"]}
		maps.Copy(onDisk, vaultKeys)
		files := 0
		err := filepath.WalkDir(filepath.Join(tmp, "data"), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files++
			for name, s := range onDisk {
				if bytes.Contains(b, []byte(s)) {
					t.Errorf("%s holds the %s", path, name)
				}
			}
			return nil
		})
		if err != nil || files == 0 {
			t.Fatalf("walk of the data dir: %v, %d files", err, files)
		}
		if strings.Contains(outputs.String(), secret) {
			t.Error("gh output contains the fake GitHub token")
		}
		if n := strings.Count(l, codes[0]); n != 1 {
			t.Errorf("setup code appears %d times in the log, want 1", n)
		}
	})
}

type resolver map[string]netip.Addr

func (r resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestBinary runs the built binary as a process: serve, status, setup code,
// lock, an unauthenticated CONNECT, SIGTERM, audit verify.
func TestBinary(t *testing.T) {
	dataDir := t.TempDir()
	proxyAddr, adminAddr, fetchAddr := freePort(t), freePort(t), freePort(t)
	env := []string{
		"SCRO_PROXY_DATA_DIR=" + dataDir,
		"SCRO_PROXY_PROXY_ADDR=" + proxyAddr,
		"SCRO_PROXY_VAULT_ADDR=" + adminAddr,
		"SCRO_PROXY_FETCH_ADDR=" + fetchAddr,
		"SCRO_PROXY_VAULT_ORIGIN=" + origin,
	}
	logs := &syncBuffer{}
	cmd := exec.Command(binPath, "serve")
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// exited closes when serve has exited; waitErr is then its exit status.
	exited := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(exited) }()
	defer func() {
		select {
		case <-exited:
		default:
			cmd.Process.Kill()
			<-exited
		}
	}()

	c := &adminClient{t: t, base: "http://" + adminAddr}
	waitFor(t, "GET /v1/status", func() bool {
		resp, err := http.Get(c.base + "/v1/status")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	if st := c.status(); st["vault"] != "uninitialized" || st["setup_needed"] != true || st["proxy_port"] != nil {
		t.Fatalf("status = %v", st)
	}
	codes := setupCodes(logs.String())
	if len(codes) != 1 || strings.Count(logs.String(), codes[0]) != 1 {
		t.Fatalf("want one setup code logged exactly once:\n%s", logs)
	}

	lock := exec.Command(binPath, "lock")
	lock.Env = []string{"SCRO_PROXY_DATA_DIR=" + dataDir}
	if out, err := lock.CombinedOutput(); err != nil {
		t.Fatalf("scro-proxy lock: %v\n%s", err, out)
	}
	waitFor(t, "serve to handle the lock", func() bool { return strings.Contains(logs.String(), "local lock") })

	// An unauthenticated CONNECT gets 407 from the TLS proxy listener.
	caPEM, err := os.ReadFile(filepath.Join(dataDir, ca.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
	line := make([]byte, 12)
	io.ReadFull(conn, line)
	conn.Close()
	if string(line) != "HTTP/1.1 407" {
		t.Fatalf("unauthenticated CONNECT answered %q", line)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
		if waitErr != nil {
			t.Fatalf("serve after SIGTERM: %v\n%s", waitErr, logs)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not exit after SIGTERM")
	}
	if _, err := os.Stat(filepath.Join(dataDir, server.PIDFile)); !os.IsNotExist(err) {
		t.Errorf("pid file left after shutdown: %v", err)
	}

	verify := exec.Command(binPath, "audit", "verify")
	verify.Env = []string{"SCRO_PROXY_DATA_DIR=" + dataDir}
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("scro-proxy audit verify: %v\n%s", err, out)
	}
}
