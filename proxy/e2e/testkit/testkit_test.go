//go:build e2e

// Package testkit runs agent_docs/local-e2e.md for real: the test build of the
// broker as a process with test upstreams, scro-proxy-testkit bootstrap,
// and the real gh through the proxy to a fake GitHub (D96).
package testkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/testing/brokeradmin"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
)

const (
	ghPath = "/usr/bin/gh"
	origin = "https://vault.test"
)

var (
	githubHosts = []string{"api.github.com", "github.com", "uploads.github.com"}
	// llmHosts maps each LLM preset's host to the header its key goes in.
	llmHosts = map[string]string{
		"api.openai.com":                    "Authorization",
		"api.anthropic.com":                 "X-Api-Key",
		"generativelanguage.googleapis.com": "X-Goog-Api-Key",
	}
)

// fakeLLM answers every request on an LLM host and records what upstream saw.
type fakeLLM struct {
	mu   sync.Mutex
	hits map[string][]llmHit
}

type llmHit struct {
	method, path, key, version string
}

func (f *fakeLLM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if f.hits == nil {
		f.hits = map[string][]llmHit{}
	}
	f.hits[r.Host] = append(f.hits[r.Host], llmHit{r.Method, r.URL.Path, r.Header.Get(llmHosts[r.Host]), r.Header.Get("Anthropic-Version")})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"ok":true}`)
}

func (f *fakeLLM) seen(host string) []llmHit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]llmHit(nil), f.hits[host]...)
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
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

func build(t *testing.T, out string, args ...string) {
	t.Helper()
	cmd := exec.Command("go", append([]string{"build", "-o", out}, args...)...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %v: %v\n%s", args, err, b)
	}
}

func run(t *testing.T, env []string, name string, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	t.Logf("%s %s\nstderr: %s", filepath.Base(name), args[0], e.String())
	return o.String(), e.String(), err
}

// fakeGitHub answers GET /repos/{owner}/r on api.github.com and records the
// Authorization each request carried, by owner.
type fakeGitHub struct {
	mu    sync.Mutex
	auths map[string][]string
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	owner, ok := strings.CutPrefix(r.URL.Path, "/repos/")
	owner, ok2 := strings.CutSuffix(owner, "/r")
	if r.Host != "api.github.com" || r.Method != "GET" || !ok || !ok2 || strings.Contains(owner, "/") {
		http.NotFound(w, r)
		return
	}
	g.mu.Lock()
	if g.auths == nil {
		g.auths = map[string][]string{}
	}
	g.auths[owner] = append(g.auths[owner], r.Header.Get("Authorization"))
	g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	fmt.Fprintf(w, `{"full_name":"%s/r"}`, owner)
}

func (g *fakeGitHub) seen(owner string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.auths[owner]...)
}

// fakeGateProcess runs the github gate only.
type fakeGateProcess struct {
	secret string
	mu     sync.Mutex
	calls  int
}

func (a *fakeGateProcess) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/v1/authorize" || r.Header.Get("Authorization") != "Bearer "+a.secret {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		Gate          string            `json:"gate"`
		CredentialIDs []string          `json:"credential_ids"`
		Method        string            `json:"method"`
		URL           string            `json:"url"`
		Headers       map[string]string `json:"headers"`
		BodySHA256    string            `json:"body_sha256"`
		AgentAddr     string            `json:"agent_addr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	a.calls++
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if req.Gate != "github" {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "text/plain", "body": "scro: this gate process runs no gate " + req.Gate, "pending_approval": false})
		return
	}
	if req.AgentAddr != "127.0.0.1" {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "text/plain", "body": "agent_addr is not 127.0.0.1", "pending_approval": false})
		return
	}
	chosen := pickCredential(req.CredentialIDs, req.URL)
	if chosen == "" {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "text/plain", "body": "no credential for this owner", "pending_approval": false})
		return
	}
	json.NewEncoder(w).Encode(map[string]string{
		"decision":      "allow",
		"credential_id": chosen,
		"request_hash":  gate.RequestHash(chosen, req.Method, req.URL, req.Headers, req.BodySHA256),
	})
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

// localBroker is the test build of the proxy process running as a process, with a
// fake GitHub and a fake gate process behind it.
type localBroker struct {
	tmp, testkitBin, logPath, proxyAddr, adminAddr string
	gh                                             *fakeGitHub
	llm                                            *fakeLLM
	authz                                          *fakeGateProcess
	broker                                         *exec.Cmd
	exited                                         chan struct{}
	waitErr                                        error
}

// startLocalBroker builds the binaries and starts the test build of the proxy process.
func startLocalBroker(t *testing.T) *localBroker {
	t.Helper()
	tmp := t.TempDir()
	brokerBin := filepath.Join(tmp, "bin", "scro-proxy-test")
	testkitBin := filepath.Join(tmp, "bin", "scro-proxy-testkit")
	defaultBin := filepath.Join(tmp, "bin", "scro-proxy")
	build(t, brokerBin, "-tags", "proxytest", "../../cmd/scro-proxy")
	build(t, testkitBin, "../../cmd/scro-proxy-testkit")
	build(t, defaultBin, "../../cmd/scro-proxy")

	// Fake upstream: one TLS server for every GitHub and LLM host, leaves from
	// its own CA; the Host header picks fake GitHub or the fake LLM APIs.
	upstreamCA, err := ca.LoadOrCreate(filepath.Join(tmp, "upstream-ca"), nil)
	if err != nil {
		t.Fatal(err)
	}
	upstreamHosts := append([]string(nil), githubHosts...)
	for h := range llmHosts {
		upstreamHosts = append(upstreamHosts, h)
	}
	leaves := map[string]*tls.Certificate{}
	for _, h := range upstreamHosts {
		if leaves[h], err = upstreamCA.Leaf(h); err != nil {
			t.Fatal(err)
		}
	}
	gh, llm := &fakeGitHub{}, &fakeLLM{}
	ghSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := llmHosts[r.Host]; ok {
			llm.ServeHTTP(w, r)
			return
		}
		gh.ServeHTTP(w, r)
	}))
	ghSrv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c, ok := leaves[hello.ServerName]; ok {
			return c, nil
		}
		return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
	}}
	ghSrv.StartTLS()
	t.Cleanup(ghSrv.Close)
	ghAddr := ghSrv.Listener.Addr().String()

	authz := &fakeGateProcess{secret: "seam-" + randomHex(24)}
	authzSrv := httptest.NewServer(authz)
	t.Cleanup(authzSrv.Close)

	proxyAddr, adminAddr, fetchAddr := freePort(t), freePort(t), freePort(t)
	var upstreams []string
	for _, h := range upstreamHosts {
		upstreams = append(upstreams, h+"="+ghAddr)
	}
	env := []string{
		"SCRO_PROXY_DATA_DIR=" + filepath.Join(tmp, "data"),
		"SCRO_PROXY_PROXY_ADDR=" + proxyAddr,
		"SCRO_PROXY_VAULT_ADDR=" + adminAddr,
		"SCRO_PROXY_FETCH_ADDR=" + fetchAddr,
		"SCRO_PROXY_VAULT_ORIGIN=" + origin,
		"SCRO_PROXY_GATE_URL=" + authzSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + authz.secret,
		"SCRO_PROXY_TEST_UPSTREAM=" + strings.Join(upstreams, ","),
		"SCRO_PROXY_TEST_UPSTREAM_CA=" + filepath.Join(tmp, "upstream-ca", ca.CertFile),
	}

	// The default build has no test upstreams: it refuses the variables.
	if _, errOut, err := run(t, env, defaultBin, "serve"); err == nil || !strings.Contains(errOut, "SCRO_PROXY_TEST_UPSTREAM: unknown variable") {
		t.Fatalf("default build serve = %v\n%s; want SCRO_PROXY_TEST_UPSTREAM refused", err, errOut)
	}

	logPath := filepath.Join(tmp, "proxy.log")
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logFile.Close() })
	broker := exec.Command(brokerBin, "serve")
	broker.Env = env
	broker.Stdout, broker.Stderr = logFile, logFile
	if err := broker.Start(); err != nil {
		t.Fatal(err)
	}
	lb := &localBroker{tmp: tmp, testkitBin: testkitBin, logPath: logPath, proxyAddr: proxyAddr, adminAddr: adminAddr,
		gh: gh, llm: llm, authz: authz, broker: broker, exited: make(chan struct{})}
	// exited closes when the proxy process has exited; waitErr is then its status.
	go func() { lb.waitErr = broker.Wait(); close(lb.exited) }()
	t.Cleanup(func() {
		select {
		case <-lb.exited:
		default:
			broker.Process.Kill()
			<-lb.exited
		}
	})
	return lb
}

// bootstrap runs scro-proxy-testkit bootstrap against lb with the common
// flags plus extra, and decodes its output strictly.
func (lb *localBroker) bootstrap(t *testing.T, statePath string, extra ...string) bootstrapOutput {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"bootstrap",
		"--admin", "http://" + lb.adminAddr, "--origin", origin, "--log", lb.logPath, "--state", statePath,
		"--agent-id", "e2e-agent", "--gate", "github",
		"--cidr", "127.0.0.1/32", "--proxy", lb.proxyAddr, "--window", "1h", "--ttl", "24h"}, extra...)
	out, errOut, err := run(t, nil, lb.testkitBin, args...)
	if err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, errOut)
	}
	var boot bootstrapOutput
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&boot); err != nil {
		t.Fatalf("bootstrap output: %v", err)
	}
	if !strings.HasPrefix(boot.Token, "scro_") || boot.AgentID != "e2e-agent" ||
		boot.HTTPSProxy != "https://e2e-agent:"+boot.Token+"@"+lb.proxyAddr {
		t.Fatalf("bootstrap output does not match: agent %q", boot.AgentID)
	}
	return boot
}

type bootstrapOutput struct {
	Token         string   `json:"token"`
	AgentID       string   `json:"agent_id"`
	HTTPSProxy    string   `json:"https_proxy"`
	CAPEMPath     string   `json:"ca_pem_path"`
	CredentialID  string   `json:"credential_id"`
	CredentialIDs []string `json:"credential_ids"`
}

// ghEnv is the agent machine's environment for gh through the proxy.
func ghEnv(home string, boot bootstrapOutput) []string {
	return []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(home, ".cache"),
		"XDG_STATE_HOME=" + filepath.Join(home, ".state"),
		"XDG_DATA_HOME=" + filepath.Join(home, ".data"),
		"HTTPS_PROXY=" + boot.HTTPSProxy,
		"SSL_CERT_FILE=" + boot.CAPEMPath,
		"GH_TOKEN=scro",
		"GH_CONFIG_DIR=" + filepath.Join(home, "gh"),
		"GH_NO_UPDATE_NOTIFIER=1",
		"GH_PROMPT_DISABLED=1",
		"NO_COLOR=1",
	}
}

// stop sends SIGTERM and waits for a clean exit, then returns the log.
func (lb *localBroker) stop(t *testing.T) []byte {
	t.Helper()
	if err := lb.broker.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lb.exited:
		if lb.waitErr != nil {
			t.Fatalf("broker after SIGTERM: %v", lb.waitErr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("broker did not exit after SIGTERM")
	}
	logs, err := os.ReadFile(lb.logPath)
	if err != nil {
		t.Fatal(err)
	}
	return logs
}

func TestLocalE2E(t *testing.T) {
	if _, err := os.Stat(ghPath); err != nil {
		t.Skipf("the real gh binary is not at %s; install GitHub CLI to run this test", ghPath)
	}
	lb := startLocalBroker(t)
	statePath := filepath.Join(lb.tmp, "testkit", "state.json")
	placeholder := "ghp_fake" + randomHex(16)

	// A GitHub credential carries the GitHub preset's gate (C4), so a
	// bootstrap that names no gate stops before vault setup.
	if _, errOut, err := run(t, nil, lb.testkitBin, "bootstrap", "--admin", "http://"+lb.adminAddr, "--origin", origin,
		"--log", lb.logPath, "--state", statePath, "--agent-id", "e2e-agent", "--gate", "",
		"--github-token", placeholder); err == nil || !strings.Contains(errOut, "C4") {
		t.Fatalf("bootstrap with no gate = %v\n%s; want refused", err, errOut)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("refused bootstrap left a state file: %v", err)
	}
	boot := lb.bootstrap(t, statePath, "--github-token", placeholder)
	if boot.CredentialID != "github-main" || strings.Join(boot.CredentialIDs, ",") != "github-main" {
		t.Fatalf("bootstrap credential %q, %v; want github-main", boot.CredentialID, boot.CredentialIDs)
	}
	if info, err := os.Stat(statePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v, %v; want mode 0600", info, err)
	}

	env := ghEnv(filepath.Join(lb.tmp, "home"), boot)
	ghRead := func() (string, string, error) { return run(t, env, ghPath, "api", "repos/o/r") }

	if out, errOut, err := ghRead(); err != nil || !strings.Contains(out, `"full_name":"o/r"`) {
		t.Fatalf("gh api repos/o/r = %v\n%s%s", err, out, errOut)
	}
	if seen := lb.gh.seen("o"); len(seen) != 1 || seen[0] != "token "+placeholder {
		t.Fatalf("fake GitHub saw %d requests; want one with the injected credential", len(seen))
	}
	lb.authz.mu.Lock()
	calls := lb.authz.calls
	lb.authz.mu.Unlock()
	if calls != 1 {
		t.Fatalf("gate process calls = %d, want 1", calls)
	}

	// lock and unlock from the state file.
	if _, errOut, err := run(t, nil, lb.testkitBin, "lock", "--state", statePath); err != nil {
		t.Fatalf("testkit lock: %v\n%s", err, errOut)
	}
	if _, errOut, err := ghRead(); err == nil || !strings.Contains(errOut, "HTTP 503") {
		t.Fatalf("gh with the vault locked = %v\n%s; want HTTP 503", err, errOut)
	}
	if _, errOut, err := run(t, nil, lb.testkitBin, "unlock", "--state", statePath, "--window", "10m"); err != nil {
		t.Fatalf("testkit unlock: %v\n%s", err, errOut)
	}
	if out, errOut, err := ghRead(); err != nil || len(lb.gh.seen("o")) != 2 {
		t.Fatalf("gh after unlock = %v\n%s%s", err, out, errOut)
	}

	logs := lb.stop(t)
	if !bytes.Contains(logs, []byte("TEST BUILD: test upstreams are active")) {
		t.Errorf("broker log lacks the test build warning:\n%s", logs)
	}
	for name, s := range map[string]string{"credential": placeholder, "machine token": boot.Token, "seam secret": lb.authz.secret} {
		if bytes.Contains(logs, []byte(s)) {
			t.Errorf("broker log contains the %s", name)
		}
	}
	code, err := brokeradmin.SetupCode(bytes.NewReader(logs))
	if err != nil || bytes.Count(logs, []byte(code)) != 1 {
		t.Errorf("setup code logged %d times, want once (%v)", bytes.Count(logs, []byte(code)), err)
	}
}

// TestLocalE2ECredentialGroup bootstraps two owners' tokens in one credential
// group; the gate picks the credential by owner (D106).
func TestLocalE2ECredentialGroup(t *testing.T) {
	if _, err := os.Stat(ghPath); err != nil {
		t.Skipf("the real gh binary is not at %s; install GitHub CLI to run this test", ghPath)
	}
	lb := startLocalBroker(t)
	statePath := filepath.Join(lb.tmp, "testkit", "state.json")
	tokens := map[string]string{"alice": "ghp_alice" + randomHex(16), "acme": "ghp_acme" + randomHex(16)}

	// Several tokens need a group; the testkit refuses before it sets up the vault.
	if _, errOut, err := run(t, nil, lb.testkitBin, "bootstrap", "--admin", "http://"+lb.adminAddr, "--origin", origin,
		"--log", lb.logPath, "--state", statePath, "--agent-id", "e2e-agent", "--gate", "github",
		"--github-token", tokens["alice"], "--credential-id", "github-alice",
		"--github-token", tokens["acme"], "--credential-id", "github-acme"); err == nil || !strings.Contains(errOut, "--group is required") {
		t.Fatalf("bootstrap without --group = %v\n%s; want refused", err, errOut)
	}

	boot := lb.bootstrap(t, statePath, "--group", "github",
		"--github-token", tokens["alice"], "--credential-id", "github-alice",
		"--github-token", tokens["acme"], "--credential-id", "github-acme")
	if boot.CredentialID != "github-alice" || strings.Join(boot.CredentialIDs, ",") != "github-alice,github-acme" {
		t.Fatalf("bootstrap credential %q, %v", boot.CredentialID, boot.CredentialIDs)
	}
	env := ghEnv(filepath.Join(lb.tmp, "home"), boot)
	for _, owner := range []string{"alice", "acme"} {
		out, errOut, err := run(t, env, ghPath, "api", "repos/"+owner+"/r")
		if err != nil || !strings.Contains(out, `"full_name":"`+owner+`/r"`) {
			t.Fatalf("gh api repos/%s/r = %v\n%s%s", owner, err, out, errOut)
		}
		if seen := lb.gh.seen(owner); len(seen) != 1 || seen[0] != "token "+tokens[owner] {
			t.Fatalf("fake GitHub saw %d requests for %s; want one with github-%s attached", len(seen), owner, owner)
		}
	}
	// An owner with no credential in the group: the gate denies.
	if _, errOut, err := run(t, env, ghPath, "api", "repos/bob/r"); err == nil || !strings.Contains(errOut, "HTTP 403") {
		t.Fatalf("gh api repos/bob/r = %v\n%s; want HTTP 403", err, errOut)
	}
	logs := lb.stop(t)
	for name, s := range map[string]string{"alice token": tokens["alice"], "acme token": tokens["acme"], "machine token": boot.Token} {
		if bytes.Contains(logs, []byte(s)) {
			t.Errorf("broker log contains the %s", name)
		}
	}
}

// TestLocalE2ELLMKeys bootstraps three LLM keys in one credential.put_many and
// sends a request through each: the proxy process attaches the right key per host,
// with no authorize call (D144).
func TestLocalE2ELLMKeys(t *testing.T) {
	lb := startLocalBroker(t)
	statePath := filepath.Join(lb.tmp, "testkit", "state.json")
	keys := map[string]string{
		"openai": "sk-proj-" + randomHex(16), "anthropic": "sk-ant-" + randomHex(16), "gemini": "AIza" + randomHex(16),
	}
	boot := lb.bootstrap(t, statePath, "--github-token", "ghp_fake"+randomHex(16),
		"--llm-key", "openai="+keys["openai"], "--llm-key", "anthropic="+keys["anthropic"], "--llm-key", "gemini="+keys["gemini"])
	if strings.Join(boot.CredentialIDs, ",") != "github-main,openai,anthropic,gemini" {
		t.Fatalf("bootstrap credential_ids = %v", boot.CredentialIDs)
	}

	// One audit record stores all three.
	var audit struct {
		Records []struct {
			Kind   string          `json:"kind"`
			Action json.RawMessage `json:"action"`
		} `json:"records"`
	}
	// The audit read needs a read cookie: one vault.read tap of the bootstrap's passkey.
	var state struct {
		Passkey softpasskey.Saved `json:"passkey"`
	}
	raw, err := os.ReadFile(statePath)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatalf("testkit state: %v", err)
	}
	c := brokeradmin.Client{Base: "http://" + lb.adminAddr, Auth: softpasskey.New("vault.test", origin)}
	signer, err := c.Auth.Load(state.Passkey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Act(context.Background(), map[string]any{"kind": "vault.read"}, signer, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Do(context.Background(), "GET", "/v1/audit", nil, &audit); err != nil {
		t.Fatal(err)
	}
	var bulk [][]string
	for _, r := range audit.Records {
		if r.Kind != "credential.put_many" {
			continue
		}
		var action struct {
			Credentials []struct {
				ID string `json:"id"`
			} `json:"credentials"`
		}
		if err := json.Unmarshal(r.Action, &action); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, cr := range action.Credentials {
			ids = append(ids, cr.ID)
		}
		bulk = append(bulk, ids)
	}
	if len(bulk) != 1 || strings.Join(bulk[0], ",") != "anthropic,gemini,openai" {
		t.Fatalf("credential.put_many audit records = %v, want one with the three ids", bulk)
	}

	caPEM, err := os.ReadFile(boot.CAPEMPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	proxyURL, err := url.Parse(boot.HTTPSProxy)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	lb.authz.mu.Lock()
	callsBefore := lb.authz.calls
	lb.authz.mu.Unlock()
	// Each request carries the placeholder an SDK sends; upstream sees the key.
	for _, tc := range []struct {
		preset, host, path, header, want string
	}{
		{"openai", "api.openai.com", "/v1/chat/completions", "Authorization", "Bearer " + keys["openai"]},
		{"anthropic", "api.anthropic.com", "/v1/messages", "X-Api-Key", keys["anthropic"]},
		{"gemini", "generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-flash:generateContent", "X-Goog-Api-Key", keys["gemini"]},
	} {
		req, _ := http.NewRequest("POST", "https://"+tc.host+tc.path, strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(tc.header, "scro")
		req.Header.Set("Anthropic-Version", "2023-06-01")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.preset, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != `{"ok":true}` {
			t.Fatalf("%s: %d %s", tc.preset, resp.StatusCode, body)
		}
		seen := lb.llm.seen(tc.host)
		if len(seen) != 1 || seen[0].path != tc.path || seen[0].key != tc.want || seen[0].version != "2023-06-01" {
			t.Fatalf("%s: upstream saw %d requests; want one with the %s key attached and anthropic-version forwarded (D143)", tc.preset, len(seen), tc.preset)
		}
	}
	// A preset deny rule holds for a key stored in bulk.
	resp, err := client.Get("https://api.openai.com/v1/organization/admin_api_keys")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(lb.llm.seen("api.openai.com")) != 1 {
		t.Fatalf("denied OpenAI admin route = %d, upstream requests %d; want 403 and none", resp.StatusCode, len(lb.llm.seen("api.openai.com")))
	}
	lb.authz.mu.Lock()
	callsAfter := lb.authz.calls
	lb.authz.mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("gate process calls for LLM requests = %d, want none (D144)", callsAfter-callsBefore)
	}

	logs := lb.stop(t)
	for preset, key := range keys {
		if bytes.Contains(logs, []byte(key)) {
			t.Errorf("broker log contains the %s key", preset)
		}
	}
	verify := exec.Command(filepath.Join(lb.tmp, "bin", "scro-proxy"), "audit", "verify")
	verify.Env = []string{"SCRO_PROXY_DATA_DIR=" + filepath.Join(lb.tmp, "data")}
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("audit verify: %v\n%s", err, out)
	}
}

// TestLocalE2ESetCredentials changes a live token's credentials with
// token.set_credentials through the testkit: the token keeps its secret, so
// the agent machine's HTTPS_PROXY stays, and an LLM request gets no key while
// the token lacks it and succeeds once it is added (D135).
func TestLocalE2ESetCredentials(t *testing.T) {
	lb := startLocalBroker(t)
	statePath := filepath.Join(lb.tmp, "testkit", "state.json")
	key := "sk-ant-" + randomHex(16)
	boot := lb.bootstrap(t, statePath, "--github-token", "ghp_fake"+randomHex(16), "--llm-key", "anthropic="+key)
	tokenID := boot.Token[len("scro_") : len("scro_")+11]
	setCredentials := func(ids ...string) {
		t.Helper()
		args := []string{"set-credentials", "--state", statePath, "--token-id", tokenID}
		for _, id := range ids {
			args = append(args, "--credential", id)
		}
		if _, errOut, err := run(t, nil, lb.testkitBin, args...); err != nil {
			t.Fatalf("testkit set-credentials %v: %v\n%s", ids, err, errOut)
		}
	}

	caPEM, err := os.ReadFile(boot.CAPEMPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	proxyURL, err := url.Parse(boot.HTTPSProxy)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	messages := func() (int, error) {
		t.Helper()
		req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Api-Key", "scro")
		req.Header.Set("Anthropic-Version", "2023-06-01")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, nil
	}

	// A token without the key gets a blind tunnel to api.anthropic.com, which
	// no credential gates; the proxy process refuses this one, as the fake
	// LLM listens on a loopback address.
	setCredentials("github-main")
	if _, err := messages(); err == nil || !strings.Contains(err.Error(), "Forbidden") || len(lb.llm.seen("api.anthropic.com")) != 0 {
		t.Fatalf("anthropic without the credential on the token: %v, upstream requests %d; want a refused CONNECT and none", err, len(lb.llm.seen("api.anthropic.com")))
	}
	setCredentials("github-main", "anthropic")
	if status, err := messages(); err != nil || status != http.StatusOK {
		t.Fatalf("anthropic after set-credentials = %d %v, want 200", status, err)
	}
	if seen := lb.llm.seen("api.anthropic.com"); len(seen) != 1 || seen[0].key != key {
		t.Fatalf("upstream saw %d requests; want one with the anthropic key attached", len(seen))
	}

	logs := lb.stop(t)
	if bytes.Contains(logs, []byte(key)) || bytes.Contains(logs, []byte(boot.Token)) {
		t.Error("broker log contains the anthropic key or the machine token")
	}
	verify := exec.Command(filepath.Join(lb.tmp, "bin", "scro-proxy"), "audit", "verify")
	verify.Env = []string{"SCRO_PROXY_DATA_DIR=" + filepath.Join(lb.tmp, "data")}
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("audit verify: %v\n%s", err, out)
	}
}
