//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	anthropicHost = "api.anthropic.com"
	// anthropicAddr is a public address the resolver gives api.anthropic.com,
	// so a blind tunnel passes the network guard; Dial sends it to the fake.
	anthropicAddr = "160.79.104.10"
	// githubAddr is the same for api.github.com.
	githubAddr = "140.82.112.6"
	// ownKey and ownBearer are logins the agent machine holds itself: an API
	// key and a browser login's access token, neither a scro placeholder.
	ownKey    = "sk-ant-api03-own-0000000000000000"
	ownBearer = "sk-ant-oat01-own-0000000000000000"
	// keyPlaceholder is the placeholder of the vaulted API key, and
	// setupPlaceholder that of the vaulted setup token.
	keyPlaceholder   = "scro-anthropic-main"
	setupPlaceholder = "sk-ant-oat01-scro-claude-code-main"
)

// anthropicHit is one request the fake Anthropic API saw: the login headers,
// which the test compares and never prints, and two headers Claude Code
// sends beside them.
type anthropicHit struct {
	method, path, auth, apiKey, beta, app string
}

// fakeAnthropic answers POST /v1/messages with a message, as a stream when the
// body asks for one, and anything else with 404 in the API's error shape.
type fakeAnthropic struct {
	mu   sync.Mutex
	hits []anthropicHit
}

func (f *fakeAnthropic) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.hits = append(f.hits, anthropicHit{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"), r.Header.Get("Anthropic-Beta"), r.Header.Get("X-App")})
	f.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/v1/messages" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"type":"error","error":{"type":"not_found_error","message":"fake"}}`)
		return
	}
	var req struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	json.Unmarshal(body, &req)
	if !req.Stream {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"msg_1","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":"PONG"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":1}}`, req.Model)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	for _, ev := range [][2]string{
		{"message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"` + req.Model + `","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":1}}}`},
		{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"PONG"}}`},
		{"content_block_stop", `{"type":"content_block_stop","index":0}`},
		{"message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":1}}`},
		{"message_stop", `{"type":"message_stop"}`},
	} {
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev[0], ev[1])
	}
}

// since returns the hits after the first n.
func (f *fakeAnthropic) since(n int) []anthropicHit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]anthropicHit(nil), f.hits[n:]...)
}

func (f *fakeAnthropic) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.hits)
}

// TestAnthropicLogins sends Claude Code's three logins through the proxy
// process to a fake api.anthropic.com (C556, C557, C558): an API key
// and a setup token in the vault, and a browser login the agent machine
// holds, for agents whose tokens hold either credential, both, or none, with
// the vault unlocked and locked. GitHub, a host with a gate, stays terminated
// for every token.
func TestAnthropicLogins(t *testing.T) {
	tmp := t.TempDir()
	upstreamCA, err := ca.LoadOrCreate(filepath.Join(tmp, "upstream-ca"), nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := upstreamCA.Leaf(anthropicHost)
	if err != nil {
		t.Fatal(err)
	}
	ghLeaf, err := upstreamCA.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeAnthropic{}
	fakeSrv := httptest.NewUnstartedServer(fake)
	fakeSrv.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf, *ghLeaf}}
	fakeSrv.StartTLS()
	defer fakeSrv.Close()
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstreamCA.Certificate())

	authz := &fakeGateProcess{secret: "seam-" + randomHex(24)}
	authzSrv := httptest.NewServer(authz)
	defer authzSrv.Close()
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + filepath.Join(tmp, "data"),
		"SCRO_PROXY_VAULT_ORIGIN=" + origin,
		"SCRO_PROXY_GATE_URL=" + authzSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + authz.secret,
		"SCRO_PROXY_AGENT_HOST=" + agentHost,
		"SCRO_PROXY_VAULT_TRUSTED_PROXY=127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	fakeAddr := fakeSrv.Listener.Addr().String()
	var dialer net.Dialer
	logs := &syncBuffer{}
	ready := make(chan server.Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, cfg, server.Options{
			UpstreamRoots: upstreamRoots,
			Resolver: resolver{
				anthropicHost:     netip.MustParseAddr(anthropicAddr),
				"api.github.com":  netip.MustParseAddr(githubAddr),
				"api.github.com.": netip.MustParseAddr(githubAddr),
			},
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				switch address {
				case anthropicAddr + ":443", githubAddr + ":443":
					address = fakeAddr
				}
				return dialer.DialContext(ctx, network, address)
			},
			Clock: &fakeClock{now: time.Now()},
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
	// put stores a credential of preset p, with secret and placeholder.
	put := func(id string, p presets.Preset, secret, placeholder string) {
		ciphertext, err := vault.SealCredential(vaultKey, id, []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(ciphertext)
		action := map[string]any{
			"kind":              admin.KindCredentialPut,
			"id":                id,
			"ciphertext_sha256": hex.EncodeToString(sum[:]),
			"allow":             p.Allow,
			"deny":              p.Deny,
			"inject":            p.Inject,
			"gate":              p.Gate,
			"group":             "",
			"env":               p.Env,
		}
		if placeholder != "" {
			action["placeholder"] = placeholder
		}
		c.act(action, first.cred, nil, map[string]any{"ciphertext": webauthn.Base64URL(ciphertext)})
	}
	keySecret := "sk-ant-api03-vaulted-" + randomHex(12)
	put("anthropic-main", presets.Anthropic(), keySecret, keyPlaceholder)
	setupSecret := "sk-ant-oat01-vaulted-" + randomHex(12)
	put("claude-code-main", presets.ClaudeCode(), setupSecret, setupPlaceholder)
	put("github-main", presets.GitHub(), "ghp_"+randomHex(18), "")
	// mint returns the proxy URL of a new token for agent that may use creds.
	_, proxyPort, _ := net.SplitHostPort(addrs.Proxy.String())
	mint := func(agent string, creds ...string) string {
		minted := c.act(map[string]any{
			"kind":         admin.KindTokenMint,
			"agent_id":     agent,
			"credentials":  append([]string{}, creds...),
			"ttl_s":        3600,
			"source_cidrs": []string{"127.0.0.1/32"},
		}, first.cred, nil, nil)
		token, _ := minted["token"].(string)
		if !strings.HasPrefix(token, "scro_") {
			t.Fatalf("token.mint = %v", minted)
		}
		return fmt.Sprintf("https://%s:%s@127.0.0.1:%s", agent, token, proxyPort)
	}
	withKey := mint("e2e-api-key", "anthropic-main")
	withSetup := mint("e2e-setup-token", "claude-code-main")
	withBoth := mint("e2e-both", "anthropic-main", "claude-code-main")
	withoutKey := mint("e2e-no-anthropic", "github-main")

	code, caPEM := c.do("GET", "/v1/ca.pem", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/ca.pem = %d", code)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("the proxy CA does not parse")
	}
	roots.AddCert(upstreamCA.Certificate())

	// answer is what a client saw: the status, the body, and whether the
	// upstream leaf came from the fake's own CA, so the connection was a
	// blind tunnel, not one the proxy process terminated.
	type answer struct {
		status    int
		body      string
		tunnelled bool
	}
	// call sends one request through proxyURL on a connection of its own, so
	// each one CONNECTs again.
	call := func(t *testing.T, proxyURL, method, rawURL string, header http.Header) answer {
		t.Helper()
		pu, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatal(err)
		}
		// A Host in header is the TLS server name too, for a URL that names an
		// address.
		host := header.Get("Host")
		tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host}, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{"model":"claude-test","max_tokens":1,"messages":[]}`)
		}
		req, err := http.NewRequest(method, rawURL, body)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range header {
			req.Header[k] = v
		}
		req.Host = host
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, rawURL, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return answer{resp.StatusCode, string(b), resp.TLS.PeerCertificates[0].CheckSignatureFrom(upstreamCA.Certificate()) == nil}
	}
	const oauthBeta = "claude-code-20250219,oauth-2025-04-20"
	messages := "https://" + anthropicHost + "/v1/messages"
	profile := "https://" + anthropicHost + "/api/oauth/profile"
	apiKey := func(v string) http.Header {
		return http.Header{"X-Api-Key": {v}, "Anthropic-Version": {"2023-06-01"}}
	}
	// bearer is the headers Claude Code sends with an OAuth access token:
	// Anthropic takes one only beside the oauth beta.
	bearer := func(v string) http.Header {
		return http.Header{"Authorization": {"Bearer " + v}, "Anthropic-Beta": {oauthBeta}, "Anthropic-Version": {"2023-06-01"}, "X-App": {"cli"}}
	}
	// reaches checks that a got 200 from the fake, which saw exactly one
	// request since n, carrying auth and apiKey.
	reaches := func(t *testing.T, a answer, n int, auth, key string) {
		t.Helper()
		hits := fake.since(n)
		if a.status != http.StatusOK && a.status != http.StatusNotFound || len(hits) != 1 {
			t.Fatalf("status %d %q, upstream saw %d requests", a.status, a.body, len(hits))
		}
		if hits[0].auth != auth || hits[0].apiKey != key {
			t.Fatalf("upstream got Authorization set %v and x-api-key set %v, not the login the case expects", hits[0].auth != "", hits[0].apiKey != "")
		}
	}
	// refused checks that a is the proxy process's refusal with status and
	// reason, and that the fake saw nothing since n.
	refused := func(t *testing.T, a answer, n, status int, reason string) {
		t.Helper()
		if a.status != status || !strings.Contains(a.body, reason) || a.tunnelled || fake.count() != n {
			t.Fatalf("status %d %q, upstream saw %d, want %d with %q", a.status, a.body, fake.count()-n, status, reason)
		}
	}

	for _, locked := range []bool{false, true} {
		state := "unlocked"
		if locked {
			state = "locked"
			if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the local lock", func() bool { return c.status()["vault"] == "locked" })
		}
		// Breakage 1: a token with no Anthropic credential reaches
		// api.anthropic.com through a blind tunnel, with its own login.
		t.Run("no Anthropic credential/"+state, func(t *testing.T) {
			for _, tc := range []struct {
				name, url string
				header    http.Header
				auth, key string
			}{
				{"API key", messages, apiKey(ownKey), "", ownKey},
				{"browser login", messages, bearer(ownBearer), "Bearer " + ownBearer, ""},
				{"browser login profile", profile, bearer(ownBearer), "Bearer " + ownBearer, ""},
			} {
				n := fake.count()
				a := call(t, withoutKey, http.MethodPost, tc.url, tc.header)
				if !a.tunnelled {
					t.Fatalf("%s: the proxy process terminated api.anthropic.com for a token with no credential there (status %d %q)", tc.name, a.status, a.body)
				}
				reaches(t, a, n, tc.auth, tc.key)
			}
		})
		// Breakage 2: a token with a vaulted Anthropic credential sends a
		// browser login's own bearer upstream as is, with its other headers
		// and no key attached.
		t.Run("browser login beside a vaulted key/"+state, func(t *testing.T) {
			for _, proxyURL := range []string{withKey, withSetup, withBoth} {
				for _, u := range []string{messages, profile} {
					n := fake.count()
					a := call(t, proxyURL, http.MethodPost, u, bearer(ownBearer))
					if a.tunnelled {
						t.Fatal("a token with an Anthropic credential gets a blind tunnel")
					}
					reaches(t, a, n, "Bearer "+ownBearer, "")
					if h := fake.since(n)[0]; h.beta != oauthBeta || h.app != "cli" {
						t.Fatalf("upstream got anthropic-beta %q and x-app %q, not the client's", h.beta, h.app)
					}
				}
			}
		})
		t.Run("vaulted API key/"+state, func(t *testing.T) {
			n := fake.count()
			a := call(t, withKey, http.MethodPost, messages, apiKey(keyPlaceholder))
			if locked {
				refused(t, a, n, http.StatusServiceUnavailable, "scro: vault locked")
				return
			}
			reaches(t, a, n, "", keySecret)
		})
		t.Run("vaulted setup token/"+state, func(t *testing.T) {
			n := fake.count()
			a := call(t, withSetup, http.MethodPost, messages, bearer(setupPlaceholder))
			if locked {
				refused(t, a, n, http.StatusServiceUnavailable, "scro: vault locked")
				return
			}
			reaches(t, a, n, "Bearer "+setupSecret, "")
			if h := fake.since(n)[0]; h.beta != oauthBeta {
				t.Fatalf("upstream got anthropic-beta %q, want the client's", h.beta)
			}
			// The preset reaches only the messages API: the setup token never
			// reads the account or mints an API key.
			n = fake.count()
			refused(t, call(t, withSetup, http.MethodGet, profile, bearer(setupPlaceholder)), n, http.StatusForbidden, "scro:")
		})
		// C93: of a token's two credentials on the host, the placeholder
		// where each injects picks it.
		t.Run("both vaulted/"+state, func(t *testing.T) {
			for _, tc := range []struct {
				header    http.Header
				auth, key string
			}{
				{apiKey(keyPlaceholder), "", keySecret},
				{bearer(setupPlaceholder), "Bearer " + setupSecret, ""},
			} {
				n := fake.count()
				a := call(t, withBoth, http.MethodPost, messages, tc.header)
				if locked {
					refused(t, a, n, http.StatusServiceUnavailable, "scro: vault locked")
					continue
				}
				reaches(t, a, n, tc.auth, tc.key)
			}
		})
		// SCRO_E2E_CLAUDE names a Claude Code binary to run through the
		// proxy process with each login; no CI runs it.
		t.Run("claude/"+state, func(t *testing.T) {
			bin := os.Getenv("SCRO_E2E_CLAUDE")
			if bin == "" {
				t.Skip("SCRO_E2E_CLAUDE names no Claude Code binary")
			}
			for _, tc := range []struct {
				name, proxyURL string
				env            []string
				browser        bool
				auth, key      string
				vaulted        bool
			}{
				{"own API key, no credential", withoutKey, []string{"ANTHROPIC_API_KEY=" + ownKey}, false, "", ownKey, false},
				{"browser login, no credential", withoutKey, nil, true, "Bearer " + ownBearer, "", false},
				{"browser login beside a vaulted key", withBoth, nil, true, "Bearer " + ownBearer, "", false},
				// The env file of a token with the key sets its placeholder,
				// which Claude Code takes over its browser login.
				{"browser login with the key's placeholder set", withKey, []string{"ANTHROPIC_API_KEY=" + keyPlaceholder}, true, "", keySecret, true},
				{"vaulted API key", withKey, []string{"ANTHROPIC_API_KEY=" + keyPlaceholder}, false, "", keySecret, true},
				{"vaulted setup token", withSetup, []string{"CLAUDE_CODE_OAUTH_TOKEN=" + setupPlaceholder}, false, "Bearer " + setupSecret, "", true},
				// With both placeholders set, Claude Code takes the API key.
				{"both placeholders set", withBoth, []string{"ANTHROPIC_API_KEY=" + keyPlaceholder, "CLAUDE_CODE_OAUTH_TOKEN=" + setupPlaceholder}, false, "", keySecret, true},
			} {
				if locked && tc.vaulted {
					continue
				}
				home := t.TempDir()
				if tc.browser {
					// The browser login's file, as claude /login writes it.
					login := fmt.Sprintf(`{"claudeAiOauth":{"accessToken":%q,"refreshToken":"sk-ant-ort01-own-0000","expiresAt":%d,"scopes":["user:inference","user:profile","user:sessions:claude_code"],"subscriptionType":"max"}}`, ownBearer, time.Now().Add(time.Hour).UnixMilli())
					if err := os.WriteFile(filepath.Join(home, ".credentials.json"), []byte(login), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				bundle := filepath.Join(home, "ca.pem")
				if err := os.WriteFile(bundle, append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstreamCA.Certificate().Raw})...), 0o600); err != nil {
					t.Fatal(err)
				}
				n := fake.count()
				cmd := exec.Command(bin, "-p", "say PONG", "--max-turns", "1")
				cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + home, "CLAUDE_CONFIG_DIR=" + home, "TERM=dumb", "HTTPS_PROXY=" + tc.proxyURL, "NODE_EXTRA_CA_CERTS=" + bundle}, tc.env...)
				out, err := cmd.Output()
				var sent int
				for _, h := range fake.since(n) {
					if h.method != http.MethodPost || h.path != "/v1/messages" {
						continue
					}
					sent++
					if h.auth != tc.auth || h.apiKey != tc.key {
						t.Fatalf("%s: upstream got Authorization set %v and x-api-key set %v, not the login the case expects", tc.name, h.auth != "", h.apiKey != "")
					}
				}
				if err != nil || !strings.Contains(string(out), "PONG") || sent == 0 {
					t.Fatalf("%s: claude -p = %v, said PONG %v, upstream saw %d messages calls", tc.name, err, strings.Contains(string(out), "PONG"), sent)
				}
			}
		})
		// GitHub carries a gate, so it stays terminated for a token with no
		// GitHub credential, and the agent's own token never reaches it.
		// No other name a CONNECT gives it avoids that (C567).
		for _, name := range []string{"api.github.com", "api.github.com.", githubAddr} {
			t.Run("host with a gate/"+name+"/"+state, func(t *testing.T) {
				header := http.Header{"Authorization": {"token ghp_own0000000000000000000000000000000000"}}
				if name == githubAddr {
					header.Set("Host", "api.github.com")
				}
				n := fake.count()
				a := call(t, withKey, http.MethodGet, "https://"+name+"/user", header)
				if name == githubAddr {
					refused(t, a, n, http.StatusMisdirectedRequest, "open a connection to the server name itself")
					return
				}
				if locked {
					refused(t, a, n, http.StatusServiceUnavailable, "scro: vault locked")
					return
				}
				refused(t, a, n, http.StatusForbidden, "scro:")
			})
		}
	}
}
