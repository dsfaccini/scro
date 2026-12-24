package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/intake"
	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func (h *harness) revokeToken() {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	delete(h.state.tokens, h.tokenID)
}

// newEphemeralTokenHarness is newHarness whose token is an ephemeral one that
// may use github-main and github-gated, with the store it lives in.
func newEphemeralTokenHarness(t *testing.T) (*harness, *jwttrust.EphemeralStore) {
	t.Helper()
	var exch *testExchanger
	h := newHarness(t, func(cfg *Config) {
		state := cfg.Tokens.(*fakeState)
		exch = &testExchanger{ephemeral: jwttrust.NewEphemeralStore(cfg.Now), state: state}
		cfg.JWTExchanger, cfg.Tokens = exch, ephemeralTokens{state, exch.ephemeral}
	})
	trust := store.JWTTrust{ID: "ci", Issuer: "https://issuer.example", AgentID: agentID, Credentials: []string{"github-main", "github-gated"}, TTLS: 900}
	raw, et, err := exch.ephemeral.Mint(trust, "sub", "jwt:ci:sub", "", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	h.token, h.tokenID = raw, et.Token.ID
	return h, exch.ephemeral
}

// expectContinue sends a request with head and body, runs act between the
// two, and returns the answer.
func (h *harness) expectContinue(conn io.Writer, br *bufio.Reader, head, body string, act func()) result {
	h.t.Helper()
	fmt.Fprintf(conn, "%s\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n", head, len(body))
	if line, err := br.ReadString('\n'); err != nil || line != "HTTP/1.1 100 Continue\r\n" {
		h.t.Fatalf("got %q %v, want 100 Continue", line, err)
	}
	br.ReadString('\n')
	act()
	io.WriteString(conn, body)
	return readResult(h.t, br, http.MethodPost)
}

// handshakeConn is an upstream connection that runs act during its TLS
// handshake.
type handshakeConn struct {
	net.Conn
	act func()
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	if c.act != nil {
		c.act()
		c.act = nil
	}
	return c.Conn.Read(p)
}

// onHandshake runs act during the next upstream TLS handshake.
func (h *harness) onHandshake(act func()) {
	dial := h.proxy.cfg.Dial
	h.proxy.cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &handshakeConn{conn, act}, nil
	}
}

// lockAndUnlock closes the harness's window and opens another at once.
func (h *harness) lockAndUnlock() { h.proxy.WindowClosed() }

// requestWaits are what a request waits for before it gets its credential:
// run sends one for credential, runs act during the wait and returns the
// answer. By then the proxy process has opened opens secrets.
var requestWaits = map[string]struct {
	credential string
	opens      int
	run        func(h *harness, act func()) result
}{
	"the gate decides": {"github-gated", 0, func(h *harness, act func()) result {
		h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
			act()
			allowAuthorize(w, r, req)
		})
		return h.get("/gated/x", nil)
	}},
	"the body arrives": {"github-main", 0, func(h *harness, act func()) result {
		conn, br := h.terminated(h.ghHost)
		return h.expectContinue(conn, br, "POST /repos/o/r/issues HTTP/1.1\r\nHost: "+h.ghHost, "0123456789", act)
	}},
	"the proxy process connects upstream": {"github-main", 1, func(h *harness, act func()) result {
		h.onHandshake(act)
		return h.get("/user", nil)
	}},
}

// TestAuthorityEndsWhileRequestWaits: a request whose token or credential
// ends while it waits gets the refusal a new request gets, and goes nowhere.
func TestAuthorityEndsWhileRequestWaits(t *testing.T) {
	t.Parallel()
	edit := func(edit func(*store.Credential)) func(*harness, string) {
		return func(h *harness, id string) { h.editCredential(id, edit) }
	}
	for wait, w := range requestWaits {
		for name, c := range map[string]struct {
			end  func(h *harness, credential string)
			kind refusal
			want string
		}{
			"revoked": {func(h *harness, _ string) { h.revokeToken() }, refTokenInvalid, "machine token expired or revoked"},
			"expired": {func(h *harness, _ string) { h.advance(2 * time.Hour) }, refTokenExpired, "machine token expired at 2026-10-23 13:00 UTC"},
			"another secret": {func(h *harness, _ string) {
				h.setToken(func(tok *store.Token) { tok.SecretHash = store.HashSecret([]byte("other")) })
			}, refTokenInvalid, "machine token expired or revoked"},
			"source CIDRs changed": {func(h *harness, _ string) {
				h.setToken(func(tok *store.Token) { tok.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")} })
			}, refTokenInvalid, "machine token expired or revoked"},
			"vault locked":              {func(h *harness, _ string) { h.lockVault() }, refVaultPersonLocked, "the person locked the vault"},
			"vault locked and unlocked": {func(h *harness, _ string) { h.lockAndUnlock() }, refVaultReopened, "the window closed while this request waited"},
			"credential taken off the token": {func(h *harness, id string) {
				h.setToken(func(tok *store.Token) {
					tok.Credentials = slices.DeleteFunc(slices.Clone(tok.Credentials), func(c string) bool { return c == id })
				})
			}, refNotAllowed, "no allow rule matches"},
			"credential deleted": {func(h *harness, id string) {
				h.state.mu.Lock()
				defer h.state.mu.Unlock()
				h.state.creds = slices.DeleteFunc(h.state.creds, func(c store.Credential) bool { return c.ID == id })
			}, refNotAllowed, "no allow rule matches"},
			"secret replaced": {edit(func(c *store.Credential) { c.Ciphertext = []byte("sealed again") }), refCredentialChanged, "changed while this request waited"},
			"rules edited":    {edit(func(c *store.Credential) { c.Deny = append(c.Deny, c.Allow...) }), refCredentialChanged, "changed while this request waited"},
		} {
			t.Run(wait+"/"+name, func(t *testing.T) {
				h := newHarness(t)
				var waited atomic.Bool
				r := w.run(h, func() {
					waited.Store(true)
					c.end(h, w.credential)
				})
				if !waited.Load() {
					t.Fatal("the request did not wait")
				}
				if r.status != refusals[c.kind].status || !strings.Contains(r.body, c.want) {
					t.Errorf("got %d %q, want %d %q", r.status, r.body, refusals[c.kind].status, c.want)
				}
				if n := len(h.hits()); n != 0 {
					t.Errorf("%d requests went upstream", n)
				}
				if h.state.opens != w.opens {
					t.Errorf("%d secrets opened, want %d", h.state.opens, w.opens)
				}
			})
		}
		// A change that leaves the token and the credential as they are.
		for name, act := range map[string]func(h *harness){
			"nothing ends":  func(*harness) {},
			"token renewed": func(h *harness) { h.setToken(func(tok *store.Token) { tok.ExpiresAt = tok.ExpiresAt.Add(time.Hour) }) },
			"another credential edited": func(h *harness) {
				h.editCredential("github-alt", func(c *store.Credential) { c.Ciphertext = []byte("sealed again") })
			},
			"credential moved to a folder": func(h *harness) {
				h.editCredential(w.credential, func(c *store.Credential) {
					c.Folder, c.MAC, c.UpdatedAt = "work", []byte("sealed again"), h.clock()
				})
			},
		} {
			t.Run(wait+"/"+name, func(t *testing.T) {
				h := newHarness(t)
				r := w.run(h, func() { act(h) })
				if r.status != http.StatusOK || len(h.hits()) != 1 {
					t.Errorf("got %d %q with %d upstream", r.status, r.body, len(h.hits()))
				}
			})
		}
	}
}

// TestRevokeWhileGatedBodyArrives: the gate is not asked about a request whose
// token ended while its body arrived.
func TestRevokeWhileGatedBodyArrives(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
		t.Error("the gate was asked")
		allowAuthorize(w, r, req)
	})
	conn, br := h.terminated(h.ghHost)
	if r := h.expectContinue(conn, br, "POST /gated/x HTTP/1.1\r\nHost: "+h.ghHost, "0123456789", h.revokeToken); r.status != http.StatusForbidden {
		t.Errorf("got %d %q", r.status, r.body)
	}
}

// TestWindowClosesWhileGateHolds: when the window closes, the proxy process
// cancels the call the gate holds and refuses the request at once. The same
// request goes through once the vault is unlocked.
func TestWindowClosesWhileGateHolds(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.setAuthorize(func(_ http.ResponseWriter, r *http.Request, _ map[string]any) {
		h.lockVault()
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
			t.Error("the gate still holds the call")
		}
	})
	if r := h.get("/gated/x", nil); r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, "the person locked the vault") {
		t.Errorf("got %d %q", r.status, r.body)
	}
	if n := len(h.hits()); n != 0 {
		t.Errorf("%d requests went upstream", n)
	}
	h.state.setUnlocked(true)
	h.setAuthorize(allowAuthorize)
	if r := h.get("/gated/x", nil); r.status != http.StatusOK || len(h.hits()) != 1 {
		t.Errorf("got %d %q with %d upstream, want 200 and 1", r.status, r.body, len(h.hits()))
	}
}

// TestEphemeralTokenEndsWhileRequestWaits is
// TestAuthorityEndsWhileRequestWaits for the ways only an ephemeral token
// ends.
func TestEphemeralTokenEndsWhileRequestWaits(t *testing.T) {
	t.Parallel()
	for wait, w := range requestWaits {
		for name, c := range map[string]struct {
			end  func(*harness, *jwttrust.EphemeralStore)
			kind refusal
		}{
			"revoked":                  {func(h *harness, s *jwttrust.EphemeralStore) { s.RevokeToken(h.tokenID) }, refEphemeralEnded},
			"trust changed or removed": {func(_ *harness, s *jwttrust.EphemeralStore) { s.RevokeTrust("ci") }, refEphemeralEnded},
			"expired":                  {func(h *harness, _ *jwttrust.EphemeralStore) { h.advance(16 * time.Minute) }, refEphemeralEnded},
			"vault locked": {func(h *harness, s *jwttrust.EphemeralStore) {
				h.state.setUnlocked(false)
				s.ClearAll()
			}, refEphemeralLocked},
			"vault locked and unlocked": {func(h *harness, s *jwttrust.EphemeralStore) {
				s.ClearAll()
				h.lockAndUnlock()
			}, refEphemeralEnded},
		} {
			t.Run(wait+"/"+name, func(t *testing.T) {
				h, s := newEphemeralTokenHarness(t)
				r := w.run(h, func() { c.end(h, s) })
				if r.status != refusals[c.kind].status || !strings.Contains(r.body, refusals[c.kind].reason) {
					t.Errorf("got %d %q, want %d %q", r.status, r.body, refusals[c.kind].status, refusals[c.kind].reason)
				}
				if n := len(h.hits()); n != 0 {
					t.Errorf("%d requests went upstream", n)
				}
			})
		}
	}
}

// TestRequestAfterUnlock: a new request goes through after a lock and an
// unlock, on a connection from before the lock too.
func TestRequestAfterUnlock(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	conn, br := h.terminated(h.ghHost)
	for range 2 {
		h.lockAndUnlock()
		if r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+h.ghHost+"\r\n\r\n"); r.status != http.StatusOK {
			t.Fatalf("got %d %q", r.status, r.body)
		}
	}
}

// TestAuthorityEndsWhileSocketConnects: a WebSocket handshake whose token
// or window ended while the proxy process connected goes nowhere.
func TestAuthorityEndsWhileSocketConnects(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		end  func(h *harness)
		kind refusal
		want string
	}{
		"revoked":                   {(*harness).revokeToken, refTokenInvalid, "machine token expired or revoked"},
		"vault locked and unlocked": {(*harness).lockAndUnlock, refVaultReopened, "the window closed while this request waited"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.socketRoute("github-main", "/socket/**")
			h.serveSocket(nil)
			h.onHandshake(func() { c.end(h) })
			if _, r := h.openSocket("/socket/a", ""); r.status != refusals[c.kind].status || !strings.Contains(r.body, c.want) {
				t.Errorf("got %d %q", r.status, r.body)
			}
			if n := len(h.hits()); n != 0 {
				t.Errorf("%d handshakes went upstream", n)
			}
		})
	}
}

// TestRevokeWhileGoogleIssuesToken: a token revoked while Google issues the
// access token attaches none.
func TestRevokeWhileGoogleIssuesToken(t *testing.T) {
	t.Parallel()
	h, up := newGoogleHarness(t)
	up.onToken = h.revokeToken
	r := h.awsDo(gcpVertex, "POST /v1beta1/projects/p/locations/us-central1/publishers/google/models/gemini:generateContent HTTP/1.1\r\nHost: {host}\r\n"+
		"Authorization: Bearer "+gcpPlaceholder+"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	checkGoogleRefusal(t, r, refTokenInvalid)
	for _, hit := range up.received() {
		if hit.host != gcpToken {
			t.Errorf("%s %s went upstream", hit.method, hit.uri)
		}
	}
}

// TestRevokeWhileBodyStreams: a token revoked while a streamed body arrives
// ends the request, and upstream never gets the body's end. One revoked
// while the gate decides sends nothing.
func TestRevokeWhileBodyStreams(t *testing.T) {
	t.Parallel()
	head := "PATCH /v2/shop/blobs/uploads/u1 HTTP/1.1\r\nHost: " + fly.RegistryHost + "\r\nAuthorization: Basic " +
		base64.StdEncoding.EncodeToString([]byte("x:"+flyOrg)) + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	refused := func(t *testing.T, r result) {
		t.Helper()
		if r.status != http.StatusForbidden || !strings.Contains(r.body, "machine token expired or revoked") {
			t.Errorf("got %d %q", r.status, r.body)
		}
	}
	for name, c := range map[string]struct {
		every time.Duration
		rest  func(conn net.Conn)
	}{
		"at the body's end": {time.Hour, func(conn net.Conn) { io.WriteString(conn, "5\r\nworld\r\n0\r\n\r\n") }},
		"before its end":    {0, func(conn net.Conn) { io.WriteString(conn, "5\r\nworld\r\n") }},
	} {
		t.Run(name, func(t *testing.T) {
			h, up := newFlyHarness(t)
			h.proxy.streamRecheck = c.every
			secrets := &openedSecrets{Vault: h.proxy.cfg.Vault}
			h.proxy.cfg.Vault = secrets
			first, got := make(chan struct{}), make(chan error, 1)
			up.reply = func(_ http.ResponseWriter, r *http.Request) bool {
				io.ReadFull(r.Body, make([]byte, 5))
				close(first)
				_, err := io.Copy(io.Discard, r.Body)
				got <- err
				return true
			}
			conn, br := h.terminated(fly.RegistryHost + ":443")
			io.WriteString(conn, head+"5\r\nhello\r\n")
			<-first
			h.revokeToken()
			go c.rest(conn)
			refused(t, readResult(t, br, http.MethodPatch))
			if len(secrets.opened) != 1 || strings.Trim(string(secrets.opened[0]), "\x00") != "" {
				t.Errorf("%d secrets opened, not zeroed", len(secrets.opened))
			}
			select {
			case err := <-got:
				if err == nil {
					t.Error("upstream got the whole body")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("upstream still waits for the body")
			}
		})
	}
	t.Run("while the gate decides", func(t *testing.T) {
		h, up := newFlyHarness(t)
		h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
			h.revokeToken()
			allowAuthorize(w, r, req)
		})
		conn, br := h.terminated(fly.RegistryHost + ":443")
		refused(t, raw(t, conn, br, head+"5\r\nhello\r\n0\r\n\r\n"))
		if n := len(up.received()); n != 0 {
			t.Errorf("%d requests went upstream", n)
		}
	})
}

// openedSecrets is a Vault that keeps the secrets it opened.
type openedSecrets struct {
	Vault
	opened [][]byte
}

func (v *openedSecrets) OpenSecret(c store.Credential) ([]byte, error) {
	secret, err := v.Vault.OpenSecret(c)
	v.opened = append(v.opened, secret)
	return secret, err
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestStreamRefusalReachesSendingClient: a client that still sends a
// streamed body reads the refusal, not a reset connection. A reset is a
// race, hence the rounds.
func TestStreamRefusalReachesSendingClient(t *testing.T) {
	t.Parallel()
	for range 8 {
		h, up := newFlyHarness(t)
		h.proxy.streamRecheck = 0
		up.reply = func(_ http.ResponseWriter, r *http.Request) bool {
			io.ReadFull(r.Body, make([]byte, 1<<20))
			h.revokeToken()
			io.Copy(io.Discard, r.Body)
			return true
		}
		c := &http.Client{Transport: &http.Transport{
			Proxy:           http.ProxyURL(&url.URL{Scheme: "https", User: url.UserPassword(agentID, h.token), Host: h.proxyAddr}),
			TLSClientConfig: &tls.Config{RootCAs: h.brokerRoots},
		}}
		const size = 1 << 30
		req, err := http.NewRequest(http.MethodPut, "https://"+fly.RegistryHost+"/v2/shop/blobs/uploads/u1", io.LimitReader(zeros{}, size))
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = size
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x:"+flyOrg)))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("got %d", resp.StatusCode)
		}
	}
}

// TestShutdownWhileGateHoldsStream: a streamed request the gate holds when
// the proxy process stops gets a 503, also while its client sends.
func TestShutdownWhileGateHoldsStream(t *testing.T) {
	t.Parallel()
	h, _ := newFlyHarness(t)
	asked := make(chan struct{})
	h.setAuthorize(func(_ http.ResponseWriter, r *http.Request, _ map[string]any) {
		close(asked)
		<-r.Context().Done()
	})
	conn, br := h.terminated(fly.RegistryHost + ":443")
	const size = 200_000
	fmt.Fprintf(conn, "PATCH /v2/shop/blobs/uploads/u1 HTTP/1.1\r\nHost: %s\r\nAuthorization: Basic %s\r\nContent-Length: %d\r\n\r\n",
		fly.RegistryHost, base64.StdEncoding.EncodeToString([]byte("x:"+flyOrg)), size)
	<-asked
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for range 20 {
			conn.Write(make([]byte, size/20))
			time.Sleep(5 * time.Millisecond)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := h.proxy.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	<-sent
	if r := readResult(t, br, http.MethodPatch); r.status != http.StatusServiceUnavailable {
		t.Errorf("got %d %q", r.status, r.body)
	}
}

// TestAuthorityEndsWhileAgentHostBodyArrives: an agent host request whose
// token ended or whose vault locked while its body arrived does nothing.
func TestAuthorityEndsWhileAgentHostBodyArrives(t *testing.T) {
	t.Parallel()
	var box *intake.Box
	h := newHarness(t, func(c *Config) {
		var err error
		if box, err = intake.NewBox(intake.Options{Now: c.Now, Unlocked: c.Vault.Unlocked}); err != nil {
			t.Fatal(err)
		}
		c.Intakes = box
	})
	o, err := box.Open(p256(t))
	if err != nil {
		t.Fatal(err)
	}
	keys, _, _ := newKeysHarness(t)
	for path, c := range map[string]struct {
		h    *harness
		body string
	}{
		"/v1/agent/approvals": {h, "{}"},
		intakePrefix + "key":  {h, codeBody(o.Code)},
		releasesPath:          {keys, `{"credential_ids":["github-main"]}`},
	} {
		t.Run(path, func(t *testing.T) {
			tok := c.h.state.tokens[c.h.tokenID]
			conn, br := c.h.terminated(agentHostName + ":443")
			head := "POST " + path + " HTTP/1.1\r\nHost: " + agentHostName + "\r\nContent-Type: application/json"
			locked := c.h.expectContinue(conn, br, head, c.body, func() { c.h.state.setUnlocked(false) })
			conn, br = c.h.terminated(agentHostName + ":443")
			if next := raw(t, conn, br, head+"\r\nContent-Length: 0\r\n\r\n"); locked.status != next.status || locked.body != next.body {
				t.Errorf("locked while the body arrived: %d %q, before it: %d %q", locked.status, locked.body, next.status, next.body)
			}
			c.h.state.setUnlocked(true)
			conn, br = c.h.terminated(agentHostName + ":443")
			r := c.h.expectContinue(conn, br, head, c.body, c.h.revokeToken)
			if r.status != http.StatusForbidden || !strings.Contains(r.body, "machine token expired or revoked") {
				t.Errorf("got %d %q", r.status, r.body)
			}
			if len(c.h.agent) != 0 {
				t.Errorf("the gate process got %+v", c.h.agent)
			}
			c.h.state.mu.Lock()
			c.h.state.tokens[c.h.tokenID] = tok
			c.h.state.mu.Unlock()
		})
	}
}

// TestBodyStalls: a body that stops arriving ends its request, whichever
// route reads it; one that keeps moving, however slowly, goes upstream.
func TestBodyStalls(t *testing.T) {
	t.Parallel()
	gh, _ := newIntakeHarness(t)
	keys, _, _ := newKeysHarness(t)
	fl, _ := newFlyHarness(t)
	// The cases wait out real time, so they run at once.
	atOnce := func(name string, cases map[string]func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			for what, run := range cases {
				t.Run(what, func(t *testing.T) {
					t.Parallel()
					run(t)
				})
			}
		})
	}
	stalls, slow := map[string]func(t *testing.T){}, map[string]func(t *testing.T){}
	for what, c := range map[string]struct {
		h          *harness
		host, head string
	}{
		"buffered": {gh, gh.ghHost, "POST /repos/o/r/issues HTTP/1.1\r\nHost: " + gh.ghHost},
		"streamed": {fl, fly.RegistryHost + ":443", "PATCH /v2/shop/blobs/uploads/u1 HTTP/1.1\r\nHost: " + fly.RegistryHost +
			"\r\nAuthorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+flyOrg))},
		"intake": {gh, agentHostName + ":443", "POST " + intakePrefix + "key HTTP/1.1\r\nHost: " + agentHostName + "\r\nContent-Type: application/json"},
		"keys":   {keys, agentHostName + ":443", "POST " + releasesPath + " HTTP/1.1\r\nHost: " + agentHostName + "\r\nContent-Type: application/json"},
	} {
		stalls[what] = func(t *testing.T) {
			conn, br := c.h.terminated(c.host)
			fmt.Fprintf(conn, "%s\r\nContent-Length: 10\r\n\r\n01234", c.head)
			if r := readResult(t, br, http.MethodPost); r.status != http.StatusRequestTimeout || !strings.Contains(r.body, "stopped arriving") {
				t.Errorf("got %d %q", r.status, r.body)
			}
		}
	}
	for _, h := range []*harness{gh, keys, fl} {
		h.proxy.bodyIdle = time.Second
	}
	atOnce("stalls", stalls)
	if n := len(gh.hits()); n != 0 {
		t.Errorf("%d requests went upstream", n)
	}

	for what, framing := range map[string][2]string{
		"by length": {"Content-Length: 10\r\n\r\n", ""},
		"one chunk": {"Transfer-Encoding: chunked\r\n\r\na\r\n", "\r\n0\r\n\r\n"},
	} {
		slow[what] = func(t *testing.T) {
			conn, br := gh.terminated(gh.ghHost)
			fmt.Fprintf(conn, "POST /repos/o/r/issues HTTP/1.1\r\nHost: %s\r\n%s", gh.ghHost, framing[0])
			for i := range 10 {
				time.Sleep(150 * time.Millisecond)
				fmt.Fprint(conn, i)
			}
			io.WriteString(conn, framing[1])
			if r := readResult(t, br, http.MethodPost); r.status != http.StatusOK {
				t.Errorf("got %d %q", r.status, r.body)
			}
			// The connection then serves another request after a longer pause.
			time.Sleep(1200 * time.Millisecond)
			if r := raw(t, conn, br, "GET /user HTTP/1.1\r\nHost: "+gh.ghHost+"\r\n\r\n"); r.status != http.StatusOK {
				t.Errorf("after a pause: %d %q", r.status, r.body)
			}
		}
	}
	atOnce("slow", slow)
}
