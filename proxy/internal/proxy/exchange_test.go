package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

type testExchanger struct {
	verifier    *jwttrust.Verifier
	ephemeral   *jwttrust.EphemeralStore
	trusts      []store.JWTTrust
	vaultOrigin string
	state       *fakeState
}

func (e *testExchanger) Exchange(ctx context.Context, rawJWT, requestedTrustID string, requestedTTLS int64, _ string, fallbackHint string) (ExchangeAnswer, *jwttrust.VerifyError) {
	if !e.state.Unlocked() {
		return ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusServiceUnavailable, Code: "vault_locked", Message: "vault locked"}
	}
	res, verr := e.verifier.Verify(ctx, rawJWT, e.trusts, e.vaultOrigin, requestedTrustID)
	if verr != nil {
		return ExchangeAnswer{}, verr
	}
	if res.Control {
		return ExchangeAnswer{Control: true, TrustID: res.Trust.ID, AgentID: res.Trust.CanonicalAgentID()}, nil
	}
	ttlS := res.Trust.TTLS
	if requestedTTLS >= store.MinJWTTrustTTLS && requestedTTLS < ttlS {
		ttlS = requestedTTLS
	}
	hint := res.DisplayHint
	if hint == "" && fallbackHint != "" {
		hint = store.SanitizeDisplayHint(fallbackHint)
	}
	rawTok, et, err := e.ephemeral.Mint(res.Trust, res.Sub, res.InstanceID, hint, time.Duration(ttlS)*time.Second)
	if err != nil {
		return ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusInternalServerError, Code: "internal", Message: err.Error()}
	}
	e.state.mu.Lock()
	e.state.tokens[et.Token.ID] = et.Token
	e.state.mu.Unlock()
	return ExchangeAnswer{
		TrustID:   res.Trust.ID,
		AgentID:   res.Trust.CanonicalAgentID(),
		RawToken:  rawTok,
		Ephemeral: et,
	}, nil
}

func (e *testExchanger) LookupEphemeral(tokenID string) (jwttrust.EphemeralToken, bool) {
	return e.ephemeral.Lookup(tokenID)
}

func (e *testExchanger) RevokeEphemeral(tokenID string) bool {
	ok := e.ephemeral.RevokeToken(tokenID)
	e.state.mu.Lock()
	delete(e.state.tokens, tokenID)
	e.state.mu.Unlock()
	return ok
}

func signTestES256JWT(t *testing.T, key *ecdsa.PrivateKey, hdr, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(hdr)
	pb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// TestUnverifiedJWTGetsOneAnswer: a JWT that did not verify gets one answer,
// byte for byte, whatever the vault holds, and the request log has the
// reason.
func TestUnverifiedJWTGetsOneAnswer(t *testing.T) {
	t.Parallel()
	down := httptest.NewTLSServer(http.NotFoundHandler())
	defer down.Close()
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`)
	}))
	defer jwks.Close()
	forger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(cfg *Config) {
		trust := func(id, issuer string) store.JWTTrust {
			return store.JWTTrust{ID: id, Issuer: issuer, JWKSURI: issuer + "/jwks.json", Profile: store.JWTProfileOIDC, Algorithms: []string{store.JWTAlgES256}, AgentID: "ci", Credentials: []string{"github-main"}, TTLS: 900}
		}
		cfg.JWTExchanger = &testExchanger{
			verifier:    jwttrust.NewVerifier(jwttrust.Options{Client: jwks.Client(), Now: cfg.Now}),
			ephemeral:   jwttrust.NewEphemeralStore(cfg.Now),
			trusts:      []store.JWTTrust{trust("ci", jwks.URL), trust("ci-down", down.URL)},
			vaultOrigin: "https://vault.example.com",
			state:       cfg.Tokens.(*fakeState),
		}
	})
	answers := map[string][]string{}
	for what, c := range map[string]struct{ iss, kid, body, reason string }{
		"unknown issuer":      {"https://nobody.example", "k1", "", "unknown JWT issuer or trust"},
		"wrong key":           {jwks.URL, "k1", "", "JWT signature did not verify"},
		"wrong key id":        {jwks.URL, "k2", "", "JWT signature did not verify"},
		"a stored trust":      {jwks.URL, "k1", `{"trust_id":"ci"}`, "JWT signature did not verify"},
		"no stored trust":     {jwks.URL, "k1", `{"trust_id":"cd"}`, "unknown JWT issuer or trust"},
		"issuer that is down": {down.URL, "k1", "", "could not fetch issuer JWKS"},
	} {
		logged := len(h.logs.String())
		jwt := signTestES256JWT(t, forger, map[string]any{"alg": "ES256", "kid": c.kid},
			map[string]any{"iss": c.iss, "aud": "https://vault.example.com", "sub": "s", "exp": h.clock().Add(time.Minute).Unix()})
		conn, br := h.agentHostAs("ci", "oidc:"+jwt)
		r := do(t, conn, br, http.MethodPost, "https://"+agentHostName+oidcExchangePath, nil, c.body)
		answer := fmt.Sprintf("%d %v %s", r.status, r.header, r.body)
		answers[answer] = append(answers[answer], what)
		if r.status != http.StatusUnauthorized || !strings.Contains(r.body, "scro: JWT did not verify") {
			t.Errorf("%s: %d %s", what, r.status, r.body)
		}
		if line := h.logs.String()[logged:]; !strings.Contains(line, c.reason) {
			t.Errorf("%s: the log lacks %q:\n%s", what, c.reason, line)
		}
	}
	if len(answers) != 1 {
		t.Errorf("%d different answers: %v", len(answers), answers)
	}
}

func TestOIDCExchangeAndTwoTierAttribution(t *testing.T) {
	t.Parallel()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := make([]byte, 32), make([]byte, 32)
	ecKey.PublicKey.X.FillBytes(x)
	ecKey.PublicKey.Y.FillBytes(y)
	var jwksSrv *httptest.Server
	jwksSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   jwksSrv.URL,
				"jwks_uri": jwksSrv.URL + "/jwks.json",
			})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
					"x": base64.RawURLEncoding.EncodeToString(x),
					"y": base64.RawURLEncoding.EncodeToString(y),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer jwksSrv.Close()

	vaultOrigin := "https://vault.example.com"
	var exch *testExchanger
	h := newHarness(t, func(cfg *Config) {
		state := cfg.Tokens.(*fakeState)
		nowFn := cfg.Now
		trust := store.JWTTrust{
			ID:          "wag-cma",
			Issuer:      jwksSrv.URL,
			Profile:     store.JWTProfileWAG,
			Algorithms:  []string{store.JWTAlgES256},
			RequireTyp:  "oauth-wag+jwt",
			RequireJTI:  true,
			Claims:      map[string]string{"tenant": "org_acme"},
			AgentID:     "managed-fleet",
			Credentials: []string{"github-gated"},
			TTLS:        3600,
			ControlSub:  "control_ping",
		}
		exch = &testExchanger{
			verifier:    jwttrust.NewVerifier(jwttrust.Options{Client: jwksSrv.Client(), Now: nowFn}),
			ephemeral:   jwttrust.NewEphemeralStore(nowFn),
			trusts:      []store.JWTTrust{trust},
			vaultOrigin: vaultOrigin,
			state:       state,
		}
		cfg.JWTExchanger = exch
	})

	now := h.clock()
	clientWithAuth := func(user, pass string) *http.Client {
		pu := &url.URL{Scheme: "https", User: url.UserPassword(user, pass), Host: h.proxyAddr}
		return &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(pu),
				TLSClientConfig: &tls.Config{RootCAs: h.brokerRoots, MinVersion: tls.VersionTLS12},
			},
		}
	}

	// 1. Control subject returns 200 OK with control: true and mints NO token (using jwt: prefix).
	controlJWT := signTestES256JWT(t, ecKey,
		map[string]any{"alg": "ES256", "typ": "oauth-wag+jwt", "kid": "k1"},
		map[string]any{"iss": jwksSrv.URL, "aud": vaultOrigin, "sub": "control_ping", "exp": now.Add(time.Minute).Unix(), "tenant": "org_acme"},
	)
	resp, err := clientWithAuth("wag-cma", "jwt:"+controlJWT).Post("https://"+agentHostName+"/v1/oidc/exchange", "application/json", nil)
	if err != nil {
		t.Fatalf("control exchange failed: %v\nlogs:\n%s", err, h.logs.String())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("control exchange status = %d, want 200", resp.StatusCode)
	}
	var ctrlBody map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&ctrlBody); err != nil {
		t.Fatal(err)
	}
	if ctrlBody["control"] != true || ctrlBody["token"] != nil {
		t.Fatalf("unexpected control body: %v", ctrlBody)
	}

	// 2. Foreign tenant returns 403.
	foreignJWT := signTestES256JWT(t, ecKey,
		map[string]any{"alg": "ES256", "typ": "oauth-wag+jwt", "kid": "k1"},
		map[string]any{"iss": jwksSrv.URL, "aud": vaultOrigin, "sub": "agent_x", "exp": now.Add(time.Minute).Unix(), "jti": "j-foreign", "tenant": "org_other"},
	)
	fResp, err := clientWithAuth("wag-cma", "oidc:"+foreignJWT).Post("https://"+agentHostName+"/v1/oidc/exchange", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	fResp.Body.Close()
	if fResp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign exchange status = %d, want 403", fResp.StatusCode)
	}

	// 3. Valid WAG JWT with oidc: prefix mints ephemeral token + returns instance_id & display_hint.
	validJWT := signTestES256JWT(t, ecKey,
		map[string]any{"alg": "ES256", "typ": "oauth-wag+jwt", "kid": "k1"},
		map[string]any{"iss": jwksSrv.URL, "aud": vaultOrigin, "sub": "agent_42", "exp": now.Add(time.Minute).Unix(), "jti": "j-1", "tenant": "org_acme", "nickname": "deploy-bot"},
	)
	okResp, err := clientWithAuth("wag-cma", "oidc:"+validJWT).Post("https://"+agentHostName+"/v1/oidc/exchange", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("valid exchange status = %d, want 200", okResp.StatusCode)
	}
	var minted map[string]any
	if err := json.NewDecoder(okResp.Body).Decode(&minted); err != nil {
		t.Fatal(err)
	}
	ephTok, _ := minted["token"].(string)
	if ephTok == "" || minted["agent_id"] != "managed-fleet" || minted["instance_id"] != "jwt:wag-cma:agent_42" || minted["display_hint"] != "deploy-bot" {
		t.Fatalf("unexpected minted payload: %v", minted)
	}

	// 4. Using the ephemeral token against a gated host sends agent_id, instance_id, and display_hint over the seam.
	ephClient := clientWithAuth("managed-fleet", ephTok)
	gResp, err := ephClient.Get("https://" + h.ghHost + "/gated/o/r")
	if err != nil {
		t.Fatalf("gated request with ephemeral token failed: %v", err)
	}
	gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK {
		t.Fatalf("gated request status = %d, want 200", gResp.StatusCode)
	}
	calls := h.authorizeCalls()
	if len(calls) != 1 {
		t.Fatalf("got %d authorize calls, want 1", len(calls))
	}
	if calls[0].req["agent_id"] != "managed-fleet" || calls[0].req["instance_id"] != "jwt:wag-cma:agent_42" || calls[0].req["display_hint"] != "deploy-bot" {
		t.Fatalf("unexpected seam authorize call: %v", calls[0].req)
	}

	// 5. DELETE /v1/oidc/exchange revokes the ephemeral token.
	delReq, _ := http.NewRequest(http.MethodDelete, "https://"+agentHostName+"/v1/oidc/exchange", nil)
	dResp, err := ephClient.Do(delReq)
	if err != nil {
		t.Fatalf("revoke ephemeral failed: %v", err)
	}
	dResp.Body.Close()
	if dResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200", dResp.StatusCode)
	}

	// 6. Local session label via <agent_id>+<label> sends display_hint without instance_id.
	localClient := clientWithAuth(agentID+"+ios-app-24", h.token)
	lResp, err := localClient.Get("https://" + h.ghHost + "/gated/o/r")
	if err != nil {
		t.Fatalf("local session labeled request failed: %v", err)
	}
	lResp.Body.Close()
	if lResp.StatusCode != http.StatusOK {
		t.Fatalf("local session labeled request status = %d, want 200", lResp.StatusCode)
	}
	calls = h.authorizeCalls()
	if len(calls) != 2 {
		t.Fatalf("got %d authorize calls, want 2", len(calls))
	}
	if calls[1].req["agent_id"] != agentID || calls[1].req["display_hint"] != "ios-app-24" || calls[1].req["instance_id"] != nil {
		t.Fatalf("unexpected local labeled authorize call: %v", calls[1].req)
	}
}

// TestExchangeBodyDeadline: an exchange request whose body never arrives is
// closed at the exchange read deadline, before any JWT is checked.
func TestExchangeBodyDeadline(t *testing.T) {
	t.Parallel()
	defer func(d time.Duration) { exchangeReadTimeout = d }(exchangeReadTimeout)
	exchangeReadTimeout = 300 * time.Millisecond
	h := newHarness(t, func(cfg *Config) { cfg.JWTExchanger = &testExchanger{} })
	conn, resp := h.connect(agentHostName+":443", basicAuth("x", "oidc:x"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d", resp.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: h.brokerRoots, ServerName: agentHostName})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write([]byte("POST /v1/oidc/exchange HTTP/1.1\r\nHost: " + agentHostName + "\r\nContent-Length: 10\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, _ = io.ReadAll(tc)
	if waited := time.Since(start); waited > 3*time.Second {
		t.Fatalf("connection held for %v, want it closed at the exchange read deadline", waited)
	}
}

// TestExchangeRateLimiterEvictsLRU: with its address table full, the
// pre-verification limiter evicts the least recently used address and admits
// the new one, so filling the table cannot lock a new client out. IPv6
// addresses in one /64 share a bucket.
func TestExchangeRateLimiterEvictsLRU(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	l := newExchangeRateLimiter(func() time.Time { return now })
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) }
	for i := range exchangeMaxIPs {
		now = now.Add(time.Millisecond)
		if !l.allow(addr(i)) {
			t.Fatalf("address %d refused while filling the table", i)
		}
	}
	now = now.Add(time.Millisecond)
	l.allow(addr(0))
	now = now.Add(time.Millisecond)
	if !l.allow(netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("a new address was refused with the table full")
	}
	if n := len(l.buckets); n != exchangeMaxIPs {
		t.Fatalf("table holds %d addresses, want %d", n, exchangeMaxIPs)
	}
	if _, ok := l.buckets[addr(1)]; ok {
		t.Fatal("the least recently used address was kept")
	}
	if _, ok := l.buckets[addr(0)]; !ok {
		t.Fatal("a recently used address was evicted")
	}

	l = newExchangeRateLimiter(func() time.Time { return now })
	for i := range exchangeBurst {
		if !l.allow(netip.MustParseAddr("2001:db8:1:2::1")) {
			t.Fatalf("IPv6 attempt %d refused within the burst", i)
		}
	}
	if l.allow(netip.MustParseAddr("2001:db8:1:2:ffff:ffff:ffff:ffff")) {
		t.Fatal("another address in the same /64 got its own bucket")
	}
	if !l.allow(netip.MustParseAddr("2001:db8:1:3::1")) {
		t.Fatal("an address in another /64 was refused")
	}
}

// TestExchangeLimiterSpendsOnlyOnTheAgentHost: a CONNECT with oidc proxy
// credentials to any host but the agent host is refused 407 without spending
// the pre-verification limiter; agent host CONNECTs still spend it.
func TestExchangeLimiterSpendsOnlyOnTheAgentHost(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) { cfg.JWTExchanger = &testExchanger{} })
	auth := basicAuth("x", "oidc:x")
	for i := range 3 * exchangeBurst {
		conn, resp := h.connect("api.github.com:443", auth)
		conn.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("other-host CONNECT %d = %d, want 407", i, resp.StatusCode)
		}
	}
	for i := range exchangeBurst {
		conn, resp := h.connect(agentHostName+":443", auth)
		conn.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("agent host CONNECT %d after the other-host attempts = %d, want 200", i, resp.StatusCode)
		}
	}
	conn, resp := h.connect(agentHostName+":443", auth)
	conn.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("agent host CONNECT past the burst = %d, want 429", resp.StatusCode)
	}
}

// TestExchangeCONNECTWithoutUsableJWT: a JWT sign-in that can reach no
// exchange gets a 407 that names what is wrong, and never one that says to
// exchange a new JWT, which a workload would repeat for good.
func TestExchangeCONNECTWithoutUsableJWT(t *testing.T) {
	t.Parallel()
	on := newHarness(t, func(cfg *Config) { cfg.JWTExchanger = &testExchanger{} })
	off := newHarness(t, func(cfg *Config) { cfg.JWTExchanger = nil })
	for name, tc := range map[string]struct {
		h    *harness
		pass string
		want string
	}{
		"empty oidc:": {on, "oidc:", exchangeJWTRefusal},
		"empty jwt:":  {on, "jwt:", exchangeJWTRefusal},
		"too long":    {on, "oidc:" + strings.Repeat("x", jwttrust.MaxJWTBytes+1), exchangeJWTRefusal},
		"no exchange": {off, "oidc:x", exchangeOffRefusal},
	} {
		conn, resp := tc.h.connect(agentHostName+":443", basicAuth("x", tc.pass))
		body, _ := io.ReadAll(resp.Body)
		conn.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired || string(body) != tc.want+"\n" {
			t.Errorf("%s: got %d %q, want 407 %q", name, resp.StatusCode, body, tc.want)
		}
		if strings.Contains(string(body), "exchange a new JWT") {
			t.Errorf("%s: the refusal says to exchange a new JWT: %q", name, body)
		}
	}
}

// newEphemeralHarness returns a harness whose exchanger holds one live
// ephemeral token minted under a trust that may use github-gated, its raw
// token and its record.
func newEphemeralHarness(t *testing.T) (*harness, string, jwttrust.EphemeralToken) {
	t.Helper()
	var exch *testExchanger
	h := newHarness(t, func(cfg *Config) {
		exch = &testExchanger{ephemeral: jwttrust.NewEphemeralStore(cfg.Now), state: cfg.Tokens.(*fakeState)}
		cfg.JWTExchanger = exch
	})
	trust := store.JWTTrust{ID: "ci", Issuer: "https://issuer.example", AgentID: "ci-fleet", Credentials: []string{"github-gated"}, TTLS: 900}
	sub := "repo:acme/web:ref:refs/heads/main"
	rawTok, et, err := exch.ephemeral.Mint(trust, sub, store.FormatInstanceID(trust.ID, sub), "", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	h.state.mu.Lock()
	h.state.tokens[et.Token.ID] = et.Token
	h.state.mu.Unlock()
	return h, rawTok, et
}

// agentHostAs opens a terminated connection to the agent host as user with token.
func (h *harness) agentHostAs(user, token string) (*tls.Conn, *bufio.Reader) {
	h.t.Helper()
	conn, resp := h.connect(agentHostName+":443", basicAuth(user, token))
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("CONNECT agent host as %q = %d", user, resp.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: h.brokerRoots, ServerName: agentHostName})
	if err := tc.Handshake(); err != nil {
		h.t.Fatal(err)
	}
	return tc, bufio.NewReader(tc)
}

// TestEphemeralTokenRefusedOnOnboardingWrites: an ephemeral token gets 403
// ephemeral_token_forbidden on every intake route and every key write route;
// a persistent token on the same routes does not.
func TestEphemeralTokenRefusedOnOnboardingWrites(t *testing.T) {
	t.Parallel()
	h, ephTok, et := newEphemeralHarness(t)
	paths := []string{
		intakePrefix + "key", intakePrefix + "upload", intakePrefix + "result",
		offersPath, offerCheckPath, offerResultPath, requestsPath, requestResultPath, releasesPath,
	}
	for _, path := range paths {
		for _, as := range []struct {
			user, token string
			ephemeral   bool
		}{{et.Token.AgentID, ephTok, true}, {agentID, h.token, false}} {
			conn, br := h.agentHostAs(as.user, as.token)
			r := raw(t, conn, br, "POST "+path+" HTTP/1.1\r\nHost: "+agentHostName+"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
			var body map[string]string
			_ = json.Unmarshal([]byte(r.body), &body)
			if refused := r.status == http.StatusForbidden && body["error"] == "ephemeral_token_forbidden"; refused != as.ephemeral {
				t.Errorf("POST %s, ephemeral %v: %d %s", path, as.ephemeral, r.status, r.body)
			}
		}
	}
}

// TestAgentCallInstanceID: an ephemeral token's agent host call carries the
// proxy's X-Scro-Instance-Id, signed under the instance form; a persistent
// token's call carries none and keeps the v3 signature; a client-sent
// X-Scro-Instance-Id never reaches the gate process.
func TestAgentCallInstanceID(t *testing.T) {
	t.Parallel()
	h, ephTok, et := newEphemeralHarness(t)
	call := func(user, token string) agentCall {
		t.Helper()
		conn, br := h.agentHostAs(user, token)
		r := raw(t, conn, br, "POST /v1/agent/requests HTTP/1.1\r\nHost: "+agentHostName+"\r\nContent-Type: application/json\r\n"+
			"X-Scro-Instance-Id: jwt:forged:other\r\nContent-Length: 2\r\n\r\n{}")
		if r.status != http.StatusOK || r.body != "agent ok" {
			t.Fatalf("agent call as %q: %d %q", user, r.status, r.body)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.agent[len(h.agent)-1]
	}
	signature := func(c agentCall, agent, instance string, tok store.Token) string {
		creds := AgentCredentials(tok, h.state.Credentials())
		return AgentSignature(seamSecret, agent, instance, "127.0.0.1", creds, c.header.Get("X-Scro-Timestamp"), "POST", "/v1/agent/requests", []byte("{}"))
	}

	c := call(et.Token.AgentID, ephTok)
	if v := c.header.Values("X-Scro-Instance-Id"); len(v) != 1 || v[0] != et.InstanceID {
		t.Errorf("ephemeral call instance ids %v, want [%s]", v, et.InstanceID)
	}
	if got := c.header.Values("X-Scro-Signature"); len(got) != 1 || got[0] != signature(c, et.Token.AgentID, et.InstanceID, et.Token) {
		t.Errorf("ephemeral call signature %v does not verify under its instance id", got)
	}
	if c.header.Get("X-Scro-Signature") == signature(c, et.Token.AgentID, "", et.Token) {
		t.Error("ephemeral call signed in the v3 form, without its instance id")
	}

	h.state.mu.Lock()
	persistent := h.state.tokens[h.tokenID]
	h.state.mu.Unlock()
	c = call(agentID, h.token)
	if v := c.header.Values("X-Scro-Instance-Id"); len(v) != 0 {
		t.Errorf("persistent call carried instance ids %v", v)
	}
	if got := c.header.Values("X-Scro-Signature"); len(got) != 1 || got[0] != signature(c, agentID, "", persistent) {
		t.Errorf("persistent call signature %v is not the v3 form", got)
	}
}

// ephemeralTokens resolves a token as the server's adapter does: a live
// ephemeral one while the vault is unlocked, or a stored one.
type ephemeralTokens struct {
	*fakeState
	ephemeral *jwttrust.EphemeralStore
}

func (e ephemeralTokens) Token(id string) (store.Token, bool, error) {
	if et, ok := e.ephemeral.Lookup(id); ok && e.Unlocked() {
		return et.Token, true, nil
	}
	return e.fakeState.Token(id)
}

// TestEndedEphemeralTokenSaysExchange: however an ephemeral token ends, each
// refusal its workload meets says to exchange a new JWT, and none names a
// wait or a renewal, which bring the token back in no case: on an open
// connection, on a new one, as a carried socket's close reason and during a
// handshake.
func TestEndedEphemeralTokenSaysExchange(t *testing.T) {
	t.Parallel()
	lock := func(by string) func(*harness, *jwttrust.EphemeralStore) {
		return func(h *harness, s *jwttrust.EphemeralStore) {
			h.state.mu.Lock()
			h.state.unlocked, h.state.lockedBy = false, by
			h.state.mu.Unlock()
			s.ClearAll()
			h.proxy.WindowClosed()
		}
	}
	for name, c := range map[string]struct {
		end  func(*harness, *jwttrust.EphemeralStore)
		kind refusal
	}{
		"window end":    {lock("window"), refEphemeralLocked},
		"person's lock": {lock("passkey"), refEphemeralPersonLocked},
		"other lock":    {lock(""), refEphemeralLocked},
		"lock and unlock": {func(h *harness, s *jwttrust.EphemeralStore) {
			lock("window")(h, s)
			h.state.setUnlocked(true)
		}, refEphemeralEnded},
		"expiry":                   {func(h *harness, _ *jwttrust.EphemeralStore) { h.advance(16 * time.Minute) }, refEphemeralEnded},
		"trust changed or removed": {func(_ *harness, s *jwttrust.EphemeralStore) { s.RevokeTrust("ci") }, refEphemeralEnded},
		"revoked":                  {func(h *harness, s *jwttrust.EphemeralStore) { s.RevokeToken(h.tokenID) }, refEphemeralEnded},
		"restart": {func(h *harness, s *jwttrust.EphemeralStore) {
			h.proxy.stopOnce.Do(func() { close(h.proxy.stopping) })
			s.ClearAll()
		}, refEphemeralRestarting},
	} {
		t.Run(name, func(t *testing.T) {
			open := func(t *testing.T) (*harness, func()) {
				var exch *testExchanger
				h := newHarness(t, func(cfg *Config) {
					state := cfg.Tokens.(*fakeState)
					exch = &testExchanger{ephemeral: jwttrust.NewEphemeralStore(cfg.Now), state: state}
					cfg.JWTExchanger = exch
					cfg.Tokens = ephemeralTokens{state, exch.ephemeral}
				})
				trust := store.JWTTrust{ID: "ci", Issuer: "https://issuer.example", AgentID: agentID, Credentials: []string{"github-main"}, TTLS: 900}
				rawTok, et, err := exch.ephemeral.Mint(trust, "sub", "jwt:ci:sub", "", 15*time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				h.token, h.tokenID = rawTok, et.Token.ID
				h.socketRoute("github-main", "/socket/**")
				return h, func() { c.end(h, exch.ephemeral) }
			}
			check := func(t *testing.T, what, text string) {
				t.Helper()
				if !strings.Contains(text, "exchange a new JWT") || strings.Contains(text, "vault wait") || strings.Contains(text, "renew") {
					t.Errorf("%s: %q", what, text)
				}
			}

			t.Run("requests", func(t *testing.T) {
				h, end := open(t)
				conn, br := h.terminated(h.ghHost)
				agentConn, agentBr := h.agentHostAs(agentID, h.token)
				end()
				// A stopping proxy process may close an idle connection unanswered.
				if c.kind != refEphemeralRestarting {
					r := do(t, conn, br, http.MethodGet, "https://"+h.ghHost+"/user", nil, "")
					check(t, "open connection", r.body)
					if r.status != refusals[c.kind].status || !strings.Contains(r.body, c.kind.message(nil)) {
						t.Errorf("open connection: %d %q, want %d %q", r.status, r.body, refusals[c.kind].status, c.kind.message(nil))
					}
					r = raw(t, agentConn, agentBr, "POST "+releasesPath+" HTTP/1.1\r\nHost: "+agentHostName+"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
					check(t, "agent host", r.body)
				}
				_, resp := h.connect(h.ghHost, basicAuth(agentID, h.token))
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusProxyAuthRequired {
					t.Errorf("new connection: %d", resp.StatusCode)
				}
				check(t, "new connection", string(body))
			})
			t.Run("socket", func(t *testing.T) {
				h, end := open(t)
				h.serveSocket(nil)
				h.watchSockets()
				s, r := h.openSocket("/socket/a", "")
				if r.status != http.StatusSwitchingProtocols {
					t.Fatalf("got %d %q", r.status, r.body)
				}
				end()
				_, reason := s.closed(t)
				check(t, "close reason", reason)
			})
			t.Run("handshake", func(t *testing.T) {
				h, end := open(t)
				h.serveSocket(func(r *http.Request) string {
					end()
					return okHead(r)
				})
				_, r := h.openSocket("/socket/a", "")
				check(t, "handshake", r.body)
			})
		})
	}
}

// TestExchangeRefusalSaysNextStep: a refused exchange says what the workload
// does next.
func TestExchangeRefusalSaysNextStep(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		setup func(*harness)
		want  string
	}{
		"vault locked":  {func(h *harness) { h.state.setUnlocked(false) }, "scro: vault locked; ask the person to unlock the vault on the vault page, then exchange a new JWT"},
		"refused JWT":   {func(*harness) {}, "; exchange a new JWT whose audience is the vault page's address; if scro refuses that one too, ask the person to check the Cloud jobs on the vault page"},
		"trust refused": {func(h *harness) { h.proxy.cfg.JWTExchanger = refusingExchanger{"trust_refused"} }, "; ask the person to check the Cloud jobs on the vault page"},
		"replayed JWT":  {func(h *harness) { h.proxy.cfg.JWTExchanger = refusingExchanger{"jti_replayed"} }, "; exchange a new JWT"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(cfg *Config) {
				cfg.JWTExchanger = &testExchanger{verifier: jwttrust.NewVerifier(jwttrust.Options{Now: cfg.Now}), state: cfg.Tokens.(*fakeState)}
			})
			c.setup(h)
			conn, br := h.agentHostAs("x", "oidc:x")
			r := raw(t, conn, br, "POST "+oidcExchangePath+" HTTP/1.1\r\nHost: "+agentHostName+"\r\nContent-Length: 0\r\n\r\n")
			var body map[string]string
			if err := json.Unmarshal([]byte(r.body), &body); err != nil || r.status < 400 || !strings.HasSuffix(body["message"], c.want) {
				t.Errorf("got %d %q, want a message that ends %q", r.status, r.body, c.want)
			}
		})
	}
}

// refusingExchanger refuses every exchange with code.
type refusingExchanger struct{ code string }

func (e refusingExchanger) Exchange(context.Context, string, string, int64, string, string) (ExchangeAnswer, *jwttrust.VerifyError) {
	return ExchangeAnswer{}, &jwttrust.VerifyError{Status: http.StatusUnauthorized, Code: e.code, Message: "refused"}
}

func (refusingExchanger) LookupEphemeral(string) (jwttrust.EphemeralToken, bool) {
	return jwttrust.EphemeralToken{}, false
}

func (refusingExchanger) RevokeEphemeral(string) bool { return false }
