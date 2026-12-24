package proxy

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/pgbroker"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

type stubPGBroker struct{}

func (stubPGBroker) ServeHTTP(w http.ResponseWriter, _ *http.Request, _ pgbroker.CallerContext) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
}

type hookPGBroker struct {
	fn func(caller pgbroker.CallerContext) error
}

func (b hookPGBroker) ServeHTTP(w http.ResponseWriter, _ *http.Request, caller pgbroker.CallerContext) {
	if err := b.fn(caller); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"revoked"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
}

func pgPost(t *testing.T, h *harness, body string) *http.Response {
	t.Helper()
	conn, br := h.terminated(pgbroker.VirtualHost + ":443")
	t.Cleanup(func() { _ = conn.Close() })
	req, err := http.NewRequest(http.MethodPost, "https://"+pgbroker.VirtualHost+"/mcp/sample", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = pgbroker.VirtualHost
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(body))
	if err := req.Write(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(br), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return res
}

func TestPGVirtualHostDisabledAndTokenHosts(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "pg-sample-read",
		Gate:        "pg",
		Ciphertext:  []byte("pw"),
		PGPrincipal: &store.PGPrincipal{DBUser: "reader", RoleKind: store.PGRoleRead},
	})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "pg-sample-read")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	// When PGBroker is nil (SCRO_PROXY_PG_BROKER=off), GET /v1/token must not advertise pg.scro.agent.
	reply := h.proxy.tokenReply(tok)
	var pgCred tokenCredential
	for _, c := range reply.Credentials {
		if c.ID == "pg-sample-read" {
			pgCred = c
		}
	}
	if slices.Contains(pgCred.Hosts, pgbroker.VirtualHost) {
		t.Fatalf("pg.scro.agent advertised while broker disabled: %+v", pgCred.Hosts)
	}

	// Connecting to pg.scro.agent while disabled returns 503 SCRO_PG_UNAVAILABLE.
	res := pgPost(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "SCRO_PG_UNAVAILABLE") {
		t.Fatalf("expected 503 SCRO_PG_UNAVAILABLE, got %d %s", res.StatusCode, body)
	}

	// With PGBroker enabled, GET /v1/token advertises pg.scro.agent and POST reaches ServeHTTP.
	h2 := newHarness(t)
	h2.proxy.cfg.PGBroker = stubPGBroker{}
	h2.state.mu.Lock()
	h2.state.creds = append(h2.state.creds, store.Credential{
		ID:          "pg-sample-read",
		Gate:        "pg",
		Ciphertext:  []byte("pw"),
		PGPrincipal: &store.PGPrincipal{DBUser: "reader", RoleKind: store.PGRoleRead},
	})
	tok2 := h2.state.tokens[h2.tokenID]
	tok2.Credentials = append(tok2.Credentials, "pg-sample-read")
	h2.state.tokens[h2.tokenID] = tok2
	h2.state.mu.Unlock()

	reply2 := h2.proxy.tokenReply(tok2)
	var pgCred2 tokenCredential
	for _, c := range reply2.Credentials {
		if c.ID == "pg-sample-read" {
			pgCred2 = c
		}
	}
	if !slices.Contains(pgCred2.Hosts, pgbroker.VirtualHost) {
		t.Fatalf("expected pg.scro.agent advertised when broker enabled, got %+v", pgCred2.Hosts)
	}

	res2 := pgPost(t, h2, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	defer res2.Body.Close()
	var parsed map[string]any
	if err := json.NewDecoder(res2.Body).Decode(&parsed); err != nil || res2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from stubPGBroker, got %d %+v err=%v", res2.StatusCode, parsed, err)
	}

	// Locked vault fails closed with 503.
	h2.state.mu.Lock()
	h2.state.unlocked = false
	h2.state.mu.Unlock()
	res3 := pgPost(t, h2, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	defer res3.Body.Close()
	body3, _ := io.ReadAll(res3.Body)
	if res3.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body3), "vault locked") {
		t.Fatalf("expected 503 vault locked, got %d %s", res3.StatusCode, body3)
	}
}

func TestPGCheckStillAllowedRechecksLiveTokenAndAncestorBlock(t *testing.T) {
	t.Parallel()
	// Case 1: token credential narrowed during hold must fail CheckStillAllowed.
	h := newHarness(t)
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "pg-sample-exec",
		Gate:        "pg",
		Ciphertext:  []byte("pw"),
		PGPrincipal: &store.PGPrincipal{DBUser: "exec", RoleKind: store.PGRoleExec},
	})
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "pg-sample-exec")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	h.proxy.cfg.PGBroker = hookPGBroker{fn: func(caller pgbroker.CallerContext) error {
		// Narrow token while request is in flight (simulating token change during Gate hold).
		h.state.mu.Lock()
		narrowed := h.state.tokens[h.tokenID]
		narrowed.Credentials = slices.DeleteFunc(slices.Clone(narrowed.Credentials), func(id string) bool { return id == "pg-sample-exec" })
		h.state.tokens[h.tokenID] = narrowed
		h.state.mu.Unlock()
		return caller.CheckStillAllowed("pg-sample-exec")
	}}
	res := pgPost(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after token narrowing during hold, got %d", res.StatusCode)
	}

	// Case 2: ancestor-instance block added during hold must fail CheckStillAllowed.
	h2 := newHarness(t)
	blocks := &testBlocks{}
	h2.proxy.cfg.Blocks = blocks
	h2.state.mu.Lock()
	h2.state.creds = append(h2.state.creds, store.Credential{
		ID:          "pg-sample-exec",
		Gate:        "pg",
		Ciphertext:  []byte("pw"),
		PGPrincipal: &store.PGPrincipal{DBUser: "exec", RoleKind: store.PGRoleExec},
	})
	tok2 := h2.state.tokens[h2.tokenID]
	tok2.Credentials = append(tok2.Credentials, "pg-sample-exec")
	h2.state.tokens[h2.tokenID] = tok2
	h2.state.mu.Unlock()

	_, secret, err := store.ParseToken(h2.token)
	if err != nil {
		t.Fatalf("failed to parse harness token: %v", err)
	}
	s := &session{
		tokenID:           tok2.ID,
		secret:            secret,
		addr:              netip.MustParseAddr("127.0.0.1"),
		instanceID:        "child-inst-1",
		ancestorInstances: []string{"parent-inst-1"},
		window:            newWindow(),
	}
	blocks.set(tok2.CanonicalAgentID(), "parent-inst-1", h2.proxy.cfg.Now().Add(10*60_000_000_000))
	if err := h2.proxy.checkPGStillAllowed(s, "pg-sample-exec"); err == nil {
		t.Fatal("expected CheckStillAllowed to refuse when ancestor instance is blocked")
	}

	// Case 3: pre-blocked caller is rejected before ServeHTTP runs.
	called := false
	h2.proxy.cfg.PGBroker = hookPGBroker{fn: func(_ pgbroker.CallerContext) error {
		called = true
		return nil
	}}
	blocks.set(tok2.CanonicalAgentID(), "", h2.proxy.cfg.Now().Add(10*60_000_000_000))
	res2 := pgPost(t, h2, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	defer res2.Body.Close()
	if called {
		t.Fatal("ServeHTTP must not run when caller is already blocked")
	}
	if res2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked caller, got %d", res2.StatusCode)
	}
}

func TestPGSubsessionNarrowedCredsAndOffersDisabled503(t *testing.T) {
	t.Parallel()
	// Narrowed subsession allowedCredIDs must propagate to CallerContext.AllowedCreds.
	h := newHarness(t)
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = []string{"pg-read", "pg-exec"}
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	var captured []string
	h.proxy.cfg.PGBroker = hookPGBroker{fn: func(caller pgbroker.CallerContext) error {
		captured = slices.Clone(caller.AllowedCreds)
		return nil
	}}
	_, secret, err := store.ParseToken(h.token)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"pg-read"}
	sub := &session{
		tokenID:        tok.ID,
		secret:         secret,
		addr:           netip.MustParseAddr("127.0.0.1"),
		isSubsession:   true,
		allowedCredIDs: &allowed,
		window:         newWindow(),
	}
	req, err := http.NewRequest(http.MethodPost, "https://"+pgbroker.VirtualHost+"/mcp/sample", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	bw := bufio.NewWriter(&out)
	h.proxy.servePG(t.Context(), bw, req, sub, tok, requestLog{})
	if !slices.Equal(captured, []string{"pg-read"}) {
		t.Fatalf("expected narrowed AllowedCreds [pg-read], got %v", captured)
	}

	// POST /v1/pg-target-offers returns 503 pg_broker_disabled when PGBroker is nil.
	hOff := newHarness(t)
	hOff.proxy.cfg.PGBroker = nil
	hOff.proxy.cfg.Keys = &testKeys{}
	conn, br := hOff.terminated("scro.agent:443")
	t.Cleanup(func() { _ = conn.Close() })
	offerReq, err := http.NewRequest(http.MethodPost, "https://scro.agent/v1/pg-target-offers", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	offerReq.Host = "scro.agent"
	offerReq.Header.Set("Content-Type", "application/json")
	offerReq.ContentLength = 2
	if err := offerReq.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(br), offerReq)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "pg_broker_disabled") {
		t.Fatalf("expected 503 pg_broker_disabled, got %d %s", res.StatusCode, body)
	}
}
