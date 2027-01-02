package admin_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/gate"
)

const relaySeamSecret = "relay-seam-secret-0123456789abcdef0123"

// relayCall is what the fake gate process received.
type relayCall struct {
	method, path string
	header       http.Header
	body         []byte
}

// fakeGate is a gate process whose /v1/vault/{name} answers with answer.
type fakeGate struct {
	mu     sync.Mutex
	calls  []relayCall
	answer http.HandlerFunc
	srv    *httptest.Server
}

func newFakeGate(t *testing.T, answer http.HandlerFunc) *fakeGate {
	t.Helper()
	g := &fakeGate{answer: answer}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		g.mu.Lock()
		g.calls = append(g.calls, relayCall{r.Method, r.URL.Path, r.Header.Clone(), body})
		g.mu.Unlock()
		g.answer(w, r)
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGate) received() []relayCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]relayCall(nil), g.calls...)
}

func (g *fakeGate) relay(t *testing.T, timeout time.Duration) *gate.Relay {
	t.Helper()
	u, err := url.Parse(g.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := config.Parse([]string{"SCRO_PROXY_VAULT_ORIGIN=" + origin, "SCRO_PROXY_GATE_URL=" + u.String(), "SCRO_PROXY_SEAM_SECRET=" + relaySeamSecret})
	if err != nil {
		t.Fatal(err)
	}
	return gate.NewRelay(*s.GateProcess, origin, timeout, nil)
}

// newRelayEnv is an env whose relay forwards names to g.
func newRelayEnv(t *testing.T, g *fakeGate, timeout time.Duration, names ...string) *env {
	t.Helper()
	e := newEnv(t)
	e.relayNames = names
	if g != nil {
		e.relay = g.relay(t, timeout)
	}
	e.open()
	return e
}

func (e *env) post(path, contentType string, body []byte, header map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest("POST", path, bytes.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func jsonAnswer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Set-Cookie", "session=gate")
		w.Header().Set("X-Gate-Only", "1")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

// The vault listener holds a relayed call longer than the relay waits.
func TestRelayDeadlineAboveTimeout(t *testing.T) {
	t.Parallel()
	if admin.RelayDeadline <= gate.RelayTimeout || gate.RelayTimeout <= 15*time.Second {
		t.Fatalf("relay deadline %s, timeout %s: want deadline > timeout > 15 s", admin.RelayDeadline, gate.RelayTimeout)
	}
}

// A name not on the list answers 404 and reaches nothing: production's ten
// names are each a ceremony's begin or finish, never a prefix or a guess.
func TestRelayRefusesNamesNotListed(t *testing.T) {
	t.Parallel()
	g := newFakeGate(t, jsonAnswer(200, `{}`))
	e := newRelayEnv(t, g, 0, admin.RelayNames...)
	for _, name := range []string{"facts", "approval", "x", "approval.begin.x", "signin", "passkey.add", "Approval.begin", "unblock.begin", "unblock.finish"} {
		rec := e.post("/v1/relay/"+name, "application/json", []byte(`{}`), nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("relay %s = %d, want 404", name, rec.Code)
		}
		checkSecurityHeaders(t, "/v1/relay/"+name, rec)
	}
	if n := len(g.received()); n != 0 {
		t.Fatalf("the gate process got %d calls", n)
	}
}

func TestRelayNoGateProcess(t *testing.T) {
	t.Parallel()
	e := newRelayEnv(t, nil, 0, "signin.begin")
	rec := e.post("/v1/relay/signin.begin", "application/json", []byte(`{}`), nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"no_gate_process"`) {
		t.Fatalf("relay without a gate process = %d %s", rec.Code, rec.Body.String())
	}
}

// The relay forwards the body unparsed with the seam secret, the vault origin
// and the browser's content type only, and answers with the gate process's
// status and body under the vault page's headers and none of the gate's.
func TestRelayForwards(t *testing.T) {
	t.Parallel()
	g := newFakeGate(t, jsonAnswer(201, `{"facts": not parsed`))
	e := newRelayEnv(t, g, 0, "signin.begin")
	body := []byte(`{"id": "ap_1", not JSON either`)
	rec := e.post("/v1/relay/signin.begin", "application/json; charset=utf-8", body, map[string]string{
		"Cookie":              "session=browser",
		"Origin":              origin,
		"Authorization":       "Bearer from-the-page",
		"X-Scro-Vault-Origin": "https://evil.example",
		"X-Scro-Agent-Id":     "spoofed",
		"User-Agent":          "the-browser",
		"Referer":             origin + "/#approval=1",
	})
	if rec.Code != 201 || rec.Body.String() != `{"facts": not parsed` {
		t.Fatalf("relay = %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	for _, h := range []string{"Set-Cookie", "X-Gate-Only"} {
		if rec.Header().Get(h) != "" {
			t.Errorf("the gate's %s reached the browser", h)
		}
	}
	checkSecurityHeaders(t, "/v1/relay/signin.begin", rec)

	calls := g.received()
	if len(calls) != 1 {
		t.Fatalf("gate calls = %d", len(calls))
	}
	c := calls[0]
	if c.method != "POST" || c.path != "/v1/vault/signin.begin" || !bytes.Equal(c.body, body) {
		t.Fatalf("gate got %s %s %q", c.method, c.path, c.body)
	}
	if got := c.header.Get("Authorization"); got != "Bearer "+relaySeamSecret {
		t.Errorf("Authorization = %q, want the seam secret", got)
	}
	if got := c.header.Get(gate.VaultOriginHeader); got != origin {
		t.Errorf("%s = %q, want the vault origin", gate.VaultOriginHeader, got)
	}
	if got := c.header.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q, want the browser's", got)
	}
	// Only what the client library itself adds besides the three.
	for name := range c.header {
		switch name {
		case "Authorization", gate.VaultOriginHeader, "Content-Type", "Content-Length", "Accept-Encoding", "User-Agent":
		default:
			t.Errorf("the gate process got header %s", name)
		}
	}
	if ua := c.header.Get("User-Agent"); ua == "the-browser" {
		t.Error("the browser's User-Agent reached the gate process")
	}
	logs := e.logs.String()
	for _, leak := range []string{relaySeamSecret, "ap_1", "not parsed", "session="} {
		if strings.Contains(logs, leak) {
			t.Errorf("the log holds %q:\n%s", leak, logs)
		}
	}
	if !strings.Contains(logs, "msg=relay name=signin.begin status=201 result=ok") {
		t.Errorf("no relay log line:\n%s", logs)
	}
}

// The page and the gate process negotiate the render model through the relay:
// it passes the page's capabilities and the gate's grant durations unread, and
// an older page's begin and its model as they are.
func TestRelayApprovalBeginCapabilities(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, body, answer string }{
		{
			"grant_durations_v1",
			`{"approval_id":"apr_AbCdEfGhIjKlMnOp","supports_choice_cap":true,"client_capabilities":["choice_cap_v1","teardown_v1","grant_durations_v1","grant_group_v1"]}`,
			`{"ceremony_id":"AAAAAAAAAAAAAAAAAAAAAA","model":{"grant":{"durations":[30,120,600]}}}`,
		},
		{
			"older page",
			`{"approval_id":"apr_AbCdEfGhIjKlMnOp","supports_choice_cap":true}`,
			`{"ceremony_id":"AAAAAAAAAAAAAAAAAAAAAA","model":{"grant":{}}}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := newFakeGate(t, jsonAnswer(200, tt.answer))
			e := newRelayEnv(t, g, 0, "approval.begin")
			first, _ := e.setUp()
			e.unlock(first, 3600)
			rec := e.post("/v1/relay/approval.begin", "application/json", []byte(tt.body), map[string]string{"Cookie": admin.ReadCookieName + "=" + e.readCookie})
			if rec.Code != http.StatusOK || rec.Body.String() != tt.answer {
				t.Fatalf("relay = %d %q, want 200 %q", rec.Code, rec.Body.String(), tt.answer)
			}
			calls := g.received()
			if len(calls) != 1 || string(calls[0].body) != tt.body {
				t.Fatalf("the gate process got %+v, want one call with %q", calls, tt.body)
			}
		})
	}
}

// The gate's status is relayed, a refusal included.
func TestRelayGateStatus(t *testing.T) {
	t.Parallel()
	g := newFakeGate(t, jsonAnswer(404, `{"error":"no such approval"}`))
	e := newRelayEnv(t, g, 0, "signin.begin")
	rec := e.post("/v1/relay/signin.begin", "application/json", []byte(`{}`), nil)
	if rec.Code != 404 || rec.Body.String() != `{"error":"no such approval"}` {
		t.Fatalf("relay = %d %q", rec.Code, rec.Body.String())
	}
}

// Request and response bounds, content types, a timeout and a dead gate
// process all fail closed, and nothing the gate answered reaches the browser.
func TestRelayBounds(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("a", gate.MaxRelayResponseBytes+1)
	tests := []struct {
		name        string
		answer      http.HandlerFunc
		contentType string
		body        []byte
		status      int
		calls       int
	}{
		{"request text/plain", jsonAnswer(200, `{}`), "text/plain", []byte(`{}`), 415, 0},
		{"request form", jsonAnswer(200, `{}`), "application/x-www-form-urlencoded", []byte(`a=b`), 415, 0},
		{"request no content type", jsonAnswer(200, `{}`), "", []byte(`{}`), 415, 0},
		{"request over 64 KiB", jsonAnswer(200, `{}`), "application/json", bytes.Repeat([]byte("a"), admin.MaxRelayBodyBytes+1), 413, 0},
		{"request of 64 KiB", jsonAnswer(200, `{}`), "application/json", bytes.Repeat([]byte("a"), admin.MaxRelayBodyBytes), 200, 1},
		{"response text/html", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<script>alert(1)</script>")
		}, "application/json", []byte(`{}`), 502, 1},
		{"response without content type", func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["Content-Type"] = nil
			w.Write([]byte{0, 1, 2})
		}, "application/json", []byte(`{}`), 502, 1},
		{"response over 1 MiB", jsonAnswer(200, `"`+big+`"`), "application/json", []byte(`{}`), 502, 1},
		{"response of 1 MiB", jsonAnswer(200, big[:gate.MaxRelayResponseBytes]), "application/json", []byte(`{}`), 200, 1},
		{"redirect", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://evil.example/")
			w.WriteHeader(http.StatusFound)
		}, "application/json", []byte(`{}`), 502, 1},
		{"timeout", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}, "application/json", []byte(`{}`), 502, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newFakeGate(t, tt.answer)
			e := newRelayEnv(t, g, 200*time.Millisecond, "signin.begin")
			rec := e.post("/v1/relay/signin.begin", tt.contentType, tt.body, nil)
			if rec.Code != tt.status {
				t.Fatalf("relay = %d %q, want %d", rec.Code, rec.Body.String(), tt.status)
			}
			if tt.status != 200 && (strings.Contains(rec.Body.String(), "script") || rec.Header().Get("Location") != "") {
				t.Fatalf("the gate's answer reached the browser: %q", rec.Body.String())
			}
			checkSecurityHeaders(t, tt.name, rec)
			if n := len(g.received()); n != tt.calls {
				t.Fatalf("gate calls = %d, want %d", n, tt.calls)
			}
		})
	}

	// The relay's connection outlives the vault listener's own read and write
	// timeouts, here 200 ms, while the gate process takes 600 ms.
	t.Run("slow gate within the relay timeout", func(t *testing.T) {
		g := newFakeGate(t, func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(600 * time.Millisecond)
			jsonAnswer(200, `{"ok":true}`)(w, r)
		})
		e := newRelayEnv(t, g, 5*time.Second, "signin.begin")
		srv := httptest.NewUnstartedServer(e.h)
		srv.Config.ReadTimeout, srv.Config.WriteTimeout = 200*time.Millisecond, 200*time.Millisecond
		srv.Start()
		defer srv.Close()
		resp, err := http.Post(srv.URL+"/v1/relay/signin.begin", "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != `{"ok":true}` {
			t.Fatalf("slow relay = %d %q", resp.StatusCode, body)
		}
	})

	t.Run("gate process down", func(t *testing.T) {
		g := newFakeGate(t, jsonAnswer(200, `{}`))
		e := newRelayEnv(t, g, 0, "signin.begin")
		g.srv.Close()
		if rec := e.post("/v1/relay/signin.begin", "application/json", []byte(`{}`), nil); rec.Code != http.StatusBadGateway {
			t.Fatalf("relay to a closed gate process = %d", rec.Code)
		}
	})
}
