package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const polarPlaceholder = "polar_oat_scro-main"

// newPolarHarness is a harness whose token holds a Polar credential of the
// preset polar, in front of a fake Polar.
func newPolarHarness(t *testing.T) (*harness, *flyUpstream) {
	t.Helper()
	h, up := newUpstreamHarness(t, polar.APIHost)
	p := presets.Polar()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{ID: "polar-main", Allow: p.Allow, Ask: p.Ask, Deny: p.Deny, Inject: p.Inject, Gate: p.Gate, Placeholder: polarPlaceholder, Ciphertext: []byte("sealed polar")})
	h.state.secrets["polar-main"] = []byte("polar_oat_real")
	h.state.mu.Unlock()
	h.setToken(func(tok *store.Token) { tok.Credentials = append(tok.Credentials, "polar-main") })
	return h, up
}

// TestPolarVersionHeader: the proxy process sends Polar-Version to the gate
// and upstream as the agent sent it, keeps a collection's trailing slash, and
// drops a header the gate does not declare. The request hash the harness's
// gate answers covers the header, or the call would fail closed. A version
// sent twice is refused.
func TestPolarVersionHeader(t *testing.T) {
	t.Parallel()
	h, up := newPolarHarness(t)
	const body = `{"order_id":"o1","reason":"other","amount":500}`
	auth := "Authorization: Bearer " + polarPlaceholder + "\r\nContent-Type: application/json\r\n"
	for i, target := range []string{"/v1/refunds/", "/v1/refunds"} {
		r := h.flyDo(polar.APIHost, "POST", target, auth+"Polar-Version: 2027-01\r\nX-Polar-Other: 1\r\n", body)
		hits, calls := up.received(), h.authorizeCalls()
		if r.status != http.StatusOK || len(hits) != i+1 || len(calls) != i+1 {
			t.Fatalf("%s: %d %q, %d upstream, %d calls", target, r.status, r.body, len(hits), len(calls))
		}
		if hit := hits[i]; hit.uri != target || hit.body != body || hit.header.Get("Polar-Version") != "2027-01" || len(hit.header.Values("X-Polar-Other")) != 0 || hit.header.Get("Authorization") != "Bearer polar_oat_real" {
			t.Fatalf("%s: upstream %+v", target, hit)
		}
		headers, _ := calls[i].req["headers"].(map[string]any)
		if calls[i].req["gate"] != polar.Gate || calls[i].req["url"] != "https://"+polar.APIHost+target || headers["polar-version"] != "2027-01" || headers["x-polar-other"] != nil {
			t.Fatalf("%s: authorize call %v", target, calls[i].req)
		}
	}
	twice := h.flyDo(polar.APIHost, "GET", "/v1/orders/", auth+"Polar-Version: 2027-01\r\nPolar-Version: 2026-10\r\n", "")
	if twice.status != http.StatusBadRequest || len(up.received()) != 2 || len(h.authorizeCalls()) != 2 {
		t.Fatalf("two versions: %d %q", twice.status, twice.body)
	}
	h.checkLogs()
}

// TestPolarRefusals: the proxy process's own refusals take Polar's error
// shape, and a refused request reaches neither the gate nor Polar.
func TestPolarRefusals(t *testing.T) {
	t.Parallel()
	h, up := newPolarHarness(t)
	auth := "Authorization: Bearer " + polarPlaceholder + "\r\n"
	check := func(method, target, holds string) {
		t.Helper()
		r := h.flyDo(polar.APIHost, method, target, auth, "")
		var e struct{ Error, Detail string }
		if err := json.Unmarshal([]byte(r.body), &e); err != nil || r.header.Get("Content-Type") != "application/json" ||
			r.body != string(polar.ErrorBody(polar.ErrorDenied, e.Detail)) || !strings.HasPrefix(e.Detail, "scro: ") || !strings.Contains(e.Detail, holds) {
			t.Fatalf("%s %s: got %d %q, want %q", method, target, r.status, r.body, holds)
		}
	}
	check("POST", "/v1/webhooks/endpoints", "a webhook secret")
	check("POST", "/v1/customer-sessions/", "acts as the customer without scro")
	check("GET", "/v1/organization-access-tokens/", "works without scro")
	check("POST", "/v1/payouts/", "moves money out")
	check("POST", "/v1/something-new", "no credential allows")
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatal("a refused request reached Polar or the gate")
	}
}

// TestPolarGateDeny: a deny of the gate polar reaches the agent verbatim; one
// outside Polar's error shape fails closed.
func TestPolarGateDeny(t *testing.T) {
	t.Parallel()
	h, up := newPolarHarness(t)
	auth := "Authorization: Bearer " + polarPlaceholder + "\r\n"
	answer := func(body string) {
		h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "application/json", "body": body, "pending_approval": false})
		})
	}
	good := string(polar.ErrorBody(polar.ErrorDenied, "scro: this order has 12.00 USD left to refund, less than 50.00 USD."))
	answer(good)
	if r := h.flyDo(polar.APIHost, "POST", "/v1/refunds/", auth, "{}"); r.status != http.StatusForbidden || r.body != good {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	answer(`{"error":{"code":"scro_denied","message":"scro: x"}}`)
	if r := h.flyDo(polar.APIHost, "POST", "/v1/refunds/", auth, "{}"); r.status != refusals[refGateUnavailable].status {
		t.Fatalf("another shape: got %d %q", r.status, r.body)
	}
	if len(up.received()) != 0 {
		t.Fatal("a denied request reached Polar")
	}
}

// TestPolarLostAnswer: when Polar's answer to a write is lost, the refusal
// says what to read before the write goes out again; a read may just retry.
func TestPolarLostAnswer(t *testing.T) {
	t.Parallel()
	h, up := newPolarHarness(t)
	up.mu.Lock()
	up.reply = func(_ http.ResponseWriter, r *http.Request) bool {
		io.Copy(io.Discard, r.Body)
		panic(http.ErrAbortHandler)
	}
	up.mu.Unlock()
	auth := "Authorization: Bearer " + polarPlaceholder + "\r\n"
	for _, c := range []struct{ method, target, holds string }{
		{"POST", "/v1/refunds/", "GET /v1/refunds/?order_id=…"},
		{"POST", "/v1/orders/o1/finalize", "GET /v1/orders/{id}"},
		{"PATCH", "/v1/subscriptions/s1", "read the item it changes"},
		{"GET", "/v1/orders/", "try again later"},
	} {
		r := h.flyDo(polar.APIHost, c.method, c.target, auth, "")
		want := polar.LostStatus
		if c.method == "GET" {
			want = http.StatusBadGateway
		}
		if r.status != want || !strings.Contains(r.body, c.holds) || strings.Contains(r.body, "may have done it") != (c.method != "GET") {
			t.Errorf("%s %s: got %d %q", c.method, c.target, r.status, r.body)
		}
	}
}

// polarVector is one body of docs/testdata/polar_denies.json.
type polarVector struct {
	Name            string `json:"name"`
	Status          int    `json:"status"`
	ContentType     string `json:"content_type"`
	PendingApproval bool   `json:"pending_approval"`
	Body            string `json:"body"`
}

// TestPolarVectors writes and checks docs/testdata/polar_denies.json: the
// denies of the gate polar the proxy process passes on, one per rule it fails
// closed on, and its own refusals on api.polar.sh.
func TestPolarVectors(t *testing.T) {
	const path = "../../docs/testdata/polar_denies.json"
	vec := func(name string, status int, pending bool, body []byte) polarVector {
		return polarVector{name, status, "application/json", pending, string(body)}
	}
	denied := func(detail string) []byte { return polar.ErrorBody(polar.ErrorDenied, detail) }
	waiting := func(detail string) []byte { return polar.ErrorBody(polar.ErrorApprovalPending, detail) }
	refusal := func(name string, kind refusal, target string) polarVector {
		req := httptest.NewRequest("POST", "https://"+polar.APIHost+target, nil)
		req.RequestURI = target
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		writeRefusal(bw, req, kind, kind.message(req), &session{polar: true, name: polar.APIHost})
		bw.Flush()
		resp, err := http.ReadResponse(bufio.NewReader(&buf), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return polarVector{name, resp.StatusCode, resp.Header.Get("Content-Type"), false, string(b)}
	}
	f := struct {
		Comment  string        `json:"comment"`
		Accepted []polarVector `json:"accepted"`
		Refused  []polarVector `json:"refused"`
		Refusals []polarVector `json:"refusals"`
	}{
		Comment: "Polar's error shape on api.polar.sh (docs/formats.md \"Deny shapes\"). accepted: denies of the gate polar the proxy process passes to the agent, byte for byte as polar.ErrorBody writes them, which the gate's deny answers must produce. refused: one deny per rule the proxy process fails closed on, with its own 503 refusal. refusals: the proxy process's own refusals there. internal/proxy TestPolarVectors writes this file (go test ./internal/proxy -run TestPolarVectors -update); internal/gate TestPolarDenyVectors runs accepted and refused.",
		Accepted: []polarVector{
			vec("policy deny", 403, false, denied("scro: denied refund 12.50 USD on order <id> & more by policy")),
			vec("ask refusal", 403, true, waiting("scro: refund 12.50 USD on order 4ab8d3b1-6a2e-4c55-9d0f-0c3f3a1c2b7e is waiting for approval (approval apr_0123456789abcdef).")),
			vec("two lines", 409, false, denied("scro: its refunded amount was 0 and is now 500\nAsk again: the approval covered the request as it was.")),
		},
		Refused: []polarVector{
			vec("200", 200, false, denied("scro: x")),
			vec("429", 429, false, denied("scro: x")),
			vec("503", 503, false, denied("scro: x")),
			{"text/plain", 403, "text/plain", false, string(denied("scro: x"))},
			vec("pending with ScroDenied", 403, true, denied("scro: x")),
			vec("not pending with ScroApprovalPending", 403, false, waiting("scro: x")),
			vec("another error", 403, false, polar.ErrorBody("NotPermitted", "scro: x")),
			vec("an extra member", 403, false, []byte(`{"error":"ScroDenied","detail":"scro: x","x":1}`)),
			vec("a key twice", 403, false, []byte(`{"error":"ScroDenied","error":"ScroDenied","detail":"scro: x"}`)),
			vec("no detail", 403, false, []byte(`{"error":"ScroDenied"}`)),
			vec("a detail that is not a string", 403, false, []byte(`{"error":"ScroDenied","detail":["scro: x"]}`)),
			vec("no scro prefix", 403, false, denied("x")),
			vec("a control character", 403, false, denied("scro: x\ty")),
		},
		Refusals: []polarVector{
			refusal("vault locked", refVaultLocked, "/v1/refunds/"),
			refusal("deny rule", refDenyRule, "/v1/customer-sessions/"),
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", path)
	}
}
