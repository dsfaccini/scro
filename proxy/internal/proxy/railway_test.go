package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	rwHost = "backboard.railway.com"
	rwUp   = "/project/0b1e6f0c-1d4a-4c2b-9a7e-3f5d2c1b0a99/environment/7c2d1e0f-8a9b-4c3d-b2e1-0f9e8d7c6b5a/up"
	// rwWorkspace, rwAccount and rwProject are the placeholders of
	// railway-ws, railway-account and railway-project.
	rwWorkspace = "scro-railway-ws"
	rwAccount   = "scro-railway-account"
	rwProject   = "scro-railway-project"
)

// rwUpstream fakes backboard.railway.com: it records each request and
// answers a GraphQL result.
type rwUpstream struct {
	mu   sync.Mutex
	hits []upstreamHit
}

func (up *rwUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	up.mu.Lock()
	up.hits = append(up.hits, upstreamHit{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
	up.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"data":{"me":{"id":"u"}}}`)
}

func (up *rwUpstream) received() []upstreamHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]upstreamHit(nil), up.hits...)
}

// newRailwayHarness is newHarness with backboard.railway.com sent to a fake,
// railway-ws from the preset railway on the token, and railway-project from
// the preset railway-project stored for setToken to add. Both carry the gate
// railway, which the harness's gate process allows by default.
func newRailwayHarness(t *testing.T) (*harness, *rwUpstream) {
	t.Helper()
	upCA, err := ca.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	up := &rwUpstream{}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{rwHost: netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	ws, project := presets.Railway(), presets.RailwayProject()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "railway-ws", Allow: ws.Allow, Deny: ws.Deny, Inject: ws.Inject, Gate: ws.Gate, Group: ws.Gate,
			Placeholder: rwWorkspace, Ciphertext: []byte("sealed railway-ws")},
		store.Credential{ID: "railway-project", Allow: project.Allow, Deny: project.Deny, Inject: project.Inject, Gate: project.Gate, Group: project.Gate,
			Placeholder: rwProject, Ciphertext: []byte("sealed railway-project")})
	h.state.secrets["railway-ws"] = []byte("rw-real-ws-secret")
	h.state.secrets["railway-project"] = []byte("rw-real-project-secret")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "railway-ws")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	return h, up
}

// rwDo sends one request to backboard.railway.com with head as its headers.
func (h *harness) rwDo(method, target, head, body string) result {
	h.t.Helper()
	return h.awsDo(rwHost, method+" "+target+" HTTP/1.1\r\nHost: {host}\r\n"+head+"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
}

const rwQuery = `{"query":"query UserMeta { me { id } }","variables":null}`

// checkRailwayRefusal checks that r is kind as the proxy process writes it on
// backboard.railway.com: on the up route 400 with {"message"}, elsewhere the
// refusal's status in GraphQL's error envelope with the code SCRO_DENIED.
func checkRailwayRefusal(t *testing.T, r result, kind refusal, up bool) {
	t.Helper()
	spec := refusals[kind]
	want := "scro: " + strings.SplitN(spec.reason, "{route}", 2)[0]
	if up {
		var e struct{ Message string }
		if r.status != http.StatusBadRequest || r.header.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(r.body), &e) != nil ||
			!strings.HasPrefix(e.Message, want) || r.body != string(railway.UpErrorBody(e.Message)) {
			t.Fatalf("got %d %q %q, want 400 with the message of %d", r.status, r.header.Get("Content-Type"), r.body, kind)
		}
		return
	}
	var e struct{ Errors []railway.Entry }
	if r.status != spec.status || r.header.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(r.body), &e) != nil || len(e.Errors) != 1 ||
		!strings.HasPrefix(e.Errors[0].Message, want) || r.body != string(railway.ErrorBody(railway.CodeDenied, e.Errors[0].Message, "")) {
		t.Fatalf("got %d %q %q, want %d in GraphQL's envelope", r.status, r.header.Get("Content-Type"), r.body, spec.status)
	}
}

// TestRailwayCredential: a workspace token goes as a bearer token and a
// project token in project-access-token, each in place of its placeholder,
// after the gate railway allows the request as the one candidate. A request
// that carries no credential header, as the CLI's public template read,
// gets the token's one Railway credential (C93, docs/design/railway.md §7.1).
func TestRailwayCredential(t *testing.T) {
	h, up := newRailwayHarness(t)
	for i, head := range []string{"Authorization: Bearer " + rwWorkspace + "\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\n"} {
		r := h.rwDo("POST", railway.GraphQLPath, head, rwQuery)
		hits, calls := up.received(), h.authorizeCalls()
		if r.status != http.StatusOK || len(hits) != i+1 || len(calls) != i+1 {
			t.Fatalf("%q: %d %q, %d upstream, %d calls", head, r.status, r.body, len(hits), len(calls))
		}
		if got := hits[i].header.Get("Authorization"); got != "Bearer rw-real-ws-secret" || hits[i].body != rwQuery {
			t.Fatalf("%q: upstream Authorization %q", head, got)
		}
		if ids, _ := calls[i].req["credential_ids"].([]any); len(ids) != 1 || ids[0] != "railway-ws" || calls[i].req["gate"] != railway.Gate {
			t.Fatalf("authorize call %v", calls[i].req)
		}
	}
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"railway-project"} })
	r := h.rwDo("POST", rwUp+"?serviceId=", "Project-Access-Token: "+rwProject+"\r\nContent-Type: application/gzip\r\nX-Source: CLI 5.76.2\r\n", "tarball")
	last := up.received()[2]
	if r.status != http.StatusOK || last.uri != rwUp+"?serviceId=" || last.header.Get("Project-Access-Token") != "rw-real-project-secret" ||
		last.header.Get("Authorization") != "" || last.header.Get("X-Source") != "" || last.body != "tarball" {
		t.Fatalf("project token: %d %q, upstream %+v", r.status, r.body, last)
	}
	h.checkLogs()
}

// TestRailwaySeveralCredentials: of several Railway credentials on a token,
// a credential group's too, the placeholder a request carries in
// Authorization or project-access-token picks the one the gate railway sees:
// a workspace and an account token, both bearers, and a project token. A
// request with neither header, as the CLI's public template read, gets the
// one under RAILWAY_TOKEN, else the one under RAILWAY_API_TOKEN, and the gate
// decides it. A request that carries a placeholder of none, or of two, or no
// header while no credential, or two, hold the name, is refused before the
// gate (docs/design/railway.md §7.1).
func TestRailwaySeveralCredentials(t *testing.T) {
	h, up := newRailwayHarness(t)
	rw := presets.Railway()
	h.state.mu.Lock()
	for i, c := range h.state.creds {
		switch c.ID {
		case "railway-ws":
			h.state.creds[i].Env = []string{"RAILWAY_API_TOKEN"}
		case "railway-project":
			h.state.creds[i].Env = []string{"RAILWAY_TOKEN"}
		}
	}
	h.state.creds = append(h.state.creds, store.Credential{ID: "railway-account", Allow: rw.Allow, Deny: rw.Deny, Inject: rw.Inject, Gate: rw.Gate, Group: rw.Gate,
		Env: []string{"RAILWAY_ACCOUNT_API_TOKEN"}, Placeholder: rwAccount, Ciphertext: []byte("sealed railway-account")})
	h.state.secrets["railway-account"] = []byte("rw-real-account-secret")
	h.state.mu.Unlock()
	const noHeader = "Content-Type: application/json\r\n"
	for _, c := range []struct {
		held                     []string
		head, header, secret, id string
	}{
		{[]string{"railway-ws", "railway-account", "railway-project"}, "Authorization: Bearer " + rwWorkspace + "\r\n", "Authorization", "Bearer rw-real-ws-secret", "railway-ws"},
		{[]string{"railway-ws", "railway-account", "railway-project"}, "Authorization: Bearer " + rwAccount + "\r\n", "Authorization", "Bearer rw-real-account-secret", "railway-account"},
		{[]string{"railway-ws", "railway-account", "railway-project"}, "Project-Access-Token: " + rwProject + "\r\n", "Project-Access-Token", "rw-real-project-secret", "railway-project"},
		{[]string{"railway-ws", "railway-account", "railway-project"}, noHeader, "Project-Access-Token", "rw-real-project-secret", "railway-project"},
		{[]string{"railway-ws", "railway-account"}, noHeader, "Authorization", "Bearer rw-real-ws-secret", "railway-ws"},
	} {
		h.setToken(func(tok *store.Token) { tok.Credentials = c.held })
		before, asked := len(up.received()), len(h.authorizeCalls())
		r := h.rwDo("POST", railway.GraphQLPath, c.head, rwQuery)
		hits, calls := up.received(), h.authorizeCalls()
		if r.status != http.StatusOK || len(hits) != before+1 || len(calls) != asked+1 || hits[before].header.Get(c.header) != c.secret {
			t.Fatalf("%v %q: %d %q, %d upstream, %d calls", c.held, c.head, r.status, r.body, len(hits)-before, len(calls)-asked)
		}
		if ids, _ := calls[asked].req["credential_ids"].([]any); len(ids) != 1 || ids[0] != c.id {
			t.Fatalf("%v %q: authorize call %v", c.held, c.head, calls[asked].req)
		}
	}
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"railway-ws", "railway-account", "railway-project"} })
	reached, asked := len(up.received()), len(h.authorizeCalls())
	checkRailwayRefusal(t, h.rwDo("POST", railway.GraphQLPath, "Authorization: Bearer not-a-placeholder\r\n", rwQuery), refRailwayCredentials, false)
	checkRailwayRefusal(t, h.rwDo("POST", railway.GraphQLPath, "Authorization: Bearer "+rwWorkspace+"\r\nProject-Access-Token: "+rwProject+"\r\n", rwQuery), refRailwayCredentials, false)
	checkRailwayRefusal(t, h.rwDo("POST", rwUp, "Authorization: Bearer not-a-placeholder\r\n", "tarball"), refRailwayCredentials, true)
	for _, env := range [][2]string{{"RAILWAY_WORKSPACE_TOKEN", "RAILWAY_ACCOUNT_API_TOKEN"}, {"RAILWAY_API_TOKEN", "RAILWAY_API_TOKEN"}} {
		h.state.mu.Lock()
		for i, c := range h.state.creds {
			switch c.ID {
			case "railway-ws":
				h.state.creds[i].Env = []string{env[0]}
			case "railway-account":
				h.state.creds[i].Env = []string{env[1]}
			}
		}
		h.state.mu.Unlock()
		h.setToken(func(tok *store.Token) { tok.Credentials = []string{"railway-ws", "railway-account"} })
		checkRailwayRefusal(t, h.rwDo("POST", railway.GraphQLPath, noHeader, rwQuery), refRailwayCredentials, false)
	}
	if len(up.received()) != reached || len(h.authorizeCalls()) != asked {
		t.Fatal("a refused request reached Railway or the gate")
	}
	h.checkLogs()
}

// TestRailwayRefusals: the proxy process's own refusals on
// backboard.railway.com take GraphQL's envelope with their status, and on
// the up route 400 with {"message"}, the shapes the CLI prints
// (docs/design/railway.md §7.2).
func TestRailwayRefusals(t *testing.T) {
	h, up := newRailwayHarness(t)
	// No socket on a host whose credentials carry a gate: the WebSocket
	// subscriptions. No allow rule: the internal endpoint, the login flow.
	checkRailwayRefusal(t, h.rwDo("GET", railway.GraphQLPath, "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", ""), refSocketHost, false)
	checkRailwayRefusal(t, h.rwDo("POST", "/graphql/internal", "", rwQuery), refNotAllowed, false)
	checkRailwayRefusal(t, h.rwDo("POST", "/oauth/token", "", ""), refNotAllowed, false)
	h.state.setUnlocked(false)
	checkRailwayRefusal(t, h.rwDo("POST", railway.GraphQLPath, "Authorization: Bearer "+rwWorkspace+"\r\n", rwQuery), refVaultLocked, false)
	checkRailwayRefusal(t, h.rwDo("POST", rwUp+"?serviceId=s&message=m", "Authorization: Bearer "+rwWorkspace+"\r\n", "tarball"), refVaultLocked, true)
	if len(up.received()) != 0 {
		t.Fatal("a refused request reached Railway")
	}
}

// TestRailwayGateDeny: a deny of the gate railway in its route's shape
// reaches the agent verbatim; one outside it fails closed, in the route's
// shape too.
func TestRailwayGateDeny(t *testing.T) {
	h, up := newRailwayHarness(t)
	const apr = "apr_0123456789abcdef"
	deny := func(status int, b []byte) func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": status, "content_type": "application/json", "body": string(b), "pending_approval": true})
		}
	}
	ask := railway.ErrorBody(railway.CodeApprovalPending, "scro: variable.write on api (production) is waiting for approval (approval "+apr+"); run scro approval wait "+apr+", then send the request again. Approve at https://gate.example/approvals/"+apr, apr)
	h.setAuthorize(deny(403, ask))
	if r := h.rwDo("POST", railway.GraphQLPath, "", rwQuery); r.status != http.StatusForbidden || r.body != string(ask) {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	upDeny := railway.UpErrorBody("scro: service.deploy on api (production) is waiting for approval (approval " + apr + ")")
	h.setAuthorize(deny(400, upDeny))
	if r := h.rwDo("POST", rwUp+"?serviceId=s", "", "tarball"); r.status != http.StatusBadRequest || r.body != string(upDeny) {
		t.Fatalf("up route: got %d %q", r.status, r.body)
	}
	// Outside the route's shape, or a message the CLI would read as a login failure.
	h.setAuthorize(deny(403, railway.ErrorBody(railway.CodeDenied, `scro: denied on project "Not Authorized"`, "")))
	checkRailwayRefusal(t, h.rwDo("POST", railway.GraphQLPath, "", rwQuery), refGateUnavailable, false)
	h.setAuthorize(deny(403, upDeny))
	checkRailwayRefusal(t, h.rwDo("POST", railway.GraphQLPath, "", rwQuery), refGateUnavailable, false)
	h.setAuthorize(deny(403, ask))
	checkRailwayRefusal(t, h.rwDo("POST", rwUp+"?serviceId=s", "", "tarball"), refGateUnavailable, true)
	if n := len(up.received()); n != 0 {
		t.Fatalf("%d upstream requests", n)
	}
}

// rwVector is one body of docs/testdata/railway_denies.json.
type rwVector struct {
	Name        string `json:"name"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
}

// TestRailwayVectors writes and checks docs/testdata/railway_denies.json:
// the gate railway's denies the proxy process accepts and one refusal per
// rule, which internal/gate TestRailwayDenyVectors runs, and the proxy
// process's own refusals on backboard.railway.com as it writes them.
func TestRailwayVectors(t *testing.T) {
	const path = "../../docs/testdata/railway_denies.json"
	const apr = "apr_0123456789abcdef"
	gql, upURL := "https://"+rwHost+railway.GraphQLPath, "https://"+rwHost+rwUp+"?serviceId=&message=deploy"
	vec := func(name, u string, status int, body []byte) rwVector {
		return rwVector{name, http.MethodPost, u, status, "application/json", string(body)}
	}
	deny := func(msg string) []byte { return railway.ErrorBody(railway.CodeDenied, msg, "") }
	refusal := func(name, u string, kind refusal) rwVector {
		req, err := http.NewRequest(http.MethodPost, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.RequestURI = req.URL.RequestURI()
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		writeRefusal(bw, req, kind, kind.message(req), &session{railway: true})
		bw.Flush()
		resp, err := http.ReadResponse(bufio.NewReader(&buf), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return rwVector{name, http.MethodPost, u, resp.StatusCode, resp.Header.Get("Content-Type"), string(b)}
	}
	f := struct {
		Comment  string     `json:"comment"`
		Accepted []rwVector `json:"accepted"`
		Refused  []rwVector `json:"refused"`
		Refusals []rwVector `json:"refusals"`
	}{
		Comment: "The shapes the Railway CLI prints on backboard.railway.com (docs/formats.md \"Deny shapes\", docs/design/railway.md §7.2): GraphQL's error envelope, and on railway up's upload 400 with {\"message\"}. Each vector names the request's method and URL, which pick the shape. accepted: denies of the gate railway the proxy process passes to the agent, byte for byte as railway.ErrorBody and railway.UpErrorBody write them, which the gate's deny answers must produce. refused: one deny per rule the proxy process fails closed on, with 503. refusals: the proxy process's own refusals there. internal/proxy TestRailwayVectors writes this file (go test ./internal/proxy -run TestRailwayVectors -update); internal/gate TestRailwayDenyVectors runs accepted and refused.",
		Accepted: []rwVector{
			vec("policy deny", gql, 403, deny("scro: denied service.delete on api (production) in \"shop\": the policy denies it")),
			vec("locked", gql, 403, deny("scro: denied token.create on workspace 9d3c…: the action is locked and no policy can allow it")),
			vec("ask refusal", gql, 403, railway.ErrorBody(railway.CodeApprovalPending,
				"scro: variable.write on api (production) in \"shop\" is waiting for approval (approval "+apr+"); run scro approval wait "+apr+", then send the request again. Approve at https://gate.example.com/approvals/"+apr, apr)),
			vec("unclassified", gql, 400, deny("scro: denied: the gate railway does not know this route <x> & \"y\"")),
			vec("up route", upURL, 400, railway.UpErrorBody("scro: service.deploy on api (production) is waiting for approval (approval "+apr+"); run scro approval wait "+apr+", then run railway up again")),
		},
		Refused: []rwVector{
			vec("429", gql, 429, deny("scro: x")),
			vec("5xx", gql, 503, deny("scro: x")),
			{"text/plain", http.MethodPost, gql, 403, "text/plain", string(deny("scro: x"))},
			vec("ask without its approval", gql, 403, railway.ErrorBody(railway.CodeApprovalPending, "scro: x", "")),
			vec("an approval on a deny", gql, 403, railway.ErrorBody(railway.CodeDenied, "scro: x", apr)),
			vec("another code", gql, 403, railway.ErrorBody("FORBIDDEN", "scro: x", "")),
			vec("no scro prefix", gql, 403, deny("denied")),
			vec("not authorized", gql, 403, deny("scro: denied on project \"Not Authorized Users\"")),
			vec("project token not found", gql, 403, deny("scro: Project Token Not Found")),
			vec("two errors", gql, 403, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}},{"message":"scro: y","extensions":{"code":"SCRO_DENIED"}}]}`)),
			vec("data set", gql, 403, []byte(`{"data":{},"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}]}`)),
			vec("an extra member", gql, 403, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}],"x":1}`)),
			vec("the up route's shape on GraphQL", gql, 403, railway.UpErrorBody("scro: x")),
			vec("up route, 403", upURL, 403, railway.UpErrorBody("scro: x")),
			vec("up route, GraphQL's envelope", upURL, 400, deny("scro: x")),
			vec("up route, an extra member", upURL, 400, []byte(`{"message":"scro: x","approval":"`+apr+`"}`)),
		},
		Refusals: []rwVector{
			refusal("vault locked", gql, refVaultLocked),
			refusal("no allow rule", "https://"+rwHost+"/graphql/internal", refNotAllowed),
			refusal("several Railway credentials, no placeholder", gql, refRailwayCredentials),
			refusal("up route, vault locked", upURL, refVaultLocked),
			refusal("up route, token expired or revoked", upURL, refTokenInvalid),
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
	// No refusal reason holds a phrase the CLI reads as a login or token
	// failure; {route} holds a path, which holds no space.
	for kind, spec := range refusals {
		if railway.Misread(spec.reason) {
			t.Errorf("refusal %d: %q", kind, spec.reason)
		}
	}
}
