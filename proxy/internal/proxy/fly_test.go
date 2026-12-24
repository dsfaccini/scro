package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"time"

	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// flyOrg and flyOther are the placeholders of fly-org and fly-other.
	flyOrg   = "scro"
	flyOther = "scro-other"
	// flySecret is fly-org's token: two macaroons, as fly tokens create
	// answers them, without the FlyV1 scheme word.
	flySecret      = "fm2_realpermission,fm2_realdischarge"
	flyOtherSecret = "fm2_otherorg"
	flyQuery       = `{"query":"query { viewer { id } }","variables":{}}`
)

// flyHit is one request the fake Fly received.
type flyHit struct {
	host, method, uri string
	header            http.Header
	body              string
}

// flyUpstream fakes api.fly.io, api.machines.dev and registry.fly.io: it
// records each request and answers 200 with JSON, echoing Authorization in
// the body on /echo so the scrub shows.
type flyUpstream struct {
	mu    sync.Mutex
	hits  []flyHit
	reply func(http.ResponseWriter, *http.Request) bool
}

func (up *flyUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	up.mu.Lock()
	reply := up.reply
	up.mu.Unlock()
	if reply != nil && reply(w, r) {
		return
	}
	var body []byte
	if strings.Contains(r.URL.Path, "/blobs/uploads/") {
		// A blob is kept as its length and SHA-256.
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		body = []byte(strconv.FormatInt(n, 10) + ":" + hex.EncodeToString(h.Sum(nil)))
	} else {
		body, _ = io.ReadAll(r.Body)
	}
	up.mu.Lock()
	up.hits = append(up.hits, flyHit{host: r.Host, method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
	up.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/apps/shop/echo" {
		io.WriteString(w, `{"seen":"`+r.Header.Get("Authorization")+`","part":"fm2_realdischarge"}`)
		return
	}
	io.WriteString(w, `{"data":{"viewer":{"id":"u"}}}`)
}

func (up *flyUpstream) received() []flyHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]flyHit(nil), up.hits...)
}

// newUpstreamHarness is newHarness with hosts sent to a fake upstream.
func newUpstreamHarness(t *testing.T, hosts ...string) (*harness, *flyUpstream) {
	t.Helper()
	upCA := sharedUpstreamCA(t)
	up := &flyUpstream{}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	resolver := fakeResolver{}
	for _, host := range hosts {
		resolver[host] = netip.MustParseAddr("127.0.0.1")
	}
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = resolver
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	return h, up
}

// newFlyHarness is newUpstreamHarness with Fly's hosts, fly-org from the
// preset fly on the token, and fly-other, another org's, stored for setToken
// to add. Both carry the gate fly, which the harness's gate process allows by
// default.
func newFlyHarness(t *testing.T) (*harness, *flyUpstream) {
	t.Helper()
	h, up := newUpstreamHarness(t, fly.APIHost, fly.MachinesHost, fly.RegistryHost, fly.WebHost)
	p := presets.Fly()
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "fly-org", Allow: p.Allow, Deny: p.Deny, Inject: p.Inject, Gate: p.Gate, Placeholder: flyOrg, Ciphertext: []byte("sealed fly-org")},
		store.Credential{ID: "fly-other", Allow: p.Allow, Deny: p.Deny, Inject: p.Inject, Gate: p.Gate, Placeholder: flyOther, Ciphertext: []byte("sealed fly-other")})
	h.state.secrets["fly-org"] = []byte(flySecret)
	h.state.secrets["fly-other"] = []byte(flyOtherSecret)
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "fly-org")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	return h, up
}

// flyDo sends one request to host with head as its headers.
func (h *harness) flyDo(host, method, target, head, body string) result {
	h.t.Helper()
	return h.awsDo(host, method+" "+target+" HTTP/1.1\r\nHost: {host}\r\n"+head+"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
}

// checkFlyRefusal checks that r is kind as the proxy process writes it on
// host and path: GraphQL's envelope with status 200 on api.fly.io/graphql,
// the registry's envelope on registry.fly.io, flaps' errorResponse elsewhere,
// the last two with the refusal's status.
func checkFlyRefusal(t *testing.T, r result, host, path string, kind refusal) {
	t.Helper()
	spec := refusals[kind]
	want := "scro: " + strings.SplitN(spec.reason, "{route}", 2)[0]
	var msg string
	status := spec.status
	switch fly.SurfaceOf(host, path) {
	case fly.SurfaceGraphQL:
		var e struct{ Errors []fly.GraphQLEntry }
		if json.Unmarshal([]byte(r.body), &e) == nil && len(e.Errors) == 1 {
			msg = e.Errors[0].Message
		}
		status = http.StatusOK
		if r.body != string(fly.GraphQLErrorBody(fly.CodeDenied, msg, "")) {
			t.Fatalf("GraphQL refusal %q", r.body)
		}
	case fly.SurfaceRegistry:
		var e struct{ Errors []struct{ Message string } }
		if json.Unmarshal([]byte(r.body), &e) == nil && len(e.Errors) == 1 {
			msg = e.Errors[0].Message
		}
		if r.body != string(fly.RegistryErrorBody(msg, "")) {
			t.Fatalf("registry refusal %q", r.body)
		}
	default:
		var e struct{ Error string }
		if json.Unmarshal([]byte(r.body), &e) == nil {
			msg = e.Error
		}
		if r.body != string(fly.RESTErrorBody(fly.StatusDenied, msg, "")) {
			t.Fatalf("REST refusal %q", r.body)
		}
	}
	if r.status != status || r.header.Get("Content-Type") != "application/json" || !strings.HasPrefix(msg, want) {
		t.Fatalf("got %d %q %q, want %d with the message of %d", r.status, r.header.Get("Content-Type"), r.body, status, kind)
	}
}

// TestFlyCredential: flyctl sends the placeholder as a bearer token, since it
// is no macaroon; the proxy process attaches the token as FlyV1 on GraphQL,
// the REST routes and the Machines API, and as basic auth with the user x on
// the registry, after the gate fly allows the request, with the declared
// headers forwarded and the others dropped (docs/design/fly.md §5).
func TestFlyCredential(t *testing.T) {
	t.Parallel()
	h, up := newFlyHarness(t)
	auth := "Authorization: Bearer " + flyOrg + "\r\n"
	steps := []struct {
		host, method, target, head, body string
	}{
		{fly.APIHost, "POST", "/graphql", auth + "Content-Type: application/json\r\n", flyQuery},
		{fly.APIHost, "GET", "/api/v1/apps/shop/logs?next_token=", auth, ""},
		{fly.WebHost, "GET", "/api/v1/organizations/personal/billing/usage?group_by=service", auth, ""},
		{fly.MachinesHost, "POST", "/v1/apps/shop/machines/148e/stop", auth + "Fly-Machine-Lease-Nonce: n1\r\nFly-Force-Instance-Id: 148e\r\nFly-Client-Interactive: true\r\n", "{}"},
		// FlyV1 as the scheme word picks the placeholder too.
		{fly.MachinesHost, "GET", "/v1/apps/shop/machines", "Authorization: FlyV1 " + flyOrg + "\r\n", ""},
		{fly.RegistryHost, "GET", "/v2/", "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+flyOrg)) + "\r\n", ""},
	}
	for i, s := range steps {
		r := h.flyDo(s.host, s.method, s.target, s.head, s.body)
		hits, calls := up.received(), h.authorizeCalls()
		if r.status != http.StatusOK || len(hits) != i+1 || len(calls) != i+1 {
			t.Fatalf("%s %s: %d %q, %d upstream, %d calls", s.method, s.target, r.status, r.body, len(hits), len(calls))
		}
		hit := hits[i]
		want := "FlyV1 " + flySecret
		if s.host == fly.RegistryHost {
			want = "Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+flySecret))
		}
		if hit.host != s.host || hit.header.Get("Authorization") != want || hit.uri != s.target || hit.body != s.body {
			t.Fatalf("%s %s: upstream %+v", s.method, s.target, hit)
		}
		if ids, _ := calls[i].req["credential_ids"].([]any); len(ids) != 1 || ids[0] != "fly-org" || calls[i].req["gate"] != fly.Gate {
			t.Fatalf("authorize call %v", calls[i].req)
		}
	}
	stop := up.received()[3]
	if stop.header.Get("Fly-Machine-Lease-Nonce") != "n1" || stop.header.Get("Fly-Force-Instance-Id") != "148e" || stop.header.Get("Fly-Client-Interactive") != "" {
		t.Fatalf("headers sent upstream %v", stop.header)
	}
	if hs, _ := h.authorizeCalls()[3].req["headers"].(map[string]any); hs["fly-machine-lease-nonce"] != "n1" || hs["fly-force-instance-id"] != "148e" || hs["fly-client-interactive"] != nil {
		t.Fatalf("authorize call headers %v", hs)
	}
	// The scrub takes the FlyV1 form and each macaroon of the token.
	r := h.flyDo(fly.MachinesHost, "GET", "/v1/apps/shop/echo", auth, "")
	if r.status != http.StatusOK || strings.Contains(r.body, "fm2_real") || !strings.Contains(r.body, Redacted) {
		t.Fatalf("echo: %d %q", r.status, r.body)
	}
	h.checkLogs()
}

// TestFlyPlaceholderPick: a token that holds two orgs' Fly credentials
// reaches each by the placeholder flyctl sends, so the gate fly sees one
// candidate, and is refused when the request carries neither.
func TestFlyPlaceholderPick(t *testing.T) {
	t.Parallel()
	h, up := newFlyHarness(t)
	h.setToken(func(tok *store.Token) { tok.Credentials = append(tok.Credentials, "fly-other") })
	r := h.flyDo(fly.MachinesHost, "GET", "/v1/apps/shop/machines", "Authorization: Bearer "+flyOther+"\r\n", "")
	if r.status != http.StatusOK || up.received()[0].header.Get("Authorization") != "FlyV1 "+flyOtherSecret {
		t.Fatalf("fly-other: %d %q", r.status, r.body)
	}
	if ids, _ := h.authorizeCalls()[0].req["credential_ids"].([]any); len(ids) != 1 || ids[0] != "fly-other" {
		t.Fatalf("candidates %v", ids)
	}
	checkFlyRefusal(t, h.flyDo(fly.MachinesHost, "GET", "/v1/apps/shop/machines", "", ""), fly.MachinesHost, "/v1/apps/shop/machines", refSeveralCredentials)
	checkFlyRefusal(t, h.flyDo(fly.APIHost, "POST", "/graphql", "Authorization: Bearer nobody\r\n", flyQuery), fly.APIHost, "/graphql", refSeveralCredentials)
	if len(up.received()) != 1 {
		t.Fatal("a refused request reached Fly")
	}
}

// TestFlyRefusals: the floor and the proxy process's own refusals take the
// shape flyctl prints on each route (docs/design/fly.md §5.2, §5.3).
func TestFlyRefusals(t *testing.T) {
	t.Parallel()
	h, up := newFlyHarness(t)
	auth := "Authorization: Bearer " + flyOrg + "\r\n"
	for _, f := range []struct{ host, method, path string }{
		{fly.APIHost, "POST", "/api/v1/sessions"},
		{fly.APIHost, "GET", "/api/v1/cli_sessions/sess1"},
		{fly.APIHost, "GET", "/api/v1/postgres/c1/users/app/credentials"},
		{fly.APIHost, "GET", "/api/v1/postgresv2/c1/users/app/credentials"},
		{fly.MachinesHost, "POST", "/v1/apps/shop/deploy_token"},
		{fly.MachinesHost, "POST", "/v1/tokens/oidc"},
		{fly.MachinesHost, "POST", "/v1/tokens/kms"},
		{fly.MachinesHost, "GET", "/v1/postgres/c1/users/app/credentials"},
		{fly.MachinesHost, "POST", "/v1/postgres/c1/users/app/rotate_password"},
	} {
		checkFlyRefusal(t, h.flyDo(f.host, f.method, f.path, auth, ""), f.host, f.path, refDenyRule)
	}
	// No allow rule: a GET of GraphQL, a path outside the API.
	checkFlyRefusal(t, h.flyDo(fly.APIHost, "GET", "/graphql", auth, ""), fly.APIHost, "/graphql", refNotAllowed)
	checkFlyRefusal(t, h.flyDo(fly.APIHost, "GET", "/app/flyctl_version", auth, ""), fly.APIHost, "/app/flyctl_version", refNotAllowed)
	checkFlyRefusal(t, h.flyDo(fly.WebHost, "PUT", "/api/v1/organizations/personal/billing/spend_alert", auth, "{}"), fly.WebHost, "/api/v1/organizations/personal/billing/spend_alert", refNotAllowed)
	checkFlyRefusal(t, h.flyDo(fly.RegistryHost, "GET", "/token", auth, ""), fly.RegistryHost, "/token", refNotAllowed)
	h.state.setUnlocked(false)
	checkFlyRefusal(t, h.flyDo(fly.APIHost, "POST", "/graphql", auth, flyQuery), fly.APIHost, "/graphql", refVaultLocked)
	checkFlyRefusal(t, h.flyDo(fly.MachinesHost, "GET", "/v1/apps", auth, ""), fly.MachinesHost, "/v1/apps", refVaultLocked)
	checkFlyRefusal(t, h.flyDo(fly.RegistryHost, "GET", "/v2/shop/blobs/sha256:00", auth, ""), fly.RegistryHost, "/v2/shop/blobs/sha256:00", refVaultLocked)
	if len(up.received()) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatal("a refused request reached Fly or the gate")
	}
}

// TestFlyGateDeny: a deny of the gate fly in its route's shape reaches the
// agent verbatim; one outside it fails closed, in the route's shape too.
func TestFlyGateDeny(t *testing.T) {
	t.Parallel()
	h, up := newFlyHarness(t)
	const apr = "apr_0123456789abcdef"
	deny := func(status int, b []byte) func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": status, "content_type": "application/json", "body": string(b), "pending_approval": true})
		}
	}
	gqlAsk := fly.GraphQLErrorBody(fly.CodeApprovalPending, "scro: app.write on shop is waiting for approval (approval "+apr+"); run scro approval wait "+apr+", then send the request again", apr)
	h.setAuthorize(deny(200, gqlAsk))
	if r := h.flyDo(fly.APIHost, "POST", "/graphql", "", flyQuery); r.status != http.StatusOK || r.body != string(gqlAsk) {
		t.Fatalf("GraphQL: got %d %q", r.status, r.body)
	}
	restAsk := fly.RESTErrorBody(fly.StatusApprovalPending, "scro: machine.exec on shop is waiting for approval (approval "+apr+")", apr)
	h.setAuthorize(deny(403, restAsk))
	if r := h.flyDo(fly.MachinesHost, "POST", "/v1/apps/shop/machines/148e/exec", "", "{}"); r.status != http.StatusForbidden || r.body != string(restAsk) {
		t.Fatalf("Machines API: got %d %q", r.status, r.body)
	}
	regDeny := fly.RegistryErrorBody("scro: machine.write on shop is waiting for approval (approval "+apr+")", apr)
	h.setAuthorize(deny(403, regDeny))
	if r := h.flyDo(fly.RegistryHost, "PUT", "/v2/shop/manifests/deployment-01", "Content-Type: application/vnd.oci.image.manifest.v1+json\r\n", "{}"); r.status != http.StatusForbidden || r.body != string(regDeny) {
		t.Fatalf("registry: got %d %q", r.status, r.body)
	}
	// Outside the route's shape.
	h.setAuthorize(deny(403, restAsk))
	checkFlyRefusal(t, h.flyDo(fly.APIHost, "POST", "/graphql", "", flyQuery), fly.APIHost, "/graphql", refGateUnavailable)
	h.setAuthorize(deny(200, gqlAsk))
	checkFlyRefusal(t, h.flyDo(fly.MachinesHost, "GET", "/v1/apps", "", ""), fly.MachinesHost, "/v1/apps", refGateUnavailable)
	h.setAuthorize(deny(403, restAsk))
	checkFlyRefusal(t, h.flyDo(fly.RegistryHost, "GET", "/v2/", "", ""), fly.RegistryHost, "/v2/", refGateUnavailable)
	if n := len(up.received()); n != 0 {
		t.Fatalf("%d upstream requests", n)
	}
}

// flyVector is one body of docs/testdata/fly_denies.json.
type flyVector struct {
	Name        string `json:"name"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
}

// TestFlyVectors writes and checks docs/testdata/fly_denies.json: the gate
// fly's denies the proxy process accepts and one refusal per rule, which
// internal/gate TestFlyDenyVectors runs, and the proxy process's own
// refusals on Fly's hosts as it writes them.
func TestFlyVectors(t *testing.T) {
	t.Parallel()
	const path = "../../docs/testdata/fly_denies.json"
	const apr = "apr_0123456789abcdef"
	gql := "https://" + fly.APIHost + fly.GraphQLPath
	exec := "https://" + fly.MachinesHost + "/v1/apps/shop/machines/148e/exec"
	depot := "https://" + fly.APIHost + "/api/v1/builds/depot_builder"
	manifest := "https://" + fly.RegistryHost + "/v2/shop/manifests/deployment-01"
	vec := func(name, method, u string, status int, body []byte) flyVector {
		return flyVector{name, method, u, status, "application/json", string(body)}
	}
	gqlDeny := func(msg string) []byte { return fly.GraphQLErrorBody(fly.CodeDenied, msg, "") }
	restDeny := func(msg string) []byte { return fly.RESTErrorBody(fly.StatusDenied, msg, "") }
	refusal := func(name, method, u string, kind refusal) flyVector {
		req, err := http.NewRequest(method, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.RequestURI = req.URL.RequestURI()
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		writeRefusal(bw, req, kind, kind.message(req), &session{fly: true, name: req.URL.Hostname()})
		bw.Flush()
		resp, err := http.ReadResponse(bufio.NewReader(&buf), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return flyVector{name, method, u, resp.StatusCode, resp.Header.Get("Content-Type"), string(b)}
	}
	f := struct {
		Comment  string      `json:"comment"`
		Accepted []flyVector `json:"accepted"`
		Refused  []flyVector `json:"refused"`
		Refusals []flyVector `json:"refusals"`
	}{
		Comment: "The shapes flyctl prints on Fly.io's hosts (docs/formats.md \"Deny shapes\", docs/design/fly.md §5.3): on api.fly.io/graphql GraphQL's error envelope with status 200, the one status whose body flyctl's GraphQL client reads; on the Machines API, api.fly.io's REST routes and fly.io flaps' errorResponse with 403; on registry.fly.io the registry's error envelope with 403. Each vector names the request's method and URL, which pick the shape. accepted: denies of the gate fly the proxy process passes to the agent, byte for byte as fly.GraphQLErrorBody, fly.RESTErrorBody and fly.RegistryErrorBody write them, which the gate's deny answers must produce. refused: one deny per rule the proxy process fails closed on, with 503. refusals: the proxy process's own refusals there, GraphQL's with status 200 and the others with the refusal's status. internal/proxy TestFlyVectors writes this file (go test ./internal/proxy -run TestFlyVectors -update); internal/gate TestFlyDenyVectors runs accepted and refused.",
		Accepted: []flyVector{
			vec("GraphQL policy deny", "POST", gql, 200, gqlDeny("scro: denied app.write on shop in personal: the policy denies it")),
			vec("GraphQL locked", "POST", gql, 200, gqlDeny("scro: denied credential.mint on personal: the action is locked and no policy can allow it")),
			vec("GraphQL ask refusal", "POST", gql, 200, fly.GraphQLErrorBody(fly.CodeApprovalPending,
				"scro: app.write on shop is waiting for approval (approval "+apr+"); run scro approval wait "+apr+", then send the request again. Approve at https://gate.example.com/approvals/"+apr, apr)),
			vec("GraphQL unclassified", "POST", gql, 200, gqlDeny("scro: denied: the gate fly does not know this field <x> & \"y\"")),
			vec("Machines API ask refusal", "POST", exec, 403, fly.RESTErrorBody(fly.StatusApprovalPending,
				"scro: machine.exec on shop is waiting for approval (approval "+apr+"); run scro approval wait "+apr+", then send the request again", apr)),
			vec("REST deny with a second line", "POST", depot, 403, restDeny("scro: denied build.remote: remote builders push with the token the agent holds\nbuild with --local-only, or deploy a built image with --image")),
			vec("registry ask refusal", "PUT", manifest, 403, fly.RegistryErrorBody("scro: machine.write on shop is waiting for approval (approval "+apr+")", apr)),
			vec("registry deny", "PUT", manifest, 403, fly.RegistryErrorBody("scro: denied machine.write on shop: the policy denies it", "")),
		},
		Refused: []flyVector{
			vec("GraphQL 403", "POST", gql, 403, gqlDeny("scro: x")),
			vec("GraphQL 503", "POST", gql, 503, gqlDeny("scro: x")),
			{"text/plain", "POST", gql, 200, "text/plain", string(gqlDeny("scro: x"))},
			vec("GraphQL ask without its approval", "POST", gql, 200, fly.GraphQLErrorBody(fly.CodeApprovalPending, "scro: x", "")),
			vec("GraphQL approval on a deny", "POST", gql, 200, fly.GraphQLErrorBody(fly.CodeDenied, "scro: x", apr)),
			vec("GraphQL another code", "POST", gql, 200, fly.GraphQLErrorBody("FORBIDDEN", "scro: x", "")),
			vec("GraphQL two errors", "POST", gql, 200, []byte(`{"data":null,"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}},{"message":"scro: y","extensions":{"code":"SCRO_DENIED"}}]}`)),
			vec("GraphQL data set", "POST", gql, 200, []byte(`{"data":{},"errors":[{"message":"scro: x","extensions":{"code":"SCRO_DENIED"}}]}`)),
			vec("flaps' shape on GraphQL", "POST", gql, 200, restDeny("scro: x")),
			vec("Machines API 200", "POST", exec, 200, restDeny("scro: x")),
			vec("Machines API 404", "POST", exec, 404, restDeny("scro: x")),
			vec("Machines API ask without its approval", "POST", exec, 403, fly.RESTErrorBody(fly.StatusApprovalPending, "scro: x", "")),
			vec("Machines API approval on a deny", "POST", exec, 403, fly.RESTErrorBody(fly.StatusDenied, "scro: x", apr)),
			vec("Machines API another status", "POST", exec, 403, fly.RESTErrorBody("forbidden", "scro: x", "")),
			vec("Machines API an extra member", "POST", exec, 403, []byte(`{"error":"scro: x","status":"scro_denied","x":1}`)),
			vec("GraphQL's envelope on the Machines API", "POST", exec, 403, gqlDeny("scro: x")),
			vec("no scro prefix", "POST", exec, 403, restDeny("denied")),
			vec("registry 401", "PUT", manifest, 401, fly.RegistryErrorBody("scro: x", "")),
			vec("registry another code", "PUT", manifest, 403, []byte(`{"errors":[{"code":"UNAUTHORIZED","message":"scro: x"}]}`)),
			vec("flaps' shape on the registry", "PUT", manifest, 403, restDeny("scro: x")),
		},
		Refusals: []flyVector{
			refusal("GraphQL, vault locked", "POST", gql, refVaultLocked),
			refusal("GraphQL, no allow rule", "GET", gql, refNotAllowed),
			refusal("Machines API, deny rule", "POST", "https://"+fly.MachinesHost+"/v1/apps/shop/deploy_token", refDenyRule),
			refusal("Machines API, vault locked", "POST", exec, refVaultLocked),
			refusal("REST, deny rule", "POST", "https://"+fly.APIHost+"/api/v1/sessions", refDenyRule),
			refusal("registry, vault locked", "PUT", manifest, refVaultLocked),
			refusal("registry, token expired or revoked", "PUT", manifest, refTokenInvalid),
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

// writeChunked writes a chunked body of n bytes of a repeating pattern to w,
// 1 MiB a chunk, and returns its SHA-256 in hex.
func writeChunked(w io.Writer, n int) (string, error) {
	chunk := bytes.Repeat([]byte("fly-layer-"), (1<<20)/10+1)[:1<<20]
	h := sha256.New()
	bw := bufio.NewWriterSize(w, 1<<16)
	for left := n; left > 0; left -= len(chunk) {
		c := chunk[:min(len(chunk), left)]
		h.Write(c)
		if _, err := io.WriteString(bw, strconv.FormatInt(int64(len(c)), 16)+"\r\n"); err != nil {
			return "", err
		}
		bw.Write(c)
		bw.WriteString("\r\n")
	}
	bw.WriteString("0\r\n\r\n")
	if err := bw.Flush(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// TestFlyStreamRoute: a registry blob upload's PATCH is a stream route. The
// proxy process asks the gate before it reads the body, with body_streamed,
// no body and no body SHA-256, and the request hash over "-" in its place;
// on allow it streams a body past the 64 MiB cap to the registry with the
// token as basic auth, and the connection serves the next request
// (docs/design/fly.md §7). A deny reaches a client still sending its body,
// and a client that waits for 100 Continue gets it only after the allow.
func TestFlyStreamRoute(t *testing.T) {
	t.Parallel()
	h, up := newFlyHarness(t)
	const size = DefaultMaxBodyBytes + 6<<20
	const target = "/v2/shop/blobs/uploads/0b1e-6f0c?_state=s1"
	conn, br := h.terminated(fly.RegistryHost + ":443")
	auth := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+flyOrg)) + "\r\n"
	if _, err := io.WriteString(conn, "PATCH "+target+" HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+
		"Content-Type: application/octet-stream\r\nContent-Range: 0-75497471\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	sum, err := writeChunked(conn, size)
	if err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, br, "PATCH"); r.status != http.StatusOK {
		t.Fatalf("PATCH: %d %q", r.status, r.body)
	}
	hit := up.received()[0]
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+flySecret))
	if hit.method != "PATCH" || hit.uri != target || hit.header.Get("Authorization") != want || hit.header.Get("Content-Range") != "0-75497471" ||
		hit.body != strconv.Itoa(size)+":"+sum {
		t.Fatalf("upstream %s %s %q, body %q", hit.method, hit.uri, hit.header.Get("Authorization"), hit.body)
	}
	call := h.authorizeCalls()[0].req
	if call["body_streamed"] != true || call["body_b64"] != "" || call["body_sha256"] != "" || call["body_truncated"] != true {
		t.Fatalf("authorize call %v", call)
	}
	// The connection serves the next request, a buffered one.
	if _, err := io.WriteString(conn, "GET /v2/ HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+"\r\n"); err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, br, "GET"); r.status != http.StatusOK || h.authorizeCalls()[1].req["body_streamed"] != false {
		t.Fatalf("GET after the stream: %d %q %v", r.status, r.body, h.authorizeCalls()[1].req["body_streamed"])
	}

	// Expect: 100-continue: the body goes only after the allow.
	conn, br = h.terminated(fly.RegistryHost + ":443")
	io.WriteString(conn, "PUT /v2/shop/blobs/uploads/0b1e?digest=sha256:00 HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+
		"Content-Length: 5\r\nExpect: 100-continue\r\n\r\n")
	if line, err := br.ReadString('\n'); err != nil || line != "HTTP/1.1 100 Continue\r\n" {
		t.Fatalf("100 Continue: %q %v", line, err)
	}
	br.ReadString('\n')
	io.WriteString(conn, "blob!")
	blob := sha256.Sum256([]byte("blob!"))
	if r := readResult(t, br, "PUT"); r.status != http.StatusOK || up.received()[2].body != "5:"+hex.EncodeToString(blob[:]) {
		t.Fatalf("PUT: %d %q, upstream %q", r.status, r.body, up.received()[2].body)
	}

	// A deny reaches a client that sends its body unasked; nothing goes upstream.
	deny := fly.RegistryErrorBody("scro: denied image.upload on shop: the policy denies it", "")
	h.setAuthorize(func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": "application/json", "body": string(deny), "pending_approval": false})
	})
	conn, br = h.terminated(fly.RegistryHost + ":443")
	io.WriteString(conn, "PATCH /v2/shop/blobs/uploads/u2 HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+"Transfer-Encoding: chunked\r\n\r\n")
	// The proxy process may close before the last chunk.
	go func() { _, _ = writeChunked(conn, 3<<20) }()
	if r := readResult(t, br, "PATCH"); r.status != http.StatusForbidden || r.body != string(deny) {
		t.Fatalf("deny: %d %q", r.status, r.body)
	}
	if n := len(up.received()); n != 3 {
		t.Fatalf("%d upstream requests", n)
	}
	h.checkLogs()
}

// TestFlyStreamRouteContentLengthAndEarlyResponse checks the two edges of
// streamedBody handoff to the upstream transport: a Content-Length stream
// request whose upstream replies before writeLoop finishes its trailing EOF
// check and Close must reuse the client connection without a race, and an
// early upstream response before the client finishes sending must reach the
// client and close the connection without racing on the request body.
func TestFlyStreamRouteContentLengthAndEarlyResponse(t *testing.T) {
	t.Parallel()
	h, up := newFlyHarness(t)
	auth := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+flyOrg)) + "\r\n"

	// Repeat Content-Length stream uploads followed by a buffered request on the
	// same connection to exercise writeLoop vs serveCredentialed completion.
	conn, br := h.terminated(fly.RegistryHost + ":443")
	for i := range 20 {
		if _, err := io.WriteString(conn, "PUT /v2/shop/blobs/uploads/0b1e?digest=sha256:00 HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+
			"Content-Length: 5\r\n\r\nblob!"); err != nil {
			t.Fatalf("iter %d write PUT: %v", i, err)
		}
		if r := readResult(t, br, "PUT"); r.status != http.StatusOK {
			t.Fatalf("iter %d PUT: %d %q", i, r.status, r.body)
		}
		if _, err := io.WriteString(conn, "GET /v2/ HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+"\r\n"); err != nil {
			t.Fatalf("iter %d write GET: %v", i, err)
		}
		if r := readResult(t, br, "GET"); r.status != http.StatusOK {
			t.Fatalf("iter %d GET after PUT: %d %q", i, r.status, r.body)
		}
	}
	// A zero-length stream upload leaves out.Body as http.NoBody and keeps the connection open.
	if _, err := io.WriteString(conn, "PUT /v2/shop/blobs/uploads/0b1e?digest=sha256:00 HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+
		"Content-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, br, "PUT empty"); r.status != http.StatusOK {
		t.Fatalf("empty PUT: %d %q", r.status, r.body)
	}
	if _, err := io.WriteString(conn, "GET /v2/ HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+"\r\n"); err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, br, "GET after empty PUT"); r.status != http.StatusOK {
		t.Fatalf("GET after empty PUT: %d %q", r.status, r.body)
	}
	conn.Close()

	// Early upstream response: upstream replies 401 without reading the body
	// while the client has sent only the first chunk of a chunked stream.
	up.mu.Lock()
	up.reply = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPatch {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`)
			return true
		}
		return false
	}
	up.mu.Unlock()
	conn, br = h.terminated(fly.RegistryHost + ":443")
	if _, err := io.WriteString(conn, "PATCH /v2/shop/blobs/uploads/early HTTP/1.1\r\nHost: "+fly.RegistryHost+"\r\n"+auth+
		"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"); err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, br, "PATCH early"); r.status != http.StatusUnauthorized {
		t.Fatalf("early PATCH: %d %q", r.status, r.body)
	}
	// The proxy must close the connection rather than reuse it with unread body bytes.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection stayed open after early upstream response: %v", err)
	}
	conn.Close()
}

// TestStreamedBodyDone checks streamedBody's synchronization between Read/Close
// on the transport goroutine and done on the handler goroutine.
func TestStreamedBodyDone(t *testing.T) {
	t.Parallel()
	t.Run("waits for close after EOF", func(t *testing.T) {
		pr, pw := io.Pipe()
		b := newStreamedBody(pr)
		go func() {
			pw.Write([]byte("blob!"))
			pw.Close()
		}()
		go func() {
			_, _ = io.Copy(io.Discard, b)
			_ = b.Close()
			_ = b.Close() // idempotent
		}()
		if !b.done(time.Second) {
			t.Fatal("done = false, want true")
		}
	})

	t.Run("closed before EOF", func(t *testing.T) {
		b := newStreamedBody(strings.NewReader("unread"))
		_ = b.Close()
		if b.done(time.Second) {
			t.Fatal("done = true before EOF, want false")
		}
	})

	t.Run("unclosed times out without reading concurrently", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		b := newStreamedBody(pr)
		reading := make(chan struct{})
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			close(reading)
			var buf [8]byte
			_, _ = b.Read(buf[:])
			_ = b.Close()
		}()
		<-reading
		if b.done(15 * time.Millisecond) {
			t.Fatal("done = true while Read still blocked, want false")
		}
		pw.Close()
		<-readDone
	})
}
