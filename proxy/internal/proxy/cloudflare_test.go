package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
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

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

var update = flag.Bool("update", false, "rewrite docs/testdata/cloudflare_denies.json, railway_denies.json and fly_denies.json")

const (
	cfHost = "api.cloudflare.com"
	cfAcct = "/client/v4/accounts/023e105f4ecef8ad9ca31a8372d0c353"
	// cfPlaceholder and cfGatedPlaceholder are the placeholders of
	// cloudflare-main and cloudflare-gated.
	cfPlaceholder      = "scro-cf-main"
	cfGatedPlaceholder = "scro-cf-gated"
)

// cfUpstream fakes api.cloudflare.com: it records each request and answers
// {"success":true}.
type cfUpstream struct {
	mu   sync.Mutex
	hits []upstreamHit
}

func (up *cfUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	up.mu.Lock()
	up.hits = append(up.hits, upstreamHit{method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
	up.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"success":true,"errors":[],"messages":[],"result":{}}`)
}

func (up *cfUpstream) received() []upstreamHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]upstreamHit(nil), up.hits...)
}

// newCloudflareHarness is newHarness with api.cloudflare.com sent to a fake,
// and cloudflare-main on the token: no gate, a bearer token on
// /client/v4/**, the deny rule of the preset's token create, and the
// placeholder cfPlaceholder. cloudflare-gated, the gate cloudflare with the
// placeholder cfGatedPlaceholder, is stored for setToken to add.
func newCloudflareHarness(t *testing.T) (*harness, *cfUpstream) {
	t.Helper()
	upCA, err := ca.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	up := &cfUpstream{}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return upCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(upCA.Certificate())
		c.Resolver = fakeResolver{cfHost: netip.MustParseAddr("127.0.0.1")}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	rules := []allowlist.Rule{{Host: cfHost, Methods: []string{"*"}, Path: "/client/v4/**"}}
	deny := []allowlist.Rule{{Host: cfHost, Methods: []string{"POST"}, Path: "/client/v4/user/tokens"}}
	inject := []store.Injection{{Host: cfHost, Scheme: store.SchemeBearer}}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "cloudflare-main", Allow: rules, Deny: deny, Inject: inject, Placeholder: cfPlaceholder},
		store.Credential{ID: "cloudflare-gated", Allow: rules, Deny: deny, Inject: inject, Placeholder: cfGatedPlaceholder,
			Gate: cloudflare.Gate, Group: cloudflare.Gate, Ciphertext: []byte("sealed cloudflare-gated")})
	h.state.secrets["cloudflare-main"] = []byte("cf-real-main-secret")
	h.state.secrets["cloudflare-gated"] = []byte("cf-real-gated-secret")
	tok := h.state.tokens[h.tokenID]
	tok.Credentials = append(tok.Credentials, "cloudflare-main")
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()
	return h, up
}

// cfDo sends one request to api.cloudflare.com with the placeholder of
// cloudflare-main as its bearer unless head sets Authorization.
func (h *harness) cfDo(method, target, head, body string) result {
	h.t.Helper()
	if !strings.Contains(strings.ToLower(head), "authorization:") {
		head += "Authorization: Bearer " + cfPlaceholder + "\r\n"
	}
	return h.awsDo(cfHost, method+" "+target+" HTTP/1.1\r\nHost: {host}\r\n"+head+"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
}

// checkCloudflareRefusal checks that r is kind in Cloudflare's v4 envelope.
func checkCloudflareRefusal(t *testing.T, r result, kind refusal) {
	t.Helper()
	spec := refusals[kind]
	var e struct {
		Success  *bool
		Errors   []cloudflare.Entry
		Messages []cloudflare.Entry
		Result   any
	}
	if r.status != spec.status || r.header.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(r.body), &e) != nil {
		t.Fatalf("got %d %q %q, want %d in Cloudflare's envelope", r.status, r.header.Get("Content-Type"), r.body, spec.status)
	}
	want := strings.SplitN(spec.reason, "{route}", 2)[0]
	if e.Success == nil || *e.Success || len(e.Errors) != 1 || e.Errors[0].Code != cloudflare.CodeDenied ||
		!strings.HasPrefix(e.Errors[0].Message, "scro: "+want) || e.Messages == nil || len(e.Messages) != 0 || e.Result != nil {
		t.Fatalf("refusal body %s", r.body)
	}
}

// TestCloudflarePassRoutes: an upload-token route goes upstream with the
// client's own Authorization, no credential and no gate call, for a token
// that may use a credential on the host and while the vault is open; any
// other route gets the credential.
func TestCloudflarePassRoutes(t *testing.T) {
	h, up := newCloudflareHarness(t)
	const jwt = "eyJ.upload.token"
	for _, target := range []string{
		cfAcct + "/workers/assets/upload?base64=true",
		cfAcct + "/workers/assets/upload/0123456789abcdef0123456789abcdef",
		"/client/v4/pages/assets/upload",
	} {
		r := h.cfDo("POST", target, "Authorization: Bearer "+jwt+"\r\nContent-Type: application/json\r\n", `{"a":1}`)
		hits := up.received()
		last := hits[len(hits)-1]
		if r.status != http.StatusOK || last.uri != target || last.header.Get("Authorization") != "Bearer "+jwt || last.body != `{"a":1}` {
			t.Fatalf("%s: %d %q, upstream %+v", target, r.status, r.body, last)
		}
	}
	// A route off the table, here the wrong query, gets the API token.
	if r := h.cfDo("POST", cfAcct+"/workers/assets/upload?base64=false", "Authorization: Bearer "+jwt+"\r\n", ""); r.status != http.StatusOK {
		t.Fatalf("status %d", r.status)
	}
	if hits := up.received(); hits[len(hits)-1].header.Get("Authorization") != "Bearer cf-real-main-secret" {
		t.Fatal("a route off the pass route table goes with the credential")
	}
	if n := len(h.authorizeCalls()); n != 0 {
		t.Fatalf("%d authorize calls", n)
	}
	// A token that may use no credential on the host gets no pass route.
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"github-main"} })
	checkCloudflareRefusal(t, h.cfDo("POST", "/client/v4/pages/assets/upload", "Authorization: Bearer "+jwt+"\r\n", ""), refNotAllowed)
	// A locked vault refuses a pass route as any request.
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"cloudflare-main"} })
	h.state.setUnlocked(false)
	checkCloudflareRefusal(t, h.cfDo("POST", "/client/v4/pages/assets/upload", "Authorization: Bearer "+jwt+"\r\n", ""), refVaultLocked)
}

// TestCloudflareEncodedSlash: a KV key's %2F passes in its segment and goes
// upstream as sent; a deny rule holds when a %2F stands for its "/".
func TestCloudflareEncodedSlash(t *testing.T) {
	h, up := newCloudflareHarness(t)
	key := cfAcct + "/storage/kv/namespaces/0f2ac74b498b48028cb68387c421e279/values/dir%2Fkey"
	if r := h.cfDo("GET", key, "", ""); r.status != http.StatusOK || up.received()[0].uri != key {
		t.Fatalf("KV key: %d %q", r.status, r.body)
	}
	checkCloudflareRefusal(t, h.cfDo("POST", "/client/v4/user%2Ftokens", "", "{}"), refDenyRule)
	checkCloudflareRefusal(t, h.cfDo("GET", cfAcct+"/storage/kv/namespaces/n/values/%2Fkey", "", ""), refNotAllowed)
}

// TestCloudflareHeaders: Cloudflare's declared headers go upstream and to the
// gate; any other cf-*, tus-* or upload-* header and an R2 key header are
// refused; a Content-Encoding passes only on an R2 object put.
func TestCloudflareHeaders(t *testing.T) {
	h, up := newCloudflareHarness(t)
	put := cfAcct + "/r2/buckets/assets/objects/dir/page.html"
	r := h.cfDo("PUT", put, "Content-Type: text/html\r\nContent-Encoding: gzip\r\nCache-Control: max-age=60\r\nContent-Disposition: inline\r\n"+
		"Content-Language: en\r\nExpires: Wed, 21 Oct 2026 07:28:00 GMT\r\nCf-R2-Jurisdiction: eu\r\nCf-R2-Storage-Class: Standard\r\n"+
		"Cf-R2-Data-Catalog-Check: true\r\nX-Other: dropped\r\n", "gzipped")
	if r.status != http.StatusOK {
		t.Fatalf("object put: %d %q", r.status, r.body)
	}
	got := up.received()[0].header
	for name, want := range map[string]string{"Content-Encoding": "gzip", "Cache-Control": "max-age=60", "Content-Disposition": "inline", "Content-Language": "en",
		"Expires": "Wed, 21 Oct 2026 07:28:00 GMT", "Cf-R2-Jurisdiction": "eu", "Cf-R2-Storage-Class": "Standard", "Cf-R2-Data-Catalog-Check": "true",
		"Authorization": "Bearer cf-real-main-secret", "X-Other": ""} {
		if got.Get(name) != want {
			t.Errorf("upstream %s = %q, want %q", name, got.Get(name), want)
		}
	}
	checkCloudflareRefusal(t, h.cfDo("POST", "/client/v4/zones/z/dns_records", "Content-Encoding: gzip\r\n", "x"), refCloudflareContentEncoding)
	checkCloudflareRefusal(t, h.cfDo("GET", "/client/v4/zones/z", "Cf-Access-Client-Secret: s\r\n", ""), refCloudflareHeader)
	checkCloudflareRefusal(t, h.cfDo("GET", cfAcct+"/logs/list", "R2-Secret-Access-Key: s\r\n", ""), refCloudflareR2Key)
	checkCloudflareRefusal(t, h.cfDo("GET", "/client/v4/zones/z", "Cf-R2-Jurisdiction: eu\r\nCf-R2-Jurisdiction: fedramp\r\n", ""), refDuplicateHeader)
	if n := len(up.received()); n != 1 {
		t.Fatalf("%d upstream requests, want the one object put", n)
	}

	// With the gate cloudflare the gate sees the declared headers, and
	// upstream exactly what the gate saw.
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"cloudflare-gated"} })
	r = h.cfDo("POST", cfAcct+"/stream", "Authorization: Bearer "+cfGatedPlaceholder+"\r\nTus-Resumable: 1.0.0\r\nUpload-Length: 9\r\nUpload-Creator: c\r\nX-Other: dropped\r\n", "")
	calls := h.authorizeCalls()
	if r.status != http.StatusOK || len(calls) != 1 {
		t.Fatalf("gated: %d %q, %d calls", r.status, r.body, len(calls))
	}
	sent, _ := calls[0].req["headers"].(map[string]any)
	if sent["tus-resumable"] != "1.0.0" || sent["upload-length"] != "9" || sent["upload-creator"] != "c" || sent["x-other"] != nil {
		t.Fatalf("authorize headers %v", sent)
	}
	if last := up.received()[1].header; last.Get("Upload-Creator") != "c" || last.Get("X-Other") != "" || last.Get("Authorization") != "Bearer cf-real-gated-secret" {
		t.Fatalf("upstream headers %v", last)
	}
}

// TestCloudflareGateDeny: a deny of the gate cloudflare in Cloudflare's
// envelope reaches the agent verbatim; one outside it fails closed.
func TestCloudflareGateDeny(t *testing.T) {
	h, up := newCloudflareHarness(t)
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"cloudflare-gated"} })
	body := cloudflare.ErrorBody(cloudflare.CodeApprovalPending, "scro: dns.record_delete on api.example.com is waiting for approval (approval apr_0123456789abcdef)",
		"apr_0123456789abcdef", "scro: approve at https://gate.example/approvals/apr_0123456789abcdef")
	deny := func(contentType string, b []byte) func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		return func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "status": 403, "content_type": contentType, "body": string(b), "pending_approval": true})
		}
	}
	h.setAuthorize(deny("application/json", body))
	r := h.cfDo("DELETE", "/client/v4/zones/z/dns_records/r", "Authorization: Bearer "+cfGatedPlaceholder+"\r\n", "")
	if r.status != http.StatusForbidden || r.body != string(body) {
		t.Fatalf("got %d %q", r.status, r.body)
	}
	h.setAuthorize(deny("application/json", []byte(`{"message":"scro: no"}`)))
	checkCloudflareRefusal(t, h.cfDo("DELETE", "/client/v4/zones/z/dns_records/r", "Authorization: Bearer "+cfGatedPlaceholder+"\r\n", ""), refGateUnavailable)
	if n := len(up.received()); n != 0 {
		t.Fatalf("%d upstream requests", n)
	}
}

// TestCloudflarePlaceholderPick: of several Cloudflare credentials, gated or
// not, the one whose placeholder the request carries is the one candidate,
// so the gate cloudflare sees one; with none carried the request is refused.
func TestCloudflarePlaceholderPick(t *testing.T) {
	h, up := newCloudflareHarness(t)
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"cloudflare-main", "cloudflare-gated"} })
	if r := h.cfDo("GET", "/client/v4/zones", "", ""); r.status != http.StatusOK || len(h.authorizeCalls()) != 0 ||
		up.received()[0].header.Get("Authorization") != "Bearer cf-real-main-secret" {
		t.Fatalf("the ungated credential: %d %q", r.status, r.body)
	}
	r := h.cfDo("GET", "/client/v4/zones", "Authorization: Bearer "+cfGatedPlaceholder+"\r\n", "")
	calls := h.authorizeCalls()
	if r.status != http.StatusOK || len(calls) != 1 {
		t.Fatalf("the gated credential: %d %q", r.status, r.body)
	}
	if ids, _ := calls[0].req["credential_ids"].([]any); len(ids) != 1 || ids[0] != "cloudflare-gated" {
		t.Fatalf("candidates %v", calls[0].req["credential_ids"])
	}
	checkCloudflareRefusal(t, h.cfDo("GET", "/client/v4/zones", "Authorization: Bearer other\r\n", ""), refSeveralCredentials)
}

// TestCloudflareGatedBesideUngated (C315, C348): one capability token holds
// a Cloudflare credential from the preset, which carries the gate cloudflare,
// and one stored before the preset named the gate, which carries none. Each
// placeholder reaches its own credential: the ungated one attaches with no
// gate call, the gated one after the gate allows it as the one candidate.
func TestCloudflareGatedBesideUngated(t *testing.T) {
	h, up := newCloudflareHarness(t)
	cf := presets.Cloudflare()
	if cf.Gate != cloudflare.Gate {
		t.Fatalf("the preset cloudflare carries gate %q", cf.Gate)
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds,
		store.Credential{ID: "cloudflare-before", Allow: cf.Allow, Deny: cf.Deny, Inject: cf.Inject, Placeholder: "scro-cf-before"},
		store.Credential{ID: "cloudflare-preset", Allow: cf.Allow, Deny: cf.Deny, Inject: cf.Inject, Placeholder: "scro-cf-preset",
			Gate: cf.Gate, Group: cf.Gate, Ciphertext: []byte("sealed cloudflare-preset")})
	h.state.secrets["cloudflare-before"] = []byte("cf-real-before-secret")
	h.state.secrets["cloudflare-preset"] = []byte("cf-real-preset-secret")
	h.state.mu.Unlock()
	h.setToken(func(tok *store.Token) { tok.Credentials = []string{"cloudflare-before", "cloudflare-preset"} })

	if r := h.cfDo("GET", "/client/v4/zones", "Authorization: Bearer scro-cf-before\r\n", ""); r.status != http.StatusOK || len(h.authorizeCalls()) != 0 ||
		up.received()[0].header.Get("Authorization") != "Bearer cf-real-before-secret" {
		t.Fatalf("the ungated credential: %d %q", r.status, r.body)
	}
	r := h.cfDo("GET", "/client/v4/zones", "Authorization: Bearer scro-cf-preset\r\n", "")
	calls := h.authorizeCalls()
	if r.status != http.StatusOK || len(calls) != 1 || up.received()[1].header.Get("Authorization") != "Bearer cf-real-preset-secret" {
		t.Fatalf("the gated credential: %d %q", r.status, r.body)
	}
	if ids, _ := calls[0].req["credential_ids"].([]any); len(ids) != 1 || ids[0] != "cloudflare-preset" || calls[0].req["gate"] != cloudflare.Gate {
		t.Fatalf("authorize call %v", calls[0].req)
	}
}

// cfVector is one body of docs/testdata/cloudflare_denies.json.
type cfVector struct {
	Name        string `json:"name"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
}

// TestCloudflareVectors writes and checks docs/testdata/cloudflare_denies.json:
// the gate cloudflare's denies the proxy process accepts and one refusal per
// rule, which internal/gate TestCloudflareDenyVectors runs, and the proxy
// process's own refusals on api.cloudflare.com as it writes them.
func TestCloudflareVectors(t *testing.T) {
	const path = "../../docs/testdata/cloudflare_denies.json"
	const apr = "apr_0123456789abcdef"
	vec := func(name string, status int, body []byte) cfVector {
		return cfVector{name, status, "application/json", string(body)}
	}
	deny := func(msg string) []byte { return cloudflare.ErrorBody(cloudflare.CodeDenied, msg, "") }
	refusal := func(name string, kind refusal, req *http.Request) cfVector {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		writeRefusal(bw, req, kind, kind.message(req), &session{cloudflare: true})
		bw.Flush()
		resp, err := http.ReadResponse(bufio.NewReader(&buf), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return cfVector{name, resp.StatusCode, resp.Header.Get("Content-Type"), string(b)}
	}
	dnsDelete, _ := http.NewRequest(http.MethodDelete, "https://api.cloudflare.com/client/v4/zones/z/dns_records/r", nil)
	dnsDelete.RequestURI = "/client/v4/zones/z/dns_records/r"
	f := struct {
		Comment  string     `json:"comment"`
		Accepted []cfVector `json:"accepted"`
		Refused  []cfVector `json:"refused"`
		Refusals []cfVector `json:"refusals"`
	}{
		Comment: "Cloudflare's v4 error envelope on api.cloudflare.com (docs/formats.md \"Deny shapes\", docs/design/cloudflare.md §7.4). accepted: denies of the gate cloudflare the proxy process passes to the agent, byte for byte as cloudflare.ErrorBody writes them, which the gate's deny answers must produce. refused: one deny per rule the proxy process fails closed on, with 503. refusals: the proxy process's own refusals there. internal/proxy TestCloudflareVectors writes this file (go test ./internal/proxy -run TestCloudflareVectors -update); internal/gate TestCloudflareDenyVectors runs accepted and refused.",
		Accepted: []cfVector{
			vec("policy deny", 403, deny("scro: denied dns.record_delete on api.example.com (example.com): the policy denies it")),
			vec("locked", 403, deny("scro: denied token.create on account 023e105f4ecef8ad9ca31a8372d0c353: the action is locked and no policy can allow it")),
			vec("ask refusal", 403, cloudflare.ErrorBody(cloudflare.CodeApprovalPending,
				"scro: dns.record_delete on api.example.com (example.com) is waiting for approval (approval "+apr+"); run scro approval wait "+apr+", then send the request again",
				apr, "scro: approve at https://gate.example.com/approvals/"+apr)),
			vec("unclassified", 400, deny("scro: denied: the gate cloudflare does not know this route <x> & \"y\"")),
		},
		Refused: []cfVector{
			vec("429", 429, deny("scro: x")),
			vec("5xx", 503, deny("scro: x")),
			{"text/plain", 403, "text/plain", string(deny("scro: x"))},
			vec("ask without its approval", 403, cloudflare.ErrorBody(cloudflare.CodeApprovalPending, "scro: x", "")),
			vec("meta on a deny", 403, cloudflare.ErrorBody(cloudflare.CodeDenied, "scro: x", apr)),
			vec("another code", 403, cloudflare.ErrorBody(10000, "scro: x", "")),
			vec("no scro prefix", 403, deny("denied")),
			vec("a note with no scro prefix", 403, cloudflare.ErrorBody(cloudflare.CodeDenied, "scro: x", "", "Approve at https://gate.example.com/")),
			vec("two errors", 403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"},{"code":9403,"message":"scro: y"}],"messages":[],"result":null}`)),
			vec("success true", 403, []byte(`{"success":true,"errors":[{"code":9403,"message":"scro: x"}],"messages":[],"result":null}`)),
			vec("an extra member", 403, []byte(`{"success":false,"errors":[{"code":9403,"message":"scro: x"}],"messages":[],"result":null,"x":1}`)),
		},
		Refusals: []cfVector{
			refusal("vault locked", refVaultLocked, dnsDelete),
			refusal("a deny rule", refDenyRule, dnsDelete),
			refusal("an undeclared header", refCloudflareHeader, dnsDelete),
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
	for _, v := range f.Refusals {
		var e struct{ Errors []cloudflare.Entry }
		if json.Unmarshal([]byte(v.Body), &e) != nil || v.Body != string(deny(e.Errors[0].Message)) {
			t.Errorf("refusal %s is not the envelope", v.Name)
		}
	}
}
