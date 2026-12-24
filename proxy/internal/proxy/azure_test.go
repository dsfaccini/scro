package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	azureVaultHost    = "my-vault.vault.azure.net"
	azureOtherVault   = "other-vault.vault.azure.net"
	azureTenant       = "11111111-2222-3333-4444-555555555555"
	azureClient       = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	azurePlaceholder  = "scro-azure-main"
	azureSecret       = "test~client.secret"
	azureSubscription = "/subscriptions/99999999-2222-3333-4444-555555555555"
	azureTokenPath    = "/" + azureTenant + "/oauth2/v2.0/token"
	azureBearer       = "Authorization: Bearer " + azurePlaceholder + "\r\n"
)

// azureUpstream fakes Entra, Resource Manager and Key Vault: the token
// endpoint answers azure-main's root with a token that names the scope, or
// with status when set; every other host echoes the Authorization it received
// and the client secret, unless answer is set.
type azureUpstream struct {
	mu          sync.Mutex
	hits        []googleHit
	tokenStatus int
	answer      string
	onToken     func()
}

func (up *azureUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	up.mu.Lock()
	up.hits = append(up.hits, googleHit{host: r.Host, method: r.Method, uri: r.RequestURI, header: r.Header.Clone(), body: string(body)})
	answer, status, onToken := up.answer, up.tokenStatus, up.onToken
	up.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Host == azure.TokenHost && r.Method == http.MethodPost:
		if onToken != nil {
			onToken()
		}
		form, _ := url.ParseQuery(string(body))
		if status == 0 && (r.URL.Path != azureTokenPath || form.Get("client_id") != azureClient || form.Get("client_secret") != azureSecret) {
			status = http.StatusUnauthorized
		}
		if status != 0 {
			w.WriteHeader(status)
			io.WriteString(w, `{"error":"invalid_client"}`)
			return
		}
		scope, _ := url.Parse(form.Get("scope"))
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3599,"access_token":"eyJ.real.%s"}`, scope.Host)
	case answer != "":
		io.WriteString(w, answer)
	case r.Header.Get("Authorization") == "":
		w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/`+azureTenant+`", resource="https://vault.azure.net"`)
		w.WriteHeader(http.StatusUnauthorized)
	default:
		fmt.Fprintf(w, `{"auth":%q,"echo":%q}`, r.Header.Get("Authorization"), azureSecret)
	}
}

// received returns the requests to host, or every one for "".
func (up *azureUpstream) received(host string) []googleHit {
	up.mu.Lock()
	defer up.mu.Unlock()
	var out []googleHit
	for _, hit := range up.hits {
		if host == "" || hit.host == host {
			out = append(out, hit)
		}
	}
	return out
}

func (up *azureUpstream) set(change func(*azureUpstream)) {
	up.mu.Lock()
	defer up.mu.Unlock()
	change(up)
}

// azureResolver resolves Azure's hosts to loopback.
type azureResolver struct{ Resolver }

func (r azureResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if _, ok := azure.Lookup(host); ok || azure.IsToken(host) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return r.Resolver.LookupNetIP(ctx, network, host)
}

// newAzureHarness is newHarness with Azure's hosts sent to a fake, and
// azure-main stored for the harness's token: gate azure, azure_oauth on
// Resource Manager, my-vault and the token host, a client secret root.
func newAzureHarness(t *testing.T) (*harness, *azureUpstream) {
	t.Helper()
	aCA := sharedUpstreamCA(t)
	up := &azureUpstream{}
	srv := httptest.NewUnstartedServer(up)
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return aCA.Leaf(hello.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	h := newHarness(t, func(c *Config) {
		c.UpstreamRoots.AddCert(aCA.Certificate())
		c.Resolver = azureResolver{c.Resolver}
		var d net.Dialer
		c.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(address); port == "443" {
				address = addr
			}
			return d.DialContext(ctx, network, address)
		}
	})
	c := store.Credential{ID: "azure-main", Gate: azure.Gate, Placeholder: azurePlaceholder}
	for _, r := range []allowlist.Rule{
		{Host: azure.ARMHost, Methods: []string{"*"}, Path: "/**"},
		{Host: azureVaultHost, Methods: []string{"*"}, Path: "/**"},
		{Host: azure.TokenHost, Methods: []string{"POST"}, Path: "/*/oauth2/v2.0/token"},
	} {
		c.Allow = append(c.Allow, r)
		c.Inject = append(c.Inject, store.Injection{Host: r.Host, Scheme: store.SchemeAzureOAuth})
	}
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, c)
	h.state.secrets["azure-main"] = []byte(`{"tenant_id":"` + azureTenant + `","client_id":"` + azureClient + `","client_secret":"` + azureSecret + `"}`)
	h.state.mu.Unlock()
	h.setToken(func(tok *store.Token) { tok.Credentials = append(tok.Credentials, "azure-main") })
	return h, up
}

func azureMessage(t *testing.T, r result) (code, message string) {
	t.Helper()
	var e struct {
		Error struct{ Code, Message string }
	}
	if r.header.Get("Content-Type") != "application/json" || json.Unmarshal([]byte(r.body), &e) != nil {
		t.Fatalf("got %d %q, want Azure's error shape", r.status, r.body)
	}
	return e.Error.Code, e.Error.Message
}

// checkAzureRefusal checks that r is kind in Azure's error shape, up to the
// first value kind's reason fills in.
func checkAzureRefusal(t *testing.T, r result, kind refusal) {
	t.Helper()
	spec := refusals[kind]
	code, msg := azureMessage(t, r)
	want, _, _ := strings.Cut(spec.reason, "{")
	if r.status != spec.status || code != azure.CodeDenied || !strings.HasPrefix(msg, "scro: "+want) {
		t.Fatalf("got %d %s, want %d %q", r.status, r.body, spec.status, want)
	}
}

func checkEntraRefusal(t *testing.T, r result, kind refusal, code string) {
	t.Helper()
	spec := refusals[kind]
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if r.status != spec.status || json.Unmarshal([]byte(r.body), &e) != nil || e.Error != code || !strings.HasPrefix(e.Description, "scro: "+strings.SplitN(spec.reason, "{", 2)[0]) {
		t.Fatalf("got %d %q, want %d %s in OAuth's shape", r.status, r.body, spec.status, code)
	}
}

func azureGrant(secret, scope string) string {
	body := url.Values{"client_id": {azureClient}, "grant_type": {"client_credentials"}, "client_info": {"1"}, "client_secret": {secret}, "scope": {scope}}.Encode()
	return formPost(azureTokenPath, body)
}

func formPost(path, body string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n" + body
}

func TestAzureTokenEndpointAnswer(t *testing.T) {
	t.Parallel()
	h, up := newAzureHarness(t)
	const armScope = "https://management.core.windows.net//.default"
	for _, scope := range []string{armScope, "https://management.azure.com/.default", "https://vault.azure.net/.default"} {
		r := h.awsDo(azure.TokenHost, azureGrant(azurePlaceholder, scope))
		if r.status != http.StatusOK || r.body != string(azure.TokenAnswer(azurePlaceholder)) {
			t.Fatalf("%s: answer %d %q", scope, r.status, r.body)
		}
	}
	graph := h.awsDo(azure.TokenHost, azureGrant(azurePlaceholder, "https://graph.microsoft.com/.default"))
	checkEntraRefusal(t, graph, refAzureScope, "invalid_scope")
	if !strings.Contains(graph.body, "do not run az login") {
		t.Fatalf("the scope refusal %s does not say to leave az login", graph.body)
	}
	real := h.awsDo(azure.TokenHost, azureGrant("abc8Q~realsecret", armScope))
	checkEntraRefusal(t, real, refAzureRealSecret, "invalid_client")
	if strings.Contains(real.body, "realsecret") {
		t.Fatal("the refusal echoes the client secret")
	}
	checkEntraRefusal(t, h.awsDo(azure.TokenHost, azureGrant("scro-azure-stale", armScope)), refAzureToken, "invalid_request")
	for name, req := range map[string]string{
		"refresh token": formPost(azureTokenPath, "grant_type=refresh_token&refresh_token=x&scope=y"),
		"device code":   formPost("/"+azureTenant+"/oauth2/v2.0/devicecode", "client_id=x"),
		"v1 endpoint":   formPost("/"+azureTenant+"/oauth2/token", "grant_type=client_credentials"),
		"authorize":     "GET /common/oauth2/v2.0/authorize HTTP/1.1\r\nHost: {host}\r\n\r\n",
	} {
		t.Log(name)
		checkEntraRefusal(t, h.awsDo(azure.TokenHost, req), refAzureToken, "invalid_request")
	}
	if len(up.received("")) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatal("a token request reached Entra or the gate")
	}
	r := h.awsDo(azure.TokenHost, "GET /"+azureTenant+"/v2.0/.well-known/openid-configuration HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer "+azurePlaceholder+"\r\n\r\n")
	if hits := up.received(azure.TokenHost); r.status != http.StatusUnauthorized || len(hits) != 1 || hits[0].header.Get("Authorization") != "" {
		t.Fatalf("discovery: %d, upstream %+v", r.status, hits)
	}
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	checkEntraRefusal(t, h.awsDo(azure.TokenHost, azureGrant(azurePlaceholder, armScope)), refVaultLocked, "temporarily_unavailable")
}

func TestAzureAttachesTokenAndScrubs(t *testing.T) {
	t.Parallel()
	h, up := newAzureHarness(t)
	arm := "GET " + azureSubscription + "/resourcegroups?api-version=2022-12-01 HTTP/1.1\r\nHost: {host}\r\n" + azureBearer +
		"CommandName: group list\r\nParameterSetName: --debug\r\nx-ms-client-request-id: r-1\r\nx-ms-other: dropped\r\n\r\n"
	r := h.awsDo(azure.ARMHost, arm)
	if r.status != http.StatusOK || strings.Contains(r.body, "eyJ.real") || strings.Contains(r.body, azureSecret) || strings.Count(r.body, "[scro:redacted]") != 2 {
		t.Fatalf("answer %d %s", r.status, r.body)
	}
	hits := up.received(azure.ARMHost)
	if len(hits) != 1 || hits[0].header.Get("Authorization") != "Bearer eyJ.real.management.azure.com" || hits[0].header.Get("CommandName") != "group list" ||
		hits[0].header.Get("x-ms-client-request-id") != "r-1" || hits[0].header.Get("x-ms-other") != "" {
		t.Fatalf("upstream got %+v", hits)
	}
	r = h.awsDo(azureVaultHost, "GET /secrets/db?api-version=7.4 HTTP/1.1\r\nHost: {host}\r\n"+azureBearer+"\r\n")
	if hits := up.received(azureVaultHost); r.status != http.StatusOK || len(hits) != 1 || hits[0].header.Get("Authorization") != "Bearer eyJ.real.vault.azure.net" {
		t.Fatalf("vault: %d, upstream %+v", r.status, hits)
	}
	calls := h.authorizeCalls()
	if len(calls) != 2 || calls[0].req["gate"] != azure.Gate || calls[0].req["signing"] != nil || calls[0].req["url"] != "https://"+azure.ARMHost+azureSubscription+"/resourcegroups?api-version=2022-12-01" {
		t.Fatalf("authorize calls %+v", calls)
	}
	headers, _ := json.Marshal(calls[0].req["headers"])
	if string(headers) != `{"commandname":"group list","parametersetname":"--debug","user-agent":"","x-ms-client-request-id":"r-1"}` &&
		string(headers) != `{"commandname":"group list","parametersetname":"--debug","x-ms-client-request-id":"r-1"}` {
		t.Fatalf("authorize headers %s", headers)
	}
	h.awsDo(azure.ARMHost, arm)
	if n := len(up.received(azure.TokenHost)); n != 2 {
		t.Fatalf("%d exchanges, want one per audience", n)
	}
	h.proxy.DropAzureTokens()
	h.awsDo(azure.ARMHost, arm)
	if n := len(up.received(azure.TokenHost)); n != 3 {
		t.Fatalf("%d exchanges, want 3 after DropAzureTokens", n)
	}
}

// TestAzureBodyPreview: the gate gets the first 1 MiB of a template, and is
// told when that is not all of it.
func TestAzureBodyPreview(t *testing.T) {
	t.Parallel()
	h, _ := newAzureHarness(t)
	for _, size := range []int{gate.AzureBodyPreviewLimit, gate.AzureBodyPreviewLimit + 1} {
		h.awsDo(azure.ARMHost, "PUT "+azureSubscription+"/x?api-version=1 HTTP/1.1\r\nHost: {host}\r\n"+azureBearer+
			"Content-Type: application/json\r\nContent-Length: "+fmt.Sprint(size)+"\r\n\r\n"+strings.Repeat("x", size))
		calls := h.authorizeCalls()
		req := calls[len(calls)-1].req
		preview, _ := req["body_b64"].(string)
		b, err := base64.RawURLEncoding.DecodeString(preview)
		if err != nil || len(b) != gate.AzureBodyPreviewLimit || req["body_truncated"] != (size > gate.AzureBodyPreviewLimit) {
			t.Fatalf("%d bytes: preview %d, truncated %v, %v", size, len(b), req["body_truncated"], err)
		}
	}
}

func TestAzureRefusals(t *testing.T) {
	t.Parallel()
	h, up := newAzureHarness(t)
	get := func(query, headers string) result {
		return h.awsDo(azure.ARMHost, "GET "+azureSubscription+query+" HTTP/1.1\r\nHost: {host}\r\n"+headers+"\r\n")
	}
	const aux = "x-ms-authorization-auxiliary: Bearer other\r\n"
	checkAzureRefusal(t, get("", "Authorization: Bearer eyJ.own.login\r\n"), refAzureBearer)
	checkAzureRefusal(t, get("", azureBearer+aux), refAzureAuxiliary)
	checkAzureRefusal(t, get("", aux), refAzureAuxiliary)
	checkAzureRefusal(t, get("?sv=2022-11-02&sig=abc", azureBearer), refAzureQueryAuth)
	checkAzureRefusal(t, get("?SIG=abc", ""), refAzureQueryAuth)
	checkAzureRefusal(t, get("?api-version=1&api-version=2", azureBearer), refAzureQuery)
	checkAzureRefusal(t, get("", azureBearer+"X-HTTP-Method-Override: DELETE\r\n"), refMethodOverride)
	checkAzureRefusal(t, get("", "X-HTTP-Method-Override: DELETE\r\n"), refMethodOverride)
	checkAzureRefusal(t, get("", azureBearer+"Content-Encoding: gzip\r\n"), refAzureContentEncoding)
	if len(up.received("")) != 0 || len(h.authorizeCalls()) != 0 {
		t.Fatal("a refused request reached Azure or the gate")
	}
	up.set(func(up *azureUpstream) { up.tokenStatus = http.StatusUnauthorized })
	r := get("", azureBearer)
	checkAzureRefusal(t, r, refAzureRootRefused)
	if _, msg := azureMessage(t, r); !strings.Contains(msg, "scro key replace azure-main") {
		t.Fatalf("message %q does not name the command", msg)
	}
	// Drops the held refusal too, which stands for a minute.
	h.proxy.DropAzureTokens()
	up.set(func(up *azureUpstream) { up.tokenStatus = http.StatusInternalServerError })
	checkAzureRefusal(t, get("", azureBearer), refAzureExchange)
}

// TestAzureLockDuringExchange: a lock while Entra answers drops the token, and
// nothing goes to Azure.
func TestAzureLockDuringExchange(t *testing.T) {
	t.Parallel()
	h, up := newAzureHarness(t)
	up.set(func(up *azureUpstream) { up.onToken = h.proxy.DropAzureTokens })
	r := h.awsDo(azure.ARMHost, "GET "+azureSubscription+" HTTP/1.1\r\nHost: {host}\r\n"+azureBearer+"\r\n")
	checkAzureRefusal(t, r, refVaultReopened)
	if n := len(up.received(azure.ARMHost)); n != 0 {
		t.Fatalf("%d requests reached Azure", n)
	}
}

// TestAzureUncredentialed: the first request of a Key Vault client carries no
// token, and gets the vault's own challenge.
func TestAzureUncredentialed(t *testing.T) {
	t.Parallel()
	h, up := newAzureHarness(t)
	r := h.awsDo(azureVaultHost, "GET /secrets/db?api-version=7.4 HTTP/1.1\r\nHost: {host}\r\n\r\n")
	if r.status != http.StatusUnauthorized || !strings.Contains(r.header.Get("WWW-Authenticate"), "vault.azure.net") || len(h.authorizeCalls()) != 0 || len(up.received(azure.TokenHost)) != 0 {
		t.Fatalf("got %d %v", r.status, r.header)
	}
}

// TestAzureUnnamedVault: a placeholder sent to a vault the credential does not
// name is refused with the way to add it; any other request there goes as a
// blind tunnel would carry it.
func TestAzureUnnamedVault(t *testing.T) {
	t.Parallel()
	h, up := newAzureHarness(t)
	get := func(auth string) result {
		return h.awsDo(azureOtherVault, "GET /secrets/db?api-version=7.4 HTTP/1.1\r\nHost: {host}\r\n"+auth+"X-Own: kept\r\n\r\n")
	}
	r := get(azureBearer)
	checkAzureRefusal(t, r, refAzureUnnamedVault)
	_, msg := azureMessage(t, r)
	for _, want := range []string{"Key Vault other-vault;", "azure-main", "* other-vault.vault.azure.net/**", "other-vault.vault.azure.net azure_oauth"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if len(up.received("")) != 0 {
		t.Fatal("the placeholder reached Azure")
	}
	if r := get(""); r.status != http.StatusUnauthorized {
		t.Fatalf("no token: %d %s", r.status, r.body)
	}
	h.state.mu.Lock()
	h.state.unlocked = false
	h.state.mu.Unlock()
	if r := get("Authorization: Bearer eyJ.own.login\r\n"); r.status != http.StatusOK {
		t.Fatalf("own login: %d %s", r.status, r.body)
	}
	hits := up.received(azureOtherVault)
	if len(hits) != 2 || hits[1].header.Get("Authorization") != "Bearer eyJ.own.login" || hits[1].header.Get("X-Own") != "kept" || len(h.authorizeCalls()) != 0 {
		t.Fatalf("upstream got %+v", hits)
	}
}

// TestAzureHostsTunnelForOtherTokens: a token that may use no azure credential
// gets a blind tunnel to Azure's hosts.
func TestAzureHostsTunnelForOtherTokens(t *testing.T) {
	t.Parallel()
	h, _ := newAzureHarness(t)
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	h.state.mu.Unlock()
	other := tok
	other.Credentials = nil
	for _, host := range []string{azure.ARMHost, azure.TokenHost, azureVaultHost, azureOtherVault} {
		for name, c := range map[string]struct {
			tok  store.Token
			want route
		}{"azure-main": {tok, routeCredentialed}, "none": {other, routeTunnel}} {
			if s, err := h.proxy.newSession(host+":443", c.tok); err != nil || s.route != c.want {
				t.Errorf("%s with %s: route %v %v", host, name, s.route, err)
			}
		}
	}
}

func TestAzureMintGuard(t *testing.T) {
	t.Parallel()
	h, up := newAzureHarness(t)
	do := func(method, path string) result {
		return h.awsDo(azure.ARMHost, method+" "+azureSubscription+path+"?api-version=1 HTTP/1.1\r\nHost: {host}\r\n"+azureBearer+"Content-Length: 0\r\n\r\n")
	}
	const live = `{"properties":{"osProfile":{"adminPassword":"hunter2hunter2"}}}`
	up.set(func(up *azureUpstream) { up.answer = live })
	r := do("GET", "/vm")
	checkAzureRefusal(t, r, refAzureMintGuard)
	if _, msg := azureMessage(t, r); !strings.Contains(msg, "adminPassword") || strings.Contains(r.body, "hunter2") {
		t.Fatalf("refusal %s", r.body)
	}
	// The person approved the call that returns keys.
	if r := do("POST", "/listKeys"); r.body != live {
		t.Fatalf("listKeys: %d %s", r.status, r.body)
	}
	masked := `{"properties":{"osProfile":{"adminPassword":null}}}`
	up.set(func(up *azureUpstream) { up.answer = masked })
	if r := do("GET", "/vm"); r.body != masked {
		t.Fatalf("null member: %d %s", r.status, r.body)
	}
	up.set(func(up *azureUpstream) { up.answer = string(bytes.Repeat([]byte(" "), MintGuardMaxBytes+1)) })
	checkAzureRefusal(t, do("GET", "/vm"), refMintGuardTooLarge)
}
