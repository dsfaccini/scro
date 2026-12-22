package azure

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	tenant = "11111111-2222-3333-4444-555555555555"
	client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

func newKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var sharedKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func keyPEM(t *testing.T, k *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func certPEM(t *testing.T, k *rsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "scro"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func rootJSON(t *testing.T, m map[string]string) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRoot(t *testing.T) {
	k := sharedKey()
	cert := certPEM(t, k)
	pkcs1 := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	good := map[string]struct {
		root map[string]string
		kind Kind
	}{
		"client secret":        {map[string]string{"tenant_id": tenant, "client_id": strings.ToUpper(client), "client_secret": "s~e.c_r-et"}, KindClientSecret},
		"create-for-rbac keys": {map[string]string{"appId": client, "displayName": "x", "password": "s3", "tenant": tenant}, KindClientSecret},
		"certificate":          {map[string]string{"tenant_id": tenant, "client_id": client, "private_key": keyPEM(t, k), "certificate": cert}, KindCertificate},
		"PKCS #1 key":          {map[string]string{"tenant_id": tenant, "client_id": client, "private_key": pkcs1, "certificate": cert}, KindCertificate},
	}
	for name, c := range good {
		r, err := ParseRoot(rootJSON(t, c.root))
		if err != nil || r.Kind != c.kind || r.TenantID != tenant || r.ClientID != client {
			t.Errorf("%s: %v %v", name, r.Kind, err)
		}
		if want := map[Kind]int{KindClientSecret: 1, KindCertificate: 0}[c.kind]; len(r.Secrets()) != want {
			t.Errorf("%s: %d scrubbed secrets, want %d", name, len(r.Secrets()), want)
		}
	}
	bad := map[string]map[string]string{
		"no tenant":        {"client_id": client, "client_secret": "s"},
		"tenant a domain":  {"tenant_id": "contoso.onmicrosoft.com", "client_id": client, "client_secret": "s"},
		"tenant with path": {"tenant_id": tenant + "/x", "client_id": client, "client_secret": "s"},
		"no client":        {"tenant_id": tenant, "client_secret": "s"},
		"no secret":        {"tenant_id": tenant, "client_id": client},
		"empty secret":     {"tenant_id": tenant, "client_id": client, "client_secret": ""},
		"secret newline":   {"tenant_id": tenant, "client_id": client, "client_secret": "a\nb"},
		"two secrets":      {"tenant_id": tenant, "client_id": client, "client_secret": "a", "password": "b"},
		"both kinds":       {"tenant_id": tenant, "client_id": client, "client_secret": "a", "private_key": keyPEM(t, k), "certificate": cert},
		"no certificate":   {"tenant_id": tenant, "client_id": client, "private_key": keyPEM(t, k)},
		"no key":           {"tenant_id": tenant, "client_id": client, "certificate": cert},
		"other key":        {"tenant_id": tenant, "client_id": client, "private_key": keyPEM(t, newKey(t, 2048)), "certificate": cert},
		"chain":            {"tenant_id": tenant, "client_id": client, "private_key": keyPEM(t, k), "certificate": cert + cert},
	}
	for name, m := range bad {
		if _, err := ParseRoot(rootJSON(t, m)); !errors.Is(err, ErrRoot) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	for _, s := range []string{"", "null", "[]", `{"tenant_id":1}`, "{} {}", strings.Repeat(" ", MaxRootBytes+1)} {
		if _, err := ParseRoot([]byte(s)); !errors.Is(err, ErrRoot) {
			t.Errorf("%.20q: err = %v", s, err)
		}
	}
}

// fakeEntra answers the token endpoint and records each form.
type fakeEntra struct {
	t      *testing.T
	mu     sync.Mutex
	forms  []url.Values
	paths  []string
	status int
	hold   chan struct{}
	seen   chan struct{}
}

func (f *fakeEntra) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Error(err)
	}
	form, err := url.ParseQuery(string(b))
	if err != nil {
		f.t.Error(err)
	}
	f.mu.Lock()
	f.forms, f.paths = append(f.forms, form), append(f.paths, r.URL.Path)
	n, code := len(f.forms), f.status
	f.mu.Unlock()
	if f.hold != nil {
		close(f.seen)
		<-f.hold
	}
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	_, _ = io.WriteString(w, `{"token_type":"Bearer","expires_in":3599,"ext_expires_in":3599,"access_token":"eyJ.`+strings.Repeat("a", n)+`"}`)
}

func newExchanger(t *testing.T, f *fakeEntra, now *time.Time) *Exchanger {
	t.Helper()
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	x := NewExchanger(s.Client(), func() time.Time { return *now })
	x.URL = s.URL
	return x
}

func secretRoot(t *testing.T) Root {
	t.Helper()
	r, err := ParseRoot(rootJSON(t, map[string]string{"tenant_id": tenant, "client_id": client, "client_secret": "s3cret"}))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExchangeClientSecret(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeEntra{t: t}
	x := newExchanger(t, f, &now)
	get := func(a Audience) string {
		tok, err := x.Token(t.Context(), "c:1", a, secretRoot(t))
		if err != nil {
			t.Fatal(err)
		}
		return string(tok)
	}
	arm := get(AudienceARM)
	if get(AudienceARM) != arm || get(AudienceVault) == arm || len(f.forms) != 2 {
		t.Fatalf("%d exchanges; want one per audience", len(f.forms))
	}
	want := url.Values{"grant_type": {"client_credentials"}, "client_id": {client}, "client_secret": {"s3cret"}, "scope": {"https://management.azure.com/.default"}}
	if f.forms[0].Encode() != want.Encode() || f.paths[0] != "/"+tenant+"/oauth2/v2.0/token" {
		t.Fatalf("grant %v to %s", f.forms[0], f.paths[0])
	}
	if s := f.forms[1].Get("scope"); s != "https://vault.azure.net/.default" {
		t.Fatalf("vault scope %q", s)
	}
	now = now.Add(56 * time.Minute)
	if get(AudienceARM) == arm {
		t.Fatal("a due token was kept")
	}
}

// TestExchangeCertificate checks the assertion as Entra does: PS256 over the
// certificate's key, named by its SHA-256 thumbprint.
func TestExchangeCertificate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeEntra{t: t}
	x := newExchanger(t, f, &now)
	k := sharedKey()
	root, err := ParseRoot(rootJSON(t, map[string]string{"tenant_id": tenant, "client_id": client, "private_key": keyPEM(t, k), "certificate": certPEM(t, k)}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Token(t.Context(), "c:1", AudienceARM, root); err != nil {
		t.Fatal(err)
	}
	form := f.forms[0]
	if form.Has("client_secret") || form.Get("client_assertion_type") != assertionType {
		t.Fatalf("grant %v", form)
	}
	parts := strings.Split(form.Get("client_assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("assertion has %d parts", len(parts))
	}
	part := func(i int) []byte {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var header map[string]string
	if err := json.Unmarshal(part(0), &header); err != nil {
		t.Fatal(err)
	}
	thumb := sha256.Sum256(root.Certificate.Raw)
	if header["alg"] != "PS256" || header["x5t#S256"] != base64.RawURLEncoding.EncodeToString(thumb[:]) {
		t.Fatalf("header %v", header)
	}
	var claims struct {
		Aud, Iss, Sub, JTI string
		Nbf, Exp           int64
	}
	if err := json.Unmarshal(part(1), &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Aud != "https://login.microsoftonline.com/"+tenant+"/oauth2/v2.0/token" || claims.Iss != client || claims.Sub != client ||
		claims.JTI == "" || claims.Nbf != now.Unix() || claims.Exp != now.Unix()+300 {
		t.Fatalf("claims %+v", claims)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPSS(&k.PublicKey, crypto.SHA256, sum[:], part(2), &rsa.PSSOptions{SaltLength: 32}); err != nil {
		t.Fatal(err)
	}
}

func TestExchangeRefused(t *testing.T) {
	for code, want := range map[int]error{400: ErrRootRefused, 401: ErrRootRefused, 500: ErrExchange, 302: ErrExchange} {
		now := time.Unix(1_800_000_000, 0)
		x := newExchanger(t, &fakeEntra{t: t, status: code}, &now)
		_, err := x.Token(t.Context(), "c:1", AudienceARM, secretRoot(t))
		if !errors.Is(err, want) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("status %d: err = %v", code, err)
		}
	}
}

// TestLockDropsTokenInFlight: a lock during an exchange drops its token.
func TestLockDropsTokenInFlight(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeEntra{t: t, hold: make(chan struct{}), seen: make(chan struct{})}
	x := newExchanger(t, f, &now)
	root := secretRoot(t)
	done := make(chan error, 1)
	go func() {
		_, err := x.Token(context.Background(), "c:1", AudienceARM, root)
		done <- err
	}()
	<-f.seen
	x.Clear()
	close(f.hold)
	if err := <-done; !errors.Is(err, ErrCleared) {
		t.Fatalf("err = %v", err)
	}
	if n := x.sf.Len(); n != 0 {
		t.Fatalf("%d tokens kept", n)
	}
}

func TestLookup(t *testing.T) {
	for host, want := range map[string]Row{
		"management.azure.com":      {Audience: AudienceARM},
		"management.azure.com:443":  {Audience: AudienceARM},
		"my-vault1.vault.azure.net": {Audience: AudienceVault, Vault: "my-vault1"},
		"abc.vault.azure.net:443":   {Audience: AudienceVault, Vault: "abc"},
	} {
		if got, ok := Lookup(host); !ok || got != want {
			t.Errorf("%s = %+v, %v", host, got, ok)
		}
	}
	for _, host := range []string{
		"login.microsoftonline.com", "graph.microsoft.com", "vault.azure.net", "a.b.vault.azure.net", "ab.vault.azure.net",
		"1ab.vault.azure.net", "abc-.vault.azure.net", "management.azure.com:8443", "x.management.azure.com",
		strings.Repeat("a", 25) + ".vault.azure.net", "abc.vault.azure.net.evil.com",
	} {
		if row, ok := Lookup(host); ok {
			t.Errorf("%s = %+v", host, row)
		}
	}
	if !IsToken("login.microsoftonline.com:443") || IsToken("login.microsoftonline.com.evil.com") {
		t.Error("IsToken")
	}
}

func parseURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCheck(t *testing.T) {
	const base = "https://management.azure.com/subscriptions"
	for name, c := range map[string]struct {
		url    string
		header http.Header
		want   Refusal
		named  string
	}{
		"plain":          {base + "?api-version=2022-12-01&$filter=a", http.Header{"Commandname": {"group list"}}, RefNone, ""},
		"auxiliary":      {base, http.Header{"X-Ms-Authorization-Auxiliary": {"Bearer x"}}, RefAuxiliary, "x-ms-authorization-auxiliary"},
		"SAS":            {base + "?sv=2022&sig=x", nil, RefQueryAuth, "sig"},
		"SAS upper case": {base + "?SIG=x", nil, RefQueryAuth, "sig"},
		"access token":   {base + "?access_token=x", nil, RefQueryAuth, "access_token"},
		"semicolon":      {base + "?a=1;b=2", nil, RefQuery, "a query url.ParseQuery refuses"},
		"two versions":   {base + "?api-version=1&API-Version=2", nil, RefQuery, "api-version given twice"},
		"encoded body":   {base, http.Header{"Content-Encoding": {"gzip"}}, RefContentEncoding, "content-encoding"},
	} {
		if got, named := Check(parseURL(t, c.url), c.header); got != c.want || named != c.named {
			t.Errorf("%s: %v %q", name, got, named)
		}
	}
}

func TestParseGrant(t *testing.T) {
	path := "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token"
	form := "client_id=" + client + "&grant_type=client_credentials&client_info=1&client_secret=scro-azure&scope=https%3A%2F%2Fmanagement.core.windows.net%2F%2F.default"
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}}
	g, ok := ParseGrant(h, []byte(form))
	if !ok || !IsTokenRequest("POST", parseURL(t, path)) || g.ClientSecret != "scro-azure" || !ScopeAllowed(g.Scope) {
		t.Fatalf("%+v %v", g, ok)
	}
	for name, c := range map[string]struct{ method, url, form string }{
		"GET":           {"GET", path, form},
		"v1 endpoint":   {"POST", strings.Replace(path, "/v2.0", "", 1), form},
		"query":         {"POST", path + "?x=1", form},
		"refresh token": {"POST", path, "grant_type=refresh_token&client_secret=a&scope=b"},
		"assertion":     {"POST", path, "grant_type=client_credentials&client_assertion=a&scope=b"},
		"two secrets":   {"POST", path, form + "&client_secret=b"},
		"device code":   {"POST", strings.Replace(path, "/token", "/devicecode", 1), form},
	} {
		if g, ok := ParseGrant(h, []byte(c.form)); ok && IsTokenRequest(c.method, parseURL(t, c.url)) {
			t.Errorf("%s: %+v", name, g)
		}
	}
	for _, s := range []string{"https://graph.microsoft.com/.default", "https://storage.azure.com/.default", "", "https://vault.azure.net/.default https://graph.microsoft.com/.default", "https://management.azure.com/user_impersonation"} {
		if ScopeAllowed(s) {
			t.Errorf("scope %q allowed", s)
		}
	}
}

func TestIsDiscovery(t *testing.T) {
	for p, want := range map[string]bool{
		"/" + tenant + "/v2.0/.well-known/openid-configuration":                  true,
		"/common/.well-known/openid-configuration":                               true,
		"/common/discovery/instance?api-version=1.1&authorization_endpoint=x":    true,
		"/" + tenant + "/oauth2/v2.0/authorize":                                  false,
		"/a/b/.well-known/openid-configuration":                                  false,
		"/" + tenant + "/oauth2/v2.0/token/.well-known/openid-configuration/etc": false,
	} {
		if got := IsDiscovery("GET", parseURL(t, "https://login.microsoftonline.com"+p)); got != want {
			t.Errorf("%s = %v", p, got)
		}
	}
	if IsDiscovery("POST", parseURL(t, "https://login.microsoftonline.com/common/discovery/instance")) {
		t.Error("POST is discovery")
	}
}

func TestMintGuarded(t *testing.T) {
	arm := Row{Audience: AudienceARM}
	for _, c := range []struct {
		row          Row
		method, path string
		want         bool
	}{
		{arm, "GET", "/subscriptions/x/resourceGroups/rg", true},
		{arm, "POST", "/providers/Microsoft.ResourceGraph/resources", true},
		{arm, "POST", "/subscriptions/x/providers/Microsoft.Resources/deployments/d/whatIf", true},
		{arm, "POST", "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/a/listKeys", false},
		{arm, "PUT", "/subscriptions/x/resourceGroups/rg", false},
		{arm, "POST", "/subscriptions/x/providers/Microsoft.Resources/deployments/d/exportTemplate/", true},
		{arm, "GET", "/subscriptions/x/providers/Microsoft.DocumentDB/databaseAccounts/a/readonlykeys", false},
		{arm, "GET", "/subscriptions/x/providers/Microsoft.Network/connections/c/sharedkey", false},
		{Row{Audience: AudienceVault, Vault: "abc"}, "GET", "/secrets/a", false},
	} {
		if got := c.row.MintGuarded(c.method, c.path); got != c.want {
			t.Errorf("%s %s = %v", c.method, c.path, got)
		}
	}
}

func TestMintMember(t *testing.T) {
	for body, want := range map[string]string{
		`{"properties":{"osProfile":{"adminPassword":"hunter2"}}}`:                         "adminPassword",
		`{"value":[{"a":1},{"properties":{"PrimaryKey":"abc"}}]}`:                          "PrimaryKey",
		`{"properties":{"outputs":{"primaryKey":{"type":"String","value":"abc"}}}}`:        "primaryKey",
		`{"parameters":{"adminPassword":{"type":"securestring","defaultValue":"x"}}}`:      "adminPassword",
		`{"adminPassword":null,"adminPassword":"x"}`:                                       "adminPassword",
		"\xef\xbb\xbf" + `{"sharedKey":"x"}`:                                               "sharedKey",
		`{"connectionString":"DefaultEndpointsProtocol=https;AccountName=a;AccountKey=b"}`: "connectionString",
		`{"password":"[[literal]"}`:                                                        "password",
		`not json "clientSecret"`:                                                          "clientsecret",
		`{"adminPassword":null}`:                                                           "",
		`{"adminPassword":""}`:                                                             "",
		`{"adminPassword":{"type":"SecureString"}}`:                                        "",
		`{"adminPassword":{"value":null}}`:                                                 "",
		`{"adminPassword":"[parameters('adminPassword')]","storageAccountKey":"***"}`:      "",
		`{"connectionString":"InstrumentationKey=00;IngestionEndpoint=https://x"}`:         "",
		`{"value":[{"name":"password"}],"description":"primaryKey"}`:                       "",
		`{"disablePasswordAuthentication":true,"primaryEndpoints":{"blob":"https://a"}}`:   "",
		"": "",
	} {
		if got := MintMember([]byte(body)); got != want {
			t.Errorf("%s = %q, want %q", body, got, want)
		}
	}
}

func TestFetchAllowed(t *testing.T) {
	sub := "/subscriptions/" + tenant
	role := "/providers/Microsoft.Authorization/roleDefinitions/" + client
	const v = "api-version=2022-04-01"
	for _, p := range []string{
		sub, sub + role, role, sub + "/resourceGroups/my_rg.(1)" + role, sub + "/resourcegroups/rg/resources",
		sub + "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct" + role,
		sub + "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct/blobServices/default" + role,
	} {
		if !FetchAllowed(p, v) || !FetchAllowed(p, v+"-preview") {
			t.Errorf("%s refused", p)
		}
	}
	for _, c := range [][2]string{
		{sub, ""}, {sub, v + "&$expand=x"}, {sub, "api-version=latest"}, {"/subscriptions", v}, {"/subscriptions/x", v},
		{sub + "/resourceGroups/rg", v}, {sub + "/resourceGroups", v}, {sub + "/resources", v},
		{sub + "/resourceGroups/../resources", v}, {sub + "/resourceGroups/rg%2f..", v},
		{sub + "/providers/Microsoft.Authorization/roleAssignments/" + client, v},
		{sub + "/providers/Microsoft.Authorization/roleDefinitions", v},
		{sub + "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct", v},
		{role + "/", v}, {role + "\n", v},
	} {
		if FetchAllowed(c[0], c[1]) {
			t.Errorf("%s?%s allowed", c[0], c[1])
		}
	}
}

func TestAnswers(t *testing.T) {
	if got := string(TokenAnswer("scro-azure")); got != `{"token_type":"Bearer","expires_in":3599,"ext_expires_in":3599,"access_token":"scro-azure"}` {
		t.Errorf("token answer %s", got)
	}
	if got := string(OAuthError(503, "", "scro: x")); got != `{"error":"temporarily_unavailable","error_description":"scro: x"}` {
		t.Errorf("oauth error %s", got)
	}
	if got := string(OAuthError(400, OAuthInvalidScope, "scro: x")); got != `{"error":"invalid_scope","error_description":"scro: x"}` {
		t.Errorf("oauth error %s", got)
	}
	if got := string(ErrorBody(CodeDenied, "scro: <a> & b")); got != `{"error":{"code":"ScroDenied","message":"scro: <a> & b"}}` {
		t.Errorf("error body %s", got)
	}
}
