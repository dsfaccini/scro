package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

func key(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		testKey = k
	})
	return testKey
}

func keyPEM(t *testing.T) string {
	der, err := x509.MarshalPKCS8PrivateKey(key(t))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func userRoot() string {
	return `{"account":"","client_id":"cid.apps.googleusercontent.com","client_secret":"csecret","quota_project_id":"proj","refresh_token":"1//rtoken","type":"authorized_user","universe_domain":"googleapis.com"}`
}

func serviceRoot(t *testing.T, mutate func(map[string]string)) string {
	m := map[string]string{
		"type": "service_account", "project_id": "proj", "private_key_id": "kid1",
		"private_key": keyPEM(t), "client_email": "sa@proj.iam.gserviceaccount.com",
		"client_id": "123", "token_uri": TokenURL, "universe_domain": "googleapis.com",
	}
	if mutate != nil {
		mutate(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseRoot(t *testing.T) {
	r, err := ParseRoot([]byte(userRoot()))
	if err != nil || r.Kind != KindAuthorizedUser || r.ClientID != "cid.apps.googleusercontent.com" || r.RefreshToken != "1//rtoken" {
		t.Fatalf("authorized_user: %+v %v", r, err)
	}
	r, err = ParseRoot([]byte(serviceRoot(t, nil)))
	if err != nil || r.Kind != KindServiceAccount || r.ClientEmail != "sa@proj.iam.gserviceaccount.com" || r.PrivateKey == nil {
		t.Fatalf("service_account: %v", err)
	}
	refused := map[string]string{
		"planted token_uri": serviceRoot(t, func(m map[string]string) { m["token_uri"] = "https://evil.example/token" }),
		"other universe":    serviceRoot(t, func(m map[string]string) { m["universe_domain"] = "example.com" }),
		"no private key":    serviceRoot(t, func(m map[string]string) { delete(m, "private_key") }),
		"bad private key": serviceRoot(t, func(m map[string]string) {
			m["private_key"] = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
		}),
		"external_account": `{"type":"external_account","audience":"x"}`,
		"impersonated":     `{"type":"impersonated_service_account"}`,
		"no refresh token": `{"type":"authorized_user","client_id":"a","client_secret":"b"}`,
		"empty refresh":    `{"type":"authorized_user","client_id":"a","client_secret":"b","refresh_token":""}`,
		"number member":    `{"type":"authorized_user","client_id":1,"client_secret":"b","refresh_token":"c"}`,
		"two objects":      userRoot() + userRoot(),
		"not json":         "AKIA:secret",
		"too large":        `{"type":"authorized_user","pad":"` + strings.Repeat("x", MaxRootBytes) + `"}`,
	}
	for name, s := range refused {
		if _, err := ParseRoot([]byte(s)); !errors.Is(err, ErrRoot) {
			t.Errorf("%s: err = %v, want ErrRoot", name, err)
		}
	}
}

func TestRootSecrets(t *testing.T) {
	r, err := ParseRoot([]byte(serviceRoot(t, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if s := r.Secrets(); len(s) != 0 {
		t.Fatalf("service account secrets: the private key is not scrubbed, got %d", len(s))
	}
	u, err := ParseRoot([]byte(userRoot()))
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Secrets(); len(got) != 2 || string(got[0]) != "csecret" || string(got[1]) != "1//rtoken" {
		t.Fatalf("authorized_user secrets = %q", got)
	}
}

// fakeToken is a token endpoint that checks each grant and answers with a
// numbered token.
type fakeToken struct {
	t      *testing.T
	calls  atomic.Int32
	status int
	pub    *rsa.PublicKey
	expiry string
}

func (f *fakeToken) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := f.calls.Add(1)
	body, _ := io.ReadAll(r.Body)
	form, err := url.ParseQuery(string(body))
	if err != nil || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		f.t.Errorf("bad grant request: %v", err)
	}
	switch form.Get("grant_type") {
	case "refresh_token":
		if form.Get("refresh_token") != "1//rtoken" || form.Get("client_id") != "cid.apps.googleusercontent.com" || form.Get("client_secret") != "csecret" {
			f.t.Errorf("refresh grant members: %v", form)
		}
	case jwtGrant:
		f.checkJWT(form.Get("assertion"))
	default:
		f.t.Errorf("grant_type %q", form.Get("grant_type"))
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	exp := f.expiry
	if exp == "" {
		exp = "3599"
	}
	_, _ = w.Write([]byte(`{"access_token":"ya29.token` + string(rune('0'+n)) + `","expires_in":` + exp + `,"token_type":"Bearer","scope":"` + Scope + `"}`))
}

func (f *fakeToken) checkJWT(jwt string) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		f.t.Errorf("assertion has %d parts", len(parts))
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		f.t.Error(err)
		return
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig); err != nil {
		f.t.Errorf("assertion signature: %v", err)
	}
	var h struct{ Alg, Kid string }
	var c struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &c) != nil {
		f.t.Error("assertion does not decode")
		return
	}
	if h.Alg != "RS256" || h.Kid != "kid1" || c.Iss != "sa@proj.iam.gserviceaccount.com" || c.Scope != Scope || c.Aud != TokenURL || c.Exp-c.Iat != 3600 {
		f.t.Errorf("assertion: %+v %+v", h, c)
	}
}

func newExchanger(t *testing.T, f *fakeToken, now *time.Time) *Exchanger {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	x := NewExchanger(srv.Client(), func() time.Time { return *now })
	x.URL = srv.URL
	return x
}

func TestExchangeRefreshGrantCachesAndRefreshes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeToken{t: t}
	x := newExchanger(t, f, &now)
	root, err := ParseRoot([]byte(userRoot()))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tok, err := x.Token(ctx, "gcp-a:stamp", root, nil)
	if err != nil || string(tok) != "ya29.token1" {
		t.Fatalf("first token %q %v", tok, err)
	}
	now = now.Add(50 * time.Minute)
	if tok, _ = x.Token(ctx, "gcp-a:stamp", root, nil); string(tok) != "ya29.token1" || f.calls.Load() != 1 {
		t.Fatalf("within its life: %q after %d calls", tok, f.calls.Load())
	}
	now = now.Add(5 * time.Minute) // 55 min: within refreshBefore of 3599 s
	if tok, _ = x.Token(ctx, "gcp-a:stamp", root, nil); string(tok) != "ya29.token2" {
		t.Fatalf("due: %q", tok)
	}
	x.Clear()
	if tok, _ = x.Token(ctx, "gcp-a:stamp", root, nil); string(tok) != "ya29.token3" {
		t.Fatalf("after Clear: %q", tok)
	}
	if tok, _ = x.Token(ctx, "gcp-a:other-stamp", root, nil); string(tok) != "ya29.token4" {
		t.Fatalf("a new stamp is a new key: %q", tok)
	}
}

func TestExchangeJWTGrant(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeToken{t: t, pub: &key(t).PublicKey, expiry: `"3600"`}
	x := newExchanger(t, f, &now)
	root, err := ParseRoot([]byte(serviceRoot(t, nil)))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := x.Token(context.Background(), "gcp-b:s", root, nil)
	if err != nil || string(tok) != "ya29.token1" {
		t.Fatalf("token %q %v", tok, err)
	}
}

func TestExchangeRefusedAndBackoff(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeToken{t: t, status: http.StatusBadRequest}
	x := newExchanger(t, f, &now)
	root, _ := ParseRoot([]byte(userRoot()))
	if _, err := x.Token(context.Background(), "k", root, nil); !errors.Is(err, ErrRootRefused) {
		t.Fatalf("400: err = %v", err)
	}
	now = now.Add(10 * time.Second)
	if _, err := x.Token(context.Background(), "k", root, nil); !errors.Is(err, ErrRootRefused) || f.calls.Load() != 1 {
		t.Fatalf("within retryAfter: %v after %d calls", err, f.calls.Load())
	}
	f.status = 0
	now = now.Add(retryAfter)
	if tok, err := x.Token(context.Background(), "k", root, nil); err != nil || string(tok) != "ya29.token2" {
		t.Fatalf("after retryAfter: %q %v", tok, err)
	}
	f.status = http.StatusInternalServerError
	x.Clear()
	if _, err := x.Token(context.Background(), "k", root, nil); !errors.Is(err, ErrExchange) {
		t.Fatalf("500: err = %v", err)
	}
}

// TestExchangeClearDuringExchange: Clear does not wait for an exchange in
// flight, and the token that exchange brings back is dropped, not kept.
func TestExchangeClearDuringExchange(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"ya29.late","expires_in":3599,"token_type":"Bearer"}`))
	}))
	t.Cleanup(srv.Close)
	x := NewExchanger(srv.Client(), time.Now)
	x.URL = srv.URL
	root, _ := ParseRoot([]byte(userRoot()))
	done := make(chan error, 1)
	go func() {
		_, err := x.Token(context.Background(), "k", root, nil)
		done <- err
	}()
	<-arrived
	cleared := make(chan struct{})
	go func() { x.Clear(); close(cleared) }()
	select {
	case <-cleared:
	case <-time.After(5 * time.Second):
		t.Fatal("Clear waited for the exchange")
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrCleared) {
		t.Fatalf("token across Clear: err = %v", err)
	}
	if n := x.sf.Len(); n != 0 {
		t.Fatalf("entries kept: %d", n)
	}
}

func TestParseAnswer(t *testing.T) {
	bad := []string{
		`{"access_token":"t","expires_in":3599,"token_type":"mac"}`,
		`{"access_token":"","expires_in":3599,"token_type":"Bearer"}`,
		`{"access_token":"a b","expires_in":3599,"token_type":"Bearer"}`,
		`{"access_token":"a\"b","expires_in":3599,"token_type":"Bearer"}`,
		`{"access_token":"t","expires_in":10,"token_type":"Bearer"}`,
		`{"access_token":"t","expires_in":"soon","token_type":"Bearer"}`,
		`{"access_token":1,"expires_in":3599,"token_type":"Bearer"}`,
		`not json`,
	}
	for _, b := range bad {
		if _, _, err := parseAnswer([]byte(b)); !errors.Is(err, ErrExchange) {
			t.Errorf("%s: err = %v", b, err)
		}
	}
	tok, life, err := parseAnswer([]byte(`{"access_token":"ya29.x","expires_in":"120","token_type":"bearer"}`))
	if err != nil || string(tok) != "ya29.x" || life != 2*time.Minute {
		t.Fatalf("%q %v %v", tok, life, err)
	}
}

func TestLookup(t *testing.T) {
	ok := map[string]Row{
		"aiplatform.googleapis.com":                             {API: APIVertex},
		"us-central1-aiplatform.googleapis.com":                 {API: APIVertex, Location: "us-central1"},
		"northamerica-northeast1-aiplatform.googleapis.com:443": {API: APIVertex, Location: "northamerica-northeast1"},
		"speech.googleapis.com":                                 {API: APISpeech},
		"us-speech.googleapis.com":                              {API: APISpeech, Location: "us"},
		"eu-speech.googleapis.com":                              {API: APISpeech, Location: "eu"},
		"us-central1-speech.googleapis.com:443":                 {API: APISpeech, Location: "us-central1"},
		"storage.googleapis.com":                                {API: APIStorage},
		"iam.googleapis.com":                                    {API: APIIAM},
		"cloudresourcemanager.googleapis.com":                   {API: APIResourceManager},
		"aiplatform.us.rep.googleapis.com":                      {API: APIVertex, Location: "us"},
		"eu-aiplatform.googleapis.com":                          {API: APIVertex, Location: "eu"},
	}
	for h, want := range ok {
		if got, found := Lookup(h); !found || got != want {
			t.Errorf("%s: %+v %v", h, got, found)
		}
	}
	for _, h := range []string{
		"oauth2.googleapis.com", "iamcredentials.googleapis.com", "sts.googleapis.com",
		"bucket.storage.googleapis.com", "us-central1-aiplatform.mtls.googleapis.com",
		"aiplatform.googleapis.com.evil.example", "generativelanguage.googleapis.com", "x-aiplatform.googleapis.com",
		"x-speech.googleapis.com", "speech.us.rep.googleapis.com", "us-central1-speech.mtls.googleapis.com",
	} {
		if _, found := Lookup(h); found {
			t.Errorf("%s is not in the table", h)
		}
	}
	if !IsToken("oauth2.googleapis.com:443") || IsToken("accounts.google.com") {
		t.Error("IsToken")
	}
	for _, h := range []string{"translate.googleapis.com", "us-speech.googleapis.com:443", "speech.us.rep.googleapis.com"} {
		if !IsGoogleAPIsHost(h) {
			t.Errorf("IsGoogleAPIsHost(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"googleapis.com", ".googleapis.com", "..googleapis.com", "a..googleapis.com", ".a.googleapis.com", "a..b.googleapis.com", "a:80.googleapis.com", "translate.googleapis.com:8443", "translate.googleapis.com.evil.example"} {
		if IsGoogleAPIsHost(h) {
			t.Errorf("IsGoogleAPIsHost(%q) = true, want false", h)
		}
	}
}

func TestMintGuard(t *testing.T) {
	iam, _ := Lookup("iam.googleapis.com")
	st, _ := Lookup("storage.googleapis.com")
	vx, _ := Lookup("aiplatform.googleapis.com")
	keys := "/v1/projects/p/serviceAccounts/a/keys"
	if !iam.MintGuarded(keys) || iam.MintMarker(keys, []byte(`{"name":"k","privateKeyData":"ZXk="}`)) != "privateKeyData" {
		t.Error("iam key create")
	}
	creds := "/v1/projects/p/locations/global/oauthClients/c/credentials"
	if iam.MintMarker(creds, []byte(`{"clientSecret":"s"}`)) != "clientSecret" || iam.MintMarker(creds, []byte(`{"securityToken":"t"}`)) != "securityToken" {
		t.Error("oauth client secret, scim token")
	}
	sign := "/v1/projects/p/serviceAccounts/a:signJwt"
	if iam.MintMarker(sign, []byte(`{"keyId":"k","signedJwt":"e30.e30.sig"}`)) != "signedJwt" || iam.MintMarker(sign, []byte(`{"signedBlob":"c2ln"}`)) != "signedBlob" {
		t.Error("signJwt, signBlob")
	}
	hmac := "/storage/v1/projects/p/hmacKeys"
	if !st.MintGuarded(hmac) || st.MintMarker(hmac, []byte(`{"metadata":{},"secret":"s"}`)) != "secret" {
		t.Error("hmac key create")
	}
	fetch := "/v1/projects/p/locations/us-central1/featureOnlineStores/s/featureViews/v:generateFetchAccessToken"
	if !vx.MintGuarded(fetch) || vx.MintMarker(fetch, []byte(`{"accessToken":"ya29"}`)) != "accessToken" {
		t.Error("vertex fetch token")
	}
	if st.MintGuarded("/storage/v1/b/bkt/o/secret") || vx.MintGuarded("/v1/projects/p") || vx.MintMarker("/v1/projects/p:generateContent", []byte(`{"accessToken":1}`)) != "" {
		t.Error("only the listed paths are guarded")
	}
}

func TestCheck(t *testing.T) {
	cases := map[string]struct {
		url    string
		header http.Header
		want   Refusal
	}{
		"plain":            {"https://storage.googleapis.com/storage/v1/b/x/o", nil, RefNone},
		"access_token":     {"https://storage.googleapis.com/storage/v1/b?access_token=ya29", nil, RefQueryAuth},
		"api key":          {"https://storage.googleapis.com/storage/v1/b?key=AIza", nil, RefQueryAuth},
		"upload_id":        {"https://storage.googleapis.com/storage/v1/b?upload_id=u", nil, RefQueryAuth},
		"alt proto":        {"https://storage.googleapis.com/storage/v1/b?alt=proto", nil, RefGRPC},
		"grpc":             {"https://storage.googleapis.com/x", http.Header{"Content-Type": {"application/grpc+proto"}}, RefGRPC},
		"content-encoding": {"https://storage.googleapis.com/x", http.Header{"Content-Encoding": {"gzip"}}, RefContentEncoding},
		"csek":             {"https://storage.googleapis.com/x", http.Header{"X-Goog-Encryption-Key": {"k"}}, RefEncryptionKey},
		"csek copy":        {"https://storage.googleapis.com/x", http.Header{"X-Goog-Copy-Source-Encryption-Key": {"k"}}, RefEncryptionKey},
		"$alt as GAPIC":    {"https://storage.googleapis.com/x?%24alt=json%3Benum-encoding%3Dint", nil, RefNone},
		"$alt proto":       {"https://storage.googleapis.com/x?$alt=proto", nil, RefGRPC},
		"alt and $alt":     {"https://storage.googleapis.com/x?alt=json&$alt=media", nil, RefQuery},
		"alt twice":        {"https://storage.googleapis.com/x?alt=json&alt=media", nil, RefQuery},
		"$ct":              {"https://storage.googleapis.com/x?$ct=application/x-protobuf", nil, RefQuery},
		"%24key":           {"https://storage.googleapis.com/x?%24key=AIza", nil, RefQuery},
		"semicolon":        {"https://storage.googleapis.com/x?a=1;alt=media", nil, RefQuery},
		"bad escape":       {"https://storage.googleapis.com/x?a=%zz", nil, RefQuery},
	}
	for name, c := range cases {
		u, _ := url.Parse(c.url)
		if got, _ := Check(u, c.header); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestBearer(t *testing.T) {
	if v, ok := Bearer(http.Header{"Authorization": {"Bearer scro-gcp-a"}}); !ok || v != "scro-gcp-a" {
		t.Error("bearer")
	}
	for _, h := range []http.Header{{}, {"Authorization": {"Basic x"}}, {"Authorization": {"Bearer a", "Bearer b"}}, {"Authorization": {"Bearer "}}, {"Authorization": {"Bearer a b"}}} {
		if _, ok := Bearer(h); ok {
			t.Errorf("%v", h)
		}
	}
}

func TestRefreshPlaceholderAndAnswer(t *testing.T) {
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	if p, ok := RefreshPlaceholder(form, []byte("grant_type=refresh_token&client_id=scro&client_secret=scro&refresh_token=scro-gcp-a")); !ok || p != "scro-gcp-a" {
		t.Errorf("refresh: %q %v", p, ok)
	}
	for _, body := range []string{"grant_type=" + url.QueryEscape(jwtGrant) + "&assertion=x", "grant_type=refresh_token", "grant_type=refresh_token&refresh_token=a&refresh_token=b", "%zz"} {
		if _, ok := RefreshPlaceholder(form, []byte(body)); ok {
			t.Errorf("%s", body)
		}
	}
	if _, ok := RefreshPlaceholder(http.Header{"Content-Type": {"application/json"}}, []byte("grant_type=refresh_token&refresh_token=a")); ok {
		t.Error("json content type")
	}
	var a map[string]json.RawMessage
	if err := json.Unmarshal(TokenAnswer("scro-gcp-a"), &a); err != nil || string(a["access_token"]) != `"scro-gcp-a"` || string(a["expires_in"]) != "3599" || len(a) != 3 {
		t.Fatalf("answer %v %v", a, err)
	}
}

func TestErrorBody(t *testing.T) {
	b := ErrorBody(403, StatusName(403), "SCRO_APPROVAL_PENDING", "scro: ask <x>", map[string]string{"approval": "apr_1"})
	want := `{"error":{"code":403,"message":"scro: ask <x>","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SCRO_APPROVAL_PENDING","domain":"scro.dev","metadata":{"approval":"apr_1"}}]}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}
