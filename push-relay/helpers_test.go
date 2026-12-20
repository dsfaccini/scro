package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

const (
	testBundleID   = "dev.scro.app"
	testProductID  = "dev.scro.app.push.monthly"
	testKeyID      = "ABCDE12345"
	testTeamID     = "TEAM123456"
	testDeviceHex  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testAddress    = "203.0.113.7"
	testAddressHdr = "X-Forwarded-For"
)

func testPolicy() storeKitPolicy {
	return storeKitPolicy{
		bundleID:     testBundleID,
		productIDs:   map[string]bool{testProductID: true},
		environments: map[string]bool{"Production": true, "Sandbox": true},
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// asn1Null is the value Apple's marker extensions carry.
var asn1Null = []byte{0x05, 0x00}

// testRoot is a root certificate authority that only its own pool trusts.
type testRoot struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestRoot(t *testing.T) testRoot {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             testNow.AddDate(-5, 0, 0),
		NotAfter:              testNow.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	r := testRoot{cert: signCert(t, template, template, &key.PublicKey, key), key: key, pool: x509.NewCertPool()}
	r.pool.AddCert(r.cert)
	return r
}

// testChain is a three-certificate chain shaped as the App Store's: a leaf
// with the StoreKit extension, an intermediate with the WWDR one, and a test
// root.
type testChain struct {
	leaf, intermediate, root *x509.Certificate
	leafKey                  *ecdsa.PrivateKey
	roots                    *x509.CertPool
}

func newTestChain(t *testing.T, edit func(leaf, intermediate *x509.Certificate)) testChain {
	t.Helper()
	return newTestChainUnder(t, newTestRoot(t), edit)
}

// newTestChainUnder builds a chain under root; edit may change the leaf's
// and the intermediate's templates before they are signed.
func newTestChainUnder(t *testing.T, root testRoot, edit func(leaf, intermediate *x509.Certificate)) testChain {
	t.Helper()
	interKey, leafKey := newKey(t), newKey(t)
	inter := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test WWDR CA"},
		NotBefore:             testNow.AddDate(-2, 0, 0),
		NotAfter:              testNow.AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions:       []pkix.Extension{{Id: oidStoreKitIntermediate, Value: asn1Null}},
	}
	leaf := &x509.Certificate{
		SerialNumber:    big.NewInt(3),
		Subject:         pkix.Name{CommonName: "Test StoreKit Signing"},
		NotBefore:       testNow.AddDate(-1, 0, 0),
		NotAfter:        testNow.AddDate(1, 0, 0),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: oidStoreKitLeaf, Value: asn1Null}},
		// Not a TLS certificate: the check must not ask for server auth.
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if edit != nil {
		edit(leaf, inter)
	}
	c := testChain{root: root.cert, leafKey: leafKey, roots: root.pool}
	c.intermediate = signCert(t, inter, root.cert, &interKey.PublicKey, root.key)
	c.leaf = signCert(t, leaf, c.intermediate, &leafKey.PublicKey, interKey)
	return c
}

func signCert(t *testing.T, template, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

type jwsHeader struct {
	Alg string   `json:"alg"`
	X5c []string `json:"x5c"`
}

func (c testChain) header() jwsHeader {
	return jwsHeader{Alg: "ES256", X5c: []string{
		base64.StdEncoding.EncodeToString(c.leaf.Raw),
		base64.StdEncoding.EncodeToString(c.intermediate.Raw),
		base64.StdEncoding.EncodeToString(c.root.Raw),
	}}
}

// testTransaction is a JWSTransaction payload with the fields Apple sends
// beside the ones the relay checks.
type testTransaction struct {
	TransactionID  string `json:"transactionId"`
	BundleID       string `json:"bundleId"`
	ProductID      string `json:"productId"`
	PurchaseDate   int64  `json:"purchaseDate"`
	ExpiresDate    *int64 `json:"expiresDate,omitempty"`
	Type           string `json:"type"`
	Environment    string `json:"environment"`
	RevocationDate *int64 `json:"revocationDate,omitempty"`
	SignedDate     *int64 `json:"signedDate,omitempty"`
}

// testSignedDate is when validTransaction's JWS was signed.
var testSignedDate = testNow.Add(-time.Hour)

func validTransaction(expires time.Time) testTransaction {
	ms := expires.UnixMilli()
	signed := testSignedDate.UnixMilli()
	return testTransaction{
		TransactionID: "2000000123456789",
		BundleID:      testBundleID,
		ProductID:     testProductID,
		PurchaseDate:  testNow.Add(-time.Hour).UnixMilli(),
		ExpiresDate:   &ms,
		Type:          "Auto-Renewable Subscription",
		Environment:   "Production",
		SignedDate:    &signed,
	}
}

func mustJSON(t *testing.T, header jwsHeader, tx testTransaction) (h, p []byte) {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	p, err = json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	return h, p
}

// signJWS makes a compact ES256 JWS of header and tx, signed by key.
func signJWS(t *testing.T, key *ecdsa.PrivateKey, header jwsHeader, tx testTransaction) string {
	t.Helper()
	h, p := mustJSON(t, header, tx)
	input := b64url.EncodeToString(h) + "." + b64url.EncodeToString(p)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64url.EncodeToString(sig)
}

// testClock is a clock the tests move by hand.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func pkcs8PEM(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// testEnv is a complete, valid environment for loadConfig.
func testEnv(t *testing.T, apnsKey *ecdsa.PrivateKey) map[string]string {
	t.Helper()
	tokenKey := make([]byte, 32)
	rand.Read(tokenKey)
	return map[string]string{
		"SCRO_RELAY_TOKEN_KEY":    base64.RawURLEncoding.EncodeToString(tokenKey),
		"SCRO_RELAY_BUNDLE_ID":    testBundleID,
		"SCRO_RELAY_PRODUCT_IDS":  testProductID + ", dev.scro.app.push.yearly",
		"SCRO_RELAY_APNS_KEY":     pkcs8PEM(t, apnsKey),
		"SCRO_RELAY_APNS_KEY_ID":  testKeyID,
		"SCRO_RELAY_APNS_TEAM_ID": testTeamID,
	}
}

// fakeAPNs stands in for APNs: a TLS HTTP/2 server that records each request
// and answers with the status and body set last.
type fakeAPNs struct {
	srv *httptest.Server

	mu       sync.Mutex
	requests []apnsRequest
	status   int
	body     string
}

type apnsRequest struct {
	proto  int
	method string
	path   string
	header http.Header
	body   string
}

func newFakeAPNs(t *testing.T) *fakeAPNs {
	t.Helper()
	f := &fakeAPNs{status: http.StatusOK}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, apnsRequest{proto: r.ProtoMajor, method: r.Method, path: r.URL.Path, header: r.Header.Clone(), body: string(body)})
		status, answer := f.status, f.body
		f.mu.Unlock()
		w.Header().Set("apns-id", "EC1BF194-B3B2-424A-89A9-5A918A6E6B5A")
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	f.srv.EnableHTTP2 = true
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPNs) answer(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

func (f *fakeAPNs) last(t *testing.T) apnsRequest {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		t.Fatal("APNs got no request")
	}
	return f.requests[len(f.requests)-1]
}

func (f *fakeAPNs) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// harness is a relay wired to a fake APNs, a test root and a test clock.
type harness struct {
	relay   *relay
	handler http.Handler
	apns    *fakeAPNs
	chain   testChain
	clock   *testClock
	apnsKey *ecdsa.PrivateKey
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	apnsKey := newKey(t)
	env := testEnv(t, apnsKey)
	env["SCRO_RELAY_ADDRESS_HEADER"] = testAddressHdr
	cfg, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeAPNs(t)
	trusted := x509.NewCertPool()
	trusted.AddCert(fake.srv.Certificate())
	client := &http.Client{Transport: newAPNsTransport(&tls.Config{RootCAs: trusted})}
	t.Cleanup(client.CloseIdleConnections)
	hosts := map[string]string{"production": fake.srv.URL, "development": fake.srv.URL + "/sandbox"}
	chain := newTestChain(t, nil)
	clock := &testClock{t: testNow}
	r, err := buildRelay(cfg, chain.roots, client, hosts, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{relay: r, handler: r.routes(), apns: fake, chain: chain, clock: clock, apnsKey: apnsKey}
}

// do posts a JSON body to path from testAddress and returns the answer.
func (h *harness) do(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(testAddressHdr, testAddress)
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	return w
}

func (h *harness) validJWS(t *testing.T) string {
	t.Helper()
	return signJWS(t, h.chain.leafKey, h.chain.header(), validTransaction(testNow.AddDate(0, 0, 7)))
}

func registerBody(t *testing.T, deviceToken, env, kind, jws string) string {
	t.Helper()
	type proof struct {
		Kind string `json:"kind"`
		JWS  string `json:"jws,omitempty"`
	}
	b, err := json.Marshal(struct {
		DeviceToken string `json:"device_token"`
		Env         string `json:"apns_environment"`
		Proof       proof  `json:"proof"`
	}{deviceToken, env, proof{kind, jws}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// register registers testDeviceHex in env and returns its relay token.
func (h *harness) register(t *testing.T, env string) string {
	t.Helper()
	w := h.do(t, "/v1/register", registerBody(t, testDeviceHex, env, "storekit", h.validJWS(t)))
	if w.Code != http.StatusOK {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	var a answer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return a.RelayToken
}

// testNotice is a sealed notice of n bytes, base64url.
func testNotice(n int) string {
	return b64url.EncodeToString(bytes.Repeat([]byte{0xA5}, n))
}

func sendBody(t *testing.T, relayToken, notice, level string, ttl int64) string {
	t.Helper()
	b, err := json.Marshal(struct {
		RelayToken string `json:"relay_token"`
		Notice     string `json:"notice"`
		Level      string `json:"level"`
		TTL        int64  `json:"ttl"`
	}{relayToken, notice, level, ttl})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func backgroundSendBody(t *testing.T, relayToken, notice string, ttl int64) string {
	t.Helper()
	b, err := json.Marshal(struct {
		RelayToken string `json:"relay_token"`
		Notice     string `json:"notice"`
		TTL        int64  `json:"ttl"`
	}{relayToken, notice, ttl})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
