package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/jwttrust"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

const exchangeVaultOrigin = "https://vault.example.com"

// exchangeFixture is the real adapter over a store, an unlocked vault and an
// audit log, with one jwt_trust on an ES256 issuer. A hook set with during
// runs inside the next JWKS fetch, between the snapshot the exchange verifies
// against and its mint.
type exchangeFixture struct {
	t         *testing.T
	key       *ecdsa.PrivateKey
	jwks      *httptest.Server
	now       time.Time
	vault     *vault.Vault
	store     *store.Store
	auditPath string
	trust     store.JWTTrust
	a         *adapter

	mu     sync.Mutex
	onJWKS func()
}

func newExchangeFixture(t *testing.T) *exchangeFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &exchangeFixture{t: t, key: key, now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	x, y := make([]byte, 32), make([]byte, 32)
	key.PublicKey.X.FillBytes(x)
	key.PublicKey.Y.FillBytes(y)
	f.jwks = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://" + r.Host, "jwks_uri": "https://" + r.Host + "/jwks.json"})
		case "/jwks.json":
			f.mu.Lock()
			hook := f.onJWKS
			f.onJWKS = nil
			f.mu.Unlock()
			if hook != nil {
				hook()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
				"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
				"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.jwks.Close)

	vaultKey := softpasskey.NewVaultKey()
	check, err := vault.SealVaultCheck(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	f.vault = vault.New(check, vault.SystemClock(), nil)
	if err := f.vault.Unlock(vaultKey, time.Hour); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.vault.Lock(vault.EventLock) })

	if f.store, err = store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	f.trust = store.JWTTrust{
		ID: "ci", Issuer: f.jwks.URL, Profile: store.JWTProfileOIDC, Algorithms: []string{store.JWTAlgES256},
		RequireJTI: true, Claims: map[string]string{"tenant": "acme"}, AgentID: "ci-fleet", Credentials: []string{}, TTLS: 900,
	}
	f.trust.MAC = f.recordMAC(f.trust.MACMessage)
	pk := store.Passkey{
		CredentialID: []byte("pk1"), Name: "phone", PublicKey: []byte("pub"), Alg: -7,
		PRFSalt: bytes.Repeat([]byte{2}, 32), WrappedVaultKey: bytes.Repeat([]byte{3}, 60), CreatedAt: f.now,
	}
	pk.MAC = f.recordMAC(pk.MACMessage)
	f.update(func(st *store.State) {
		st.VaultCheck = check
		st.Passkeys = []store.Passkey{pk}
		st.JWTTrusts = []store.JWTTrust{f.trust}
	})

	f.auditPath = filepath.Join(t.TempDir(), AuditFile)
	log, err := audit.Open(f.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return f.now }
	f.a = &adapter{
		store:       f.store,
		vault:       f.vault,
		audit:       log,
		ephemeral:   jwttrust.NewEphemeralStore(now),
		jwtVerifier: jwttrust.NewVerifier(jwttrust.Options{Client: f.jwks.Client(), Now: now}),
		vaultOrigin: exchangeVaultOrigin,
		now:         now,
	}
	t.Cleanup(func() { _ = f.a.audit.Close() })
	return f
}

func (f *exchangeFixture) recordMAC(message func() ([]byte, error)) []byte {
	f.t.Helper()
	msg, err := message()
	if err != nil {
		f.t.Fatal(err)
	}
	mac, err := f.vault.RecordMAC(msg)
	if err != nil {
		f.t.Fatal(err)
	}
	return mac
}

// update changes the stored state and seals it, as an admin commit does.
func (f *exchangeFixture) update(edit func(*store.State)) {
	f.t.Helper()
	if err := f.store.Update(func(st *store.State) error {
		edit(st)
		return st.Seal(f.vault)
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *exchangeFixture) during(hook func()) {
	f.mu.Lock()
	f.onJWKS = hook
	f.mu.Unlock()
}

// jwt is an ES256 JWT for the fixture's trust with jti and exp.
func (f *exchangeFixture) jwt(jti string, exp time.Time) string {
	f.t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			f.t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(map[string]any{"alg": "ES256", "kid": "k1"}) + "." + enc(map[string]any{
		"iss": f.jwks.URL, "aud": exchangeVaultOrigin, "sub": "repo:acme/web", "tenant": "acme", "jti": jti, "exp": exp.Unix(),
	})
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, f.key, sum[:])
	if err != nil {
		f.t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *exchangeFixture) exchange(rawJWT string, ttlS int64) (proxy.ExchangeAnswer, *jwttrust.VerifyError) {
	return f.a.Exchange(context.Background(), rawJWT, "", ttlS, "203.0.113.9", "")
}

func (f *exchangeFixture) wantRefused(what string, verr *jwttrust.VerifyError, status int, code string) {
	f.t.Helper()
	if verr == nil || verr.Status != status || verr.Code != code {
		f.t.Fatalf("%s: %v, want %d %s", what, verr, status, code)
	}
}

// wantMinted fails unless the ephemeral store and the audit log each hold n.
func (f *exchangeFixture) wantMinted(what string, n int) {
	f.t.Helper()
	if got, records := f.a.ephemeral.Len(), f.a.audit.Records(); got != n || records != n {
		f.t.Fatalf("%s: %d ephemeral tokens and %d audit records, want %d", what, got, records, n)
	}
}

// TestExchangeRechecksStateAfterVerification: a vault lock, or a replace or
// removal of the trust, that lands while the JWT is verified refuses the
// exchange and mints nothing. The fixture wires neither the lock's ClearAll
// nor the trust change's RevokeTrust, so the adapter's own re-check is what
// refuses.
func TestExchangeRechecksStateAfterVerification(t *testing.T) {
	for name, tc := range map[string]struct {
		during func(*exchangeFixture)
		status int
		code   string
	}{
		"vault locked": {func(f *exchangeFixture) { _ = f.vault.Lock(vault.EventLock) }, http.StatusServiceUnavailable, "vault_locked"},
		"trust replaced": {func(f *exchangeFixture) {
			jt := f.trust
			jt.TTLS = 600
			jt.MAC = f.recordMAC(jt.MACMessage)
			f.update(func(st *store.State) { st.JWTTrusts = []store.JWTTrust{jt} })
		}, http.StatusUnauthorized, "invalid_token"},
		"trust removed": {func(f *exchangeFixture) {
			f.update(func(st *store.State) { st.JWTTrusts = nil })
		}, http.StatusUnauthorized, "invalid_token"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newExchangeFixture(t)
			var ran atomic.Bool
			f.during(func() { ran.Store(true); tc.during(f) })
			_, verr := f.exchange(f.jwt("j1", f.now.Add(5*time.Minute)), 0)
			if !ran.Load() {
				t.Fatal("the change did not land during verification")
			}
			f.wantRefused(name, verr, tc.status, tc.code)
			f.wantMinted(name, 0)
		})
	}
}

// TestExchangeReleasesJTIWhenNotMinted: when the audit append fails or the
// trust's exchange limit refuses, nothing is minted and the JWT's jti is
// released, so the same JWT exchanges once the cause clears; after it
// exchanged, the same JWT is a replay.
func TestExchangeReleasesJTIWhenNotMinted(t *testing.T) {
	t.Run("audit append fails", func(t *testing.T) {
		f := newExchangeFixture(t)
		tok := f.jwt("j1", f.now.Add(5*time.Minute))
		_ = f.a.audit.Close()
		_, verr := f.exchange(tok, 0)
		f.wantRefused("exchange with the audit log closed", verr, http.StatusServiceUnavailable, "audit_unavailable")
		if n := f.a.ephemeral.Len(); n != 0 {
			t.Fatalf("%d ephemeral tokens left after the failed audit append", n)
		}
		log, err := audit.Open(f.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		f.a.audit = log
		if ans, verr := f.exchange(tok, 0); verr != nil || ans.RawToken == "" {
			t.Fatalf("retry of the same JWT: %v", verr)
		}
		_, verr = f.exchange(tok, 0)
		f.wantRefused("replay after the exchange", verr, http.StatusUnauthorized, "jti_replayed")
		f.wantMinted("after the retry", 1)
	})
	t.Run("trust exchange limit", func(t *testing.T) {
		f := newExchangeFixture(t)
		for range jwttrust.TrustExchangeBurst {
			f.a.jwtVerifier.AllowTrustExchange(f.trust.ID)
		}
		tok := f.jwt("j1", f.now.Add(5*time.Minute))
		_, verr := f.exchange(tok, 0)
		f.wantRefused("exchange past the trust's burst", verr, http.StatusTooManyRequests, "rate_limited")
		f.wantMinted("after the limited exchange", 0)
		f.now = f.now.Add(time.Minute / jwttrust.TrustExchangeRatePerMin)
		if _, verr := f.exchange(tok, 0); verr != nil {
			t.Fatalf("retry of the same JWT after a refill: %v", verr)
		}
		_, verr = f.exchange(tok, 0)
		f.wantRefused("replay after the exchange", verr, http.StatusUnauthorized, "jti_replayed")
	})
}

// TestExchangeTokenLifetime: an ephemeral token lasts the trust's ttl_s, or a
// shorter requested one, also past the exp of the JWT it was exchanged for;
// an expired JWT is refused.
func TestExchangeTokenLifetime(t *testing.T) {
	f := newExchangeFixture(t)
	for _, tc := range []struct {
		jti      string
		exp      time.Duration
		ttlS     int64
		lifetime time.Duration
	}{
		{"j-short", 90 * time.Second, 0, 900 * time.Second},
		{"j-short-requested", 90 * time.Second, 600, 600 * time.Second},
		{"j-long", time.Hour, 0, 900 * time.Second},
		{"j-long-requested", time.Hour, 120, 120 * time.Second},
		{"j-requested-more", time.Hour, 1800, 900 * time.Second},
	} {
		ans, verr := f.exchange(f.jwt(tc.jti, f.now.Add(tc.exp)), tc.ttlS)
		if verr != nil {
			t.Fatalf("%s: %v", tc.jti, verr)
		}
		if got := ans.Ephemeral.Token.ExpiresAt.Sub(f.now); got != tc.lifetime {
			t.Errorf("%s: token lifetime %v, want %v", tc.jti, got, tc.lifetime)
		}
	}
	records, err := f.a.audit.Tail(5)
	if err != nil {
		t.Fatal(err)
	}
	var first struct {
		Kind   string `json:"kind"`
		Action struct {
			TTLS int64 `json:"ttl_s"`
		} `json:"action"`
	}
	if err := json.Unmarshal(records[0], &first); err != nil || first.Kind != audit.KindJWTTrustExchange || first.Action.TTLS != 900 {
		t.Fatalf("audit record of the first exchange = %+v, %v, want jwt_trust.exchange with ttl_s 900", first, err)
	}
	for name, exp := range map[string]time.Duration{"at its exp": 0, "past its exp within the clock skew": -30 * time.Second} {
		_, verr := f.exchange(f.jwt("j-"+name, f.now.Add(exp)), 0)
		f.wantRefused("JWT "+name, verr, http.StatusUnauthorized, "invalid_token")
	}
	f.wantMinted("after the refused exchanges", 5)

	ans, verr := f.exchange(f.jwt("j-used-later", f.now.Add(90*time.Second)), 0)
	if verr != nil {
		t.Fatal(verr)
	}
	id := ans.Ephemeral.Token.ID
	f.now = f.now.Add(899 * time.Second)
	if _, ok, err := f.a.Token(id); !ok || err != nil {
		t.Errorf("token past its JWT's exp: ok %v, %v, want it live", ok, err)
	}
	f.now = f.now.Add(time.Second)
	if _, ok, _ := f.a.Token(id); ok {
		t.Error("token at its trust's ttl_s: live, want it ended")
	}
}

// TestJWKSClientNetworkGuard: the discovery and JWKS client dials only public
// unicast addresses, and none of this VM's self addresses or the gate
// process's address and port, so a trust cannot aim a fetch at loopback, a
// private, link-local or shared address, the VM itself or the gate process.
func TestJWKSClientNetworkGuard(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	gateURL, err := url.Parse("https://192.0.32.11:8443")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		SelfAddrs:   []netip.Prefix{netip.MustParsePrefix("192.0.32.10/32")},
		GateProcess: &config.GateProcess{URL: gateURL},
	}
	c := jwksClient(Options{UpstreamRoots: roots}, cfg)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		srv.URL + "/jwks",
		"https://localhost:" + port + "/jwks",
		"https://[::1]:" + port + "/jwks",
		"https://[::ffff:127.0.0.1]:" + port + "/jwks",
		"https://10.0.0.1/jwks",
		"https://172.16.0.1/jwks",
		"https://192.168.1.1/jwks",
		"https://100.64.0.1/jwks",
		"https://169.254.169.254/latest/meta-data",
		"https://[fe80::1]/jwks",
		"https://[fd00::1]/jwks",
		"https://0.0.0.0/jwks",
		"https://192.0.32.10/jwks",
		"https://192.0.32.11:8443/jwks",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: fetched, want the network guard to refuse it", target)
			continue
		}
		if !strings.Contains(err.Error(), "network guard refused JWKS address") {
			t.Errorf("%s: %v, want the network guard's refusal", target, err)
		}
	}
}
