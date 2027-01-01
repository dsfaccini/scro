package jwttrust

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

func signJWT(t *testing.T, hdr, claims map[string]any, alg string, priv crypto.Signer) string {
	t.Helper()
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	var sig []byte
	switch alg {
	case store.JWTAlgRS256:
		sum := sha256.Sum256([]byte(input))
		sig, err = rsa.SignPKCS1v15(rand.Reader, priv.(*rsa.PrivateKey), crypto.SHA256, sum[:])
	case store.JWTAlgES256:
		sum := sha256.Sum256([]byte(input))
		r, s, signErr := ecdsa.Sign(rand.Reader, priv.(*ecdsa.PrivateKey), sum[:])
		err = signErr
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case store.JWTAlgEdDSA:
		sig = ed25519.Sign(priv.(ed25519.PrivateKey), []byte(input))
	default:
		t.Fatalf("unsupported alg %s", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func makeJWKSServer(t *testing.T, keys []map[string]any) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var fetches atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   srv.URL,
				"jwks_uri": srv.URL + "/jwks.json",
			})
		case "/jwks.json":
			fetches.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &fetches
}

func ecJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	x := make([]byte, 32)
	y := make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	return map[string]any{
		"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
		"x": base64.RawURLEncoding.EncodeToString(x),
		"y": base64.RawURLEncoding.EncodeToString(y),
	}
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func edJWK(kid string, pub ed25519.PublicKey) map[string]any {
	return map[string]any{
		"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig", "alg": "EdDSA",
		"x": base64.RawURLEncoding.EncodeToString(pub),
	}
}

func TestVerifyRS256ES256EdDSAAndWAG(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	srv, fetches := makeJWKSServer(t, []map[string]any{
		rsaJWK("k-rsa", &rsaKey.PublicKey),
		ecJWK("k-ec", &ecKey.PublicKey),
		edJWK("k-ed", edPub),
	})

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	v := NewVerifier(Options{Client: srv.Client(), Now: func() time.Time { return now }})
	vaultOrigin := "https://vault.example.com"

	// 1. WAG trust (ES256, typ: oauth-wag+jwt, require_jti: true)
	wagTrust := store.JWTTrust{
		ID:          "wag-cma",
		Issuer:      srv.URL,
		Profile:     store.JWTProfileWAG,
		Algorithms:  []string{store.JWTAlgES256},
		RequireTyp:  "oauth-wag+jwt",
		RequireJTI:  true,
		Claims:      map[string]string{"tenant": "org_acme"},
		AgentID:     "managed-fleet",
		Credentials: []string{"github-1"},
		TTLS:        3600,
		ControlSub:  "control_ping",
	}

	// Valid WAG token
	wagTok := signJWT(t,
		map[string]any{"alg": "ES256", "typ": "oauth-wag+jwt", "kid": "k-ec"},
		map[string]any{
			"iss": srv.URL, "aud": []string{vaultOrigin}, "sub": "agent_01",
			"exp": now.Add(45 * time.Second).Unix(), "iat": now.Unix(),
			"jti": "jti-1", "tenant": "org_acme", "nickname": "release-bot\u200b",
		},
		store.JWTAlgES256, ecKey,
	)
	res, verr := v.Verify(context.Background(), wagTok, []store.JWTTrust{wagTrust}, vaultOrigin, "")
	if verr != nil {
		t.Fatalf("WAG verify failed: %v", verr)
	}
	if res.InstanceID != "jwt:wag-cma:agent_01" || res.DisplayHint != "release-bot" || res.Control {
		t.Fatalf("unexpected WAG result: %+v", res)
	}

	// Replayed jti refused 401
	if _, verr := v.Verify(context.Background(), wagTok, []store.JWTTrust{wagTrust}, vaultOrigin, ""); verr == nil || verr.Code != "jti_replayed" {
		t.Fatalf("expected jti_replayed, got %v", verr)
	}

	// Wrong typ refused 403
	wrongTyp := signJWT(t,
		map[string]any{"alg": "ES256", "typ": "JWT", "kid": "k-ec"},
		map[string]any{
			"iss": srv.URL, "aud": vaultOrigin, "sub": "agent_01",
			"exp": now.Add(45 * time.Second).Unix(), "jti": "jti-2", "tenant": "org_acme",
		},
		store.JWTAlgES256, ecKey,
	)
	if _, verr := v.Verify(context.Background(), wrongTyp, []store.JWTTrust{wagTrust}, vaultOrigin, ""); verr == nil || verr.Status != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong typ, got %v", verr)
	}

	// Foreign tenant refused 403
	foreignTok := signJWT(t,
		map[string]any{"alg": "ES256", "typ": "oauth-wag+jwt", "kid": "k-ec"},
		map[string]any{
			"iss": srv.URL, "aud": vaultOrigin, "sub": "agent_foreign",
			"exp": now.Add(45 * time.Second).Unix(), "jti": "jti-3", "tenant": "org_evil",
		},
		store.JWTAlgES256, ecKey,
	)
	if _, verr := v.Verify(context.Background(), foreignTok, []store.JWTTrust{wagTrust}, vaultOrigin, ""); verr == nil || verr.Status != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign tenant, got %v", verr)
	}

	// Control subject returns Control: true without burning or minting
	controlTok := signJWT(t,
		map[string]any{"alg": "ES256", "typ": "oauth-wag+jwt", "kid": "k-ec"},
		map[string]any{
			"iss": srv.URL, "aud": vaultOrigin, "sub": "control_ping",
			"exp": now.Add(45 * time.Second).Unix(), "jti": "jti-ctrl", "tenant": "org_acme",
		},
		store.JWTAlgES256, ecKey,
	)
	ctrlRes, verr := v.Verify(context.Background(), controlTok, []store.JWTTrust{wagTrust}, vaultOrigin, "")
	if verr != nil || !ctrlRes.Control {
		t.Fatalf("expected control success, got res=%+v err=%v", ctrlRes, verr)
	}

	// Setup-time CheckTrust passes with control + foreign token
	chk := v.CheckTrust(context.Background(), wagTrust, vaultOrigin, controlTok, foreignTok)
	if !chk.OK || chk.KeyCount != 3 {
		t.Fatalf("CheckTrust failed: %+v", chk)
	}

	// 2. OIDC trust supporting RS256 and EdDSA with require_jti: false (reuse allowed)
	oidcTrust := store.JWTTrust{
		ID:          "oidc-all",
		Issuer:      srv.URL,
		Profile:     store.JWTProfileOIDC,
		Algorithms:  []string{store.JWTAlgRS256, store.JWTAlgEdDSA},
		RequireJTI:  false,
		AgentID:     "ci-fleet",
		Credentials: []string{"github-1"},
		TTLS:        3600,
	}
	rsaTok := signJWT(t,
		map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k-rsa"},
		map[string]any{
			"iss": srv.URL, "aud": vaultOrigin, "sub": "repo:acme/web:ref:refs/heads/main",
			"exp": now.Add(5 * time.Minute).Unix(), "jti": "reuse-ok", "repository": "acme/web", "ref_name": "main",
		},
		store.JWTAlgRS256, rsaKey,
	)
	r1, verr := v.Verify(context.Background(), rsaTok, []store.JWTTrust{oidcTrust}, vaultOrigin, "")
	if verr != nil || r1.DisplayHint != "acme/web@main" {
		t.Fatalf("RS256 verify failed: %+v %v", r1, verr)
	}
	// Reused jti passes when require_jti is false
	if _, verr := v.Verify(context.Background(), rsaTok, []store.JWTTrust{oidcTrust}, vaultOrigin, ""); verr != nil {
		t.Fatalf("expected jti reuse to pass when require_jti=false, got %v", verr)
	}

	edTok := signJWT(t,
		map[string]any{"alg": "EdDSA", "kid": "k-ed"},
		map[string]any{
			"iss": srv.URL, "aud": vaultOrigin, "sub": "pod-42",
			"exp": now.Add(5 * time.Minute).Unix(), "sandbox_name": "modal-sbx-42",
		},
		store.JWTAlgEdDSA, edPriv,
	)
	r2, verr := v.Verify(context.Background(), edTok, []store.JWTTrust{oidcTrust}, vaultOrigin, "")
	if verr != nil || r2.InstanceID != "jwt:oidc-all:pod-42" || r2.DisplayHint != "modal-sbx-42" {
		t.Fatalf("EdDSA verify failed: %+v %v", r2, verr)
	}

	// Unknown kid does NOT amplify JWKS fetches within cooldown
	beforeFetches := fetches.Load()
	for range 5 {
		badKID := signJWT(t,
			map[string]any{"alg": "EdDSA", "kid": "unknown-kid"},
			map[string]any{"iss": srv.URL, "aud": vaultOrigin, "sub": "x", "exp": now.Add(time.Minute).Unix()},
			store.JWTAlgEdDSA, edPriv,
		)
		if _, verr := v.Verify(context.Background(), badKID, []store.JWTTrust{oidcTrust}, vaultOrigin, ""); verr == nil {
			t.Fatal("expected unknown kid to fail")
		}
	}
	if got := fetches.Load() - beforeFetches; got > 1 {
		t.Fatalf("unknown kid amplified JWKS fetches: %d", got)
	}
}

func TestEphemeralStoreLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	es := NewEphemeralStore(func() time.Time { return now })
	trust := store.JWTTrust{
		ID:          "t1",
		Issuer:      "https://issuer.example",
		AgentID:     "fleet-1",
		Credentials: []string{"github-1"},
		TTLS:        600,
	}
	raw, et, err := es.Mint(trust, "sub-1", "jwt:t1:sub-1", "nick-1", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	id, secret, err := store.ParseToken(raw)
	if err != nil || id != et.Token.ID {
		t.Fatalf("ParseToken failed: %v", err)
	}
	got, ok := es.Lookup(id)
	if !ok || !got.Token.SecretMatches(secret) || got.InstanceID != "jwt:t1:sub-1" || got.DisplayHint != "nick-1" {
		t.Fatalf("Lookup failed: %+v %v", got, ok)
	}

	// RevokeTrust ends tokens for that trust
	if n := es.RevokeTrust("t1"); n != 1 {
		t.Fatalf("RevokeTrust removed %d, want 1", n)
	}
	if _, ok := es.Lookup(id); ok {
		t.Fatal("token survived RevokeTrust")
	}

	// Expiry ends token
	_, et2, err := es.Mint(trust, "sub-2", "jwt:t1:sub-2", "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Minute)
	if _, ok := es.Lookup(et2.Token.ID); ok {
		t.Fatal("token survived expiry")
	}

	// ClearAll ends all tokens (on lock)
	_, et3, err := es.Mint(trust, "sub-3", "jwt:t1:sub-3", "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	es.ClearAll()
	if _, ok := es.Lookup(et3.Token.ID); ok {
		t.Fatal("token survived ClearAll")
	}

	// MintIfCurrent rejects stale lockEpoch or trustRev captured before lock/revoke (H2).
	epoch, revs := es.SnapshotRevisions([]string{"t1"})
	es.ClearAll()
	if _, _, err := es.MintIfCurrent(trust, "sub-stale-lock", "jwt:t1:sub-stale-lock", "", 5*time.Minute, epoch, revs["t1"]); !errors.Is(err, ErrStaleExchangeState) {
		t.Fatalf("expected ErrStaleExchangeState after lock, got %v", err)
	}
	epoch2, revs2 := es.SnapshotRevisions([]string{"t1"})
	es.RevokeTrust("t1")
	if _, _, err := es.MintIfCurrent(trust, "sub-stale-rev", "jwt:t1:sub-stale-rev", "", 5*time.Minute, epoch2, revs2["t1"]); !errors.Is(err, ErrStaleExchangeState) {
		t.Fatalf("expected ErrStaleExchangeState after trust revoke, got %v", err)
	}
}

func TestVerifierSecurityHardening(t *testing.T) {
	_, edPrivA, _ := ed25519.GenerateKey(rand.Reader)
	_, edPrivB, _ := ed25519.GenerateKey(rand.Reader)
	pubA := edPrivA.Public().(ed25519.PublicKey)
	pubB := edPrivB.Public().(ed25519.PublicKey)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks-a":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "sig", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(pubA)}},
			})
		case "/jwks-b":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "sig", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(pubB)}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	vaultOrigin := "https://vault.example.com"
	v := NewVerifier(Options{Client: srv.Client(), Now: func() time.Time { return now }, AllowInsecureHTTP: true})

	trustA := store.JWTTrust{
		ID: "trust-a", Issuer: srv.URL, JWKSURI: srv.URL + "/jwks-a", Profile: store.JWTProfileOIDC,
		Algorithms: []string{store.JWTAlgEdDSA}, Claims: map[string]string{"tenant": "9007199254740993"},
		AgentID: "fleet-a", Credentials: []string{}, TTLS: 600,
	}
	trustB := store.JWTTrust{
		ID: "trust-b", Issuer: srv.URL, JWKSURI: srv.URL + "/jwks-b", Profile: store.JWTProfileOIDC,
		Algorithms: []string{store.JWTAlgEdDSA}, Claims: map[string]string{"tenant": "tenant-b"},
		AgentID: "fleet-b", Credentials: []string{}, TTLS: 600,
	}

	// H4: Key from trust-a's JWKS must NOT verify a token claiming trust-b's tenant.
	forgedForB := signJWT(t,
		map[string]any{"alg": "EdDSA", "kid": "k1"},
		map[string]any{"iss": srv.URL, "aud": vaultOrigin, "sub": "s1", "tenant": "tenant-b", "exp": now.Add(5 * time.Minute).Unix()},
		store.JWTAlgEdDSA, edPrivA,
	)
	if _, verr := v.Verify(context.Background(), forgedForB, []store.JWTTrust{trustA, trustB}, vaultOrigin, ""); verr == nil {
		t.Fatal("H4: key from trust-a verified token for trust-b")
	}

	// M1: >2^53 numeric claim must preserve exact 64-bit precision (9007199254740992 != 9007199254740993).
	rawPayload := fmt.Sprintf(`{"iss":%q,"aud":%q,"sub":"s1","tenant":9007199254740992,"exp":%d}`, srv.URL, vaultOrigin, now.Add(5*time.Minute).Unix())
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"k1"}`))
	payB64 := base64.RawURLEncoding.EncodeToString([]byte(rawPayload))
	sig := ed25519.Sign(edPrivA, []byte(hdrB64+"."+payB64))
	tokOffByOne := hdrB64 + "." + payB64 + "." + base64.RawURLEncoding.EncodeToString(sig)
	if _, verr := v.Verify(context.Background(), tokOffByOne, []store.JWTTrust{trustA}, vaultOrigin, ""); verr == nil {
		t.Fatal("M1: >2^53 numeric claim collided due to float64 rounding")
	}

	// M2: empty crit:[] and duplicate JSON keys must be rejected.
	critEmptyHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"k1","crit":[]}`))
	sigCrit := ed25519.Sign(edPrivA, []byte(critEmptyHdr+"."+payB64))
	if _, verr := v.Verify(context.Background(), critEmptyHdr+"."+payB64+"."+base64.RawURLEncoding.EncodeToString(sigCrit), []store.JWTTrust{trustA}, vaultOrigin, ""); verr == nil {
		t.Fatal("M2: empty crit header should be rejected")
	}
	dupPayload := fmt.Sprintf(`{"iss":%q,"aud":%q,"sub":"s1","tenant":"wrong","tenant":"9007199254740993","exp":%d}`, srv.URL, vaultOrigin, now.Add(5*time.Minute).Unix())
	dupPayB64 := base64.RawURLEncoding.EncodeToString([]byte(dupPayload))
	sigDup := ed25519.Sign(edPrivA, []byte(hdrB64+"."+dupPayB64))
	if _, verr := v.Verify(context.Background(), hdrB64+"."+dupPayB64+"."+base64.RawURLEncoding.EncodeToString(sigDup), []store.JWTTrust{trustA}, vaultOrigin, ""); verr == nil {
		t.Fatal("M2: duplicate JSON keys in payload should be rejected")
	}

	// H3: exp beyond MaxJWTLifetime must be rejected.
	farExp := signJWT(t,
		map[string]any{"alg": "EdDSA", "kid": "k1"},
		map[string]any{"iss": srv.URL, "aud": vaultOrigin, "sub": "s1", "tenant": "9007199254740993", "exp": now.Add(MaxJWTLifetime + time.Hour).Unix()},
		store.JWTAlgEdDSA, edPrivA,
	)
	if _, verr := v.Verify(context.Background(), farExp, []store.JWTTrust{trustA}, vaultOrigin, ""); verr == nil {
		t.Fatal("H3: JWT with exp > MaxJWTLifetime should be rejected")
	}
}

const testVaultOrigin = "https://vault.example.com"

// esFixture is one ES256 issuer behind a JWKS server, and a Verifier whose
// clock the test moves by setting now.
type esFixture struct {
	t       *testing.T
	key     *ecdsa.PrivateKey
	srv     *httptest.Server
	fetches *atomic.Int32
	now     time.Time
	v       *Verifier
}

func newESFixture(t *testing.T, o Options) *esFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv, fetches := makeJWKSServer(t, []map[string]any{ecJWK("k1", &key.PublicKey)})
	f := &esFixture{t: t, key: key, srv: srv, fetches: fetches, now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	o.Client = srv.Client()
	o.Now = func() time.Time { return f.now }
	f.v = NewVerifier(o)
	return f
}

// trust is a single-use-jti trust on the fixture's issuer pinned to tenant.
func (f *esFixture) trust(id, tenant string) store.JWTTrust {
	return store.JWTTrust{
		ID: id, Issuer: f.srv.URL, Profile: store.JWTProfileOIDC, Algorithms: []string{store.JWTAlgES256},
		RequireJTI: true, Claims: map[string]string{"tenant": tenant}, AgentID: id + "-fleet", Credentials: []string{}, TTLS: 900,
	}
}

// jwt signs an ES256 JWT whose iss, aud, sub and exp (5 minutes out) claims
// are overridden by claims; a nil value drops the claim.
func (f *esFixture) jwt(claims map[string]any) string {
	f.t.Helper()
	c := map[string]any{"iss": f.srv.URL, "aud": testVaultOrigin, "sub": "agent-1", "exp": f.now.Add(5 * time.Minute).Unix()}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return signJWT(f.t, map[string]any{"alg": "ES256", "kid": "k1"}, c, store.JWTAlgES256, f.key)
}

func (f *esFixture) verify(raw string, trusts ...store.JWTTrust) (VerifiedResult, *VerifyError) {
	return f.v.Verify(context.Background(), raw, trusts, testVaultOrigin, "")
}

// TestVerifyRefusals: a JWT whose alg is not RS256, ES256 or EdDSA is refused
// 401 before any JWKS fetch; a correctly signed JWT with a wrong aud, an
// expired, missing or malformed exp, or an nbf or iat beyond the clock skew
// is refused 401.
func TestVerifyRefusals(t *testing.T) {
	f := newESFixture(t, Options{})
	trust := f.trust("ci", "acme")
	payload := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"iss":%q,"aud":%q,"sub":"agent-1","tenant":"acme","jti":"j-alg","exp":%d}`,
		f.srv.URL, testVaultOrigin, f.now.Add(time.Minute).Unix()))
	for _, alg := range []string{"none", "None", "HS256", "ES384", "ES512", "PS256", "RS512", ""} {
		hdr := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"alg":%q,"kid":"k1"}`, alg))
		_, verr := f.verify(hdr+"."+payload+"."+base64.RawURLEncoding.EncodeToString([]byte("signature")), trust)
		if verr == nil || verr.Status != http.StatusUnauthorized || verr.Code != "invalid_token" {
			t.Errorf("alg %q: %v, want 401 invalid_token", alg, verr)
		}
	}
	if n := f.fetches.Load(); n != 0 {
		t.Fatalf("JWTs with unsupported algorithms fetched the JWKS %d times, want 0", n)
	}

	if _, verr := f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": "j-baseline"}), trust); verr != nil {
		t.Fatalf("baseline JWT refused: %v", verr)
	}
	beyondSkew := DefaultClockSkew + time.Minute
	for name, claims := range map[string]map[string]any{
		"wrong aud":                       {"aud": "https://other.example.com"},
		"aud list without the vault":      {"aud": []string{"https://other.example.com", "https://vault.example.com/"}},
		"no aud":                          {"aud": nil},
		"expired exp":                     {"exp": f.now.Add(-beyondSkew).Unix()},
		"missing exp":                     {"exp": nil},
		"string exp":                      {"exp": fmt.Sprint(f.now.Add(time.Minute).Unix())},
		"nbf in the future":               {"nbf": f.now.Add(beyondSkew).Unix()},
		"iat in the future":               {"iat": f.now.Add(beyondSkew).Unix()},
		"exp past the accepted lifetime":  {"exp": f.now.Add(MaxJWTLifetime + time.Hour).Unix()},
		"nbf that is not a number":        {"nbf": "soon"},
		"iat that is not a number either": {"iat": "now"},
	} {
		c := map[string]any{"tenant": "acme", "jti": "j-" + name}
		for k, v := range claims {
			c[k] = v
		}
		_, verr := f.verify(f.jwt(c), trust)
		if verr == nil || verr.Status != http.StatusUnauthorized || verr.Code != "invalid_token" {
			t.Errorf("%s: %v, want 401 invalid_token", name, verr)
		}
	}
}

// TestJWKSFetchFollowsNoRedirectAndCapsTheBody: a redirect on discovery or on
// the JWKS fetch is not followed, and a JWKS body over MaxJWKSResponseBytes
// is refused, even when the redirect target or the body holds the right key.
func TestJWKSFetchFollowsNoRedirectAndCapsTheBody(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := ecJWK("k1", &key.PublicKey)
	var followed atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/moved/.well-known/openid-configuration":
			http.Redirect(w, r, "/discovery-target", http.StatusFound)
		case "/discovery-target":
			followed.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL + "/moved", "jwks_uri": srv.URL + "/jwks"})
		case "/jwks-moved":
			http.Redirect(w, r, "/jwks-target", http.StatusFound)
		case "/jwks-target":
			followed.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
		case "/jwks-oversized":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}, "padding": strings.Repeat("x", MaxJWKSResponseBytes)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	v := NewVerifier(Options{Client: srv.Client(), Now: func() time.Time { return now }})
	check := func(name, issuer, jwksURI string, wantOK bool) {
		t.Helper()
		trust := store.JWTTrust{
			ID: "t-" + strings.TrimPrefix(jwksURI, srv.URL+"/"), Issuer: issuer, JWKSURI: jwksURI, Profile: store.JWTProfileOIDC,
			Algorithms: []string{store.JWTAlgES256}, Claims: map[string]string{"tenant": "acme"}, AgentID: "fleet", Credentials: []string{}, TTLS: 900,
		}
		tok := signJWT(t, map[string]any{"alg": "ES256", "kid": "k1"},
			map[string]any{"iss": issuer, "aud": testVaultOrigin, "sub": "s", "tenant": "acme", "exp": now.Add(time.Minute).Unix()},
			store.JWTAlgES256, key)
		_, verr := v.Verify(context.Background(), tok, []store.JWTTrust{trust}, testVaultOrigin, "")
		switch {
		case wantOK && verr != nil:
			t.Errorf("%s: %v, want it verified", name, verr)
		case !wantOK && (verr == nil || verr.Status != http.StatusServiceUnavailable || verr.Code != "jwks_unavailable"):
			t.Errorf("%s: %v, want 503 jwks_unavailable", name, verr)
		}
	}
	check("JWKS within the cap", srv.URL, srv.URL+"/jwks", true)
	check("redirected discovery", srv.URL+"/moved", "", false)
	check("redirected JWKS", srv.URL, srv.URL+"/jwks-moved", false)
	check("oversized JWKS", srv.URL, srv.URL+"/jwks-oversized", false)
	if n := followed.Load(); n != 0 {
		t.Fatalf("a redirect was followed %d times", n)
	}
}

// TestJTICacheCaps: a trust at its jti cap gets 503 jti_cache_full while
// another trust still verifies; the global cap refuses every trust; a jti
// past its exp plus the clock skew frees its slot.
func TestJTICacheCaps(t *testing.T) {
	if d := NewVerifier(Options{}); d.maxJTIsPerTrust != MaxJTIsPerTrust || d.maxJTIsGlobal != MaxJTICacheEntries || MaxJTIsPerTrust >= MaxJTICacheEntries {
		t.Fatalf("default caps per trust %d, global %d: want a per-trust cap below the global one", d.maxJTIsPerTrust, d.maxJTIsGlobal)
	}
	full := func(t *testing.T, what string, verr *VerifyError) {
		t.Helper()
		if verr == nil || verr.Status != http.StatusServiceUnavailable || verr.Code != "jti_cache_full" {
			t.Fatalf("%s: %v, want 503 jti_cache_full", what, verr)
		}
	}
	t.Run("per trust", func(t *testing.T) {
		f := newESFixture(t, Options{MaxJTIsPerTrust: 2, MaxJTIsGlobal: 100})
		a, b := f.trust("a", "acme"), f.trust("b", "globex")
		for i := range 2 {
			if _, verr := f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": fmt.Sprint("a-", i)}), a, b); verr != nil {
				t.Fatalf("trust a jti %d: %v", i, verr)
			}
		}
		_, verr := f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": "a-2"}), a, b)
		full(t, "trust a past its cap", verr)
		if _, verr := f.verify(f.jwt(map[string]any{"tenant": "globex", "jti": "b-0"}), a, b); verr != nil {
			t.Fatalf("trust b refused while only trust a is full: %v", verr)
		}
	})
	t.Run("global", func(t *testing.T) {
		f := newESFixture(t, Options{MaxJTIsPerTrust: 10, MaxJTIsGlobal: 3})
		a, b := f.trust("a", "acme"), f.trust("b", "globex")
		for _, c := range []map[string]any{{"tenant": "acme", "jti": "a-0"}, {"tenant": "acme", "jti": "a-1"}, {"tenant": "globex", "jti": "b-0"}} {
			if _, verr := f.verify(f.jwt(c), a, b); verr != nil {
				t.Fatalf("%v: %v", c, verr)
			}
		}
		_, verr := f.verify(f.jwt(map[string]any{"tenant": "globex", "jti": "b-1"}), a, b)
		full(t, "trust b past the global cap", verr)
		_, verr = f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": "a-2"}), a, b)
		full(t, "trust a past the global cap", verr)
	})
	t.Run("expired entries free space", func(t *testing.T) {
		f := newESFixture(t, Options{MaxJTIsPerTrust: 1})
		a := f.trust("a", "acme")
		if _, verr := f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": "a-0", "exp": f.now.Add(30 * time.Second).Unix()}), a); verr != nil {
			t.Fatal(verr)
		}
		_, verr := f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": "a-1"}), a)
		full(t, "trust a at its cap", verr)
		f.now = f.now.Add(30*time.Second + DefaultClockSkew)
		if _, verr := f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": "a-1"}), a); verr != nil {
			t.Fatalf("after the first jti expired: %v", verr)
		}
	})
}

// TestReleaseJTI: a released jti lets the same JWT verify again and frees its
// trust's slot; an unreleased one stays a replay, and a release under another
// trust id changes nothing.
func TestReleaseJTI(t *testing.T) {
	f := newESFixture(t, Options{MaxJTIsPerTrust: 1})
	a := f.trust("a", "acme")
	tok := f.jwt(map[string]any{"tenant": "acme", "jti": "j1"})
	replayed := func(what string) {
		t.Helper()
		if _, verr := f.verify(tok, a); verr == nil || verr.Status != http.StatusUnauthorized || verr.Code != "jti_replayed" {
			t.Fatalf("%s: %v, want 401 jti_replayed", what, verr)
		}
	}
	res, verr := f.verify(tok, a)
	if verr != nil || res.JTI != "j1" {
		t.Fatalf("first use: %+v %v", res, verr)
	}
	replayed("second use")
	f.v.ReleaseJTI(a.ID, res.JTI)
	if _, verr := f.verify(tok, a); verr != nil {
		t.Fatalf("after ReleaseJTI: %v", verr)
	}
	replayed("use after the retry")
	f.v.ReleaseJTI("b", "j1")
	replayed("after a release under another trust")
	f.v.ReleaseJTI(a.ID, "j1")
	if _, verr := f.verify(f.jwt(map[string]any{"tenant": "acme", "jti": "j2"}), a); verr != nil {
		t.Fatalf("the release did not free the trust's only slot: %v", verr)
	}
}

// TestAllowTrustExchange: each trust has its own bucket of
// TrustExchangeBurst exchanges that refills at TrustExchangeRatePerMin and
// never past the burst.
func TestAllowTrustExchange(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	v := NewVerifier(Options{Now: func() time.Time { return now }})
	drain := func(what string) {
		t.Helper()
		for i := range TrustExchangeBurst {
			if !v.AllowTrustExchange("a") {
				t.Fatalf("%s: exchange %d refused within the burst", what, i)
			}
		}
		if v.AllowTrustExchange("a") {
			t.Fatalf("%s: exchange past the burst allowed", what)
		}
	}
	drain("first burst")
	if !v.AllowTrustExchange("b") {
		t.Fatal("trust b refused by trust a's exchanges")
	}
	now = now.Add(time.Minute / TrustExchangeRatePerMin)
	if !v.AllowTrustExchange("a") {
		t.Fatal("no exchange after one refill interval")
	}
	if v.AllowTrustExchange("a") {
		t.Fatal("two exchanges after one refill interval")
	}
	now = now.Add(time.Hour)
	drain("after an hour")
	if v.AllowTrustExchange("") {
		t.Fatal("an empty trust id was allowed")
	}
}

// TestSubPrefixStopsAtTheOrgSlash: a sub_prefix that ends in "/org/<id>/"
// matches that org's subjects and not an org whose id merely starts with it.
func TestSubPrefixStopsAtTheOrgSlash(t *testing.T) {
	tr := store.JWTTrust{Algorithms: []string{store.JWTAlgES256}, SubPrefix: "wimse://identity.anthropic.com/org/org_1/"}
	hdr := jwtHeader{Alg: store.JWTAlgES256}
	if !matchesTrust(tr, hdr, "wimse://identity.anthropic.com/org/org_1/agent/x", nil) {
		t.Fatal("org_1's own subject did not match")
	}
	if matchesTrust(tr, hdr, "wimse://identity.anthropic.com/org/org_12/agent/x", nil) {
		t.Fatal("org_12's subject matched org_1's sub_prefix")
	}
}

// TestInstanceIsOneRun: a github-actions trust names an instance by run_id, so
// two pull request jobs with one sub are two instances and a re-run of a run
// is the same one; a JWT without run_id is refused before its jti is spent.
// A gitlab.com trust names it by pipeline_id; any other trust by sub.
func TestInstanceIsOneRun(t *testing.T) {
	f := newESFixture(t, Options{})
	gha := f.trust("gha", "acme")
	gha.Profile = store.JWTProfileGitHubActions
	sub := "repo:acme/web:pull_request"
	instance := func(jti string, extra map[string]any) string {
		t.Helper()
		c := map[string]any{"sub": sub, "tenant": "acme", "jti": jti}
		maps.Copy(c, extra)
		res, verr := f.verify(f.jwt(c), gha)
		if verr != nil {
			t.Fatalf("%s: %v", jti, verr)
		}
		return res.InstanceID
	}
	a := instance("j1", map[string]any{"run_id": "1001", "run_attempt": "1"})
	if a != "jwt:gha:run:1001" {
		t.Fatalf("instance %q", a)
	}
	if b := instance("j2", map[string]any{"run_id": "1002", "run_attempt": "1"}); b == a {
		t.Fatal("two runs with one sub share an instance")
	}
	if r := instance("j3", map[string]any{"run_id": json.Number("1001"), "run_attempt": json.Number("2")}); r != a {
		t.Fatalf("re-run instance %q, want %q", r, a)
	}
	for _, extra := range []map[string]any{{"run_attempt": "1"}, {"run_id": "10x1", "run_attempt": "1"}, {"run_id": "", "run_attempt": "1"}, {"run_id": "123456789012345678901"}} {
		c := map[string]any{"sub": sub, "tenant": "acme", "jti": "j-missing"}
		maps.Copy(c, extra)
		if _, verr := f.verify(f.jwt(c), gha); verr == nil || verr.Code != "invalid_token" {
			t.Fatalf("%v: %v, want invalid_token", extra, verr)
		}
	}
	if _, verr := f.verify(f.jwt(map[string]any{"sub": sub, "tenant": "acme", "jti": "j-missing", "run_id": "1003", "run_attempt": "1"}), gha); verr != nil {
		t.Fatalf("a refused JWT spent its jti: %v", verr)
	}

	gitlab := f.trust("gl", "acme")
	gitlab.Issuer = store.IssuerGitLab
	if got := instanceKeyOf(t, gitlab, map[string]any{"pipeline_id": "77"}); got != "pipeline:77" {
		t.Fatalf("gitlab key %q", got)
	}
	if _, verr := instanceKey(gitlab, sub, map[string]any{}); verr == nil {
		t.Fatal("a GitLab JWT without pipeline_id was accepted")
	}
	tag := f.trust("tag", "acme")
	tag.Profile = store.JWTProfileClaudeTag
	if got := instanceKeyOf(t, tag, map[string]any{"run_id": "1"}); got != sub {
		t.Fatalf("claude-tag key %q, want sub", got)
	}
}

func instanceKeyOf(t *testing.T, trust store.JWTTrust, claims map[string]any) string {
	t.Helper()
	key, verr := instanceKey(trust, "repo:acme/web:pull_request", claims)
	if verr != nil {
		t.Fatal(verr)
	}
	return key
}

func TestEphemeralStoreRecentRuns(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	es := NewEphemeralStore(func() time.Time { return now })
	trust := store.JWTTrust{ID: "web-deploy", AgentID: "ci-web", Issuer: store.IssuerGitHubActions}

	_, et1, err := es.Mint(trust, "repo:octo/web:ref:refs/heads/main", "jwt:web-deploy:run:1001", "octo/web@refs/heads/main", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	_, et2, err := es.Mint(trust, "repo:octo/web:ref:refs/heads/main", "jwt:web-deploy:run:1002", "octo/web@refs/heads/main", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Revoking run 1001 (e.g. GitHub Actions sign-out step after failure) leaves it listed as disconnected.
	if !es.RevokeToken(et1.Token.ID) {
		t.Fatal("expected run 1001 token to revoke")
	}
	runs := es.Runs(trust.ID)
	if len(runs) != 2 {
		t.Fatalf("got %d runs, want 2: %+v", len(runs), runs)
	}
	if runs[0].InstanceID != "jwt:web-deploy:run:1002" || !runs[0].Connected {
		t.Fatalf("runs[0] = %+v, want connected run:1002", runs[0])
	}
	if runs[1].InstanceID != "jwt:web-deploy:run:1001" || runs[1].Connected || runs[1].DisplayHint != "octo/web@refs/heads/main" {
		t.Fatalf("runs[1] = %+v, want disconnected run:1001 with hint", runs[1])
	}

	// Locking the vault clears live tokens but retains recent runs for single-run blocking.
	es.ClearAll()
	if es.Len() != 0 {
		t.Fatalf("expected 0 live tokens after ClearAll, got %d", es.Len())
	}
	runs = es.Runs(trust.ID)
	if len(runs) != 2 || runs[0].Connected || runs[1].Connected {
		t.Fatalf("after ClearAll runs = %+v, want 2 disconnected runs", runs)
	}
	if runs[0].InstanceID != et2.InstanceID || runs[1].InstanceID != et1.InstanceID {
		t.Fatalf("after ClearAll order = %+v", runs)
	}

	// After RecentRunWindow passes, disconnected runs age out.
	now = now.Add(RecentRunWindow)
	if got := es.Runs(trust.ID); len(got) != 0 {
		t.Fatalf("after RecentRunWindow got %+v, want empty", got)
	}

	// RevokeTrust clears retained recent runs for that trust.
	if _, _, err := es.Mint(trust, "sub", "jwt:web-deploy:run:1003", "octo/web@main", 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	es.RevokeTrust(trust.ID)
	if got := es.Runs(trust.ID); len(got) != 0 {
		t.Fatalf("after RevokeTrust got %+v, want empty", got)
	}

	// Minting more than MaxRecentRunsPerTrust distinct runs evicts oldest first.
	const overflow = 5
	for i := 0; i < MaxRecentRunsPerTrust+overflow; i++ {
		now = now.Add(time.Second)
		inst := fmt.Sprintf("jwt:web-deploy:run:%04d", i)
		_, et, err := es.Mint(trust, "sub", inst, "octo/web@main", 15*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		es.RevokeToken(et.Token.ID)
	}
	got := es.Runs(trust.ID)
	if len(got) != MaxRecentRunsPerTrust {
		t.Fatalf("got %d recent runs, want cap %d", len(got), MaxRecentRunsPerTrust)
	}
	if got[0].InstanceID != fmt.Sprintf("jwt:web-deploy:run:%04d", MaxRecentRunsPerTrust+overflow-1) {
		t.Fatalf("newest run = %q", got[0].InstanceID)
	}
	if got[len(got)-1].InstanceID != fmt.Sprintf("jwt:web-deploy:run:%04d", overflow) {
		t.Fatalf("oldest kept run = %q, want run:%04d", got[len(got)-1].InstanceID, overflow)
	}
}

func TestJWKSAllowCIDRsGuard(t *testing.T) {
	isPublic := func(ip netip.Addr) bool {
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	allow := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("fd00:1::/48")}
	if !JWKSAddrAllowed(netip.MustParseAddr("10.20.5.6"), allow, isPublic) {
		t.Fatal("expected IP inside AllowCIDRs to be permitted")
	}
	if !JWKSAddrAllowed(netip.MustParseAddr("fd00:1::42"), allow, isPublic) {
		t.Fatal("expected IPv6 inside AllowCIDRs to be permitted")
	}
	if JWKSAddrAllowed(netip.MustParseAddr("10.99.5.6"), allow, isPublic) {
		t.Fatal("expected private IP outside AllowCIDRs to be refused")
	}
	// Wildcards (0.0.0.0/0, ::/0) are ignored defensively even if passed directly.
	wildcards := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	if JWKSAddrAllowed(netip.MustParseAddr("10.20.5.6"), wildcards, isPublic) {
		t.Fatal("wildcard 0.0.0.0/0 must never allow private IP")
	}
	if JWKSAddrAllowed(netip.MustParseAddr("fd00:1::42"), wildcards, isPublic) {
		t.Fatal("wildcard ::/0 must never allow private IPv6")
	}
	// Loopback, link-local, IMDS, and cloud-internal endpoints are ALWAYS refused even when listed in AllowCIDRs.
	for _, forbidden := range []string{
		"127.0.0.1",
		"::1",
		"169.254.169.254",
		"fe80::1",
		"168.63.129.16",
		"161.26.0.10",
		"166.8.1.5",
	} {
		ip := netip.MustParseAddr(forbidden)
		exact := []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
		if JWKSAddrAllowed(ip, exact, func(netip.Addr) bool { return true }) {
			t.Fatalf("forbidden address %s must never be allowed even if listed in AllowCIDRs", forbidden)
		}
	}

	var dialed []string
	c := NewGuardedHTTPClient(GuardedClientOptions{
		AllowCIDRs: allow,
		SelfAddrs:  []netip.Prefix{netip.MustParsePrefix("10.20.99.1/32")},
		GateHost:   "10.20.88.1",
		GatePort:   3000,
		IsPublic:   isPublic,
		InterfaceAddrs: func() ([]net.Addr, error) {
			return []net.Addr{&net.IPNet{IP: net.ParseIP("10.20.77.1"), Mask: net.CIDRMask(32, 32)}}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("reached-dial")
		},
	})
	do := func(u string) error {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		return err
	}
	// Allowed internal IdP IP reaches dialer.
	err := do("https://10.20.5.6:443/jwks")
	if err == nil || !strings.Contains(err.Error(), "reached-dial") {
		t.Fatalf("expected allowlisted IP to reach dialer, got %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "10.20.5.6:443" {
		t.Fatalf("dialed = %v, want [10.20.5.6:443]", dialed)
	}
	// Outside AllowCIDRs, self address, interface address, and gate process are ALL refused.
	for _, blocked := range []string{
		"https://10.99.5.6:443/jwks",
		"https://192.168.1.1:443/jwks",
		"https://10.20.99.1:443/jwks",
		"https://10.20.77.1:443/jwks",
		"https://10.20.88.1:3000/jwks",
	} {
		err := do(blocked)
		if err == nil || !strings.Contains(err.Error(), ErrJWKSAddressRefused) {
			t.Fatalf("%s: expected network guard refusal, got %v", blocked, err)
		}
	}

	// GateHost DNS resolution failure must fail closed.
	failGateClient := NewGuardedHTTPClient(GuardedClientOptions{
		AllowCIDRs: allow,
		GateHost:   "gate.internal",
		GatePort:   3000,
		IsPublic:   isPublic,
		InterfaceAddrs: func() ([]net.Addr, error) {
			return nil, nil
		},
		LookupIP: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("dns down")
		},
		Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			t.Fatal("dialer must not be called when GateHost DNS fails")
			return nil, nil
		},
	})
	req, _ := http.NewRequest(http.MethodGet, "https://10.20.5.6:443/jwks", nil)
	if resp, err := failGateClient.Do(req); err == nil || !strings.Contains(err.Error(), "cannot resolve the gate process") {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatalf("expected fail-closed GateHost DNS error, got %v", err)
	}
}
