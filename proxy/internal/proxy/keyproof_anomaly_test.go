package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

type spyCanaryRecorder struct {
	mu              sync.Mutex
	anomalies       []string
	expiredKeyProof int
	unboundKeyProof int
	unknownToken    int
	expiredToken    int
	firstUseLocked  int
	nonConnectProbe int
}

func (s *spyCanaryRecorder) RecordAnomaly(kind, _, _, _, _, _ string) {
	s.mu.Lock()
	s.anomalies = append(s.anomalies, kind)
	s.mu.Unlock()
}
func (s *spyCanaryRecorder) IncExpiredKeyProof() { s.mu.Lock(); s.expiredKeyProof++; s.mu.Unlock() }
func (s *spyCanaryRecorder) IncUnboundKeyProof() { s.mu.Lock(); s.unboundKeyProof++; s.mu.Unlock() }
func (s *spyCanaryRecorder) IncUnknownToken()    { s.mu.Lock(); s.unknownToken++; s.mu.Unlock() }
func (s *spyCanaryRecorder) IncExpiredToken()    { s.mu.Lock(); s.expiredToken++; s.mu.Unlock() }
func (s *spyCanaryRecorder) IncFirstUseLocked()  { s.mu.Lock(); s.firstUseLocked++; s.mu.Unlock() }
func (s *spyCanaryRecorder) IncNonConnectProbe() { s.mu.Lock(); s.nonConnectProbe++; s.mu.Unlock() }

func TestVerifyKeyProofChecksSignatureBeforeExpiry(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	ekm := make([]byte, KeyProofExporterLen)
	_, _ = rand.Read(ekm)

	// Valid signature, expired subsession => errKeyProofExpired (diagnostic only).
	expiredClaims := &KeyProofClaims{ExpiresAt: now.Add(-time.Minute).Unix()}
	proof, err := SignKeyProof(priv, ekm, "tokAAAAAAAA", "m1", "api.github.com:443", expiredClaims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyKeyProof(proof, &priv.PublicKey, ekm, "tokAAAAAAAA", "m1", "api.github.com:443", now); err != errKeyProofExpired {
		t.Fatalf("valid sig + expired claims: got %v, want errKeyProofExpired", err)
	}

	// Wrong key + expired subsession => signature mismatch (NOT errKeyProofExpired!).
	forged, err := SignKeyProof(otherPriv, ekm, "tokAAAAAAAA", "m1", "api.github.com:443", expiredClaims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyKeyProof(forged, &priv.PublicKey, ekm, "tokAAAAAAAA", "m1", "api.github.com:443", now); err == errKeyProofExpired || err == nil {
		t.Fatalf("forged sig + expired claims must fail as mismatch, got %v", err)
	}

	// Unbound token with unexpected Scro-Key-Proof => keyProofFailUnbound.
	req := httptest.NewRequest(http.MethodConnect, "https://api.github.com:443", nil)
	req.Host = "api.github.com:443"
	req.Header.Set(KeyProofHeader, proof)
	_, _, _, failure := verifyConnectKeyProofDetailed(req, store.Token{ID: "tokAAAAAAAA", AgentID: "m1"}, "api.github.com:443", now)
	if failure != keyProofFailUnbound {
		t.Fatalf("unbound token with proof: got %v, want keyProofFailUnbound", failure)
	}

	// Bound token with missing proof => keyProofFailMismatch.
	reqMissing := httptest.NewRequest(http.MethodConnect, "https://api.github.com:443", nil)
	reqMissing.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	_, _, refusal, failure := verifyConnectKeyProofDetailed(reqMissing, store.Token{ID: "tokAAAAAAAA", AgentID: "m1", PublicKey: spki}, "api.github.com:443", now)
	if failure != keyProofFailMismatch || refusal != keyProofRefusal {
		t.Fatalf("bound token missing proof: got failure=%v refusal=%q", failure, refusal)
	}
}

func TestAuthenticateEmitsSourceCIDRAnomalyOnly(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	spy := &spyCanaryRecorder{}
	id, secret, err := store.NewTokenSecret()
	if err != nil {
		t.Fatal(err)
	}
	tok := store.Token{
		ID:          id,
		AgentID:     "m1",
		SecretHash:  store.HashSecret(secret),
		SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		ExpiresAt:   now.Add(time.Hour),
	}
	rawTok := store.FormatToken(id, secret)
	p := &Proxy{
		cfg: Config{
			Now:      func() time.Time { return now },
			Canaries: spy,
			Tokens:   staticTokenStore{tok: tok},
		},
	}
	req := httptest.NewRequest(http.MethodConnect, "https://api.github.com:443", nil)
	req.SetBasicAuth("m1", rawTok)
	req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
	req.Header.Del("Authorization")

	_, _, _, _, refusal := p.authenticate(req.Header, netip.MustParseAddr("192.0.2.55"))
	if refusal != addressRefusal {
		t.Fatalf("expected addressRefusal, got %q", refusal)
	}
	if len(spy.anomalies) != 1 || spy.anomalies[0] != "anomaly.source_cidr" {
		t.Fatalf("expected 1 anomaly.source_cidr, got %v", spy.anomalies)
	}

	// Default-off proxy (Canaries == nil) still refuses with 407 and emits nothing.
	pOff := &Proxy{
		cfg: Config{
			Now:    func() time.Time { return now },
			Tokens: staticTokenStore{tok: tok},
		},
	}
	if _, _, _, _, offRefusal := pOff.authenticate(req.Header, netip.MustParseAddr("192.0.2.55")); offRefusal != addressRefusal {
		t.Fatalf("flag off: expected addressRefusal, got %q", offRefusal)
	}
}

type staticTokenStore struct{ tok store.Token }

func (s staticTokenStore) Token(id string) (store.Token, bool, error) {
	if id == s.tok.ID {
		return s.tok, true, nil
	}
	return store.Token{}, false, store.ErrMalformedToken
}
func (s staticTokenStore) Bind(id string, _ netip.Addr) (store.Token, error) { return s.tok, nil }
