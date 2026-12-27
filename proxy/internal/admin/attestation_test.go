package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/attestation"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type stubAttestation struct {
	bundle attestation.Bundle
	err    error
	nonce  string
	calls  atomic.Int64
}

func (s *stubAttestation) BuildBundle(nonce string) (attestation.Bundle, error) {
	s.calls.Add(1)
	s.nonce = nonce
	b := s.bundle
	if b.Nonce == "" {
		b.Nonce = nonce
	}
	return b, s.err
}

type stubReporter struct {
	fn func(userData [attestation.UserDataSize]byte) (attestation.RawEvidence, error)
}

func (s stubReporter) GetExtReport(userData [attestation.UserDataSize]byte) (attestation.RawEvidence, error) {
	return s.fn(userData)
}

func buildTestCertTable(leaf []byte) []byte {
	vlekGUID := [16]byte{0xc2, 0x4b, 0x07, 0xa8, 0x5a, 0xa2, 0x3e, 0x48, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1}
	headerLen := uint32(48)
	var out bytes.Buffer
	out.Write(vlekGUID[:])
	_ = binary.Write(&out, binary.LittleEndian, headerLen)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(leaf)))
	out.Write(make([]byte, 24))
	out.Write(leaf)
	return out.Bytes()
}

func newAttestationHandler(t *testing.T, e *env, svc admin.AttestationService, trusted netip.Addr) *admin.Handler {
	t.Helper()
	readCookieKey, err := admin.LoadOrCreateReadCookieKey(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := admin.New(admin.Options{
		Store:         e.store,
		Vault:         e.vault,
		Audit:         e.audit,
		RelyingParty:  webauthn.RelyingParty{ID: rpID, Origin: origin},
		CA:            e.ca,
		Attestation:   svc,
		TrustedProxy:  trusted,
		ReadCookieKey: readCookieKey,
		Now:           e.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func newAttestReq(target, remoteAddr, xff string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	return req
}

func assertRateLimited(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	ra := rec.Header().Get("Retry-After")
	secs, err := strconv.Atoi(ra)
	if err != nil || secs < 1 {
		t.Fatalf("Retry-After = %q, want integer >= 1", ra)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON body %q: %v", rec.Body.String(), err)
	}
	if body["error"] != "rate_limited" || body["message"] == "" {
		t.Fatalf("unexpected 429 JSON body: %v", body)
	}
}

func TestAttestationEndpoint(t *testing.T) {
	e := newEnv(t)
	// Default (nil Attestation service) returns 503 with no-store.
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=abc123", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("nil service got %d cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	stub := &stubAttestation{
		bundle: attestation.Bundle{
			Version:     1,
			Provider:    "aws",
			Report:      "cmVwb3J0",
			Nonce:       "abc123",
			RuntimeData: "eyJub25jZSI6ImFiYzEyMyJ9",
			Certificates: attestation.Certificates{
				Leaf:         "bGVhZg==",
				Intermediate: "aW50ZXI=",
				Root:         "cm9vdA==",
			},
		},
	}
	h := newAttestationHandler(t, e, stub, netip.Addr{})

	// Bad/missing/duplicate/extra/malformed nonces rejected with 400.
	for _, target := range []string{
		"/v1/attestation",
		"/v1/attestation?nonce=",
		"/v1/attestation?nonce=a&nonce=b",
		"/v1/attestation?nonce=abc123&extra=1",
		"/v1/attestation?nonce=%ZZ",
		"/v1/attestation?nonce=bad%20space",
		"/v1/attestation?nonce=" + strings.Repeat("x", attestation.MaxNonceLen+1),
	} {
		e.clock.Advance(2 * time.Second)
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, target, nil))
		if r.Code != http.StatusBadRequest || r.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s = %d cache=%q, want 400 no-store", target, r.Code, r.Header().Get("Cache-Control"))
		}
	}

	// Happy path returns 200 JSON matching v1 bundle schema.
	e.clock.Advance(2 * time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=abc123", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("happy path got %d cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	var got attestation.Bundle
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if stub.nonce != "abc123" || got != stub.bundle {
		t.Fatalf("got bundle=%+v nonce=%q", got, stub.nonce)
	}

	// Busy and unavailable errors map to 503 with clean error codes (no internal detail leak).
	e.clock.Advance(2 * time.Second)
	stub.err = attestation.ErrBusy
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=abc123", nil))
	if rec.Code != http.StatusServiceUnavailable ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(rec.Body.String(), `"attestation_busy"`) {
		t.Fatalf("busy got %d cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	e.clock.Advance(2 * time.Second)
	stub.err = errors.New("internal ioctl secret detail")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=abc123", nil))
	if rec.Code != http.StatusServiceUnavailable ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(rec.Body.String(), `"attestation_unavailable"`) ||
		strings.Contains(rec.Body.String(), "secret detail") {
		t.Fatalf("unavailable got %d cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
}

func TestAttestationPerIPRateLimitAndIsolation(t *testing.T) {
	e := newEnv(t)
	stub := &stubAttestation{}
	h := newAttestationHandler(t, e, stub, netip.Addr{})

	for i := range 5 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=n1", "198.51.100.1:4000", ""))
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("ip1 req %d got %d cache=%q", i, rec.Code, rec.Header().Get("Cache-Control"))
		}
	}
	callsBefore := stub.calls.Load()

	// 6th request from the same IP is rejected before BuildBundle runs.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=n1", "198.51.100.1:4001", ""))
	assertRateLimited(t, rec)
	if stub.calls.Load() != callsBefore {
		t.Fatalf("rate-limited request reached BuildBundle: before=%d after=%d", callsBefore, stub.calls.Load())
	}

	// Second distinct IP still succeeds immediately.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=n2", "198.51.100.2:4000", ""))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("ip2 got %d cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	// Refill on injected clock lets ip1 proceed again.
	e.clock.Advance(2 * time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=n3", "198.51.100.1:4002", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("ip1 after refill got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAttestationTrustedProxyXFF(t *testing.T) {
	e := newEnv(t)
	stub := &stubAttestation{}
	trusted := netip.MustParseAddr("127.0.0.1")
	h := newAttestationHandler(t, e, stub, trusted)

	// Untrusted peer spoofing distinct X-Forwarded-For values cannot bypass the per-IP limit.
	for i := range 5 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=spoof", "203.0.113.7:5000", fmt.Sprintf("10.0.0.%d", i+1)))
		if rec.Code != http.StatusOK {
			t.Fatalf("untrusted req %d got %d", i, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=spoof", "203.0.113.7:5000", "10.0.0.99"))
	assertRateLimited(t, rec)

	// Trusted proxy: bucket by rightmost X-Forwarded-For entry (spoofed leftmost entries ignored).
	for i := range 5 {
		rec = httptest.NewRecorder()
		xff := fmt.Sprintf("192.0.2.%d, 198.51.100.42", i+1)
		h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=proxied", "127.0.0.1:5000", xff))
		if rec.Code != http.StatusOK {
			t.Fatalf("trusted req %d got %d", i, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=proxied", "127.0.0.1:5000", "192.0.2.250, 198.51.100.42"))
	assertRateLimited(t, rec)

	// Distinct rightmost client IP behind the same trusted proxy is allowed.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=other", "127.0.0.1:5000", "198.51.100.42, 198.51.100.43"))
	if rec.Code != http.StatusOK {
		t.Fatalf("distinct client via trusted proxy got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAttestationGlobalRateLimit(t *testing.T) {
	e := newEnv(t)
	stub := &stubAttestation{}
	h := newAttestationHandler(t, e, stub, netip.Addr{})

	for i := range 20 {
		rec := httptest.NewRecorder()
		remote := fmt.Sprintf("198.51.100.%d:4000", i+1)
		h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=g1", remote, ""))
		if rec.Code != http.StatusOK {
			t.Fatalf("distinct ip %d got %d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	callsBefore := stub.calls.Load()

	// 21st distinct IP exceeds global burst and gets 429 before BuildBundle.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=g2", "203.0.113.200:4000", ""))
	assertRateLimited(t, rec)
	if stub.calls.Load() != callsBefore {
		t.Fatalf("global rate-limited request reached BuildBundle: before=%d after=%d", callsBefore, stub.calls.Load())
	}

	// Advancing the clock refills the global bucket cleanly.
	e.clock.Advance(time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newAttestReq("/v1/attestation?nonce=g3", "203.0.113.200:4000", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("after global refill got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAttestationConcurrentNonceBindingAndBusy(t *testing.T) {
	e := newEnv(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var firstOnce sync.Once
	report := bytes.Repeat([]byte{0x42}, attestation.ReportSize)
	certs := buildTestCertTable([]byte("vlek"))

	svc := attestation.NewService(stubReporter{fn: func(ud [attestation.UserDataSize]byte) (attestation.RawEvidence, error) {
		firstOnce.Do(func() {
			close(started)
			<-release
		})
		// Echo REPORT_DATA in the report header offset so we can verify binding.
		rep := bytes.Clone(report)
		copy(rep[80:80+attestation.UserDataSize], ud[:])
		return attestation.RawEvidence{Report: rep, Certs: certs}, nil
	}}, []byte("ask"), []byte("ark"), nil)

	h := newAttestationHandler(t, e, svc, netip.Addr{})

	// Overlapping calls: one holds TryLock and gets 200; the second gets 503 attestation_busy.
	type result struct {
		nonce string
		rec   *httptest.ResponseRecorder
	}
	ch := make(chan result, 1)
	go func() {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, newAttestReq("/v1/attestation?nonce=nonce-first", "198.51.100.10:1234", ""))
		ch <- result{"nonce-first", r}
	}()
	<-started

	busyRec := httptest.NewRecorder()
	h.ServeHTTP(busyRec, newAttestReq("/v1/attestation?nonce=nonce-second", "198.51.100.11:1234", ""))
	if busyRec.Code != http.StatusServiceUnavailable ||
		busyRec.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(busyRec.Body.String(), `"attestation_busy"`) {
		close(release)
		t.Fatalf("contended call got %d cache=%q body=%s", busyRec.Code, busyRec.Header().Get("Cache-Control"), busyRec.Body.String())
	}

	close(release)
	first := <-ch
	verifyBundleNonce(t, first.rec, first.nonce)

	// Retry after lock release binds the second caller's own distinct nonce.
	secondRec := httptest.NewRecorder()
	h.ServeHTTP(secondRec, newAttestReq("/v1/attestation?nonce=nonce-second", "198.51.100.11:1234", ""))
	verifyBundleNonce(t, secondRec, "nonce-second")

	// Concurrent burst from distinct IPs with distinct nonces: every 200 binds
	// its exact requested nonce (no cross-caller bleed); any contention is 503 attestation_busy.
	var wg sync.WaitGroup
	var okCount atomic.Int64
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			nonce := fmt.Sprintf("caller-%d-nonce", idx)
			remote := fmt.Sprintf("192.0.2.%d:5000", idx+10)
			r := httptest.NewRecorder()
			h.ServeHTTP(r, newAttestReq("/v1/attestation?nonce="+nonce, remote, ""))
			switch r.Code {
			case http.StatusOK:
				okCount.Add(1)
				verifyBundleNonce(t, r, nonce)
			case http.StatusServiceUnavailable:
				if r.Header().Get("Cache-Control") != "no-store" || !strings.Contains(r.Body.String(), `"attestation_busy"`) {
					t.Errorf("unexpected 503 for %s: cache=%q body=%s", nonce, r.Header().Get("Cache-Control"), r.Body.String())
				}
			default:
				t.Errorf("unexpected status %d for %s: %s", r.Code, nonce, r.Body.String())
			}
		}(i)
	}
	wg.Wait()
	if okCount.Load() == 0 {
		t.Fatal("expected at least one concurrent attestation request to succeed")
	}
}

func verifyBundleNonce(t *testing.T, rec *httptest.ResponseRecorder, wantNonce string) {
	t.Helper()
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("nonce %q got %d cache=%q body=%s", wantNonce, rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
		return
	}
	var b attestation.Bundle
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Errorf("decode bundle for %q: %v", wantNonce, err)
		return
	}
	if b.Nonce != wantNonce {
		t.Errorf("bundle.Nonce = %q, want %q", b.Nonce, wantNonce)
		return
	}
	rawRD, err := base64.StdEncoding.DecodeString(b.RuntimeData)
	if err != nil {
		t.Errorf("decode runtimeData for %q: %v", wantNonce, err)
		return
	}
	var rd map[string]string
	if err := json.Unmarshal(rawRD, &rd); err != nil {
		t.Errorf("unmarshal runtimeData for %q: %v", wantNonce, err)
		return
	}
	if rd["nonce"] != wantNonce {
		t.Errorf("runtimeData.nonce = %q, want %q", rd["nonce"], wantNonce)
		return
	}
	rawRep, err := base64.StdEncoding.DecodeString(b.Report)
	if err != nil {
		t.Errorf("decode report for %q: %v", wantNonce, err)
		return
	}
	wantHash := sha256.Sum256(rawRD)
	if !bytes.Equal(rawRep[80:112], wantHash[:]) {
		t.Errorf("REPORT_DATA digest mismatch for %q", wantNonce)
	}
}

func TestAttestationEndpointAzureProvider(t *testing.T) {
	e := newEnv(t)
	stub := &stubAttestation{
		bundle: attestation.Bundle{
			Version:     1,
			Provider:    "azure",
			Report:      "cmVwb3J0",
			Nonce:       "az-nonce-1",
			RuntimeData: "eyJub25jZSI6ImF6LW5vbmNlLTEifQ==",
			Certificates: attestation.Certificates{
				Leaf:         "dmNlaw==",
				Intermediate: "YXNr",
				Root:         "YXJr",
			},
			MAAToken:  "aGVhZGVy.Y2xhaW1z.c2ln",
			CCEPolicy: "cG9saWN5",
		},
	}
	h := newAttestationHandler(t, e, stub, netip.Addr{})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=az-nonce-1", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("azure happy path got %d cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	var got attestation.Bundle
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if stub.nonce != "az-nonce-1" || got != stub.bundle {
		t.Fatalf("got bundle=%+v nonce=%q, want %+v", got, stub.nonce, stub.bundle)
	}
	// Verify AWS bundles still omit azure-only fields.
	awsStub := &stubAttestation{
		bundle: attestation.Bundle{
			Version:     1,
			Provider:    "aws",
			Report:      "cmVwb3J0",
			Nonce:       "aws-nonce-1",
			RuntimeData: "eyJub25jZSI6ImF3cy1ub25jZS0xIn0=",
			Certificates: attestation.Certificates{
				Leaf:         "dmxraw==",
				Intermediate: "YXN2aw==",
				Root:         "YXJr",
			},
		},
	}
	awsHandler := newAttestationHandler(t, e, awsStub, netip.Addr{})
	awsRec := httptest.NewRecorder()
	awsHandler.ServeHTTP(awsRec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=aws-nonce-1", nil))
	if awsRec.Code != http.StatusOK {
		t.Fatalf("aws happy path got %d body=%s", awsRec.Code, awsRec.Body.String())
	}
	if strings.Contains(awsRec.Body.String(), "maaToken") || strings.Contains(awsRec.Body.String(), "ccePolicy") {
		t.Fatalf("aws bundle must omit azure-only fields: %s", awsRec.Body.String())
	}
}
