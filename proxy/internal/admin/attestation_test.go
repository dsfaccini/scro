package admin_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/attestation"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type stubAttestation struct {
	bundle attestation.Bundle
	err    error
	nonce  string
}

func (s *stubAttestation) BuildBundle(nonce string) (attestation.Bundle, error) {
	s.nonce = nonce
	return s.bundle, s.err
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
		Attestation:   stub,
		ReadCookieKey: readCookieKey,
		Now:           e.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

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
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, target, nil))
		if r.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d, want 400", target, r.Code)
		}
	}

	// Happy path returns 200 JSON matching v1 bundle schema.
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
	stub.err = attestation.ErrBusy
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=abc123", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"attestation_busy"`) {
		t.Fatalf("busy got %d body=%s", rec.Code, rec.Body.String())
	}

	stub.err = errors.New("internal ioctl secret detail")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/attestation?nonce=abc123", nil))
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), `"attestation_unavailable"`) ||
		strings.Contains(rec.Body.String(), "secret detail") {
		t.Fatalf("unavailable got %d body=%s", rec.Code, rec.Body.String())
	}
}
