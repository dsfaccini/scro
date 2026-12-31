package store

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestJWTPlaceholderConstantsDecodeToExpectedClaims(t *testing.T) {
	headerBytes, err := base64.RawURLEncoding.Strict().DecodeString(JWTPlaceholderHeader)
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if header["alg"] != "none" || header["typ"] != "JWT" || len(header) != 2 {
		t.Fatalf("unexpected header claims: %#v", header)
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(JWTPlaceholderPayload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload["sub"] != "0" || payload["iat"] != float64(0) || payload["exp"] != float64(4102444800) || len(payload) != 3 {
		t.Fatalf("unexpected payload claims: %#v", payload)
	}

	if got := len(JWTPlaceholderPrefix); got != 85 {
		t.Fatalf("prefix length = %d, want 85", got)
	}
}

func TestValidatePlaceholderFormat(t *testing.T) {
	for _, ok := range []string{"", "jwt"} {
		if err := ValidatePlaceholderFormat(ok); err != nil {
			t.Errorf("ValidatePlaceholderFormat(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"default", "JWT", "jws", "opaque", " jwt"} {
		if err := ValidatePlaceholderFormat(bad); err == nil {
			t.Errorf("ValidatePlaceholderFormat(%q) succeeded, want error", bad)
		}
	}
}

func TestFormatAndParseJWTPlaceholder(t *testing.T) {
	p, err := FormatJWTPlaceholder("scro-api.prod")
	if err != nil {
		t.Fatalf("FormatJWTPlaceholder: %v", err)
	}
	parts := strings.Split(p, ".")
	if len(parts) != 3 {
		t.Fatalf("got %d segments in %q, want 3", len(parts), p)
	}
	if parts[0] != JWTPlaceholderHeader || parts[1] != JWTPlaceholderPayload || parts[2] != "scro-api-prod" {
		t.Fatalf("unexpected segments: %q", parts)
	}
	if !HoldsPlaceholderMarker(p) {
		t.Fatalf("expected marker in %q", p)
	}
	if !IsJWTPlaceholder(p) {
		t.Fatalf("IsJWTPlaceholder(%q) = false, want true", p)
	}
	if tail, ok := JWTPlaceholderTail(p); !ok || tail != "scro-api-prod" {
		t.Fatalf("JWTPlaceholderTail(%q) = (%q, %v), want (\"scro-api-prod\", true)", p, tail, ok)
	}

	// Length boundary: 85-byte prefix + 171-byte tail == 256 (accepted); 172 fails.
	maxBase := "scro-" + strings.Repeat("a", MaxPlaceholderLen-len(JWTPlaceholderPrefix)-len("scro-"))
	maxJWT, err := FormatJWTPlaceholder(maxBase)
	if err != nil {
		t.Fatalf("expected max-length JWT placeholder to pass: %v", err)
	}
	if len(maxJWT) != MaxPlaceholderLen {
		t.Fatalf("len(maxJWT) = %d, want %d", len(maxJWT), MaxPlaceholderLen)
	}
	if _, err := FormatJWTPlaceholder(maxBase + "a"); err == nil {
		t.Fatalf("expected 257-byte JWT placeholder to fail")
	}

	// Empty base and missing marker fail.
	if _, err := FormatJWTPlaceholder(""); err == nil {
		t.Fatalf("expected empty base to fail")
	}
	if _, err := FormatJWTPlaceholder("opaque-token"); err == nil {
		t.Fatalf("expected markerless base to fail")
	}

	// Negative JWTPlaceholderTail cases.
	for _, bad := range []string{
		"",
		"scro-openai",
		JWTPlaceholderPrefix,
		JWTPlaceholderPrefix + "scro-a.b",
		JWTPlaceholderPrefix + "no-marker",
		JWTPlaceholderPrefix + "scro bad",
		JWTPlaceholderPrefix + "scro-" + strings.Repeat("a", MaxPlaceholderLen),
	} {
		if IsJWTPlaceholder(bad) {
			t.Errorf("IsJWTPlaceholder(%q) = true, want false", bad)
		}
		if _, ok := JWTPlaceholderTail(bad); ok {
			t.Errorf("JWTPlaceholderTail(%q) ok = true, want false", bad)
		}
	}
}
