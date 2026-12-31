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
	if parts[0] != JWTPlaceholderHeader || parts[1] != JWTPlaceholderPayload || parts[2] != "scro-api-prod-A" {
		t.Fatalf("unexpected segments: %q", parts)
	}
	if !HoldsPlaceholderMarker(p) {
		t.Fatalf("expected marker in %q", p)
	}
	if !IsJWTPlaceholder(p) {
		t.Fatalf("IsJWTPlaceholder(%q) = false, want true", p)
	}
	if tail, ok := JWTPlaceholderTail(p); !ok || tail != "scro-api-prod-A" {
		t.Fatalf("JWTPlaceholderTail(%q) = (%q, %v), want (\"scro-api-prod-A\", true)", p, tail, ok)
	}

	// Base64url validity across all length mod 4 cases, including 13-char and 17-char bases.
	for _, base := range []string{"scro-deepseek", "scro-custom-abcde", "scro-api", "scro-ab", "scro-abc", "scro-abcd"} {
		jwt, err := FormatJWTPlaceholder(base)
		if err != nil {
			t.Fatalf("FormatJWTPlaceholder(%q): %v", base, err)
		}
		segs := strings.Split(jwt, ".")
		if len(segs) != 3 {
			t.Fatalf("%q: got %d segments, want 3", jwt, len(segs))
		}
		for i, seg := range segs {
			if len(seg)%4 == 1 {
				t.Fatalf("base %q segment %d has invalid base64url length %d (mod 4 == 1)", base, i, len(seg))
			}
			dec := base64.RawURLEncoding.Strict().DecodeString
			if i == 2 {
				dec = base64.RawURLEncoding.DecodeString
			}
			if _, err := dec(seg); err != nil {
				t.Fatalf("base %q segment %d (%q) failed raw base64url decode: %v", base, i, seg, err)
			}
		}
		if len(base)%4 == 1 && !strings.HasSuffix(segs[2], "-A") {
			t.Fatalf("base %q (len %d) expected -A padding suffix, got %q", base, len(base), segs[2])
		}
	}

	// Double-wrapping is rejected.
	if _, err := FormatJWTPlaceholder(p); err == nil {
		t.Fatalf("expected double-wrapping FormatJWTPlaceholder to fail")
	}

	// Legacy valid 3-segment placeholder with len(tail)%4 == 1 remains recognized.
	legacy := JWTPlaceholderPrefix + "scro-deepseek"
	if !IsJWTPlaceholder(legacy) {
		t.Fatalf("expected legacy len%%4==1 JWT placeholder %q to remain recognized", legacy)
	}
	if tail, ok := JWTPlaceholderTail(legacy); !ok || tail != "scro-deepseek" {
		t.Fatalf("JWTPlaceholderTail(%q) = (%q, %v), want (\"scro-deepseek\", true)", legacy, tail, ok)
	}

	// EffectivePlaceholderFormat / CredentialPlaceholderFormat / MatchesPlaceholderFormat.
	if got := EffectivePlaceholderFormat(""); got != PlaceholderFormatDefault {
		t.Fatalf("EffectivePlaceholderFormat(\"\") = %q, want %q", got, PlaceholderFormatDefault)
	}
	if got := EffectivePlaceholderFormat("other"); got != PlaceholderFormatDefault {
		t.Fatalf("EffectivePlaceholderFormat(\"other\") = %q, want %q", got, PlaceholderFormatDefault)
	}
	if got := EffectivePlaceholderFormat("jwt"); got != PlaceholderFormatJWT {
		t.Fatalf("EffectivePlaceholderFormat(\"jwt\") = %q, want %q", got, PlaceholderFormatJWT)
	}
	plainCred := Credential{Placeholder: "scro-openai"}
	jwtCred := Credential{Placeholder: p}
	if CredentialPlaceholderFormat(plainCred) != PlaceholderFormatDefault || !MatchesPlaceholderFormat(plainCred, "") || MatchesPlaceholderFormat(plainCred, "jwt") {
		t.Fatalf("plain credential format matching failed")
	}
	if CredentialPlaceholderFormat(jwtCred) != PlaceholderFormatJWT || !MatchesPlaceholderFormat(jwtCred, "jwt") || MatchesPlaceholderFormat(jwtCred, "") {
		t.Fatalf("jwt credential format matching failed")
	}

	// Length boundary: 85-byte prefix + 171-byte tail == 256 (accepted); 172 fails.
	// 169-byte base has len % 4 == 1, so "-A" extends it to 171 (total 256).
	base169 := "scro-" + strings.Repeat("a", 164)
	if len(base169) != 169 {
		t.Fatalf("len(base169) = %d, want 169", len(base169))
	}
	maxJWT, err := FormatJWTPlaceholder(base169)
	if err != nil {
		t.Fatalf("expected 169-byte base JWT placeholder to pass: %v", err)
	}
	if len(maxJWT) != MaxPlaceholderLen {
		t.Fatalf("len(maxJWT) = %d, want %d", len(maxJWT), MaxPlaceholderLen)
	}
	maxBase := "scro-" + strings.Repeat("a", MaxPlaceholderLen-len(JWTPlaceholderPrefix)-len("scro-"))
	if _, err := FormatJWTPlaceholder(maxBase); err != nil {
		t.Fatalf("expected 171-byte base JWT placeholder to pass: %v", err)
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
