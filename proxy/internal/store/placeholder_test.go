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
	if parts[0] != JWTPlaceholderHeader || parts[1] != JWTPlaceholderPayload || parts[2] != "scro-api-prod-AA" {
		t.Fatalf("unexpected segments: %q", parts)
	}
	if !HoldsPlaceholderMarker(p) {
		t.Fatalf("expected marker in %q", p)
	}
	if !IsJWTPlaceholder(p) {
		t.Fatalf("IsJWTPlaceholder(%q) = false, want true", p)
	}
	if tail, ok := JWTPlaceholderTail(p); !ok || tail != "scro-api-prod-AA" {
		t.Fatalf("JWTPlaceholderTail(%q) = (%q, %v), want (\"scro-api-prod-AA\", true)", p, tail, ok)
	}

	// Canonical RFC 4648 §3.5 base64url validity across all length mod 4 cases,
	// bases ending in "scro", and every JWT-compatible built-in preset shape.
	bases := []string{
		"scro-api",          // len 8 (mod 4 == 0)
		"scro-ab",           // len 7 (mod 4 == 3)
		"scro-abc",          // len 8 (mod 4 == 0)
		"scro-abcd",         // len 9 (mod 4 == 1)
		"scro-abcde",        // len 10 (mod 4 == 2)
		"scro-deepseek",     // len 13 (mod 4 == 1)
		"scro-custom-abcde", // len 17 (mod 4 == 1)
		"api-scro",          // ends with scro (mod 4 == 0)
		"ab-scro",           // ends with scro (mod 4 == 3)
		"a-scro",            // ends with scro (mod 4 == 2)
		"abcd-scro",         // ends with scro (mod 4 == 1)
		"scro-azure",
		"scro-gcp",
		"scro-google-search-console",
		"scro-google-workspace",
		"scro-openai",
		"scro-anthropic",
		"sk-ant-oat01-scro-claude-code",
		"scro-gemini",
		"scro-groq",
		"scro-mistral",
		"scro-cohere",
		"scro-openrouter",
		"hf_scro-huggingface",
		"scro-cerebras",
		"scro-fireworks",
		"scro-together",
		"scro-deepinfra",
		"scro-moonshotai",
		"scro-xai",
		"scro-zai",
		"scro-zai-coding-plan",
		"scro-minimax",
		"scro-typesafe",
		"scro-refuseless",
		"scro-orcarouter",
		"scro-meta",
		"scro-github",
		"scro-npm",
		"scro-pypi",
		"scro-testpypi",
		"scro-crates-io",
		"scro-logfire",
		"scro-logfire-read",
		"scro-tavily",
		"scro-tinify",
		"scro-pinecone",
		"scro-elevenlabs",
		"scro-cloudflare",
		"scro-hetzner-cloud",
		"scro-tailscale",
		"scro-railway",
		"scro-railway-project",
		"scro-fly",
		"scro-vultr",
		"e2b_scro-e2b",
		"scro-polar",
		"scro-polar-sandbox",
		"scro-fal",
		"scro-vercel",
		"scro-planetscale",
		"scro-scrapecreators",
		"scro-agent37",
		"scro-fishaudio",
		"scro-scaleway",
		"scro-ss-broker",
	}
	for _, base := range bases {
		jwt, err := FormatJWTPlaceholder(base)
		if err != nil {
			t.Fatalf("FormatJWTPlaceholder(%q): %v", base, err)
		}
		segs := strings.Split(jwt, ".")
		if len(segs) != 3 {
			t.Fatalf("%q: got %d segments, want 3", jwt, len(segs))
		}
		if len(segs[2])%4 != 0 {
			t.Fatalf("base %q segment 2 (%q) has length %d, want multiple of 4", base, segs[2], len(segs[2]))
		}
		for i, seg := range segs {
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(seg)
			if err != nil {
				t.Fatalf("base %q segment %d (%q) failed strict raw base64url decode: %v", base, i, seg, err)
			}
			if reencoded := base64.RawURLEncoding.EncodeToString(decoded); reencoded != seg {
				t.Fatalf("base %q segment %d non-canonical round-trip: got %q, want %q", base, i, reencoded, seg)
			}
		}
		if !HoldsPlaceholderMarker(jwt) {
			t.Fatalf("base %q jwt %q lost placeholder marker", base, jwt)
		}
		if !IsJWTPlaceholder(jwt) {
			t.Fatalf("base %q jwt %q failed IsJWTPlaceholder", base, jwt)
		}
		switch len(strings.ReplaceAll(base, ".", "-")) % 4 {
		case 1:
			if !strings.HasSuffix(segs[2], "-AA") {
				t.Fatalf("base %q expected -AA suffix, got %q", base, segs[2])
			}
		case 2:
			if !strings.HasSuffix(segs[2], "-A") {
				t.Fatalf("base %q expected -A suffix, got %q", base, segs[2])
			}
		case 3:
			if !strings.HasSuffix(segs[2], "-") {
				t.Fatalf("base %q expected - suffix, got %q", base, segs[2])
			}
		}
	}

	// Double-wrapping is rejected.
	if _, err := FormatJWTPlaceholder(p); err == nil {
		t.Fatalf("expected double-wrapping FormatJWTPlaceholder to fail")
	}

	// Legacy valid 3-segment placeholders with non-multiple-of-4 tails remain recognized.
	for _, legacyTail := range []string{"scro-deepseek", "scro-api-prod-A"} {
		legacy := JWTPlaceholderPrefix + legacyTail
		if !IsJWTPlaceholder(legacy) {
			t.Fatalf("expected legacy JWT placeholder %q to remain recognized", legacy)
		}
		if tail, ok := JWTPlaceholderTail(legacy); !ok || tail != legacyTail {
			t.Fatalf("JWTPlaceholderTail(%q) = (%q, %v), want (%q, true)", legacy, tail, ok, legacyTail)
		}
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

	// Length boundary: 85-byte prefix + 168-byte padded tail == 253 (accepted);
	// 169-byte base pads to 172 (total 257, rejected).
	for _, tc := range []struct {
		baseLen int
		wantOK  bool
		wantLen int
	}{
		{165, true, 85 + 168},
		{166, true, 85 + 168},
		{167, true, 85 + 168},
		{168, true, 85 + 168},
		{169, false, 0},
		{171, false, 0},
	} {
		base := "scro-" + strings.Repeat("a", tc.baseLen-len("scro-"))
		if len(base) != tc.baseLen {
			t.Fatalf("len(base) = %d, want %d", len(base), tc.baseLen)
		}
		got, err := FormatJWTPlaceholder(base)
		if tc.wantOK {
			if err != nil {
				t.Fatalf("FormatJWTPlaceholder(len=%d) unexpected error: %v", tc.baseLen, err)
			}
			if len(got) != tc.wantLen {
				t.Fatalf("len(FormatJWTPlaceholder(len=%d)) = %d, want %d", tc.baseLen, len(got), tc.wantLen)
			}
		} else if err == nil {
			t.Fatalf("FormatJWTPlaceholder(len=%d) succeeded (%d bytes), want error", tc.baseLen, len(got))
		}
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
