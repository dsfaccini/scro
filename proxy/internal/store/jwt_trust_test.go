package store

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStateVersionBackwardCompatible(t *testing.T) {
	for _, ver := range []int{1, 2, 3, 4} {
		dir := t.TempDir()
		raw, err := json.Marshal(State{
			Version:    ver,
			VaultCheck: bytes.Repeat([]byte{1}, 32),
			Passkeys: []Passkey{{
				CredentialID:    []byte("pk1"),
				Name:            "Phone",
				PublicKey:       []byte("pub"),
				Alg:             -7,
				PRFSalt:         bytes.Repeat([]byte{2}, 32),
				WrappedVaultKey: bytes.Repeat([]byte{3}, 60),
				CreatedAt:       time.Unix(1700000000, 0).UTC(),
				MAC:             bytes.Repeat([]byte{4}, 32),
			}},
			StateSeq: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, FileName), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir)
		if err != nil {
			t.Fatalf("Open version %d failed: %v", ver, err)
		}
		if got := s.Snapshot().Version; got != baseStateVersion {
			t.Fatalf("version %d loaded as %d, want %d", ver, got, baseStateVersion)
		}
	}
}

func TestValidateJWTTrustSharedIssuerPinning(t *testing.T) {
	base := JWTTrust{
		ID:          "claude-tag",
		Issuer:      IssuerAnthropicAgents,
		Profile:     JWTProfileClaudeTag,
		Algorithms:  []string{JWTAlgES256},
		AgentID:     "claude-fleet",
		Credentials: []string{"github-1"},
		TTLS:        3600,
	}
	if err := ValidateJWTTrust(base); err == nil {
		t.Fatal("expected Anthropic shared issuer without tenant/sub_prefix to fail")
	}
	withWildcard := base.clone()
	withWildcard.Claims = map[string]string{"tenant": "*"}
	if err := ValidateJWTTrust(withWildcard); err == nil {
		t.Fatal("expected wildcard tenant claim to fail")
	}
	withTenant := base.clone()
	withTenant.Claims = map[string]string{"tenant": "org_123"}
	if err := ValidateJWTTrust(withTenant); err != nil {
		t.Fatalf("expected pinned tenant to pass, got %v", err)
	}
	withSubPrefix := base.clone()
	withSubPrefix.SubPrefix = "wimse://identity.anthropic.com/org/org_123/"
	if err := ValidateJWTTrust(withSubPrefix); err != nil {
		t.Fatalf("expected org-scoped sub_prefix to pass, got %v", err)
	}

	gha := JWTTrust{
		ID:          "gha-web",
		Issuer:      IssuerGitHubActions,
		Profile:     JWTProfileGitHubActions,
		Algorithms:  []string{JWTAlgRS256},
		RequireJTI:  true,
		AgentID:     "ci-web",
		Credentials: []string{"github-1"},
		TTLS:        3600,
	}
	if err := ValidateJWTTrust(gha); err == nil {
		t.Fatal("expected GitHub Actions without repository_owner_id and repository_id to fail")
	}
	gha.Claims = map[string]string{"repository_owner_id": "12345", "repository_id": "67890"}
	if err := ValidateJWTTrust(gha); err != nil {
		t.Fatalf("expected GitHub Actions with numeric ids to pass, got %v", err)
	}
	gha.Claims["repository_id"] = "acme/web"
	if err := ValidateJWTTrust(gha); err == nil {
		t.Fatal("expected non-numeric repository_id to fail")
	}

	wag := JWTTrust{
		ID:          "wag-cma",
		Issuer:      "https://identity.anthropic.com/issuers/iss_abc123",
		Profile:     JWTProfileWAG,
		Algorithms:  []string{JWTAlgES256},
		RequireTyp:  "oauth-wag+jwt",
		RequireJTI:  true,
		AgentID:     "managed-agents",
		Credentials: []string{},
		TTLS:        3600,
	}
	if err := ValidateJWTTrust(wag); err != nil {
		t.Fatalf("expected per-customer WAG issuer to pass, got %v", err)
	}
	wag.JWKSURI = "https://evil.example/jwks.json"
	if err := ValidateJWTTrust(wag); err == nil {
		t.Fatal("expected cross-host jwks_uri to fail")
	}
}

func TestFormatInstanceIDAndSanitizeDisplayHint(t *testing.T) {
	got := FormatInstanceID("claude-tag", "wimse://identity.anthropic.com/org/o1/agent/a1")
	want := "jwt:claude-tag:wimse://identity.anthropic.com/org/o1/agent/a1"
	if got != want {
		t.Fatalf("FormatInstanceID = %q, want %q", got, want)
	}
	// Collision-free hashing when sub has spaces or starts with h$
	h1 := FormatInstanceID("t1", "h$fake")
	h2 := FormatInstanceID("t1", "sub with spaces")
	if !strings.HasPrefix(h1, "jwt:t1:h$") || !strings.HasPrefix(h2, "jwt:t1:h$") || h1 == h2 {
		t.Fatalf("unexpected hashed instance ids: %q %q", h1, h2)
	}

	hint := SanitizeDisplayHint("  ios-app-24\u200b\n\t tab  ")
	if hint != "ios-app-24 tab" {
		t.Fatalf("SanitizeDisplayHint = %q, want %q", hint, "ios-app-24 tab")
	}
	long := SanitizeDisplayHint(strings.Repeat("a", 120))
	if len(long) != MaxDisplayHintRunes {
		t.Fatalf("SanitizeDisplayHint length = %d, want %d", len(long), MaxDisplayHintRunes)
	}
	// Invalid UTF-8 bytes are stripped cleanly rather than turned into U+FFFD (L3).
	if got := SanitizeDisplayHint("ok\xff\xfe!"); got != "ok!" {
		t.Fatalf("SanitizeDisplayHint invalid UTF-8 = %q, want %q", got, "ok!")
	}
}

func TestValidateJWTTrustSecurityEdgeCases(t *testing.T) {
	// Bare /org/ without an org id must fail shared-issuer pinning (M1).
	bareOrg := JWTTrust{
		ID:          "anth-bare",
		Issuer:      IssuerAnthropicAgents,
		Profile:     JWTProfileClaudeTag,
		Algorithms:  []string{JWTAlgES256},
		SubPrefix:   "wimse://identity.anthropic.com/org/",
		AgentID:     "fleet",
		Credentials: []string{},
		TTLS:        900,
	}
	if err := ValidateJWTTrust(bareOrg); err == nil {
		t.Fatal("expected bare /org/ sub_prefix without org id to fail")
	}
	// Explicit :443 or trailing DNS dot in issuer must fail (M1).
	for _, badIss := range []string{
		"https://token.actions.githubusercontent.com:443",
		"https://gitlab.com.",
	} {
		tr := JWTTrust{
			ID:          "bad-iss",
			Issuer:      badIss,
			Profile:     JWTProfileOIDC,
			Algorithms:  []string{JWTAlgRS256},
			AgentID:     "fleet",
			Credentials: []string{},
			TTLS:        900,
		}
		if err := ValidateJWTTrust(tr); err == nil {
			t.Fatalf("expected issuer %q to fail validation", badIss)
		}
	}
}

// unpinnedCustomTrust is a trust on an issuer outside the shared-issuer list
// with neither an exact claim nor a sub_prefix.
func unpinnedCustomTrust() JWTTrust {
	return JWTTrust{
		ID:          "buildkite",
		Issuer:      "https://agent.buildkite.com",
		Profile:     JWTProfileOIDC,
		Algorithms:  []string{JWTAlgRS256},
		AgentID:     "bk-fleet",
		Credentials: []string{},
		TTLS:        900,
	}
}

// TestRequireJWTTrustPinning: a trust pins its subjects with an exact claim
// or a sub_prefix; no claims, empty claims or wildcard-only claims do not.
// ValidateJWTTrust, which State.Validate runs, does not ask for it.
func TestRequireJWTTrustPinning(t *testing.T) {
	for name, edit := range map[string]func(*JWTTrust){
		"no claims and no sub_prefix": func(*JWTTrust) {},
		"wildcard claims only":        func(jt *JWTTrust) { jt.Claims = map[string]string{"organization_slug": "*", "pipeline_slug": "acme-*"} },
	} {
		jt := unpinnedCustomTrust()
		edit(&jt)
		if err := RequireJWTTrustPinning(jt); err == nil {
			t.Errorf("%s: pinning accepted", name)
		}
		if err := ValidateJWTTrust(jt); err != nil {
			t.Errorf("%s: ValidateJWTTrust = %v, want nil so a stored trust still loads", name, err)
		}
	}
	for name, edit := range map[string]func(*JWTTrust){
		"one exact claim beside a wildcard": func(jt *JWTTrust) { jt.Claims = map[string]string{"organization_slug": "acme", "pipeline_slug": "*"} },
		"sub_prefix":                        func(jt *JWTTrust) { jt.SubPrefix = "organization:acme:" },
	} {
		jt := unpinnedCustomTrust()
		edit(&jt)
		if err := RequireJWTTrustPinning(jt); err != nil {
			t.Errorf("%s: %v, want pinned", name, err)
		}
	}
}

// TestUnpinnedJWTTrustStateStillOpens: a state file written before every
// trust had to pin its subjects still opens with its unpinned trust.
func TestUnpinnedJWTTrustStateStillOpens(t *testing.T) {
	dir := t.TempDir()
	jt := unpinnedCustomTrust()
	jt.MAC = bytes.Repeat([]byte{5}, 32)
	raw, err := json.Marshal(State{
		Version:    stateVersion,
		VaultCheck: bytes.Repeat([]byte{1}, 32),
		Passkeys: []Passkey{{
			CredentialID:    []byte("pk1"),
			Name:            "Phone",
			PublicKey:       []byte("pub"),
			Alg:             -7,
			PRFSalt:         bytes.Repeat([]byte{2}, 32),
			WrappedVaultKey: bytes.Repeat([]byte{3}, 60),
			CreatedAt:       time.Unix(1700000000, 0).UTC(),
			MAC:             bytes.Repeat([]byte{4}, 32),
		}},
		JWTTrusts: []JWTTrust{jt},
		StateSeq:  2,
		StateMAC:  bytes.Repeat([]byte{6}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open with an unpinned trust: %v", err)
	}
	if got, ok := s.JWTTrust(jt.ID); !ok || got.Issuer != jt.Issuer {
		t.Fatalf("stored trust = %+v, %v", got, ok)
	}
}

// TestOrgSubPrefixEndsAtASlash: on the Anthropic shared issuer a sub_prefix
// pins an org only when "/" follows the org id, so a truncated prefix such as
// ".../org/org_" or ".../org/org_1" cannot cover other orgs.
func TestOrgSubPrefixEndsAtASlash(t *testing.T) {
	base := JWTTrust{
		ID:          "claude-tag",
		Issuer:      IssuerAnthropicAgents,
		Profile:     JWTProfileClaudeTag,
		Algorithms:  []string{JWTAlgES256},
		AgentID:     "claude-fleet",
		Credentials: []string{},
		TTLS:        900,
	}
	for prefix, wantOK := range map[string]bool{
		"wimse://identity.anthropic.com/org/":                     false,
		"wimse://identity.anthropic.com/org/org_":                 false,
		"wimse://identity.anthropic.com/org/org_1":                false,
		"wimse://identity.anthropic.com/org/org_1/":               true,
		"wimse://identity.anthropic.com/org/org_1/agent/":         true,
		"wimse://identity.anthropic.com/org/org_1/agent/agent_42": true,
	} {
		jt := base
		jt.SubPrefix = prefix
		if err := ValidateJWTTrust(jt); (err == nil) != wantOK {
			t.Errorf("sub_prefix %q: ValidateJWTTrust = %v, want ok %v", prefix, err, wantOK)
		}
	}
}
