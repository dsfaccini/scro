package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// JWT trust profiles (docs/design/jwt-trust.md §1).
const (
	JWTProfileOIDC          = "oidc"
	JWTProfileWAG           = "wag"
	JWTProfileGitHubActions = "github-actions"
	JWTProfileClaudeTag     = "claude-tag"
)

// Supported JWT signing algorithms (stdlib crypto only).
const (
	JWTAlgRS256 = "RS256"
	JWTAlgES256 = "ES256"
	JWTAlgEdDSA = "EdDSA"
)

// Known shared multi-tenant issuers that require mandatory partition pinning.
const (
	IssuerAnthropicAgents = "https://identity.anthropic.com/agents"
	IssuerGitHubActions   = "https://token.actions.githubusercontent.com"
	IssuerGitLab          = "https://gitlab.com"
)

// MinJWTTrustTTLS is the minimum ephemeral token lifetime (1 minute).
const MinJWTTrustTTLS int64 = 60

// MaxDisplayHintRunes bounds sanitized display_hint text.
const MaxDisplayHintRunes = 80

// JWTTrust is a passkey-signed inbound workload identity trust record
// (docs/design/jwt-trust.md §1). Ephemeral tokens minted under it live in
// memory only and never enter state.json.
type JWTTrust struct {
	ID          string            `json:"id"`
	Label       string            `json:"label,omitempty"`
	Issuer      string            `json:"issuer"`
	JWKSURI     string            `json:"jwks_uri,omitempty"`
	Profile     string            `json:"profile"`
	Algorithms  []string          `json:"algorithms"`
	RequireTyp  string            `json:"require_typ,omitempty"`
	RequireJTI  bool              `json:"require_jti,omitempty"`
	Claims      map[string]string `json:"claims,omitempty"`
	SubPrefix   string            `json:"sub_prefix,omitempty"`
	AgentID     string            `json:"agent_id"`
	Credentials []string          `json:"credentials"`
	TTLS        int64             `json:"ttl_s"`
	ControlSub  string            `json:"control_sub,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	MAC         []byte            `json:"mac"`
}

func (t JWTTrust) clone() JWTTrust {
	t.Algorithms = slices.Clone(t.Algorithms)
	t.Claims = maps.Clone(t.Claims)
	t.Credentials = slices.Clone(t.Credentials)
	t.MAC = bytes.Clone(t.MAC)
	return t
}

// CanonicalAgentID returns the fleet agent id in lowercase.
func (t JWTTrust) CanonicalAgentID() string {
	return strings.ToLower(t.AgentID)
}

var (
	jwtTrustIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	digitsOnlyPattern = regexp.MustCompile(`^[0-9]+$`)
	jwtTypPattern     = regexp.MustCompile(`^[A-Za-z0-9._/+=-]{1,64}$`)
	safeSubPattern    = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,128}$`)
	orgSubPattern     = regexp.MustCompile(`/org/[A-Za-z0-9_-]+/`)
)

// DefaultAlgorithmsForProfile returns the default allowed signing algorithms for a profile.
func DefaultAlgorithmsForProfile(profile string) []string {
	switch profile {
	case JWTProfileWAG, JWTProfileClaudeTag:
		return []string{JWTAlgES256}
	case JWTProfileGitHubActions:
		return []string{JWTAlgRS256}
	default:
		return []string{JWTAlgES256, JWTAlgEdDSA, JWTAlgRS256}
	}
}

// ValidateJWTTrustID checks a JWT trust id.
func ValidateJWTTrustID(id string) error {
	if !jwtTrustIDPattern.MatchString(id) {
		return errors.New("id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a-z or 0-9")
	}
	return nil
}

// ValidateJWTTrust checks every invariant on a JWTTrust record except its MAC
// and credential existence in the store.
func ValidateJWTTrust(t JWTTrust) error {
	if err := ValidateJWTTrustID(t.ID); err != nil {
		return err
	}
	if err := ValidateLabel(t.Label); err != nil {
		return err
	}
	issURL, err := parseIssuerURL(t.Issuer)
	if err != nil {
		return err
	}
	if t.JWKSURI != "" {
		if err := validateJWKSURI(t.JWKSURI, issURL); err != nil {
			return err
		}
	}
	switch t.Profile {
	case JWTProfileOIDC, JWTProfileWAG, JWTProfileGitHubActions, JWTProfileClaudeTag:
	default:
		return fmt.Errorf("profile %q must be oidc, wag, github-actions, or claude-tag", t.Profile)
	}
	if len(t.Algorithms) == 0 {
		return errors.New("algorithms must list at least one algorithm (RS256, ES256, EdDSA)")
	}
	seenAlg := map[string]bool{}
	for _, alg := range t.Algorithms {
		switch alg {
		case JWTAlgRS256, JWTAlgES256, JWTAlgEdDSA:
		default:
			return fmt.Errorf("unsupported algorithm %q; use RS256, ES256, or EdDSA", alg)
		}
		if seenAlg[alg] {
			return fmt.Errorf("algorithm %q listed twice", alg)
		}
		seenAlg[alg] = true
	}
	if t.RequireTyp != "" && !jwtTypPattern.MatchString(t.RequireTyp) {
		return errors.New("require_typ must be 1 to 64 token characters")
	}
	if len(t.Claims) > 16 {
		return errors.New("claims must hold at most 16 entries")
	}
	for k, v := range t.Claims {
		if k == "" || len(k) > 64 || !isPrintableASCII(k) {
			return fmt.Errorf("claim name %q must be 1 to 64 printable ASCII characters", k)
		}
		if v == "" || checkText("claim value", v, 256) != nil {
			return fmt.Errorf("claim %q value must be 1 to 256 UTF-8 characters with no control characters", k)
		}
	}
	if t.SubPrefix != "" {
		if len(t.SubPrefix) > 256 || !isPrintableASCII(t.SubPrefix) || strings.Contains(t.SubPrefix, "*") {
			return errors.New("sub_prefix must be 1 to 256 printable ASCII characters with no wildcard")
		}
	}
	if t.ControlSub != "" {
		if len(t.ControlSub) > 256 || !isPrintableASCII(t.ControlSub) {
			return errors.New("control_sub must be 1 to 256 printable ASCII characters")
		}
	}
	if !jwtTrustIDPattern.MatchString(t.AgentID) {
		return errors.New("agent_id must be 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a-z or 0-9")
	}
	seenCred := map[string]bool{}
	for _, cid := range t.Credentials {
		if cid == "" {
			return errors.New("credentials must not contain an empty id")
		}
		if seenCred[cid] {
			return fmt.Errorf("credential %q listed twice", cid)
		}
		seenCred[cid] = true
	}
	if t.TTLS < MinJWTTrustTTLS {
		return fmt.Errorf("ttl_s must be at least %d seconds", MinJWTTrustTTLS)
	}
	if err := validateSharedIssuerPinning(t); err != nil {
		return err
	}
	return nil
}

func parseIssuerURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > 512 {
		return nil, errors.New("issuer must be an https URL of at most 512 characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("issuer must be an https URL with a host and no query, fragment or credentials")
	}
	if u.Port() == "443" {
		return nil, errors.New("issuer must omit the default :443 port")
	}
	if strings.HasSuffix(u.Hostname(), ".") {
		return nil, errors.New("issuer hostname must not end with a trailing dot")
	}
	if strings.HasSuffix(u.Path, "/") && u.Path != "/" {
		return nil, errors.New("issuer must not end with a trailing slash")
	}
	return u, nil
}

func validateJWKSURI(raw string, iss *url.URL) error {
	if len(raw) > 512 {
		return errors.New("jwks_uri must be at most 512 characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("jwks_uri must be an https URL with a host and no fragment or credentials")
	}
	if !strings.EqualFold(u.Host, iss.Host) {
		return errors.New("jwks_uri must be on the issuer's host")
	}
	return nil
}

// validateSharedIssuerPinning enforces mandatory tenant/partition claim pinning
// on known multi-tenant shared issuers (docs/design/jwt-trust.md §1).
func validateSharedIssuerPinning(t JWTTrust) error {
	u, err := url.Parse(t.Issuer)
	if err != nil {
		return err
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	path := strings.TrimSuffix(u.Path, "/")
	iss := "https://" + host
	if port != "" && port != "443" {
		iss += ":" + port
	}
	iss += path
	switch iss {
	case IssuerAnthropicAgents:
		tenant := t.Claims["tenant"]
		hasExactTenant := tenant != "" && !strings.Contains(tenant, "*")
		hasSubPrefix := t.SubPrefix != "" && orgSubPattern.MatchString(t.SubPrefix)
		if !hasExactTenant && !hasSubPrefix {
			return errors.New("shared issuer https://identity.anthropic.com/agents requires an exact claims.tenant or an org-scoped sub_prefix (/org/<id>/)")
		}
	case IssuerGitHubActions:
		ownerID := t.Claims["repository_owner_id"]
		repoID := t.Claims["repository_id"]
		if !digitsOnlyPattern.MatchString(ownerID) || !digitsOnlyPattern.MatchString(repoID) {
			return errors.New("shared issuer https://token.actions.githubusercontent.com requires numeric claims.repository_owner_id and claims.repository_id")
		}
	case IssuerGitLab:
		ns := t.Claims["namespace_id"]
		proj := t.Claims["project_id"]
		hasExactNS := ns != "" && !strings.Contains(ns, "*")
		hasExactProj := proj != "" && !strings.Contains(proj, "*")
		if !hasExactNS && !hasExactProj {
			return errors.New("shared issuer https://gitlab.com requires an exact claims.namespace_id or claims.project_id")
		}
	}
	return nil
}

// RequireJWTTrustPinning enforces that every new or updated JWT trust narrows
// subjects via at least one exact (non-wildcard) claim or a non-empty sub_prefix.
// Checked at jwt_trust.put rather than State.Validate so existing state files open.
func RequireJWTTrustPinning(t JWTTrust) error {
	if t.SubPrefix != "" {
		return nil
	}
	for _, v := range t.Claims {
		if v != "" && !strings.Contains(v, "*") {
			return nil
		}
	}
	return errors.New("trust must pin at least one exact claim (without '*') or a non-empty sub_prefix")
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// InstanceIDPrefix starts every instance id, before the cloud job's id.
const InstanceIDPrefix = "jwt:"

// FormatInstanceID returns the canonical, immutable, collision-free instance_id
// derived from (trustID, key), where key is the JWT's sub or its issuer's run
// claims (docs/design/jwt-trust.md §3).
func FormatInstanceID(trustID, key string) string {
	if safeSubPattern.MatchString(key) && !strings.HasPrefix(key, "h$") {
		return InstanceIDPrefix + trustID + ":" + key
	}
	sum := sha256.Sum256([]byte(key))
	return InstanceIDPrefix + trustID + ":h$" + hex.EncodeToString(sum[:16])
}

// SanitizeDisplayHint strips control, format, line/paragraph separator, and
// surrogate characters from untrusted display text, collapses runs of spaces,
// trims, and truncates to MaxDisplayHintRunes.
func SanitizeDisplayHint(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	prevSpace := false
	runes := 0
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.Is(unicode.Cs, r) {
			continue
		}
		if unicode.IsSpace(r) {
			if b.Len() == 0 || prevSpace {
				continue
			}
			b.WriteByte(' ')
			prevSpace = true
			runes++
		} else {
			b.WriteRune(r)
			prevSpace = false
			runes++
		}
		if runes >= MaxDisplayHintRunes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
