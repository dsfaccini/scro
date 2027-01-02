// Package store persists credentials, capability tokens, passkeys and vault metadata.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
)

// Scheme says how a secret is attached to a request.
type Scheme string

const (
	SchemeBearer Scheme = "bearer" // Authorization: Bearer {secret}
	SchemeToken  Scheme = "token"  // Authorization: token {secret}
	SchemeKey    Scheme = "key"    // Authorization: Key {secret}
	SchemeBasic  Scheme = "basic"  // Authorization: Basic base64({name}:{secret})
	SchemeHeader Scheme = "header" // {name}: {secret}
	// SchemeSigV4 signs the request with AWS Signature Version 4 under the
	// key pair the secret holds, {access key id}:{secret access key}, on a
	// host of the sigv4 host table (docs/design/aws-proxy.md §4, §6).
	SchemeSigV4 Scheme = "sigv4"
	// SchemeGoogleOAuth attaches a Google access token, Authorization: Bearer
	// {token}, that the proxy process gets from the Google root the secret
	// holds, on a host of the Google host table and the token host
	// (docs/design/google-cloud.md §2, §5.1).
	SchemeGoogleOAuth Scheme = "google_oauth"
	// SchemeAzureOAuth attaches an Entra access token, Authorization: Bearer
	// {token}, that the proxy process gets from the Azure root the secret
	// holds, on a host of the Azure host table and the token host.
	SchemeAzureOAuth Scheme = "azure_oauth"
	// SchemeFlyV1 attaches a Fly.io token, Authorization: FlyV1 {secret},
	// the secret its macaroons without the scheme word (docs/design/fly.md
	// §5.1).
	SchemeFlyV1 Scheme = "flyv1"
	// SchemeMCPOAuth attaches an OAuth 2.1 access token, Authorization: Bearer
	// {token}, refreshed by the proxy process from oauth_sessions.json under
	// the unlocked vault key. Ciphertext seals the immutable enrollment root
	// so Credential.Stamp() stays constant across hourly refreshes.
	SchemeMCPOAuth Scheme = "mcp_oauth"
	// SchemePGPassword marks a vaulted PostgreSQL password credential opened
	// only by pgbroker after action.v1 authorization. It never attaches to HTTP.
	SchemePGPassword Scheme = "pg_password"
	// SchemeSSHPrivateKey names an SSH private key, which only sshbroker opens,
	// to sign one login the person approved. It never attaches to HTTP.
	SchemeSSHPrivateKey Scheme = "ssh_private_key"
	// SchemeFields attaches the named fields of a credential with several by
	// the injection's placements (fields.go).
	SchemeFields Scheme = "fields"
)

// MCPOAuth binds an OAuth 2.1 MCP credential to its immutable enrollment
// target and client metadata. It is covered by the credential's record MAC.
type MCPOAuth struct {
	ResourceOrigin string   `json:"resource_origin"`
	TokenEndpoint  string   `json:"token_endpoint"`
	ClientID       string   `json:"client_id"`
	Scopes         []string `json:"scopes,omitempty"`
}

// GoogleGrant is what Google granted the root a credential of the gate
// googleworkspace seals, as Google's token answer said when the root was
// stored. It is covered by the credential's record MAC.
type GoogleGrant struct {
	// Account is the email address of the account that signed in.
	Account string `json:"account"`
	// Scopes are the scopes granted, sorted and unique: the only ones the
	// proxy process asks an access token for.
	Scopes []string `json:"scopes"`
}

// AzureIdentity names the service principal of a SchemeAzureOAuth credential,
// which the agent machine sets as AZURE_TENANT_ID and AZURE_CLIENT_ID. Neither
// is a secret. The proxy process reads both from the root when it stores the
// secret, and the credential's record MAC covers them.
type AzureIdentity struct {
	TenantID string `json:"tenant_id"`
	ClientID string `json:"client_id"`
}

// Injection attaches a credential's secret on one credentialed host.
type Injection struct {
	Host   string `json:"host"`
	Scheme Scheme `json:"scheme"`
	Name   string `json:"name,omitempty"`
	// Place are the placements of the scheme fields, absent for any other.
	Place []Placement `json:"place,omitempty"`
}

// Credential is one stored secret and the rules for using it.
type Credential struct {
	ID string `json:"id"`
	// Ciphertext is the secret sealed with the vault key (docs/formats.md).
	Ciphertext []byte           `json:"ciphertext"`
	Allow      []allowlist.Rule `json:"allow"`
	// Ask holds ask rules: a matching request
	// holds for the person's approval. Empty is absent from state.json so
	// credentials without ask rules keep their record MAC.
	Ask    []allowlist.Rule `json:"ask,omitempty"`
	Deny   []allowlist.Rule `json:"deny"`
	Inject []Injection      `json:"inject"`
	// Fields are the named fields of a credential with several values, whose
	// Ciphertext seals the secret ones as one JSON object (docs/formats.md,
	// "Credential fields"). Empty is absent from state.json, so a credential
	// with one secret keeps its record MAC.
	Fields []Field `json:"fields,omitempty"`
	// Gate is the gate the credential was stored with, from its preset (C4):
	// a gate id by ValidateGate. Empty means none and is absent from
	// state.json.
	Gate string `json:"gate,omitempty"`
	// Group names the credential's credential group (D106). Empty means none;
	// every member carries the same non-empty gate.
	Group string `json:"group,omitempty"`
	// Env are the placeholder names an agent machine sets for this credential,
	// e.g. OPENAI_API_KEY (D160): sorted, unique, at most MaxEnv. Empty is
	// absent from state.json, so a credential stored before env keeps its
	// record MAC.
	Env []string `json:"env,omitempty"`
	// Placeholder is the fake value the agent machine sends for this
	// credential; when several of a token's credentials without a gate match
	// a request, the one whose placeholder the request carries is used
	// (docs/ARCHITECTURE.md, "Request path"). By ValidatePlaceholder, unique
	// among stored credentials; empty means none and is absent from
	// state.json, so a credential stored before placeholders keeps its
	// record MAC.
	Placeholder string `json:"placeholder,omitempty"`
	// Folder groups the credential on the vault page; the proxy process never
	// reads it. By ValidateFolder; empty means none and is absent from
	// state.json.
	Folder string `json:"folder,omitempty"`
	// Label is the credential's display label (C149): a note for the person,
	// which carries no authority and is shown beside the id. It is not part
	// of the record: the record MAC does not cover it, so setting it never
	// seals the credential again, and the state MAC does. By ValidateLabel;
	// empty means none and is absent from state.json.
	Label string `json:"label,omitempty"`
	// Hint is the key hint (C472), set when the secret is stored and covered
	// by the record MAC. The zero value is absent from state.json, so a
	// credential stored before hints keeps its record MAC.
	Hint KeyHint `json:"hint,omitzero"`
	// MCPOAuth binds a SchemeMCPOAuth credential to its immutable OAuth 2.1
	// resource origin, token endpoint, client id, and scopes. Nil is absent
	// from state.json so non-OAuth credentials keep their record MAC.
	MCPOAuth *MCPOAuth `json:"mcp_oauth,omitempty"`
	// GoogleGrant is the account and scopes of a credential of the gate
	// googleworkspace. The proxy process sets it from Google's answer when it
	// stores the root; no signed action carries it. Nil is absent from
	// state.json, so every other credential keeps its record MAC.
	GoogleGrant *GoogleGrant `json:"google_grant,omitempty"`
	// Azure names a SchemeAzureOAuth credential's service principal. Nil is
	// absent from state.json so other credentials keep their record MAC.
	Azure *AzureIdentity `json:"azure,omitempty"`
	// PGPrincipal binds a vaulted pg_password credential to one PostgreSQL user
	// and role kind ("read" | "exec"). Nil is absent so older records keep their MAC.
	PGPrincipal *PGPrincipal `json:"pg_principal,omitempty"`
	// SSH is the public half of an SSH key credential, which carries gate
	// "ssh". Nil is absent so every other record keeps its MAC.
	SSH       *SSHKeyMeta `json:"ssh,omitempty"`
	UpdatedAt time.Time   `json:"updated_at"`
	// MAC is the record MAC (docs/formats.md, "Record MAC").
	MAC []byte `json:"mac"`
}

// KeyHint lets the person find a stored key on its provider's page (C472).
// Only the vault page reads it.
type KeyHint struct {
	// Last4 is the last 4 characters of a high-entropy secret: the only part
	// of a secret the proxy process writes to disk or returns (AGENTS.md,
	// "Security invariants").
	Last4 string `json:"last4,omitempty"`
	// ProviderID is the provider's own id for the key, not secret: a GitHub
	// login, a Cloudflare token id, an AWS access key id, a Google service
	// account's email or an Azure client id.
	ProviderID string `json:"provider_id,omitempty"`
}

// Stamp is c's credential stamp (docs/seam.md §1): lowercase hex of the
// first 16 bytes of SHA-256 over Ciphertext. Each seal draws a fresh nonce,
// so the stamp changes exactly when the secret is sealed and stored again.
func (c Credential) Stamp() string {
	sum := sha256.Sum256(c.Ciphertext)
	return hex.EncodeToString(sum[:16])
}

// Token is a capability token record. The secret itself is never stored.
type Token struct {
	ID          string         `json:"id"`
	AgentID     string         `json:"agent_id"`
	SecretHash  []byte         `json:"secret_hash"`
	Credentials []string       `json:"credentials"`
	SourceCIDRs []netip.Prefix `json:"source_cidrs,omitempty"`
	// BindFirstUse marks a token that waits for its first use, with no source
	// CIDRs: the proxy listener binds it to the address of its first
	// connection (C159). Absent when false, so an older record keeps its MAC.
	BindFirstUse bool `json:"bind_first_use,omitempty"`
	// BoundAt is when the first use bound the token; its source CIDRs then
	// hold that one prefix. Absent until then.
	BoundAt time.Time `json:"bound_at,omitzero"`
	// Label tells tokens apart on the vault page; the agent id stays the
	// token's identity. By ValidateLabel; empty means none and is absent from
	// state.json, so a token minted before labels keeps its record MAC.
	Label string `json:"label,omitempty"`
	// Alerts are the token's expiry alerts (C179): how many seconds before
	// ExpiresAt the gate process notifies the person, longest first. By
	// ValidateAlerts; empty means none and is absent from state.json, so a
	// token minted before alerts keeps its record MAC.
	Alerts []int64 `json:"alerts_s,omitempty"`
	// PublicKey is the enrolled ECDSA P-256 machine key (SPKI DER) whose
	// possession is proved via Scro-Key-Proof over TLS 1.3 exportKeyingMaterial
	// on CONNECT. Absent when not key-bound, so older tokens keep their MAC.
	PublicKey []byte `json:"public_key,omitempty"`
	// KeyTier names the custody tier of PublicKey ("secure_enclave", "tpm2",
	// or "forwarder"). Absent when PublicKey is empty.
	KeyTier string `json:"key_tier,omitempty"`
	// CanaryPolicy sets the opt-in response policy for verified active breach
	// canary hits on this token ("alert", "block_session", "block_machine", or
	// "lock_vault"). Absent means "alert" so older tokens keep their record MAC.
	CanaryPolicy string    `json:"canary_policy,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	// MAC is the record MAC (docs/formats.md, "Record MAC").
	MAC []byte `json:"mac"`
}

// gatePattern is the gate id rule: the id becomes part of the names
// SCRO_PROXY_GATE_{ID}_*, so it holds no hyphen.
var gatePattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)

// ValidateGate checks a gate id: empty for none, else 1 to 32 lowercase
// letters and digits, starting with a letter.
func ValidateGate(gate string) error {
	if gate != "" && !gatePattern.MatchString(gate) {
		return errors.New("gate must be empty or 1 to 32 of a-z and 0-9, starting with a letter")
	}
	return nil
}

// MaxEnv bounds a credential's placeholder names.
const MaxEnv = 8

// envNamePattern is the .env import's name rule (D150).
var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// ValidateEnv checks a credential's placeholder names: at most MaxEnv, each an
// environment variable name by the D150 rule, sorted and unique (D160).
func ValidateEnv(env []string) error {
	if len(env) > MaxEnv {
		return errors.New("env must hold at most 8 names")
	}
	for i, name := range env {
		if !envNamePattern.MatchString(name) {
			return errors.New("env names must be 1 to 64 of A-Z, a-z, 0-9 and '_', not starting with a digit")
		}
		if i > 0 && env[i-1] >= name {
			return errors.New("env names must be sorted and unique")
		}
	}
	return nil
}

// LegacyMaxPlaceholderLen is the maximum placeholder length understood by
// state.json version 5 and earlier readers.
const LegacyMaxPlaceholderLen = 128

// MaxPlaceholderLen bounds a credential's placeholder.
const MaxPlaceholderLen = 256

// ValidatePlaceholder checks a credential's placeholder: empty for none, else
// 1 to 256 of A-Z, a-z, 0-9, '_', '.' and '-' that contain "scro" or "cram".
// state.json holds placeholders in plaintext, so a key pasted as one would be
// written to disk; the marker keeps every placeholder recognizably fake. The
// set is the one the vault page prints as is in a shell line (C106). "cram" is
// the marker from before the scro rename (C147): a credential signs its
// placeholder, and Validate checks it when state.json loads.
func ValidatePlaceholder(p string) error {
	if len(p) > MaxPlaceholderLen {
		return errors.New("placeholder must be at most 256 characters")
	}
	if p != "" && !HoldsPlaceholderMarker(p) {
		return errors.New(`placeholder must contain "scro"`)
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '-') {
			return errors.New("placeholder must be A-Z, a-z, 0-9, '_', '.' and '-'")
		}
	}
	return nil
}

// HoldsPlaceholderMarker reports whether s holds the word every placeholder
// holds: "scro", or "cram" in one stored before the rename.
func HoldsPlaceholderMarker(s string) bool {
	return strings.Contains(s, "scro") || strings.Contains(s, "cram")
}

// CheckPlaceholders checks that no two credentials hold the same placeholder.
func CheckPlaceholders(creds []Credential) error {
	held := map[string]string{}
	for _, c := range creds {
		if c.Placeholder == "" {
			continue
		}
		if other, ok := held[c.Placeholder]; ok {
			return fmt.Errorf("credentials %q and %q hold the same placeholder", other, c.ID)
		}
		held[c.Placeholder] = c.ID
	}
	return nil
}

// MaxFolderLen bounds a folder name, in characters.
const MaxFolderLen = 64

// ValidateFolder checks a credential's folder: empty for none, else 1 to 64
// characters of UTF-8 with no control character and no leading or trailing
// space.
func ValidateFolder(f string) error {
	if f == "" {
		return nil
	}
	if err := checkText("folder", f, MaxFolderLen); err != nil {
		return err
	}
	if strings.TrimSpace(f) != f {
		return errors.New("folder must not start or end with a space")
	}
	return nil
}

// MaxLabelLen bounds a token label and a credential's display label, in characters.
const MaxLabelLen = 100

// ValidateLabel checks a token label or a credential's display label: 0 to
// 100 characters of UTF-8 with no control character; empty for none.
func ValidateLabel(l string) error {
	return checkText("label", l, MaxLabelLen)
}

// MaxAlerts bounds a token's expiry alerts; MinAlertS is the latest one, in
// seconds before the expiry: 5 minutes, since the gate process polls about
// every minute and a shorter alert could fall between two polls.
const (
	MaxAlerts = 4
	MinAlertS = 300
)

// Canary response policy values for Token.CanaryPolicy.
const (
	CanaryPolicyAlert        = "alert"
	CanaryPolicyBlockSession = "block_session"
	CanaryPolicyBlockMachine = "block_machine"
	CanaryPolicyLockVault    = "lock_vault"
)

// ValidateCanaryPolicy checks a token's canary response policy. Empty means
// the default "alert".
func ValidateCanaryPolicy(p string) error {
	switch p {
	case "", CanaryPolicyAlert, CanaryPolicyBlockSession, CanaryPolicyBlockMachine, CanaryPolicyLockVault:
		return nil
	default:
		return errors.New("canary_policy must be alert, block_session, block_machine, or lock_vault")
	}
}

// EffectiveCanaryPolicy returns the effective policy for p ("alert" when empty).
func EffectiveCanaryPolicy(p string) string {
	if p == "" {
		return CanaryPolicyAlert
	}
	return p
}

// ValidateAlerts checks a token's expiry alerts: at most MaxAlerts, each at
// least MinAlertS seconds before the expiry, longest first, none twice.
func ValidateAlerts(alerts []int64) error {
	if len(alerts) > MaxAlerts {
		return fmt.Errorf("alerts_s must hold at most %d alerts", MaxAlerts)
	}
	for i, s := range alerts {
		if s < MinAlertS {
			return fmt.Errorf("each alert must be at least %d seconds before the expiry", MinAlertS)
		}
		if i > 0 && alerts[i-1] <= s {
			return errors.New("alerts_s must be sorted longest first, each once")
		}
	}
	return nil
}

// checkText checks that s is UTF-8 of at most limit characters with no control
// character.
func checkText(what, s string, limit int) error {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > limit {
		return fmt.Errorf("%s must be at most %d characters of UTF-8", what, limit)
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s must not contain control characters", what)
	}
	return nil
}

var azureGUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidateAzureIdentity checks an AzureIdentity: two lowercase GUIDs. Nil is
// valid.
func ValidateAzureIdentity(a *AzureIdentity) error {
	if a != nil && (!azureGUID.MatchString(a.TenantID) || !azureGUID.MatchString(a.ClientID)) {
		return errors.New("azure.tenant_id and azure.client_id must be lowercase GUIDs")
	}
	return nil
}

// MaxMCPOAuthScopes bounds the scopes stored on an MCPOAuth binding.
const MaxMCPOAuthScopes = 64

// ValidateMCPOAuth checks an MCPOAuth binding: canonical https resource origin
// (no path, query, fragment or userinfo), https token endpoint with a host
// (no userinfo or fragment), non-empty client_id, and bounded unique scopes.
func ValidateMCPOAuth(m *MCPOAuth) error {
	if m == nil {
		return nil
	}
	ro, err := url.Parse(m.ResourceOrigin)
	if err != nil || ro.Scheme != "https" || ro.Host == "" || ro.User != nil || ro.RawQuery != "" || ro.Fragment != "" || (ro.Path != "" && ro.Path != "/") {
		return errors.New("mcp_oauth.resource_origin must be an https origin without path, query, fragment, or userinfo")
	}
	if ro.Path == "/" {
		return errors.New("mcp_oauth.resource_origin must not end with '/'")
	}
	te, err := url.Parse(m.TokenEndpoint)
	if err != nil || te.Scheme != "https" || te.Host == "" || te.User != nil || te.Fragment != "" {
		return errors.New("mcp_oauth.token_endpoint must be an https URL with a host and no userinfo or fragment")
	}
	if m.ClientID == "" {
		return errors.New("mcp_oauth.client_id must be non-empty")
	}
	if err := checkText("mcp_oauth.client_id", m.ClientID, 255); err != nil {
		return err
	}
	if len(m.Scopes) > MaxMCPOAuthScopes {
		return fmt.Errorf("mcp_oauth.scopes must hold at most %d entries", MaxMCPOAuthScopes)
	}
	seen := make(map[string]bool, len(m.Scopes))
	for _, s := range m.Scopes {
		if s == "" || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
			return errors.New("mcp_oauth.scopes entries must be non-empty with no whitespace or control characters")
		}
		if len(s) > 255 {
			return errors.New("mcp_oauth.scopes entries must be at most 255 bytes")
		}
		if seen[s] {
			return errors.New("mcp_oauth.scopes must not hold duplicates")
		}
		seen[s] = true
	}
	return nil
}

// maxGoogleScopes bounds a GoogleGrant's scopes, and googleCloudPlatform
// starts the scopes that reach Google Cloud, which only the gate gcp governs.
const (
	maxGoogleScopes     = 64
	googleCloudPlatform = "https://www.googleapis.com/auth/cloud-platform"
)

var googleAccount = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$`)

// ErrCloudPlatform is the error ValidateGoogleGrant returns for a grant that
// reaches Google Cloud.
var ErrCloudPlatform = errors.New("the sign-in's scopes include cloud-platform, which reaches Google Cloud; sign in again with Gmail, Drive and Calendar scopes only, and use the preset gcp for Google Cloud")

// ValidateGoogleGrant checks a GoogleGrant: an email address, and 1 to 64
// scopes, sorted and unique, none of them cloud-platform.
func ValidateGoogleGrant(g *GoogleGrant) error {
	if g == nil {
		return nil
	}
	if len(g.Account) > 254 || !googleAccount.MatchString(g.Account) {
		return errors.New("the Google account is not an email address")
	}
	if len(g.Scopes) == 0 || len(g.Scopes) > maxGoogleScopes {
		return fmt.Errorf("the Google scopes must hold 1 to %d scopes", maxGoogleScopes)
	}
	for i, s := range g.Scopes {
		if s == "" || len(s) > 255 || strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			return errors.New("a Google scope is 1 to 255 printable ASCII characters")
		}
		if i > 0 && g.Scopes[i-1] >= s {
			return errors.New("the Google scopes must be sorted and unique")
		}
		if strings.HasPrefix(s, googleCloudPlatform) {
			return ErrCloudPlatform
		}
	}
	return nil
}
