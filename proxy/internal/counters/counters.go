// Package counters holds the proxy process's counts for telemetry and the
// closed lists their keys come from (docs/seam.md "Counter read";
// ../docs/design/telemetry.md §2). A count never carries an id, a label, a
// host, an address, a path or a secret: every key is a constant of this
// package, a built-in preset's name or a gate id.
package counters

import (
	"maps"
	"slices"
	"sync"
	"time"
)

// Custom is the preset key of a credential or a host no built-in preset names.
const Custom = "custom"

// NoGate is the gate key of a credential that carries no gate.
const NoGate = "none"

// Refusal kinds of a CONNECT, which has no row in the refusal table of
// internal/proxy.
const (
	RefusalTokenUnknown      = "token_unknown"
	RefusalTokenExpired      = "token_expired"
	RefusalTokenAddress      = "token_address"
	RefusalFirstUseLocked    = "first_use_locked"
	RefusalKeyProof          = "key_proof"
	RefusalExchangeAuth      = "exchange_auth"
	RefusalExchangeRateLimit = "exchange_rate_limit"
	RefusalEnrollAuth        = "enroll_auth"
	RefusalEnrollRateLimit   = "enroll_rate_limit"
	RefusalTunnelRateLimit   = "tunnel_rate_limit"
	RefusalTunnelHost        = "tunnel_host"
)

// Recovery role transitions.
const (
	RecoveryStarted   = "started"
	RecoveryActivated = "activated"
	RecoveryCancelled = "cancelled"
	RecoveryRevoked   = "revoked"
)

// Credential request kinds.
const (
	RequestPlain      = "plain"
	RequestSecretPage = "secret_page"
	RequestNamed      = "named"
	RequestChange     = "change"
	RequestNames      = "names"
	RequestRules      = "rules"
	RequestRelease    = "release"
	RequestCustom     = "custom"
	RequestDelete     = "delete"
)

// Machine offer outcomes.
const (
	MachineOfferAccepted  = "accepted"
	MachineOfferDismissed = "dismissed"
)

// Google Search Console scope modes.
const (
	SearchConsoleRead           = "webmasters.readonly"
	SearchConsoleWrite          = "webmasters"
	SearchConsoleAuthorizedUser = "authorized_user"
)

// Token key tiers. TierBearer is a token no machine key is bound to.
const TierBearer = "bearer"

// Passkey kinds, as the vault page words them.
const (
	PasskeyUnlocks      = "unlocks"
	PasskeyApprovesOnly = "approves only"
)

// The closed lists. Each key a map of the counter read holds is in the list of
// its map; an unknown key is dropped before it reaches the answer.
var (
	RecoveryTransitions  = []string{RecoveryStarted, RecoveryActivated, RecoveryCancelled, RecoveryRevoked}
	RequestKinds         = []string{RequestPlain, RequestSecretPage, RequestNamed, RequestChange, RequestNames, RequestRules, RequestRelease, RequestCustom, RequestDelete}
	BatchOutcomes        = []string{"stored", "rejected", "closed"}
	MachineOfferOutcomes = []string{MachineOfferAccepted, MachineOfferDismissed}
	SearchConsoleModes   = []string{SearchConsoleRead, SearchConsoleWrite, SearchConsoleAuthorizedUser}
	KeyTiers             = []string{"secure_enclave", "tpm2", "forwarder", TierBearer}
	JWTProfiles          = []string{"oidc", "wag", "github-actions", "claude-tag"}
	PasskeyKinds         = []string{PasskeyUnlocks, PasskeyApprovesOnly}
	IncidentKinds        = []string{"anomaly.key_proof", "anomaly.source_cidr", "canary.forwarder_token", "canary.proxy_token", "canary.placeholder"}
	// GoogleWorkspaceScopes are the scopes scro key add google-workspace
	// offers, without their common prefix.
	GoogleWorkspaceScopes = []string{"gmail.readonly", "gmail.modify", "gmail.send", "drive.readonly", "drive.file", "drive", "calendar.readonly", "calendar.events"}
	// FieldPlacements are where a credential's fields go in a request.
	FieldPlacements = []string{"header", "basic", "query"}
	// Windows are the window chips, shortest first; Window rounds up to one.
	Windows = []string{"15m", "1h", "4h", "12h", "24h", "3d", "7d", "longer"}
	// RefusalKinds are the proxy process's own refusals, sorted.
	RefusalKinds = []string{
		"agent_encoding", "agent_path", "agent_unavailable", "aws_chunked", "aws_credentials", "aws_protocol",
		"azure_auxiliary", "azure_bearer", "azure_content_encoding", "azure_exchange", "azure_mint_guard",
		"azure_query", "azure_query_auth", "azure_real_secret", "azure_root_refused", "azure_scope",
		"azure_token", "azure_unnamed_vault", "blocked", "body_budget", "body_stalled", "body_too_large",
		"cloudflare_content_encoding", "cloudflare_header", "cloudflare_r2_body_too_large", "cloudflare_r2_credential",
		"cloudflare_r2_digest", "cloudflare_r2_key", "content_encoding",
		"credential_changed", "credential_unavailable", "deny_rule", "duplicate_header", "e2b_sandbox_create",
		RefusalEnrollAuth, RefusalEnrollRateLimit, "ephemeral_ended", "ephemeral_locked", "ephemeral_person_locked",
		"ephemeral_restarting", RefusalExchangeAuth, RefusalExchangeRateLimit, "expect", RefusalFirstUseLocked,
		"gate_not_configured", "gate_unavailable", "github_release_body", "github_release_redirect",
		"github_token_permission", "google_bearer", "google_content_encoding", "google_encryption_key",
		"google_exchange", "google_grpc", "google_query", "google_query_auth", "google_real_refresh",
		"google_root_refused", "google_token", "google_unlisted_host", "google_unnamed_host", "header_name",
		"header_too_large", "host_mismatch", "injection_failed", RefusalKeyProof, "length_and_chunked", "lifetime_cap",
		"malformed_body", "malformed_request", "method", "method_override", "mint_guard", "mint_guard_partial",
		"mint_guard_too_large", "no_canonical_form", "no_injection", "no_rule", "not_aws_credential",
		"not_azure_credential", "not_google_credential", "not_search_console_credential",
		"not_workspace_credential", "query_auth", "query_string", "railway_credentials", "range_or_conditional",
		"reserved_bucket", "restarting", "search_console_bearer", "server_name", "several_credentials", "sip_call",
		"socket_ask", "socket_bad_answer", "socket_changed", "socket_gated", "socket_host", "socket_key_position",
		"socket_limit", "socket_malformed", "socket_route", "target_form", "target_not_exact",
		RefusalTokenAddress, RefusalTokenExpired, RefusalTokenUnknown, RefusalTunnelHost, RefusalTunnelRateLimit,
		"undeclared_header", "upstream_encoding", "upstream_failed", "vault_locked", "vault_person_locked",
		"vault_reopened", "vault_restarted", "vault_window_ended", "workspace_batch", "workspace_bearer",
		"workspace_body_too_large", "workspace_drive_v2", "workspace_legacy_token", "workspace_mail",
		"workspace_path", "workspace_resumable_mail", "workspace_root_refused",
	}
)

// windowEnds are the durations of Windows, without "longer".
var windowEnds = []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 12 * time.Hour, 24 * time.Hour, 72 * time.Hour, 168 * time.Hour}

// Window is the shortest window chip at least d.
func Window(d time.Duration) string {
	for i, end := range windowEnds {
		if d <= end {
			return Windows[i]
		}
	}
	return Windows[len(Windows)-1]
}

// Counts are counts by key.
type Counts map[string]uint64

// Add counts one more key when list holds it, and drops any other key.
func (c Counts) Add(list []string, key string) {
	if slices.Contains(list, key) {
		c[key]++
	}
}

// Live are the counts since the proxy process started.
type Live struct {
	Refusals                     Counts `json:"refusals"`
	CarriedSockets               Counts `json:"carried_sockets"`
	OwnLoginRequests             Counts `json:"own_login_requests"`
	PublicGitHubReleaseRedirects uint64 `json:"public_github_release_redirects"`
	MCPOAuthEnrollments          uint64 `json:"mcp_oauth_enrollments"`
	MCPOAuthRefreshes            uint64 `json:"mcp_oauth_refreshes"`
	GoogleSearchConsoleTokens    Counts `json:"google_search_console_tokens"`
	RecoveryRoles                Counts `json:"recovery_roles"`
	CredentialRequests           Counts `json:"credential_requests"`
	BatchOffers                  Counts `json:"batch_offers"`
	MachineOffers                Counts `json:"machine_offers"`
	ReadTaps                     uint64 `json:"read_taps"`
}

func newLive() Live {
	return Live{
		Refusals: Counts{}, CarriedSockets: Counts{}, OwnLoginRequests: Counts{}, GoogleSearchConsoleTokens: Counts{},
		RecoveryRoles: Counts{}, CredentialRequests: Counts{}, BatchOffers: Counts{}, MachineOffers: Counts{},
	}
}

// Set counts in memory. It is safe for concurrent use, and every method of a
// nil Set does nothing.
type Set struct {
	presets []string
	mu      sync.Mutex
	live    Live
}

// New returns an empty Set that takes the preset names presets and Custom.
func New(presets []string) *Set {
	return &Set{presets: append(slices.Clone(presets), Custom), live: newLive()}
}

func (s *Set) count(f func(l *Live)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.live)
}

// Refusal counts a refusal by its kind.
func (s *Set) Refusal(kind string) {
	s.count(func(l *Live) { l.Refusals.Add(RefusalKinds, kind) })
}

// CarriedSocket counts a carried socket opened with a credential of preset.
func (s *Set) CarriedSocket(preset string) {
	s.count(func(l *Live) { l.CarriedSockets.Add(s.presets, preset) })
}

// OwnLoginRequest counts a request that carried an own login to a host of preset.
func (s *Set) OwnLoginRequest(preset string) {
	s.count(func(l *Live) { l.OwnLoginRequests.Add(s.presets, preset) })
}

// PublicGitHubReleaseRedirect counts a release redirect served without a credential.
func (s *Set) PublicGitHubReleaseRedirect() {
	s.count(func(l *Live) { l.PublicGitHubReleaseRedirects++ })
}

// MCPOAuthEnrollment counts a completed MCP OAuth enrollment.
func (s *Set) MCPOAuthEnrollment() { s.count(func(l *Live) { l.MCPOAuthEnrollments++ }) }

// MCPOAuthRefresh counts a persisted MCP OAuth refresh.
func (s *Set) MCPOAuthRefresh() { s.count(func(l *Live) { l.MCPOAuthRefreshes++ }) }

// SearchConsoleToken counts a Search Console token exchange by scope mode.
func (s *Set) SearchConsoleToken(mode string) {
	s.count(func(l *Live) { l.GoogleSearchConsoleTokens.Add(SearchConsoleModes, mode) })
}

// RecoveryRole counts a committed recovery role transition.
func (s *Set) RecoveryRole(transition string) {
	s.count(func(l *Live) { l.RecoveryRoles.Add(RecoveryTransitions, transition) })
}

// CredentialRequest counts an opened credential request by kind.
func (s *Set) CredentialRequest(kind string) {
	s.count(func(l *Live) { l.CredentialRequests.Add(RequestKinds, kind) })
}

// BatchOffer counts a batch offer by how it ended.
func (s *Set) BatchOffer(outcome string) {
	s.count(func(l *Live) { l.BatchOffers.Add(BatchOutcomes, outcome) })
}

// MachineOffer counts a machine offer resolved on the vault page.
func (s *Set) MachineOffer(outcome string) {
	s.count(func(l *Live) { l.MachineOffers.Add(MachineOfferOutcomes, outcome) })
}

// ReadTap counts a vault.read that applied.
func (s *Set) ReadTap() { s.count(func(l *Live) { l.ReadTaps++ }) }

// Snapshot is a copy of the counts.
func (s *Set) Snapshot() Live {
	out := newLive()
	s.count(func(l *Live) {
		out = *l
		for _, c := range []*Counts{&out.Refusals, &out.CarriedSockets, &out.OwnLoginRequests, &out.GoogleSearchConsoleTokens,
			&out.RecoveryRoles, &out.CredentialRequests, &out.BatchOffers, &out.MachineOffers} {
			*c = maps.Clone(*c)
		}
	})
	return out
}

// Inventory is what the unlocked vault holds now.
type Inventory struct {
	Credentials             uint64 `json:"credentials"`
	CredentialsByGate       Counts `json:"credentials_by_gate"`
	CredentialsSkippingGate Counts `json:"credentials_skipping_gate"`
	CredentialsByPreset     Counts `json:"credentials_by_preset"`
	// CredentialFieldPlacements counts each credential once for each kind of
	// placement it has.
	CredentialFieldPlacements Counts `json:"credential_field_placements"`
	GoogleWorkspaceAccess     Counts `json:"google_workspace_access"`
	Tokens                    uint64 `json:"tokens"`
	TokensByKeyTier           Counts `json:"tokens_by_key_tier"`
	TokensWide                uint64 `json:"tokens_wide"`
	TokensWithAlerts          uint64 `json:"tokens_with_alerts"`
	JWTTrusts                 uint64 `json:"jwt_trusts"`
	JWTTrustsByProfile        Counts `json:"jwt_trusts_by_profile"`
	Passkeys                  Counts `json:"passkeys"`
}

// Settings are the proxy settings telemetry counts: flags only, with no size,
// path or value of a setting.
type Settings struct {
	MountWait      bool `json:"proxy_mount_wait"`
	SeamSecretFile bool `json:"proxy_seam_secret_file"`
	// BodyPreviewOverrides are true under "default" or a gate id whose
	// preview limit a setting moves away from its built-in value.
	BodyPreviewOverrides map[string]bool `json:"proxy_body_preview_overrides"`
}

// Week are the counts of the records written in the range a read names.
type Week struct {
	VaultChanges           Counts `json:"vault_changes"`
	UnlockWindows          Counts `json:"unlock_windows"`
	SecurityIncidentsTotal Counts `json:"security_incidents_total"`
}
