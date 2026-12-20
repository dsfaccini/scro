package devices

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// Enforcement modes advertised in Fence, devices.json, and /v1/health.
const (
	ModeUninitialized = "uninitialized"
	ModeStaged        = "staged"
	ModeEnforced      = "enforced"
	ModeResetPending  = "reset_pending"
	ModeFenced        = "fenced"
)

// Device signing profiles (§1.2).
const (
	AlgES384 = "ES384"
	AlgES256 = "ES256"

	DeviceKindBrowser = "browser"
	DeviceKindIOS     = "ios"
)

// Device lifecycle statuses.
const (
	DeviceStatusKnown   = "known"
	DeviceStatusRevoked = "revoked"
	DeviceStatusPending = "pending"
	DeviceStatusUnknown = "unknown"
	DeviceStatusBlocked = "blocked"
)

// Pending attempt statuses.
const (
	AttemptStatusWaiting       = "waiting"
	AttemptStatusConfirmed     = "confirmed"
	AttemptStatusRecoveryReady = "recovery_ready"
	AttemptStatusEnrolled      = "enrolled"
	AttemptStatusBlocked       = "blocked"
	AttemptStatusCancelled     = "cancelled"
	AttemptStatusExpired       = "expired"
)

// Commit classes, statuses, and terminal acknowledgement outcomes (§5.3).
const (
	CommitClassHistoricDecision   = "historic_decision"
	CommitClassLivePublication    = "live_publication"
	CommitClassGenerationBoundary = "generation_boundary"

	CommitStatusAuthorized              = "authorized"
	CommitStatusAbortedByRecovery       = "aborted_by_recovery"
	CommitStatusRejected                = "rejected"
	CommitStatusGenerationResetBoundary = "generation_reset_boundary"

	AckOutcomeApplied               = "applied"
	AckOutcomePublicationRefused    = "publication_refused"
	AckOutcomeTerminalGapIntegrated = "terminal_gap_integrated"
	AckOutcomeBoundaryIntegrated    = "boundary_integrated"

	TerminalKindApplied                 = "applied"
	TerminalKindPublicationRefused      = "publication_refused"
	TerminalKindTerminalGapAborted      = "terminal_gap_aborted"
	TerminalKindTerminalGapRejected     = "terminal_gap_rejected"
	TerminalKindGenerationResetBoundary = "generation_reset_boundary"
)

// Security notice outbox event kinds (§6.1, all 10 kinds).
const (
	EventEnrollmentOpened         = "device.enrollment.opened"
	EventEnrollmentRecoveryReady  = "device.enrollment.recovery_ready"
	EventEnrollmentFinished       = "device.enrollment.finished"
	EventEnrollmentCancelled      = "device.enrollment.cancelled"
	EventEnrollmentMatchExhausted = "device.enrollment.match_exhausted"
	EventEnrollmentBlocked        = "device.enrollment.blocked"
	EventEnrollmentExpired        = "device.enrollment.expired"
	EventDeviceForgotten          = "device.forgotten"
	EventDeviceRevokedPKRemoved   = "device.revoked_passkey_removed"
	EventSessionEndAll            = "session.end_all"
)

// Revocation feed kinds (§6.2).
const (
	RevocationKindDeviceRevoked = "device_revoked"
	RevocationKindGlobalSignout = "global_signout"
)

// Proof transport formats (§1.4).
const (
	ProofFormatCeremonyV1 = "ceremony_v1"
	ProofFormatHTTPV1     = "http_v1"
)

// Seam subkey derivation labels (§1.4 #4).
const (
	SubkeyLabelRelayDeviceAuth = "scro/v1/relay-device-auth-key"
	SubkeyLabelScopedDenyAuth  = "scro/v1/scoped-deny-auth-key"
	SubkeyLabelDeviceDecision  = "scro/v1/device-decision-key"
	SubkeyLabelCommitReceipt   = "scro/v1/commit-receipt-key"
	SubkeyLabelSigninCeremony  = "scro/v1/signin-ceremony-key"
)

// Domain-separated hash and MAC prefixes (§1.4, §2.1, §2.2, §4.3, §5.2, §5.3).
const (
	DomainDeviceProof           = "scro/v1/device-proof"
	DomainHTTPRequest           = "scro/v1/http-request"
	DomainDeviceStatus          = "scro/v1/device-status"
	DomainAttemptClaim          = "scro/v1/attempt-claim"
	DomainAttemptOp             = "scro/v1/attempt-op"
	DomainSigninHandoff         = "scro/v1/signin-handoff"
	DomainSetupAuth             = "scro/v1/setup-auth"
	DomainResetAuth             = "scro/v1/reset-auth"
	DomainMatchNumber           = "scro/v1/match-number"
	DomainStopTarget            = "scro/v1/stop-target"
	DomainPasskeyVerifier       = "scro/v1/passkey-verifier"
	DomainWebPushDest           = "scro/v1/webpush-dest"
	DomainAPNsDest              = "scro/v1/apns-dest"
	DomainAPNsV1Dest            = "scro-apns-v1-destination"
	DomainRelayDeviceAuth       = "scro/v1/relay-device-auth"
	DomainScopedDenyAuth        = "scro/v1/scoped-deny-auth"
	DomainDeviceDecision        = "scro/v1/device-decision"
	DomainPublicationAllow      = "scro/v1/publication-allow"
	DomainClass2PublishAllow    = "scro/v1/class2-publish-allow"
	DomainOrdinaryNotify        = "scro/v1/ordinary-notify-dispatch"
	DomainCommitReceipt         = "scro/v1/commit-receipt"
	DomainTerminalGap           = "scro/v1/terminal-gap"
	DomainCommitAbortProvenance = "scro/v1/commit-abort-provenance"
	DomainGenerationBoundary    = "scro/v1/generation-boundary"
	DomainSigninCeremony        = "scro/v1/signin-ceremony"
	DomainSigninHandoffWitness  = "scro/v1/signin-handoff-witness"
	DomainAdmissionAck          = "scro/v1/admission-ack"
	DomainVaultStateProj        = "scro/v1/vault-state-proj"
	DomainLockedDefensesProj    = "scro/v1/locked-defenses-proj"
	DomainDevicesStoreProj      = "scro/v1/devices-store-proj"
	DomainRetainedCommitsProj   = "scro/v1/retained-commits-proj"
	DomainDeviceStoreMAC        = "scro/v1/device-store"
	DomainFenceWitness          = "scro/v1/fence-witness"
	DomainCommitChainGenesis    = "scro/v1/commit-chain-genesis"
	DomainCommitChainStep       = "scro/v1/commit-chain-step"
	DomainFencedDefenseGenesis  = "scro/v1/fenced-defense-genesis"
	DomainFencedDefenseChain    = "scro/v1/fenced-defense-chain"
	DomainReadCookieV3          = "scro/v3/read-cookie"
	DomainSessionCookieV2       = "scro/v2/session-cookie"
)

// Common timing windows (§1.4, §4.1–§4.4, §5.1–§5.3).
const (
	ProofMaxSkew        = 60 * time.Second
	ProofReplayWindow   = 120 * time.Second
	SeamTokenTTL        = 15 * time.Second
	UIBindNonceTTL      = 5 * time.Minute
	MatchNumberTTL      = 5 * time.Minute
	MatchRefreshMinGap  = 30 * time.Second
	MatchMaxRefreshes   = 10
	MatchMaxWrongCount  = 5
	ClaimWindow         = 15 * time.Minute
	RecoveryDelay       = 24 * time.Hour
	AttemptLifetime     = 24*time.Hour + 7*24*time.Hour
	PostBlockCooldown   = 24 * time.Hour
	ResetCodeTTL        = 15 * time.Minute
	CommitGCRetention   = 24 * time.Hour
	MaxProofHeaderBytes = 2048
	MaxRedoPayloadBytes = 16 * 1024
	MinProtocolVersion  = 2
	ZeroWitnessHash     = "0000000000000000000000000000000000000000000000000000000000000000"
	EmptyBodySHA256Hex  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// Sentinel errors for validation and runtime enforcement.
var (
	ErrBadEncoding                  = errors.New("bad wire encoding")
	ErrBadAlgorithm                 = errors.New("unsupported or mismatched key algorithm")
	ErrBadPublicKey                 = errors.New("invalid public key")
	ErrProofExpired                 = errors.New("proof_expired")
	ErrProofReplayed                = errors.New("proof_replayed")
	ErrProofInvalid                 = errors.New("device_proof_invalid")
	ErrMACInvalid                   = errors.New("invalid mac")
	ErrFenceColocated               = errors.New("fence path must live outside vault data directory")
	ErrFenceMissing                 = errors.New("fence_unavailable")
	ErrFenceCorrupt                 = errors.New("fence_corrupt")
	ErrFenceCASConflict             = errors.New("fence_cas_conflict")
	ErrFenceMismatch                = errors.New("fence_mismatch")
	ErrFencedJournalIncomplete      = errors.New("fenced_journal_incomplete")
	ErrFencedEpochSuperseded        = errors.New("fenced_epoch_superseded")
	ErrFencedJournalUnexpected      = errors.New("fenced_journal_unexpected_tail")
	ErrPasskeyRemoved               = errors.New("passkey_removed")
	ErrPasskeyVerifierMismatch      = errors.New("passkey_verifier_mismatch")
	ErrStopAttemptUnverified        = errors.New("stop_attempt_unverified")
	ErrCommitHistoryIncomplete      = errors.New("proxy_commit_history_incomplete")
	ErrAckOutcomeConflict           = errors.New("ack_outcome_conflict")
	ErrStoreMACInvalid              = errors.New("device store MAC invalid")
	ErrFenceVerifierSetInconsistent = errors.New("fence_verifier_set_inconsistent")
	ErrLastUnlocksPasskey           = errors.New("last_unlocks_passkey")
)

var strictB64u = base64.RawURLEncoding.Strict()

// DecodeB64u decodes non-empty canonical unpadded base64url bytes.
func DecodeB64u(s string) ([]byte, error) {
	if s == "" {
		return nil, ErrBadEncoding
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, ErrBadEncoding
		}
	}
	raw, err := strictB64u.DecodeString(s)
	if err != nil {
		return nil, ErrBadEncoding
	}
	if strictB64u.EncodeToString(raw) != s {
		return nil, ErrBadEncoding
	}
	return raw, nil
}

// DecodeB64uExact decodes canonical unpadded base64url of exact decoded byte length.
func DecodeB64uExact(s string, exactLen int) ([]byte, error) {
	raw, err := DecodeB64u(s)
	if err != nil || len(raw) != exactLen {
		return nil, ErrBadEncoding
	}
	return raw, nil
}

// EncodeB64u encodes raw bytes as canonical unpadded base64url.
func EncodeB64u(b []byte) string {
	return strictB64u.EncodeToString(b)
}

func ValidateB16(s string) ([]byte, error) { return DecodeB64uExact(s, 16) }
func ValidateB32(s string) ([]byte, error) { return DecodeB64uExact(s, 32) }
func ValidateB64(s string) ([]byte, error) { return DecodeB64uExact(s, 64) }
func ValidateB65(s string) ([]byte, error) { return DecodeB64uExact(s, 65) }
func ValidateB96(s string) ([]byte, error) { return DecodeB64uExact(s, 96) }
func ValidateB97(s string) ([]byte, error) { return DecodeB64uExact(s, 97) }

// ValidateD0 parses a canonical non-negative decimal string bounded by math.MaxInt64.
func ValidateD0(s string) (uint64, error) {
	if s == "" {
		return 0, ErrBadEncoding
	}
	if s == "0" {
		return 0, nil
	}
	if s[0] < '1' || s[0] > '9' {
		return 0, ErrBadEncoding
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrBadEncoding
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > math.MaxInt64 {
		return 0, ErrBadEncoding
	}
	return n, nil
}

// ValidateDPlus parses a canonical positive decimal string (>= 1, <= math.MaxInt64).
func ValidateDPlus(s string) (uint64, error) {
	n, err := ValidateD0(s)
	if err != nil || n == 0 {
		return 0, ErrBadEncoding
	}
	return n, nil
}

// FormatD formats a uint64 as a canonical decimal string.
func FormatD(n uint64) string {
	return strconv.FormatUint(n, 10)
}

// ValidateHex64 checks that s is exactly 64 lowercase hexadecimal ASCII characters.
func ValidateHex64(s string) error {
	if len(s) != 64 {
		return ErrBadEncoding
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ErrBadEncoding
		}
	}
	return nil
}

// ValidateUtcSeconds parses an exact UTC RFC 3339 whole-seconds timestamp (YYYY-MM-DDTHH:MM:SSZ).
func ValidateUtcSeconds(s string) (time.Time, error) {
	if len(s) != 20 || s[19] != 'Z' {
		return time.Time{}, ErrBadEncoding
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil || t.UTC().Format("2006-01-02T15:04:05Z") != s {
		return time.Time{}, ErrBadEncoding
	}
	return t.UTC(), nil
}

// FormatUtcSeconds formats t as exact UTC RFC 3339 whole seconds.
func FormatUtcSeconds(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// ValidateMatchNumber checks that s is exactly 6 ASCII digits.
func ValidateMatchNumber(s string) error {
	if len(s) != 6 {
		return ErrBadEncoding
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return ErrBadEncoding
		}
	}
	return nil
}

// ValidateKeyAlgForKind enforces the platform-split ES384 (browser) / ES256 (iOS) rule (§1.2).
func ValidateKeyAlgForKind(kind, alg string) error {
	switch kind {
	case DeviceKindBrowser:
		if alg != AlgES384 {
			return ErrBadAlgorithm
		}
		return nil
	case DeviceKindIOS:
		if alg != AlgES256 {
			return ErrBadAlgorithm
		}
		return nil
	default:
		return ErrBadAlgorithm
	}
}

// DeviceProofBody is the Type A action_body_v1 proof embedded in POST /v1/actions bodies.
type DeviceProofBody struct {
	Alg          string `json:"alg"`
	DeviceID     string `json:"device_id,omitempty"`
	TimestampS   string `json:"timestamp_s"`
	RequestNonce string `json:"request_nonce"`
	Signature    string `json:"signature"`
}

// CeremonyProofHeader is the Type B ceremony_v1 X-Scro-Device-Proof JSON object.
type CeremonyProofHeader struct {
	Alg            string `json:"alg"`
	DeviceID       string `json:"device_id"`
	Format         string `json:"format"`
	Purpose        string `json:"purpose"`
	RequestNonce   string `json:"request_nonce"`
	ScopeDigestB32 string `json:"scope_digest_b32"`
	Signature      string `json:"signature"`
	TimestampS     string `json:"timestamp_s"`
	V              int    `json:"v"`
}

// HTTPProofHeader is the Type C http_v1 X-Scro-Device-Proof JSON object.
type HTTPProofHeader struct {
	Alg                     string  `json:"alg"`
	DeviceID                *string `json:"device_id"`
	DeviceRevocationVersion string  `json:"device_revocation_version"`
	EnforcementGeneration   string  `json:"enforcement_generation"`
	Format                  string  `json:"format"`
	GlobalSignoutEpoch      string  `json:"global_signout_epoch"`
	KeyID                   string  `json:"key_id"`
	Purpose                 string  `json:"purpose"`
	RequestNonce            string  `json:"request_nonce"`
	SessionBindingID        string  `json:"session_binding_id"`
	Signature               string  `json:"signature"`
	TimestampS              string  `json:"timestamp_s"`
	V                       int     `json:"v"`
}

// DevicesFile is the on-disk devices.json wrapper (§2.1 #3).
// Non-circularity invariant: prev_witness_hash, witness_hash, and store_mac live
// strictly outside Projection.
type DevicesFile struct {
	Projection      DevicesProjection `json:"projection"`
	PrevWitnessHash string            `json:"prev_witness_hash"`
	WitnessHash     string            `json:"witness_hash"`
	StoreMAC        string            `json:"store_mac"`
}

// DevicesProjection is the complete non-circular authoritative device/commit/session store (§2.1 #3).
type DevicesProjection struct {
	AuthorizedCommits             []AuthorizedCommit         `json:"authorized_commits"`
	BlockedDevices                []BlockedDevice            `json:"blocked_devices"`
	CommitWatermarks              CommitWatermarks           `json:"commit_watermarks"`
	EnforcementGeneration         string                     `json:"enforcement_generation"`
	EnforcementMode               string                     `json:"enforcement_mode"`
	FenceSeq                      string                     `json:"fence_seq"`
	GenerationBoundaries          []GenerationBoundary       `json:"generation_boundaries"`
	GlobalSignoutEpoch            string                     `json:"global_signout_epoch"`
	KnownDevices                  []KnownDevice              `json:"known_devices"`
	LastConsumedFencedDefenseHead *ConsumedFencedDefenseHead `json:"last_consumed_fenced_defense_head"`
	OperationReceipts             []OperationReceipt         `json:"operation_receipts"`
	PasskeyCooldowns              []PasskeyCooldown          `json:"passkey_cooldowns"`
	PendingAttempts               []PendingAttempt           `json:"pending_attempts"`
	ResetCeremony                 *ResetCeremony             `json:"reset_ceremony"`
	Revocations                   []RevocationRecord         `json:"revocations"`
	SecurityEvents                []SecurityEvent            `json:"security_events"`
	SessionBindings               []SessionBinding           `json:"session_bindings"`
	V                             int                        `json:"v"`
	VaultID                       string                     `json:"vault_id"`
}

// Normalize ensures every slice in p is non-nil so canonical JSON encodes [] instead of null.
func (p *DevicesProjection) Normalize() {
	if p.AuthorizedCommits == nil {
		p.AuthorizedCommits = []AuthorizedCommit{}
	}
	if p.BlockedDevices == nil {
		p.BlockedDevices = []BlockedDevice{}
	}
	if p.GenerationBoundaries == nil {
		p.GenerationBoundaries = []GenerationBoundary{}
	}
	if p.KnownDevices == nil {
		p.KnownDevices = []KnownDevice{}
	}
	if p.OperationReceipts == nil {
		p.OperationReceipts = []OperationReceipt{}
	}
	if p.PasskeyCooldowns == nil {
		p.PasskeyCooldowns = []PasskeyCooldown{}
	}
	if p.PendingAttempts == nil {
		p.PendingAttempts = []PendingAttempt{}
	}
	if p.Revocations == nil {
		p.Revocations = []RevocationRecord{}
	}
	if p.SecurityEvents == nil {
		p.SecurityEvents = []SecurityEvent{}
	}
	if p.SessionBindings == nil {
		p.SessionBindings = []SessionBinding{}
	}
}

type CommitWatermarks struct {
	ContiguousAckedCommitSeq string `json:"contiguous_acked_commit_seq"`
	GCFloorCommitSeq         string `json:"gc_floor_commit_seq"`
	GCFloorDigestChain       string `json:"gc_floor_digest_chain"`
	MaxRevSeq                string `json:"max_rev_seq"`
	NextCommitSeq            string `json:"next_commit_seq"`
}

type KnownDevice struct {
	DeviceID                string  `json:"device_id"`
	DeviceKind              string  `json:"device_kind"`
	DevicePublicKey         string  `json:"device_public_key,omitempty"`
	DeviceRevocationVersion string  `json:"device_revocation_version"`
	EnrolledAt              string  `json:"enrolled_at,omitempty"`
	EnrolledByPasskey       string  `json:"enrolled_by_passkey"`
	KeyAlg                  string  `json:"key_alg"`
	Label                   string  `json:"label,omitempty"`
	PairedPasskeyID         *string `json:"paired_passkey_id,omitempty"`
	PairingGeneration       *string `json:"pairing_generation,omitempty"`
	PendingUIBindExpiresAt  *string `json:"pending_ui_bind_expires_at"`
	PendingUIBindNonceHash  *string `json:"pending_ui_bind_nonce_hash"`
	Status                  string  `json:"status"`
	UIDeviceID              *string `json:"ui_device_id"`
	UIDevicePublicKey       *string `json:"ui_device_public_key,omitempty"`
}

type BlockedDevice struct {
	BlockedAt string `json:"blocked_at"`
	DeviceID  string `json:"device_id"`
	Reason    string `json:"reason"`
}

type PasskeyCooldown struct {
	CooldownUntil string `json:"cooldown_until"`
	PasskeyID     string `json:"passkey_id"`
	Reason        string `json:"reason"`
}

type PendingAttempt struct {
	AttemptID             string  `json:"attempt_id"`
	ClaimExpiresAt        *string `json:"claim_expires_at"`
	ConfirmedAt           *string `json:"confirmed_at"`
	ConfirmerDeviceID     *string `json:"confirmer_device_id"`
	ConfirmerPasskeyID    *string `json:"confirmer_passkey_id"`
	DeviceID              string  `json:"device_id"`
	DeviceKeyAlg          string  `json:"device_key_alg"`
	DeviceKind            string  `json:"device_kind"`
	DevicePublicKey       string  `json:"device_public_key"`
	ExpiresAt             string  `json:"expires_at"`
	FallbackAllowed       bool    `json:"fallback_allowed"`
	InitiatorCredentialID string  `json:"initiator_credential_id"`
	Label                 string  `json:"label"`
	LastRefreshAt         *string `json:"last_refresh_at"`
	MatchClosed           bool    `json:"match_closed"`
	MatchExpiresAt        *string `json:"match_expires_at"`
	MatchGeneration       string  `json:"match_generation"`
	MatchNumberHMAC       *string `json:"match_number_hmac"`
	Mode                  string  `json:"mode"`
	OutcomeAt             *string `json:"outcome_at"`
	OutcomeReason         *string `json:"outcome_reason"`
	PairedPasskeyID       *string `json:"paired_passkey_id"`
	PairingGeneration     *string `json:"pairing_generation"`
	RecoveryEligibleAt    string  `json:"recovery_eligible_at"`
	RecoveryReadyEventSeq string  `json:"recovery_ready_event_seq"`
	RefreshCount          int     `json:"refresh_count"`
	SigninNonceHash       *string `json:"signin_nonce_hash"`
	StartedAt             string  `json:"started_at"`
	Status                string  `json:"status"`
	WrongMatchCount       int     `json:"wrong_match_count"`
}

// OperationReceipt is the persisted 16-field receipt for fifth-mismatch exhaustion (§4.3.2)
// and idempotent claim/defensive receipts.
type OperationReceipt struct {
	ActionSHA256       string `json:"action_sha256,omitempty"`
	AttemptID          string `json:"attempt_id,omitempty"`
	ChallengeNonceHash string `json:"challenge_nonce_hash,omitempty"`
	ConfirmerDeviceID  string `json:"confirmer_device_id,omitempty"`
	ConfirmerPasskeyID string `json:"confirmer_passkey_id,omitempty"`
	DeviceID           string `json:"device_id,omitempty"`
	ErrorCode          string `json:"error_code,omitempty"`
	EventID            string `json:"event_id,omitempty"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	MatchGeneration    string `json:"match_generation,omitempty"`
	MatchNumberHMAC    string `json:"match_number_hmac,omitempty"`
	OperationID        string `json:"operation_id"`
	Purpose            string `json:"purpose"`
	RecoveryEligibleAt string `json:"recovery_eligible_at,omitempty"`
	RequestNonceHash   string `json:"request_nonce_hash,omitempty"`
	StatusCode         int    `json:"status_code"`
	WrongMatchCount    int    `json:"wrong_match_count,omitempty"`
}

type AuthorizedCommit struct {
	Acked                   bool    `json:"acked"`
	AckedOutcome            *string `json:"acked_outcome"`
	ApprovalID              *string `json:"approval_id,omitempty"`
	AuthID                  *string `json:"auth_id"`
	AuthTokenHash           *string `json:"auth_token_hash"`
	AuthorityRetired        bool    `json:"authority_retired"`
	BodySHA256              *string `json:"body_sha256"`
	CeremonyID              *string `json:"ceremony_id"`
	CommitClass             string  `json:"commit_class"`
	CommitID                string  `json:"commit_id"`
	CommitSeq               string  `json:"commit_seq"`
	CommittedFenceSeq       string  `json:"committed_fence_seq"`
	DecidedAt               string  `json:"decided_at"`
	DeviceID                *string `json:"device_id"`
	DeviceRevocationVersion *string `json:"device_revocation_version,omitempty"`
	EnforcementGeneration   string  `json:"enforcement_generation"`
	ExpiresAt               string  `json:"expires_at"`
	GlobalSignoutEpoch      *string `json:"global_signout_epoch,omitempty"`
	OpKind                  string  `json:"op_kind"`
	PasskeyID               *string `json:"passkey_id"`
	PayloadSHA256           *string `json:"payload_sha256"`
	Purpose                 *string `json:"purpose"`
	RedoPayloadJSON         *string `json:"redo_payload_json"`
	RelayName               *string `json:"relay_name"`
	ResultSHA256            *string `json:"result_sha256"`
	SessionBindingID        *string `json:"session_binding_id"`
	SessionHash             *string `json:"session_hash"`
	Status                  string  `json:"status"`
	VaultBindingID          *string `json:"vault_binding_id"`
}

type GenerationBoundary struct {
	BoundaryCommitID        string `json:"boundary_commit_id"`
	BoundaryCommitSeq       string `json:"boundary_commit_seq"`
	CommittedFenceSeq       string `json:"committed_fence_seq"`
	DecidedAt               string `json:"decided_at"`
	MaxPriorGenCommitSeq    string `json:"max_prior_gen_commit_seq"`
	NewGeneration           string `json:"new_generation"`
	PrevGeneration          string `json:"prev_generation"`
	PriorGCFloorCommitSeq   string `json:"prior_gc_floor_commit_seq"`
	PriorGCFloorDigestChain string `json:"prior_gc_floor_digest_chain"`
}

type ConsumedFencedDefenseHead struct {
	ActiveFileBytes string `json:"active_file_bytes"`
	ChainSHA256     string `json:"chain_sha256"`
	Epoch           string `json:"epoch"`
	RecordCount     string `json:"record_count"`
}

type ResetCeremony struct {
	ExcludedPasskeys      []string `json:"excluded_passkeys"`
	ExcludedRecoveryRoles []string `json:"excluded_recovery_roles"`
	ExpiresAt             string   `json:"expires_at"`
	Generation            string   `json:"generation"`
	ResetCodeHash         string   `json:"reset_code_hash"`
}

type RevocationRecord struct {
	DeviceID           *string `json:"device_id"`
	FenceSeq           string  `json:"fence_seq"`
	GlobalSignoutEpoch string  `json:"global_signout_epoch"`
	Kind               string  `json:"kind"`
	OccurredAt         string  `json:"occurred_at"`
	RevSeq             string  `json:"rev_seq"`
}

type SecurityEvent struct {
	AttemptID             *string `json:"attempt_id"`
	EnforcementGeneration string  `json:"enforcement_generation"`
	EventID               string  `json:"event_id"`
	EventSeq              string  `json:"event_seq"`
	ExpiresAt             *string `json:"expires_at"`
	FenceSeq              string  `json:"fence_seq,omitempty"`
	Kind                  string  `json:"kind"`
	OccurredAt            string  `json:"occurred_at"`
	RecoveryEligibleAt    *string `json:"recovery_eligible_at"`
	VaultID               string  `json:"vault_id"`
}

type SessionBinding struct {
	DeviceID                string `json:"device_id"`
	DeviceRevocationVersion string `json:"device_revocation_version"`
	EnforcementGeneration   string `json:"enforcement_generation"`
	ExpiresAt               string `json:"expires_at"`
	GateBindingID           string `json:"gate_binding_id"`
	GlobalSignoutEpoch      string `json:"global_signout_epoch"`
	PasskeyID               string `json:"passkey_id"`
	SessionHash             string `json:"session_hash"`
	UIDeviceID              string `json:"ui_device_id"`
	UIDevicePublicKey       string `json:"ui_device_public_key"`
}

// PasskeyVerifierInput holds the exact verification parameters committed into Fence.active_passkey_verifiers (§2.1 #4).
// BackupEligible is *bool so legacy passkeys without BE serialize faithfully as JSON null.
type PasskeyVerifierInput struct {
	Alg               int    `json:"alg"`
	BackupEligible    *bool  `json:"backup_eligible"`
	CredentialID      string `json:"credential_id"`
	Kind              string `json:"kind"`
	Origin            string `json:"origin"`
	PublicKeySPKIB64u string `json:"public_key_spki_b64u"`
	RPID              string `json:"rp_id"`
}

type PasskeyVerifierEntry struct {
	CredentialID   string `json:"credential_id"`
	VerifierSHA256 string `json:"verifier_sha256"`
}

type FencePendingAttempt struct {
	AttemptID          string `json:"attempt_id"`
	InitiatorPasskeyID string `json:"initiator_passkey_id"`
	StartedAt          string `json:"started_at"`
	TargetDeviceID     string `json:"target_device_id"`
}

type CommitLedgerHead struct {
	ContiguousAckedCommitSeq string `json:"contiguous_acked_commit_seq"`
	GCFloorCommitSeq         string `json:"gc_floor_commit_seq"`
	GCFloorDigestChain       string `json:"gc_floor_digest_chain"`
	NextCommitSeq            string `json:"next_commit_seq"`
	RetainedCommitsSHA256    string `json:"retained_commits_sha256"`
}

// FenceRecord is the external-custody Fence witness record (§2.1 #4).
type FenceRecord struct {
	ActivePasskeyIDs         []string               `json:"active_passkey_ids"`
	ActivePasskeyVerifiers   []PasskeyVerifierEntry `json:"active_passkey_verifiers"`
	ActivePendingAttempts    []FencePendingAttempt  `json:"active_pending_attempts"`
	ActiveRecoveryPasskeyIDs []string               `json:"active_recovery_passkey_ids"`
	CommitLedgerHead         CommitLedgerHead       `json:"commit_ledger_head"`
	DevicesStoreSHA256       string                 `json:"devices_store_sha256"`
	EnforcementGeneration    string                 `json:"enforcement_generation"`
	EnforcementMode          string                 `json:"enforcement_mode"`
	FenceSeq                 string                 `json:"fence_seq"`
	GlobalSignoutEpoch       string                 `json:"global_signout_epoch"`
	JournalEpoch             string                 `json:"journal_epoch"`
	LockedDefensesSHA256     string                 `json:"locked_defenses_sha256"`
	MinProtocolVersion       int                    `json:"min_protocol_version"`
	PrevWitnessHash          string                 `json:"prev_witness_hash"`
	UpdatedAt                string                 `json:"updated_at"`
	V                        int                    `json:"v"`
	VaultID                  *string                `json:"vault_id"`
	VaultStateSHA256         string                 `json:"vault_state_sha256"`
	WitnessHash              string                 `json:"witness_hash"`
	WriterInstanceID         string                 `json:"writer_instance_id"`
}

// Normalize ensures slices in FenceRecord encode as [] rather than null.
func (f *FenceRecord) Normalize() {
	if f.ActivePasskeyIDs == nil {
		f.ActivePasskeyIDs = []string{}
	}
	if f.ActivePasskeyVerifiers == nil {
		f.ActivePasskeyVerifiers = []PasskeyVerifierEntry{}
	}
	if f.ActivePendingAttempts == nil {
		f.ActivePendingAttempts = []FencePendingAttempt{}
	}
	if f.ActiveRecoveryPasskeyIDs == nil {
		f.ActiveRecoveryPasskeyIDs = []string{}
	}
}

// IsPositivelyUninitialized reports whether f is the exact pre-setup
// uninitialized Fence tuple (VaultID == nil, FenceSeq == "0", and
// EnforcementMode == ModeUninitialized). Both server startup sidecar
// requirements and admin reconcileStartup share this single criterion.
func (f *FenceRecord) IsPositivelyUninitialized() bool {
	return f != nil && f.VaultID == nil && f.FenceSeq == "0" && f.EnforcementMode == ModeUninitialized
}

// HostedClaimOp records non-secret hosted claim metadata inside setup-intent.json (§3.2).
type HostedClaimOp struct {
	ClaimHash   string `json:"claim_hash"`
	Deadline    string `json:"deadline"`
	Generation  uint64 `json:"generation"`
	Kind        string `json:"kind"`
	OperationID string `json:"operation_id"`
}

// IntentFile is setup-intent.json or mutation-intent.json (§2.1 #5, §2.2 #4, §3.2).
type IntentFile struct {
	AdmittedAt                      string                 `json:"admitted_at,omitempty"`
	ConsumedActiveFileBytes         string                 `json:"consumed_active_file_bytes,omitempty"`
	ConsumedChainSHA256             string                 `json:"consumed_chain_sha256,omitempty"`
	ConsumedEpoch                   string                 `json:"consumed_epoch,omitempty"`
	ConsumedRecordCount             string                 `json:"consumed_record_count,omitempty"`
	CreatedAt                       string                 `json:"created_at"`
	DeviceID                        string                 `json:"device_id,omitempty"`
	ExpectedDevicesStoreSHA256      string                 `json:"expected_devices_store_sha256"`
	ExpectedLockedDefensesSHA256    string                 `json:"expected_locked_defenses_sha256"`
	ExpectedVaultStateSHA256        string                 `json:"expected_vault_state_sha256"`
	FencedDefensesSHA256            string                 `json:"fenced_defenses_sha256,omitempty"`
	HostedClaimOp                   *HostedClaimOp         `json:"hosted_claim_op,omitempty"`
	OpKind                          string                 `json:"op_kind"`
	PlannedActivePasskeyIDs         []string               `json:"planned_active_passkey_ids,omitempty"`
	PlannedActivePasskeyVerifiers   []PasskeyVerifierEntry `json:"planned_active_passkey_verifiers,omitempty"`
	PlannedActivePendingAttempts    []FencePendingAttempt  `json:"planned_active_pending_attempts,omitempty"`
	PlannedActiveRecoveryPasskeyIDs []string               `json:"planned_active_recovery_passkey_ids,omitempty"`
	PrevWitnessHash                 string                 `json:"prev_witness_hash"`
	SetupAuthDigest                 string                 `json:"setup_auth_digest,omitempty"`
	TargetFenceSeq                  string                 `json:"target_fence_seq"`
	TargetWitnessHash               string                 `json:"target_witness_hash"`
	VaultID                         string                 `json:"vault_id"`
}

// FencedDefenseHead is external-custody fenced-defenses.head (§2.2 #3).
type FencedDefenseHead struct {
	ActiveFile      string `json:"active_file"`
	ActiveFileBytes string `json:"active_file_bytes"`
	ChainSHA256     string `json:"chain_sha256"`
	Epoch           string `json:"epoch"`
	GenesisFenceSeq string `json:"genesis_fence_seq"`
	RecordCount     string `json:"record_count"`
	VaultID         string `json:"vault_id"`
}

// FencedDefenseRecord is a self-authenticating line in fenced-defenses-e<epoch>.jsonl (§2.2 #3).
type FencedDefenseRecord struct {
	At                 string          `json:"at"`
	AttemptID          string          `json:"attempt_id,omitempty"`
	AttemptStartedAt   string          `json:"attempt_started_at,omitempty"`
	AuthenticatorData  string          `json:"authenticator_data,omitempty"`
	CanonicalAction    string          `json:"canonical_action,omitempty"`
	ClientDataJSON     string          `json:"client_data_json,omitempty"`
	InitiatorPasskeyID string          `json:"initiator_passkey_id,omitempty"`
	Kind               string          `json:"kind"`
	LocalStateSeq      uint64          `json:"local_state_seq"`
	Nonce              string          `json:"nonce,omitempty"`
	ObservedFenceSeq   string          `json:"observed_fence_seq"`
	Signature          string          `json:"signature,omitempty"`
	SignerCredentialID string          `json:"signer_credential_id,omitempty"`
	StopTargetBinding  string          `json:"stop_target_binding,omitempty"`
	Target             string          `json:"target,omitempty"`
	TargetDeviceID     string          `json:"target_device_id,omitempty"`
	Extra              json.RawMessage `json:"extra,omitempty"`
}

// VaultStateProjection is the canonical Vault-key-sealed state.json projection (§2.1 #1).
type VaultStateProjection struct {
	HostedClaims    any    `json:"hosted_claims"`
	Passkeys        any    `json:"passkeys"`
	SecurityChanges any    `json:"security_changes"`
	StateMAC        string `json:"state_mac"`
	StateSeq        string `json:"state_seq"`
	VaultCheck      string `json:"vault_check"`
	Version         int    `json:"version"`
}

// SigninHandoffHeader carries the internal Gate-to-Proxy MAC-authenticated witness
// for a Step 3 POST /v1/vault/signin.finish 200 response (never forwarded to clients).
const SigninHandoffHeader = "X-Scro-Signin-Handoff"

// SigninHandoffWitness binds the Step 1 signin_tx_binding_id digest and Step 3
// one-use handoff code digest to the exact auth_id, ceremony_id, and origins.
type SigninHandoffWitness struct {
	AuthID                 string `json:"auth_id"`
	CeremonyID             string `json:"ceremony_id"`
	CodeHashB32            string `json:"code_hash_b32"`
	GateOrigin             string `json:"gate_origin"`
	MACB32                 string `json:"mac_b32"`
	SigninTxBindingHashB32 string `json:"signin_tx_binding_hash_b32"`
	V                      int    `json:"v"`
	VaultOrigin            string `json:"vault_origin"`
}

// StrPtr returns a pointer to s.
func StrPtr(s string) *string { return &s }

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool { return &b }

// TrimTrailingSlash removes a trailing slash from an origin if present.
func TrimTrailingSlash(s string) string {
	return strings.TrimRight(s, "/")
}
