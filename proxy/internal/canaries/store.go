// Package canaries stores HMAC-protected breach canary metadata, bounded
// redacted security incidents, and opt-in canary response policy enforcement.
//
// All persisted files are sealed with canary-meta.key (separate from
// device-meta.key and vault_key) so detection and policy reads keep working
// while the vault is locked without exposing raw decoy values.
package canaries

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// MetaKeyFile is the 32-byte HMAC key protecting security-incidents.json,
	// canaries.json, and proxy-side decoy tags. Separate from device-meta.key
	// and vault_key.
	MetaKeyFile = "canary-meta.key"
	// IncidentsFile persists bounded redacted security incidents and outbox events.
	IncidentsFile = "security-incidents.json"
	// CanariesFile persists mirrored token policies and HMAC-indexed decoys.
	CanariesFile = "canaries.json"

	incidentsFileDomain = "scro/v1/security-incidents-file\x00"
	canariesFileDomain  = "scro/v1/canaries-file\x00"

	// ForwarderDecoyDomain separates forwarder session decoy HMACs.
	ForwarderDecoyDomain = "scro/v1/forwarder-canary\x00"
	// TokenDecoyDomain separates proxy CONNECT token decoy HMACs.
	TokenDecoyDomain = "scro/v1/token-canary\x00"
	// PlaceholderDecoyDomain separates service placeholder decoy HMACs.
	PlaceholderDecoyDomain = "scro/v1/placeholder-canary\x00"
)

// Incident, decoy, and outbox bounds.
const (
	MaxIncidentsPerAgent      = 32
	MaxIncidentsTotal         = 256
	MaxDecoysPerToken         = 32
	MaxDecoysTotal            = 512
	IncidentRetention         = 30 * 24 * time.Hour
	CoalesceWindow            = 10 * time.Minute
	MaxOutboxEvents           = 512
	RetiredTombstoneRetention = 30 * 24 * time.Hour
	MaxOfflineReportsSeen     = 1024
	MaxExecutablePathBytes    = 512
)

// Incident kinds.
const (
	KindAnomalyKeyProof      = "anomaly.key_proof"
	KindAnomalySourceCIDR    = "anomaly.source_cidr"
	KindCanaryForwarderToken = "canary.forwarder_token"
	KindCanaryProxyToken     = "canary.proxy_token"
	KindCanaryPlaceholder    = "canary.placeholder"
)

// Incident surfaces.
const (
	SurfaceProxyConnect    = "proxy_connect"
	SurfaceProxyHTTPHeader = "proxy_http_header"
	SurfaceLocalForwarder  = "local_forwarder"
)

// Dispositions recorded on security incidents.
const (
	DispositionAlert                        = "alert"
	DispositionAlertOnlyUnattributedSession = "alert_only_unattributed_session"
	DispositionBlockSession                 = "block_session"
	DispositionBlockMachine                 = "block_machine"
	DispositionLockVault                    = "lock_vault"
)

// Decoy lifecycle states.
const (
	StatePrepared = "prepared"
	StateActive   = "active"
	StateRetired  = "retired"
)

// Decoy health values reported to the authenticated vault page only.
const (
	HealthHealthy  = "healthy"
	HealthMissing  = "missing"
	HealthModified = "modified"
	HealthUnknown  = "unknown"
)

var (
	// ErrInvalidMAC indicates a persisted canary or incident file failed HMAC verification.
	ErrInvalidMAC = errors.New("canaries: invalid file MAC")
	// ErrNotFound indicates an unknown incident, token mirror, or decoy entry.
	ErrNotFound = errors.New("canaries: not found")
	// ErrIllegalTransition indicates an invalid decoy lifecycle transition.
	ErrIllegalTransition = errors.New("canaries: illegal decoy state transition")
)

// LoadOrCreateMetaKey loads the 32-byte canary-meta.key in dataDir or creates
// it atomically with mode 0600. Existing keys are opened with O_NOFOLLOW and
// rejected if non-regular or group/world-accessible.
func LoadOrCreateMetaKey(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, MetaKeyFile)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err == nil {
		defer f.Close()
		info, statErr := f.Stat()
		if statErr != nil {
			return nil, statErr
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file", MetaKeyFile)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s has insecure mode %04o; expected 0600", MetaKeyFile, info.Mode().Perm())
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, 33))
		if readErr != nil {
			return nil, readErr
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("invalid %s length %d", MetaKeyFile, len(raw))
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := store.WriteAtomic(path, key); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// ComputeMAC computes lowercase hex HMAC-SHA256(key, domain || payload).
func ComputeMAC(key []byte, domain string, payload []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyMAC checks a lowercase hex HMAC-SHA256 tag in constant time.
func VerifyMAC(key []byte, domain string, payload []byte, tagHex string) bool {
	want, err := hex.DecodeString(tagHex)
	if err != nil || len(want) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write(payload)
	return hmac.Equal(mac.Sum(nil), want)
}

// ForwarderDecoyTag computes the non-authorizing HMAC tag for a forwarder decoy.
func ForwarderDecoyTag(key []byte, agentID, secret string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(ForwarderDecoyDomain))
	_, _ = mac.Write([]byte(strings.ToLower(agentID)))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))
}

// TokenDecoyTag computes the non-authorizing HMAC tag for a proxy CONNECT token decoy.
func TokenDecoyTag(key []byte, rawToken string) string {
	return ComputeMAC(key, TokenDecoyDomain, []byte(rawToken))
}

// PlaceholderDecoyTag computes the non-authorizing HMAC tag for a placeholder decoy.
func PlaceholderDecoyTag(key []byte, placeholder string) string {
	return ComputeMAC(key, PlaceholderDecoyDomain, []byte(placeholder))
}

type signedEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	MAC     string          `json:"mac"`
}

func compactJSON(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeSignedFile(path string, key []byte, domain string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	compact, err := compactJSON(raw)
	if err != nil {
		return err
	}
	env := signedEnvelope{
		Payload: compact,
		MAC:     ComputeMAC(key, domain, compact),
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := store.WriteAtomic(path, encoded); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func readSignedFile(path string, key []byte, domain string, out any) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var env signedEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return true, fmt.Errorf("canaries: decode %s: %w", filepath.Base(path), err)
	}
	compact, err := compactJSON(env.Payload)
	if err != nil {
		return true, fmt.Errorf("%w: %s", ErrInvalidMAC, filepath.Base(path))
	}
	if !VerifyMAC(key, domain, compact, env.MAC) {
		return true, fmt.Errorf("%w: %s", ErrInvalidMAC, filepath.Base(path))
	}
	if err := json.Unmarshal(compact, out); err != nil {
		return true, fmt.Errorf("canaries: decode payload %s: %w", filepath.Base(path), err)
	}
	return true, nil
}

// IsValidDecoySurface reports whether surface is a supported canary surface.
func IsValidDecoySurface(surface string) bool {
	switch surface {
	case SurfaceLocalForwarder, SurfaceProxyConnect, SurfaceProxyHTTPHeader:
		return true
	default:
		return false
	}
}

// IsValidDecoyTransition validates decoy lifecycle transitions:
// prepared -> active | retired, active -> retired.
func IsValidDecoyTransition(from, to string) bool {
	switch from {
	case StatePrepared:
		return to == StateActive || to == StateRetired
	case StateActive:
		return to == StateRetired
	default:
		return false
	}
}

// TokenMirror mirrors non-secret token metadata into canaries.json so policy
// reads and generation checks work while the vault is locked.
type TokenMirror struct {
	TokenID         string `json:"token_id"`
	AgentID         string `json:"agent_id"`
	TokenGeneration uint64 `json:"token_generation"`
	CanaryPolicy    string `json:"canary_policy"`
}

// DecoyEntry stores a non-authorizing HMAC-indexed decoy without its raw value.
type DecoyEntry struct {
	CanaryID      string `json:"canary_id"`
	TokenID       string `json:"token_id"`
	AgentID       string `json:"agent_id"`
	Surface       string `json:"surface"`
	State         string `json:"state"`
	Generation    uint64 `json:"generation"`
	HMACTag       string `json:"hmac_tag"`
	ReceiptSHA256 string `json:"receipt_sha256,omitempty"`
	Health        string `json:"health,omitempty"`
	CreatedAt     string `json:"created_at"`
	RetiredAt     string `json:"retired_at,omitempty"`
}

// PublicDecoySummary exposes non-secret metadata for the authenticated vault page.
type PublicDecoySummary struct {
	CanaryID   string `json:"canary_id"`
	TokenID    string `json:"token_id"`
	AgentID    string `json:"agent_id"`
	Surface    string `json:"surface"`
	State      string `json:"state"`
	Generation uint64 `json:"generation"`
	Health     string `json:"health"`
	CreatedAt  string `json:"created_at"`
	RetiredAt  string `json:"retired_at,omitempty"`
}

// LocalPeerEvidence holds verified local peer metadata (never argv).
type LocalPeerEvidence struct {
	UID            *int   `json:"uid,omitempty"`
	PID            *int   `json:"pid,omitempty"`
	ExecutablePath string `json:"executable_path,omitempty"`
}

// Incident is a bounded, redacted security incident record.
type Incident struct {
	IncidentID      string             `json:"incident_id"`
	Kind            string             `json:"kind"`
	Surface         string             `json:"surface"`
	AgentID         string             `json:"agent_id"`
	TokenID         string             `json:"token_id,omitempty"`
	FirstOccurredAt string             `json:"first_occurred_at"`
	LastOccurredAt  string             `json:"last_occurred_at"`
	HitCount        int                `json:"hit_count"`
	WindowSeq       int                `json:"window_seq"`
	Disposition     string             `json:"disposition"`
	SourceIP        string             `json:"source_ip,omitempty"`
	LocalPeer       *LocalPeerEvidence `json:"local_peer,omitempty"`
	AcknowledgedAt  string             `json:"acknowledged_at,omitempty"`
}

// OutboxEvent is the redacted event delivered to Gate via GET /v1/canary-events.
type OutboxEvent struct {
	EventSeq        string `json:"event_seq"`
	EventID         string `json:"event_id"`
	IncidentID      string `json:"incident_id"`
	WindowSeq       string `json:"window_seq"`
	Kind            string `json:"kind"`
	Surface         string `json:"surface"`
	AgentID         string `json:"agent_id"`
	TokenID         string `json:"token_id,omitempty"`
	FirstOccurredAt string `json:"first_occurred_at"`
	LastOccurredAt  string `json:"last_occurred_at"`
	HitCount        int    `json:"hit_count"`
	Disposition     string `json:"disposition"`
	OccurredAt      string `json:"occurred_at"`
}

// Diagnostics holds aggregate in-memory non-incident counters.
type Diagnostics struct {
	ExpiredKeyProof        uint64 `json:"expired_key_proof"`
	UnboundKeyProof        uint64 `json:"unbound_key_proof"`
	UnknownToken           uint64 `json:"unknown_token"`
	ExpiredToken           uint64 `json:"expired_token"`
	FirstUseLocked         uint64 `json:"first_use_locked"`
	UnknownForwarderSecret uint64 `json:"unknown_forwarder_secret"`
	NonConnectProbe        uint64 `json:"non_connect_probe"`
	DroppedCoalesced       uint64 `json:"dropped_coalesced"`
}

func randomPrefixedHex(prefix string, numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is fatal in standard Go environments.
		panic(fmt.Sprintf("canaries: rand.Read: %v", err))
	}
	return prefix + hex.EncodeToString(b)
}

func formatUTCSeconds(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func parseUTCSeconds(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
