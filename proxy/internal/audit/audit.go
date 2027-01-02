// Package audit appends hash-chained records to audit.jsonl and verifies the
// chain (docs/ARCHITECTURE.md "Audit").
//
// Each line is one JSON record. Its "prev" field is the lowercase hex SHA-256 of
// the previous line's bytes without the newline; the first record's "prev" is "".
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// KindExpire is the record kind for a window that ended by expiry. Every other
// record's kind is its action's kind.
const KindExpire = "vault.expire"

// RecordKindCheckpoint is the record kind for an HMAC-authenticated segment
// header written at the start of a rotated audit.jsonl segment.
const RecordKindCheckpoint = "audit.checkpoint"

// MinCheckpointKeyLen is the minimum accepted HMAC-SHA256 key length in bytes
// for audit.checkpoint authentication.
const MinCheckpointKeyLen = 32

const checkpointHMACDomain = "scro/v1/audit-checkpoint\x00"

// CheckpointAction is the canonical action of an audit.checkpoint segment header.
// TipHashHMAC is HMAC-SHA256 under the integrity key over the domain-separated
// canonical JSON of {first_record_seq, prev_segment_tip_hash, segment_seq}.
type CheckpointAction struct {
	Kind               string `json:"kind"`
	SegmentSeq         uint64 `json:"segment_seq"`
	FirstRecordSeq     uint64 `json:"first_record_seq"`
	PrevSegmentTipHash string `json:"prev_segment_tip_hash"`
	TipHashHMAC        string `json:"tip_hash_hmac"`
}

// ComputeCheckpointHMAC computes the lowercase hex HMAC-SHA256 over the
// domain-separated canonical (segment_seq, first_record_seq,
// prev_segment_tip_hash). Fails closed if hmacKey is shorter than 32 bytes.
func ComputeCheckpointHMAC(hmacKey []byte, segmentSeq, firstRecordSeq uint64, prevSegmentTipHash string) (string, error) {
	if len(hmacKey) < MinCheckpointKeyLen {
		return "", fmt.Errorf("audit checkpoint HMAC key must be at least %d bytes", MinCheckpointKeyLen)
	}
	payload := struct {
		FirstRecordSeq     uint64 `json:"first_record_seq"`
		PrevSegmentTipHash string `json:"prev_segment_tip_hash"`
		SegmentSeq         uint64 `json:"segment_seq"`
	}{
		FirstRecordSeq:     firstRecordSeq,
		PrevSegmentTipHash: prevSegmentTipHash,
		SegmentSeq:         segmentSeq,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return "", err
	}
	canonical := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(checkpointHMACDomain))
	_, _ = mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func (a CheckpointAction) check() error {
	if a.Kind != RecordKindCheckpoint {
		return errors.New("an audit.checkpoint action needs kind audit.checkpoint")
	}
	if a.FirstRecordSeq == 0 {
		return errors.New("an audit.checkpoint action needs first_record_seq >= 1")
	}
	if a.SegmentSeq > 0 && !sha256Hex.MatchString(a.PrevSegmentTipHash) {
		return errors.New("a rotated audit.checkpoint action needs a 64-hex prev_segment_tip_hash")
	}
	if a.SegmentSeq == 0 && a.PrevSegmentTipHash != "" {
		return errors.New("segment 0 audit.checkpoint must have an empty prev_segment_tip_hash")
	}
	if !sha256Hex.MatchString(a.TipHashHMAC) {
		return errors.New("an audit.checkpoint action needs a 64-hex tip_hash_hmac")
	}
	return nil
}

func parseCheckpointRecord(r record) (CheckpointAction, error) {
	if r.Kind != RecordKindCheckpoint {
		return CheckpointAction{}, errors.New("expected audit.checkpoint record")
	}
	if r.PasskeyID != "" || len(r.Nonce) > 0 || r.Assertion != nil || r.DurationS != 0 {
		return CheckpointAction{}, errors.New("an audit.checkpoint record carries a passkey id, nonce, assertion or duration")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a CheckpointAction
	if err := dec.Decode(&a); err != nil {
		return CheckpointAction{}, fmt.Errorf("audit.checkpoint action: %w", err)
	}
	if err := a.check(); err != nil {
		return CheckpointAction{}, err
	}
	return a, nil
}

// KindFetchGet is the record kind for a fetch GET charged to its gate's fetch
// budget (D118). The record has no passkey id, nonce or assertion.
const KindFetchGet = "fetch.get"

// KindFetchCall is the record kind for an operation fetch, an AWS fetch POST
// charged to its gate's fetch budget (docs/design/aws-proxy.md §9), and for a
// fetch POST of the gate railway (docs/design/railway.md §8.3). The record
// has no passkey id, nonce or assertion.
const KindFetchCall = "fetch.call"

// KindTokenBind is the record kind of a token's first use, which binds it to
// the address it came from (C159). The proxy process writes it; the record has
// no passkey id, nonce, assertion or duration.
const KindTokenBind = "token.bind"

// KindTokenReleaseCredentials is the record kind of a credential release with
// no passkey. The proxy process writes none (C-key-release-approval); an audit
// log may hold some, so Verify takes them. The record has no passkey id, nonce,
// assertion or duration.
const KindTokenReleaseCredentials = "token.release_credentials"

// KindJWTTrustExchange is the record kind of an ephemeral token minted at
// POST /v1/oidc/exchange under a passkey-signed jwt_trust (docs/design/jwt-trust.md §2).
// The proxy process writes it while unlocked; the record has no passkey id,
// nonce, assertion or duration, and never holds the JWT or minted token secret.
const KindJWTTrustExchange = "jwt_trust.exchange"

// KindBlockStart is the record kind of a block's start (docs/ARCHITECTURE.md,
// "Blocks"). Starting one takes no passkey, so the record has no passkey id,
// nonce, assertion or duration. KindBlockLift, a lift before the block's
// end, is passkey-signed.
const (
	KindBlockStart = "block.start"
	KindBlockLift  = "block.lift"
)

// KindJWTTrustPut and KindJWTTrustRemove are passkey-signed JWT trust changes.
const (
	KindJWTTrustPut    = "jwt_trust.put"
	KindJWTTrustRemove = "jwt_trust.remove"
)

// R21 device confirmation, setup recovery, and fenced defensive audit kinds.
const (
	KindVaultSetupAborted               = "vault.setup.aborted"
	KindDeviceEnrollStart               = "device.enroll.start"
	KindDeviceEnrollFinish              = "device.enroll.finish"
	KindDeviceEnrollConfirm             = "device.enroll.confirm"
	KindDeviceEnrollStop                = "device.enroll.stop"
	KindDeviceEnrollRecover             = "device.enroll.recover"
	KindDeviceForget                    = "device.forget"
	KindSessionEndAll                   = "session.end_all"
	KindDeviceUIKeyRebind               = "device.ui_key.rebind"
	KindVaultResetEnroll                = "vault.reset_enroll"
	KindFencedJournalUnackedSuffixTrunc = "fenced_journal_unacked_suffix_truncated"
)

// SystemEvent builds an unauthenticated system audit entry (such as
// vault.setup.aborted or fenced_journal_unacked_suffix_truncated) with compact JSON action.
func SystemEvent(t time.Time, kind string, payload map[string]any) (Entry, error) {
	if kind == "" {
		return Entry{}, fmt.Errorf("%w: empty kind", ErrBadEntry)
	}
	if payload == nil {
		payload = map[string]any{}
	}
	payload["kind"] = kind
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return Entry{}, err
	}
	return Entry{Time: t.UTC(), Kind: kind, Action: bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})}, nil
}

// TokenBindAction is the action of a token.bind record: the token and the one
// source CIDR its first use bound.
type TokenBindAction struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	SourceCIDRs []string `json:"source_cidrs"`
}

// TokenReleaseCredentialsAction is the action of a token.release_credentials
// record: the token, the agent address that sent the release, and the
// credential ids removed, sorted and unique.
type TokenReleaseCredentialsAction struct {
	AgentAddr   string   `json:"agent_addr"`
	Credentials []string `json:"credentials"`
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
}

// JWTTrustExchangeAction is the action of a jwt_trust.exchange record.
type JWTTrustExchangeAction struct {
	AgentAddr  string `json:"agent_addr"`
	AgentID    string `json:"agent_id"`
	InstanceID string `json:"instance_id"`
	Issuer     string `json:"issuer"`
	Kind       string `json:"kind"`
	Sub        string `json:"sub"`
	TokenID    string `json:"token_id"`
	TrustID    string `json:"trust_id"`
	TTLS       int64  `json:"ttl_s"`
}

// Breach-canary audit record kinds.
const (
	KindCanaryPolicySet    = "token.set_canary_policy"
	KindCanaryIncidentAck  = "canary.ack_incident"
	KindCanaryRotateRemote = "canary.rotate_remote"
	KindCanaryBlockStart   = "canary.block_start"
	KindCanaryVaultLock    = "canary.vault_lock"
)

// BlockStartAction is the action of a block.start record: the blocked
// machine or cloud job, or with InstanceID one run of the cloud job.
type BlockStartAction struct {
	AgentID    string `json:"agent_id"`
	InstanceID string `json:"instance_id,omitempty"`
	Kind       string `json:"kind"`
}

// CanaryBlockStartAction is the action of a canary.block_start record.
type CanaryBlockStartAction struct {
	AgentID    string `json:"agent_id"`
	IncidentID string `json:"incident_id"`
	InstanceID string `json:"instance_id,omitempty"`
	Kind       string `json:"kind"`
}

// CanaryVaultLockAction is the action of a canary.vault_lock record.
type CanaryVaultLockAction struct {
	AgentID    string `json:"agent_id"`
	IncidentID string `json:"incident_id"`
	Kind       string `json:"kind"`
}

// CanaryBlockStart returns the canary.block_start entry for an automated
// opt-in canary policy block at t.
func CanaryBlockStart(t time.Time, agentID, instanceID, incidentID string) (Entry, error) {
	a := CanaryBlockStartAction{AgentID: agentID, IncidentID: incidentID, InstanceID: instanceID, Kind: KindCanaryBlockStart}
	if err := a.check(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	return fetchEntry(t, KindCanaryBlockStart, a)
}

// CanaryVaultLock returns the canary.vault_lock entry for an automated opt-in
// canary policy vault lock at t.
func CanaryVaultLock(t time.Time, agentID, incidentID string) (Entry, error) {
	a := CanaryVaultLockAction{AgentID: agentID, IncidentID: incidentID, Kind: KindCanaryVaultLock}
	if err := a.check(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	return fetchEntry(t, KindCanaryVaultLock, a)
}

// BlockStart returns the block.start entry for agentID, or for the run
// instanceID under it, at t.
func BlockStart(t time.Time, agentID, instanceID string) (Entry, error) {
	a := BlockStartAction{AgentID: agentID, InstanceID: instanceID, Kind: KindBlockStart}
	if err := a.check(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	return fetchEntry(t, KindBlockStart, a)
}

// TokenBind returns the token.bind entry for token id bound to prefix at t.
func TokenBind(t time.Time, id string, prefix netip.Prefix) (Entry, error) {
	a := TokenBindAction{ID: id, Kind: KindTokenBind, SourceCIDRs: []string{prefix.String()}}
	if err := a.check(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	return fetchEntry(t, KindTokenBind, a)
}

// JWTTrustExchange returns the jwt_trust.exchange entry for an ephemeral token
// minted at POST /v1/oidc/exchange at t.
func JWTTrustExchange(t time.Time, trustID, issuer, sub, instanceID, agentID, tokenID, agentAddr string, ttlS int64) (Entry, error) {
	a := JWTTrustExchangeAction{
		AgentAddr:  agentAddr,
		AgentID:    agentID,
		InstanceID: instanceID,
		Issuer:     issuer,
		Kind:       KindJWTTrustExchange,
		Sub:        sub,
		TokenID:    tokenID,
		TrustID:    trustID,
		TTLS:       ttlS,
	}
	if err := a.check(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	return fetchEntry(t, KindJWTTrustExchange, a)
}

func (a BlockStartAction) check() error {
	if a.Kind != KindBlockStart || a.AgentID == "" {
		return errors.New("a block.start action needs kind and agent_id")
	}
	return nil
}

func (a CanaryBlockStartAction) check() error {
	if a.Kind != KindCanaryBlockStart || a.AgentID == "" || a.IncidentID == "" {
		return errors.New("a canary.block_start action needs kind, agent_id and incident_id")
	}
	return nil
}

func (a CanaryVaultLockAction) check() error {
	if a.Kind != KindCanaryVaultLock || a.AgentID == "" || a.IncidentID == "" {
		return errors.New("a canary.vault_lock action needs kind, agent_id and incident_id")
	}
	return nil
}

func (a TokenBindAction) check() error {
	if a.Kind != KindTokenBind || a.ID == "" || len(a.SourceCIDRs) != 1 {
		return errors.New("a token.bind action needs kind, id and one source CIDR")
	}
	if p, err := netip.ParsePrefix(a.SourceCIDRs[0]); err != nil || p.Masked().String() != a.SourceCIDRs[0] {
		return errors.New("a token.bind source CIDR is a canonical prefix")
	}
	return nil
}

func (a TokenReleaseCredentialsAction) check() error {
	if a.Kind != KindTokenReleaseCredentials || a.ID == "" || a.AgentAddr == "" || len(a.Credentials) == 0 {
		return errors.New("a token.release_credentials action needs kind, id, agent_addr and at least one credential id")
	}
	seen := map[string]bool{}
	for _, id := range a.Credentials {
		if id == "" || seen[id] {
			return errors.New("token.release_credentials credentials hold an empty or repeated id")
		}
		seen[id] = true
	}
	return nil
}

func (a JWTTrustExchangeAction) check() error {
	if a.Kind != KindJWTTrustExchange || a.TrustID == "" || a.Issuer == "" || a.Sub == "" || a.InstanceID == "" || a.AgentID == "" || a.TokenID == "" || a.AgentAddr == "" || a.TTLS < 1 {
		return errors.New("a jwt_trust.exchange action needs kind, trust_id, issuer, sub, instance_id, agent_id, token_id, agent_addr and positive ttl_s")
	}
	return nil
}

// FetchGetAction is the action of a fetch.get record. Path is the escaped path.
// Subresource is the one query key of an S3 subresource GET and is absent from
// every other fetch.get, which has no query string (D116). Gate is the
// credential's gate, whose fetch budget the GET is charged to.
type FetchGetAction struct {
	CredentialID string  `json:"credential_id"`
	Gate         string  `json:"gate"`
	Host         string  `json:"host"`
	Kind         string  `json:"kind"`
	Path         string  `json:"path"`
	Subresource  *string `json:"subresource,omitempty"`
}

// FetchCallAction is the action of a fetch.call record. Operation is the
// operation fetch's {service model}:{Operation}, such as iam:GetRole, or for
// a fetch POST of the gate railway graphql:{SHA-256 of its query}.
type FetchCallAction struct {
	CredentialID string `json:"credential_id"`
	Gate         string `json:"gate"`
	Host         string `json:"host"`
	Kind         string `json:"kind"`
	Operation    string `json:"operation"`
}

// FetchGet returns the fetch.get entry for a fetch GET at t; subresource is
// the S3 subresource it names, or "" for none.
func FetchGet(t time.Time, gate, credentialID, host, path, subresource string) (Entry, error) {
	a := FetchGetAction{CredentialID: credentialID, Gate: gate, Host: host, Kind: KindFetchGet, Path: path}
	if subresource != "" {
		a.Subresource = &subresource
	}
	if err := a.check(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	return fetchEntry(t, KindFetchGet, a)
}

// FetchCall returns the fetch.call entry for an operation fetch at t.
func FetchCall(t time.Time, gate, credentialID, host, operation string) (Entry, error) {
	a := FetchCallAction{CredentialID: credentialID, Gate: gate, Host: host, Kind: KindFetchCall, Operation: operation}
	if err := a.check(); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadEntry, err)
	}
	return fetchEntry(t, KindFetchCall, a)
}

// fetchAction is the action of a record the proxy process appends with no
// passkey: a read-through fetch, a token's first use, a JWT exchange, a
// block's start, or the credential release of an earlier version.
type fetchAction interface {
	FetchGetAction | FetchCallAction | TokenBindAction | TokenReleaseCredentialsAction | JWTTrustExchangeAction | BlockStartAction | CanaryBlockStartAction | CanaryVaultLockAction
	check() error
}

func fetchEntry[A fetchAction](t time.Time, kind string, a A) (Entry, error) {
	var action bytes.Buffer
	enc := json.NewEncoder(&action)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(a); err != nil {
		return Entry{}, err
	}
	return Entry{Time: t, Kind: kind, Action: bytes.TrimSuffix(action.Bytes(), []byte{'\n'})}, nil
}

// subresourceName is an S3 subresource key, such as publicAccessBlock.
var subresourceName = regexp.MustCompile(`^[A-Za-z]+$`)

func (a FetchGetAction) check() error {
	if a.Kind != KindFetchGet || a.Gate == "" || a.CredentialID == "" || a.Host == "" || !strings.HasPrefix(a.Path, "/") {
		return errors.New("a fetch.get action needs kind, gate, credential_id, host and an absolute path")
	}
	if a.Subresource != nil && !subresourceName.MatchString(*a.Subresource) {
		return errors.New("a fetch.get subresource is a name of letters")
	}
	return nil
}

func (a FetchCallAction) check() error {
	model, op, _ := strings.Cut(a.Operation, ":")
	if a.Kind != KindFetchCall || a.Gate == "" || a.CredentialID == "" || a.Host == "" || model == "" || op == "" {
		return errors.New("a fetch.call action needs kind, gate, credential_id, host and an operation {service model}:{Operation}")
	}
	return nil
}

var (
	ErrBrokenChain = errors.New("audit chain broken")
	ErrBadEntry    = errors.New("invalid audit entry")
	// ErrFailed means an earlier write failed; the log refuses further appends.
	ErrFailed = errors.New("audit log failed")
)

// Entry is what a caller records. It has no field for a secret, a vault key or a
// PRF output; Action is the canonical action, which never carries one.
type Entry struct {
	Time      time.Time
	PasskeyID []byte          // the asserting passkey's credential id; empty for expiry and local lock
	Kind      string          // action kind, or KindExpire
	Action    json.RawMessage // canonical action; empty for expiry
	Duration  time.Duration   // window duration for vault.unlock and vault.extend; zero otherwise
	Nonce     []byte          // the redeemed nonce; empty when PasskeyID is
	// Assertion is the passkey's assertion over the action and nonce (D52). Its
	// CredentialID is not stored; PasskeyID names the passkey.
	Assertion *webauthn.Assertion
	// CiphertextSHA256 is the hex SHA-256 of the ciphertext credential.add
	// stored, which the action names by its sealed secret (C219); "" for
	// every other kind.
	CiphertextSHA256 string
	// CiphertextsSHA256 are the same of each credential that
	// credential.add_many stored, in the action's order; nil for every other
	// kind.
	CiphertextsSHA256 []string
}

type record struct {
	Prev      string             `json:"prev"`
	Time      time.Time          `json:"time"`
	PasskeyID string             `json:"passkey_id,omitempty"`
	Kind      string             `json:"kind"`
	Action    json.RawMessage    `json:"action,omitempty"`
	DurationS int64              `json:"duration_s,omitempty"`
	Nonce     webauthn.Base64URL `json:"nonce,omitempty"`
	Assertion *recordAssertion   `json:"assertion,omitempty"`
	// CiphertextSHA256 is credential.add's stored ciphertext hash (C219).
	CiphertextSHA256 string `json:"ciphertext_sha256,omitempty"`
	// CiphertextsSHA256 are credential.add_many's stored ciphertext hashes.
	CiphertextsSHA256 []string `json:"ciphertexts_sha256,omitempty"`
}

type recordAssertion struct {
	ClientDataJSON    webauthn.Base64URL `json:"client_data_json"`
	AuthenticatorData webauthn.Base64URL `json:"authenticator_data"`
	Signature         webauthn.Base64URL `json:"signature"`
}

// Log is an open audit.jsonl. It is safe for concurrent use.
type Log struct {
	mu            sync.Mutex
	path          string
	f             *os.File
	prev          string
	err           error
	checkpointKey []byte
	segmentSeq    uint64
	// n counts the records across the chain (including prior rotated segments).
	n int
}

// Open verifies the chain in path, creating the file if missing, and opens it for appending.
// It fails closed with ErrBrokenChain on any audit.checkpoint record; use
// OpenWithCheckpointKey to open a segmented log with authenticated checkpoints.
func Open(path string) (*Log, error) {
	return open(path, nil)
}

// OpenWithCheckpointKey verifies the chain in path—authenticating any leading
// audit.checkpoint record and preceding archived segments with
// VerifySegmentedChain under key—creates the file if missing, and opens it for
// appending with key stored for subsequent Rotate calls.
func OpenWithCheckpointKey(path string, key []byte) (*Log, error) {
	if len(key) < MinCheckpointKeyLen {
		return nil, fmt.Errorf("audit checkpoint key must be at least %d bytes", MinCheckpointKeyLen)
	}
	return open(path, key)
}

func open(path string, key []byte) (*Log, error) {
	n, records, prev, err := verify(path)
	missing := false
	switch {
	case errors.Is(err, os.ErrNotExist):
		prev = ""
		missing = true
	case err != nil:
		return nil, err
	}
	if missing || n == 0 {
		hasArchived, archErr := hasArchivedSegments(path)
		if archErr != nil {
			return nil, archErr
		}
		if hasArchived {
			return nil, fmt.Errorf("%w: archived audit segments exist while active log is missing or empty", ErrBrokenChain)
		}
	}
	for i := 1; i < len(records); i++ {
		if records[i].Kind == RecordKindCheckpoint {
			return nil, fmt.Errorf("%w: record %d: unexpected mid-segment audit.checkpoint", ErrBrokenChain, i+1)
		}
	}
	var segSeq uint64
	total := n
	if len(records) > 0 && records[0].Kind == RecordKindCheckpoint {
		if len(key) == 0 {
			return nil, fmt.Errorf("%w: record 1: audit.checkpoint requires OpenWithCheckpointKey", ErrBrokenChain)
		}
		cp, err := parseCheckpointRecord(records[0])
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBrokenChain, err)
		}
		archived, err := archivedSegments(path)
		if err != nil {
			return nil, err
		}
		segments := make([]string, 0, len(archived)+1)
		segments = append(segments, archived...)
		segments = append(segments, path)
		if _, err := VerifySegmentedChain(segments, key); err != nil {
			return nil, err
		}
		prior := cp.FirstRecordSeq - 1
		if prior > uint64(math.MaxInt) || uint64(n) > uint64(math.MaxInt)-prior {
			return nil, fmt.Errorf("%w: audit checkpoint record sequence overflows int", ErrBrokenChain)
		}
		segSeq = cp.SegmentSeq
		total = int(prior) + n
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		f.Close()
		return nil, err
	}
	var storedKey []byte
	if len(key) > 0 {
		storedKey = slices.Clone(key)
	}
	return &Log{path: path, f: f, prev: prev, checkpointKey: storedKey, segmentSeq: segSeq, n: total}, nil
}

// hasArchivedSegments reports whether any archived segment file matching
// <stem>.seg-*.<ext> exists beside activePath.
func hasArchivedSegments(activePath string) (bool, error) {
	archived, err := archivedSegments(activePath)
	if err != nil {
		return false, err
	}
	return len(archived) > 0, nil
}

// archivedSegments returns all archived segment files matching
// <stem>.seg-<seq><ext> beside activePath, sorted by segment sequence.
func archivedSegments(activePath string) ([]string, error) {
	dir := filepath.Dir(activePath)
	base := filepath.Base(activePath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	prefix := stem + ".seg-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	type segFile struct {
		seq  uint64
		path string
	}
	var found []segFile
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ext) && len(name) > len(prefix)+len(ext) {
			seqStr := name[len(prefix) : len(name)-len(ext)]
			seq, err := strconv.ParseUint(seqStr, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid archived audit segment name %s", ErrBrokenChain, name)
			}
			found = append(found, segFile{seq: seq, path: filepath.Join(dir, name)})
		}
	}
	slices.SortFunc(found, func(a, b segFile) int {
		if a.seq < b.seq {
			return -1
		}
		if a.seq > b.seq {
			return 1
		}
		return strings.Compare(a.path, b.path)
	})
	out := make([]string, len(found))
	for i, s := range found {
		out[i] = s.path
	}
	return out, nil
}

// SetCheckpointKey sets the explicit HMAC-SHA256 integrity key used by Rotate
// when authenticating audit.checkpoint segment headers. Requires >= 32 bytes.
func (l *Log) SetCheckpointKey(key []byte) error {
	if len(key) < MinCheckpointKeyLen {
		return fmt.Errorf("audit checkpoint key must be at least %d bytes", MinCheckpointKeyLen)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkpointKey = slices.Clone(key)
	return nil
}

// segmentArchivePath computes the deterministic rotated segment filename next
// to activePath, preserving lexicographic order across segment numbers.
func segmentArchivePath(activePath string, segSeq uint64) string {
	dir := filepath.Dir(activePath)
	base := filepath.Base(activePath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	return filepath.Join(dir, fmt.Sprintf("%s.seg-%06d%s", stem, segSeq, ext))
}

// Rotate crash-safely seals the active log file as an archived segment and
// atomically promotes a staged sibling file starting with an HMAC-SHA256
// authenticated audit.checkpoint record linking to the previous segment's tip.
func (l *Log) Rotate(hmacKey []byte) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return "", l.err
	}
	key := hmacKey
	if len(key) == 0 {
		key = l.checkpointKey
	}
	if len(key) < MinCheckpointKeyLen {
		return "", fmt.Errorf("audit rotate requires an HMAC key of at least %d bytes", MinCheckpointKeyLen)
	}
	if l.prev == "" {
		return "", errors.New("cannot rotate an empty audit log")
	}
	archivedPath := segmentArchivePath(l.path, l.segmentSeq)
	if _, err := os.Stat(archivedPath); err == nil {
		return "", fmt.Errorf("archive segment already exists: %s", filepath.Base(archivedPath))
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	nextSegSeq := l.segmentSeq + 1
	firstRecordSeq := uint64(l.n) + 1
	tipHMAC, err := ComputeCheckpointHMAC(key, nextSegSeq, firstRecordSeq, l.prev)
	if err != nil {
		return "", err
	}
	cp := CheckpointAction{
		Kind:               RecordKindCheckpoint,
		SegmentSeq:         nextSegSeq,
		FirstRecordSeq:     firstRecordSeq,
		PrevSegmentTipHash: l.prev,
		TipHashHMAC:        tipHMAC,
	}
	var actionBuf bytes.Buffer
	enc := json.NewEncoder(&actionBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cp); err != nil {
		return "", err
	}
	actionBytes := bytes.TrimSuffix(actionBuf.Bytes(), []byte{'\n'})
	cpRec := record{
		Prev:   "",
		Time:   time.Now().UTC(),
		Kind:   RecordKindCheckpoint,
		Action: actionBytes,
	}
	line, err := encode(cpRec)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(l.path)
	if err := l.f.Sync(); err != nil {
		l.err = errors.Join(ErrFailed, err)
		return "", l.err
	}
	// Stage and fsync the new segment file BEFORE moving the active segment out.
	nextPath := l.path + ".next"
	nf, err := os.OpenFile(nextPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("stage next audit segment: %w", err)
	}
	if _, err := nf.Write(append(slices.Clone(line), '\n')); err != nil {
		_ = nf.Close()
		_ = os.Remove(nextPath)
		return "", fmt.Errorf("write next audit segment: %w", err)
	}
	if err := nf.Sync(); err != nil {
		_ = nf.Close()
		_ = os.Remove(nextPath)
		return "", fmt.Errorf("sync next audit segment: %w", err)
	}
	if err := syncDir(dir); err != nil {
		_ = nf.Close()
		_ = os.Remove(nextPath)
		return "", fmt.Errorf("sync audit dir: %w", err)
	}
	if err := l.f.Close(); err != nil {
		_ = nf.Close()
		_ = os.Remove(nextPath)
		l.err = errors.Join(ErrFailed, err)
		return "", l.err
	}
	if err := os.Rename(l.path, archivedPath); err != nil {
		_ = nf.Close()
		_ = os.Remove(nextPath)
		l.err = errors.Join(ErrFailed, err)
		return "", l.err
	}
	if err := syncDir(dir); err != nil {
		_ = nf.Close()
		l.err = errors.Join(ErrFailed, err)
		return "", l.err
	}
	if err := os.Rename(nextPath, l.path); err != nil {
		_ = nf.Close()
		l.err = errors.Join(ErrFailed, err)
		return "", l.err
	}
	if err := syncDir(dir); err != nil {
		_ = nf.Close()
		l.err = errors.Join(ErrFailed, err)
		return "", l.err
	}
	l.f = nf
	l.prev = hashLine(line)
	l.segmentSeq = nextSegSeq
	l.n++
	return archivedPath, nil
}

// Records counts the records in the log, the ones it held at Open and every
// one appended since.
func (l *Log) Records() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n
}

// Append writes e as one line and fsyncs before returning.
func (l *Log) Append(e Entry) error {
	if e.Kind == "" || e.Time.IsZero() || e.Duration < 0 {
		return ErrBadEntry
	}
	if e.Kind == RecordKindCheckpoint {
		return fmt.Errorf("%w: audit.checkpoint records may only be written by Rotate", ErrBadEntry)
	}
	if (len(e.PasskeyID) > 0) != (e.Assertion != nil) || (len(e.PasskeyID) > 0) != (len(e.Nonce) > 0) {
		return fmt.Errorf("%w: a passkey id needs a nonce and an assertion", ErrBadEntry)
	}
	if len(e.Action) > 0 {
		var compact bytes.Buffer
		if err := json.Compact(&compact, e.Action); err != nil || !bytes.Equal(compact.Bytes(), e.Action) {
			return fmt.Errorf("%w: action is not compact JSON", ErrBadEntry)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	r := record{
		Prev:      l.prev,
		Time:      e.Time.UTC(),
		Kind:      e.Kind,
		Action:    e.Action,
		DurationS: int64(e.Duration / time.Second),
		// CiphertextSHA256 is credential.add's only; Verify checks it there.
		CiphertextSHA256:  e.CiphertextSHA256,
		CiphertextsSHA256: e.CiphertextsSHA256,
	}
	if len(e.PasskeyID) > 0 {
		r.PasskeyID = base64.RawURLEncoding.EncodeToString(e.PasskeyID)
		r.Nonce = e.Nonce
		r.Assertion = &recordAssertion{
			ClientDataJSON:    e.Assertion.ClientDataJSON,
			AuthenticatorData: e.Assertion.AuthenticatorData,
			Signature:         e.Assertion.Signature,
		}
	}
	line, err := encode(r)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		l.err = errors.Join(ErrFailed, err)
		return l.err
	}
	if err := l.f.Sync(); err != nil {
		l.err = errors.Join(ErrFailed, err)
		return l.err
	}
	l.prev = hashLine(line)
	l.n++
	return nil
}

// tailChunkSize bounds each backward read chunk in Log.Tail so small tails
// never load the entire audit.jsonl into memory.
const tailChunkSize = 64 << 10

// Tail returns the last n records, oldest first, as the exact bytes on disk so
// a reader can re-check the chain. It pins the active inode and snapshots its
// committed size under l.mu, then reads backwards from the end in bounded
// chunks without blocking concurrent Append calls.
func (l *Log) Tail(n int) ([]json.RawMessage, error) {
	l.mu.Lock()
	rf, err := os.Open(l.path)
	if err != nil {
		l.mu.Unlock()
		return nil, err
	}
	info, err := rf.Stat()
	l.mu.Unlock()
	if err != nil {
		rf.Close()
		return nil, err
	}
	defer rf.Close()

	size := info.Size()
	if n == 0 || size == 0 {
		return []json.RawMessage{}, nil
	}
	if n < 0 {
		data := make([]byte, size)
		if _, err := io.ReadFull(io.NewSectionReader(rf, 0, size), data); err != nil {
			return nil, err
		}
		trimmed := bytes.TrimSuffix(data, []byte{'\n'})
		if len(trimmed) == 0 {
			return []json.RawMessage{}, nil
		}
		lines := bytes.Split(trimmed, []byte{'\n'})
		out := make([]json.RawMessage, len(lines))
		for i, line := range lines {
			out[i] = line
		}
		return out, nil
	}

	end := size
	var lastByte [1]byte
	if _, err := rf.ReadAt(lastByte[:], end-1); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if lastByte[0] == '\n' {
		end--
	}
	if end == 0 {
		return []json.RawMessage{}, nil
	}

	var chunks [][]byte
	pos := end
	found := 0
	for pos > 0 {
		start := max(int64(0), pos-tailChunkSize)
		chunk := make([]byte, pos-start)
		if _, err := rf.ReadAt(chunk, start); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		cut := -1
		for i := len(chunk) - 1; i >= 0; i-- {
			if chunk[i] == '\n' {
				found++
				if found == n {
					cut = i + 1
					break
				}
			}
		}
		if cut >= 0 {
			chunks = append(chunks, chunk[cut:])
			break
		}
		chunks = append(chunks, chunk)
		pos = start
	}

	var data []byte
	if len(chunks) == 1 {
		data = chunks[0]
	} else {
		total := 0
		for _, ch := range chunks {
			total += len(ch)
		}
		data = make([]byte, 0, total)
		for i := len(chunks) - 1; i >= 0; i-- {
			data = append(data, chunks[i]...)
		}
	}
	lines := bytes.Split(data, []byte{'\n'})
	out := make([]json.RawMessage, len(lines))
	for i, line := range lines {
		out[i] = line
	}
	return out, nil
}

// Visit calls f with the kind and window duration of each record written in
// [since, until). It reads the records the log holds when it starts and lets
// others append meanwhile. It checks no chain, which Open did.
func (l *Log) Visit(since, until time.Time, f func(kind string, window time.Duration)) error {
	l.mu.Lock()
	info, err := l.f.Stat()
	l.mu.Unlock()
	if err != nil {
		return err
	}
	file, err := os.Open(l.path)
	if err != nil {
		return err
	}
	defer file.Close()
	dec := json.NewDecoder(io.LimitReader(file, info.Size()))
	for {
		var r struct {
			Time      time.Time `json:"time"`
			Kind      string    `json:"kind"`
			DurationS int64     `json:"duration_s"`
		}
		if err := dec.Decode(&r); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if !r.Time.Before(since) && r.Time.Before(until) {
			f(r.Kind, time.Duration(r.DurationS)*time.Second)
		}
	}
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// VerifyChain re-checks only the hash chain in path and returns the number of records.
func VerifyChain(path string) (int, error) {
	n, _, _, err := verify(path)
	return n, err
}

// VerifySegmentedChain verifies an ordered sequence of rotated audit segment
// files under hmacKey. It checks each segment's internal SHA-256 chain, enforces
// that every segment after the first begins with an HMAC-SHA256 authenticated
// audit.checkpoint matching the prior segment's sequence, total record count,
// and tip hash, and rejects missing segments, truncated tails, forged
// checkpoints, or mid-segment checkpoints.
func VerifySegmentedChain(segments []string, hmacKey []byte) (int, error) {
	if len(hmacKey) < MinCheckpointKeyLen {
		return 0, fmt.Errorf("audit checkpoint verification requires an HMAC key of at least %d bytes", MinCheckpointKeyLen)
	}
	if len(segments) == 0 {
		return 0, fmt.Errorf("%w: no audit segments provided", ErrBrokenChain)
	}
	total := 0
	var expectedSegSeq uint64
	var prevTip string
	for idx, segPath := range segments {
		n, records, tip, err := verify(segPath)
		if err != nil {
			return 0, fmt.Errorf("segment %d: %w", idx, err)
		}
		if idx == 0 {
			if len(records) > 0 && records[0].Kind == RecordKindCheckpoint {
				cp, err := parseCheckpointRecord(records[0])
				if err != nil {
					return 0, fmt.Errorf("%w: segment %d: %w", ErrBrokenChain, idx, err)
				}
				wantMAC, err := ComputeCheckpointHMAC(hmacKey, cp.SegmentSeq, cp.FirstRecordSeq, cp.PrevSegmentTipHash)
				if err != nil {
					return 0, err
				}
				gotBytes, _ := hex.DecodeString(cp.TipHashHMAC)
				wantBytes, _ := hex.DecodeString(wantMAC)
				if !hmac.Equal(gotBytes, wantBytes) {
					return 0, fmt.Errorf("%w: segment %d checkpoint HMAC mismatch", ErrBrokenChain, idx)
				}
				if cp.SegmentSeq != 0 || cp.FirstRecordSeq != 1 || cp.PrevSegmentTipHash != "" {
					return 0, fmt.Errorf("%w: segment %d invalid initial checkpoint", ErrBrokenChain, idx)
				}
			}
			expectedSegSeq = 0
		} else {
			if len(records) == 0 {
				return 0, fmt.Errorf("%w: segment %d is empty (missing audit.checkpoint)", ErrBrokenChain, idx)
			}
			cp, err := parseCheckpointRecord(records[0])
			if err != nil {
				return 0, fmt.Errorf("%w: segment %d: %w", ErrBrokenChain, idx, err)
			}
			wantSegSeq := expectedSegSeq + 1
			if cp.SegmentSeq != wantSegSeq {
				return 0, fmt.Errorf("%w: segment %d has segment_seq %d, want %d (missing or reordered segment)", ErrBrokenChain, idx, cp.SegmentSeq, wantSegSeq)
			}
			wantFirst := uint64(total) + 1
			if cp.FirstRecordSeq != wantFirst {
				return 0, fmt.Errorf("%w: segment %d has first_record_seq %d, want %d (truncated or missing records)", ErrBrokenChain, idx, cp.FirstRecordSeq, wantFirst)
			}
			if cp.PrevSegmentTipHash != prevTip {
				return 0, fmt.Errorf("%w: segment %d prev_segment_tip_hash does not match previous segment tip", ErrBrokenChain, idx)
			}
			wantMAC, err := ComputeCheckpointHMAC(hmacKey, cp.SegmentSeq, cp.FirstRecordSeq, cp.PrevSegmentTipHash)
			if err != nil {
				return 0, err
			}
			gotBytes, _ := hex.DecodeString(cp.TipHashHMAC)
			wantBytes, _ := hex.DecodeString(wantMAC)
			if !hmac.Equal(gotBytes, wantBytes) {
				return 0, fmt.Errorf("%w: segment %d checkpoint HMAC mismatch", ErrBrokenChain, idx)
			}
			expectedSegSeq = cp.SegmentSeq
		}
		for i := 1; i < len(records); i++ {
			if records[i].Kind == RecordKindCheckpoint {
				return 0, fmt.Errorf("%w: segment %d record %d unexpected mid-segment audit.checkpoint", ErrBrokenChain, idx, i+1)
			}
		}
		total += n
		prevTip = tip
	}
	return total, nil
}

// Passkey is a public key Verify trusts for records signed by its credential id.
type Passkey struct {
	CredentialID []byte
	PublicKey    []byte // SPKI DER
	Alg          int
	// Unlocks is whether the record that added it carried a wrapped vault
	// key: a passkey that unlocks (C2).
	Unlocks    bool
	reviewDemo bool
}

// Verify re-checks the chain in path and every record's assertion, and returns
// the number of records and the passkeys the log leaves trusted. A record with
// a passkey id must carry a nonce and an assertion over its action that
// verifies under that passkey's public key and passes the live path's checks
// (D83): type, challenge, origin, RP ID hash, UP and UV. The origin and RP ID
// hash are the ones the vault.setup record's possession assertion carries,
// which the setup passkey signed. Keys come only from the log (D101): the
// vault.setup record's own action, then each verified passkey.add record's
// action; a passkey.remove record drops the key, so a record it signs
// afterwards fails. Only vault.expire and vault.lock records may have no
// passkey id (expiry and the local lock, D45), and fetch.get, fetch.call and
// token.bind records must have none: no passkey id, nonce, assertion or
// duration, and exactly the FetchGetAction, FetchCallAction or
// TokenBindAction fields, all set but a fetch.get's optional subresource
// (D118, C159). A credential.put_many record must
// also have no duration and a well-formed action (checkPutMany), and so must a
// token.set_credentials record (checkSetCredentials) and a
// credential.set_folder, token.set_label, credential.set_label,
// token.set_cidrs, token.set_alerts, credential.set_rules,
// credential.set_env or credential.set_tokens record (checkSetFolder,
// checkSetLabel, checkSetCIDRs, checkSetAlerts, checkSetRules, checkSetEnv,
// checkSetTokens). A vault.extend record
// must be signed by a passkey that unlocks and carry its action's duration
// (checkExtend).
func Verify(path string) (int, []Passkey, error) {
	n, v, err := verifyRecords(path)
	if err != nil {
		return 0, nil, err
	}
	keys := make([]Passkey, 0, len(v.keys))
	for _, p := range v.keys {
		keys = append(keys, p)
	}
	return n, keys, nil
}

func verifyRecords(path string) (int, *verifier, error) {
	n, records, _, err := verify(path)
	if err != nil {
		return 0, nil, err
	}
	v := verifier{keys: map[string]Passkey{}}
	for i, r := range records {
		if err := v.record(r); err != nil {
			return 0, nil, fmt.Errorf("%w: record %d: %w", ErrBadSignature, i+1, err)
		}
	}
	return n, &v, nil
}

// verifier carries what earlier records established: the trusted keys,
// once the vault.setup record is read the relying party, and the security
// changes started and not yet cancelled or finished, by id.
type verifier struct {
	keys    map[string]Passkey
	rp      *webauthn.RecordedRP
	pending map[string]securityStart
	// demo is empty in every build but the scrodemo one (reviewdemo_off.go).
	demo reviewDemoVerifier
}

// securityStart is a security.start record as a later finish checks it.
type securityStart struct {
	action passkeyAction
	signer string
	at     time.Time
}

// The security delay and finish window a security.finish record must fall
// within, after its security.start (C289, store.SecurityDelay and
// store.SecurityFinishWindow).
const (
	securityDelay        = 24 * time.Hour
	securityFinishWindow = 7 * 24 * time.Hour
)

// ErrBadSignature means a record's assertion is missing or does not verify.
var ErrBadSignature = errors.New("audit record assertion does not verify")

type passkeyAction struct {
	Kind string `json:"kind"`
	// ID is a security.cancel's or security.finish's security change; other
	// kinds' ids, such as a credential id, are not base64url.
	ID              json.RawMessage    `json:"id"`
	CredentialID    webauthn.Base64URL `json:"credential_id"`
	PublicKey       webauthn.Base64URL `json:"public_key"`
	Alg             int                `json:"alg"`
	WrappedVaultKey webauthn.Base64URL `json:"wrapped_vault_key"`
}

// securityChange checks a security change's records (C289): a start
// signed by a passkey that unlocks, a cancel of a change that waits, and a
// finish by the start's signer within the finish window, which applies the
// passkey.add or passkey.remove the start holds.
func (v *verifier) securityChange(r record, a passkeyAction, signer string, key Passkey) error {
	if v.pending == nil {
		v.pending = map[string]securityStart{}
	}
	if r.Kind == KindSecurityStart {
		if !key.Unlocks {
			return errors.New("a security.start record signed by a passkey that approves only")
		}
		id := securityChangeID(r.Nonce)
		if _, ok := v.pending[id]; ok {
			return errors.New("a second security.start record for one change")
		}
		v.pending[id] = securityStart{action: a, signer: signer, at: r.Time}
		return nil
	}
	var changeID webauthn.Base64URL
	if err := json.Unmarshal(a.ID, &changeID); err != nil {
		return err
	}
	start, ok := v.pending[string(changeID)]
	if !ok {
		return fmt.Errorf("a %s record of no security change that waits", r.Kind)
	}
	delete(v.pending, string(changeID))
	if r.Kind == KindSecurityCancel {
		return nil
	}
	if signer != start.signer {
		return errors.New("a security.finish record signed by another passkey than its start")
	}
	if wait := r.Time.Sub(start.at); wait < securityDelay || wait > securityDelay+securityFinishWindow {
		return fmt.Errorf("a security.finish record %s after its start, outside the finish window", wait)
	}
	switch start.action.Kind {
	case "passkey.add":
		p := start.action
		v.keys[string(p.CredentialID)] = Passkey{CredentialID: p.CredentialID, PublicKey: p.PublicKey, Alg: p.Alg, Unlocks: len(p.WrappedVaultKey) > 0}
	case "passkey.remove":
		delete(v.keys, string(start.action.CredentialID))
	}
	return nil
}

// securityChangeID is store.SecurityChangeID, as the key of verifier.pending.
func securityChangeID(nonce []byte) string {
	sum := sha256.Sum256(nonce)
	return string(sum[:16])
}

func (v *verifier) record(r record) error {
	if (r.CiphertextSHA256 != "") != (r.Kind == KindCredentialAdd || r.Kind == KindCredentialReplace) {
		return errors.New("ciphertext_sha256 belongs to a credential.add or credential.replace record, and only there")
	}
	if (r.CiphertextsSHA256 != nil) != (r.Kind == KindCredentialAddMany) {
		return errors.New("ciphertexts_sha256 belongs to a credential.add_many record, and only there")
	}
	// Handles no record in every build but the scrodemo one (reviewdemo_off.go).
	if handled, err := v.reviewDemoRecord(r); handled {
		return err
	}
	switch r.Kind {
	case RecordKindCheckpoint:
		return errors.New("audit.checkpoint requires keyed VerifySegmentedChain verification")
	case KindFetchGet:
		return checkFetch[FetchGetAction](r)
	case KindFetchCall:
		return checkFetch[FetchCallAction](r)
	case KindTokenBind:
		return checkFetch[TokenBindAction](r)
	case KindTokenReleaseCredentials:
		return checkFetch[TokenReleaseCredentialsAction](r)
	case KindJWTTrustExchange:
		return checkFetch[JWTTrustExchangeAction](r)
	case KindBlockStart:
		return checkFetch[BlockStartAction](r)
	case KindCanaryBlockStart:
		return checkFetch[CanaryBlockStartAction](r)
	case KindCanaryVaultLock:
		return checkFetch[CanaryVaultLockAction](r)
	}
	if r.PasskeyID == "" {
		switch r.Kind {
		case KindExpire, "vault.lock", KindVaultSetupAborted, KindDeviceEnrollFinish, KindFencedJournalUnackedSuffixTrunc:
			return nil
		}
		return errors.New("no passkey id")
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(r.PasskeyID)
	if err != nil {
		return err
	}
	if len(r.Nonce) == 0 || r.Assertion == nil || len(r.Action) == 0 {
		return errors.New("no nonce, assertion or action")
	}
	var a passkeyAction
	if err := json.Unmarshal(r.Action, &a); err != nil {
		return err
	}
	if r.Kind == KindSecurityStart {
		switch a.Kind {
		case "passkey.add", "passkey.remove", store.KindRecoveryEnable, store.KindRecoveryDisable:
		default:
			return errors.New("a security.start record holds an unsupported action")
		}
	} else if a.Kind != r.Kind {
		return errors.New("kind differs from the action's kind")
	}
	assertion := webauthn.Assertion{
		ClientDataJSON:    r.Assertion.ClientDataJSON,
		AuthenticatorData: r.Assertion.AuthenticatorData,
		Signature:         r.Assertion.Signature,
	}
	key, ok := v.keys[string(id)]
	if r.Kind == "vault.setup" {
		// Proof of possession: the new passkey signs its own setup (D49).
		if !bytes.Equal(a.CredentialID, id) {
			return errors.New("setup record is not signed by the passkey it sets up")
		}
		if v.rp != nil {
			return errors.New("a second vault.setup record")
		}
		rp, err := webauthn.RecordedRPOf(assertion)
		if err != nil {
			return err
		}
		v.rp = &rp
		key, ok = Passkey{CredentialID: id, PublicKey: a.PublicKey, Alg: a.Alg, Unlocks: len(a.WrappedVaultKey) > 0}, true
	}
	if !ok {
		return errors.New("unknown passkey")
	}
	if v.rp == nil {
		return errors.New("signed record before the vault.setup record")
	}
	challenge, err := webauthn.ChallengeFor(r.Action, r.Nonce)
	if err != nil {
		return err
	}
	if err := v.rp.VerifyRecorded(challenge, key.PublicKey, key.Alg, assertion); err != nil {
		return err
	}
	switch r.Kind {
	case "vault.setup", "passkey.add":
		v.keys[string(a.CredentialID)] = Passkey{CredentialID: a.CredentialID, PublicKey: a.PublicKey, Alg: a.Alg, Unlocks: len(a.WrappedVaultKey) > 0}
	case "passkey.remove":
		delete(v.keys, string(a.CredentialID))
	case store.KindRecoveryEnable, store.KindRecoveryDisable:
		return errors.New("a recovery role change must wait the security delay")
	case KindSecurityStart, KindSecurityCancel, KindSecurityFinish:
		return v.securityChange(r, a, string(id), key)
	case KindPutMany:
		return checkPutMany(r)
	case KindTokenSetCredentials:
		return checkSetCredentials(r)
	case KindCredentialSetFolder:
		return checkSetFolder(r)
	case KindTokenSetLabel, KindCredentialSetLabel:
		return checkSetLabel(r)
	case KindTokenSetCIDRs:
		return checkSetCIDRs(r)
	case KindTokenSetAlerts:
		return checkSetAlerts(r)
	case KindCanaryPolicySet:
		if !key.Unlocks {
			return errors.New("a token.set_canary_policy record signed by a passkey that approves only")
		}
		return checkSetCanaryPolicy(r)
	case KindCanaryIncidentAck:
		return checkAckIncident(r)
	case KindCanaryRotateRemote:
		if !key.Unlocks {
			return errors.New("a canary.rotate_remote record signed by a passkey that approves only")
		}
		return checkRotateRemote(r)
	case KindCredentialSetRules:
		return checkSetRules(r)
	case KindCredentialSetEnv:
		return checkSetEnv(r)
	case KindCredentialSetTokens:
		return checkSetTokens(r)
	case KindCredentialAdd:
		return checkAdd(r)
	case KindCredentialAddMany:
		return checkAddMany(r)
	case KindCredentialReplace:
		return checkReplace(r)
	case KindExtend:
		if !key.Unlocks {
			return errors.New("a vault.extend record signed by a passkey that approves only")
		}
		return checkExtend(r)
	case KindCAReplace:
		if !key.Unlocks {
			return errors.New("a ca.replace record signed by a passkey that approves only")
		}
		return checkCAReplace(r)
	case KindJWTTrustPut:
		if !key.Unlocks {
			return errors.New("a jwt_trust.put record signed by a passkey that approves only")
		}
		return checkJWTTrustPut(r)
	case KindJWTTrustRemove:
		if !key.Unlocks {
			return errors.New("a jwt_trust.remove record signed by a passkey that approves only")
		}
		return checkJWTTrustRemove(r)
	case KindBlockLift:
		if !key.Unlocks {
			return errors.New("a block.lift record signed by a passkey that approves only")
		}
		return checkBlockLift(r)
	}
	return nil
}

func checkBlockLift(r record) error {
	if r.DurationS != 0 {
		return errors.New("a block.lift record carries a duration")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind       string `json:"kind"`
		AgentID    string `json:"agent_id"`
		InstanceID string `json:"instance_id"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("block.lift action: %w", err)
	}
	if a.AgentID == "" {
		return errors.New("a block.lift record needs agent_id")
	}
	return nil
}

// KindExtend is the record kind of vault.extend: a new end for the open window.
const KindExtend = "vault.extend"

// checkExtend accepts a vault.extend record whose action is exactly kind and
// a positive duration_s, and whose duration is that one.
func checkExtend(r record) error {
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind      string `json:"kind"`
		DurationS int64  `json:"duration_s"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("vault.extend action: %w", err)
	}
	if a.DurationS < 1 || r.DurationS != a.DurationS {
		return errors.New("a vault.extend record's duration is not its action's positive duration_s")
	}
	return nil
}

// KindCAReplace is the record kind of ca.replace: replacing the proxy CA.
const KindCAReplace = "ca.replace"

// checkCAReplace accepts a ca.replace record whose action is strictly kind and
// whose duration is zero.
func checkCAReplace(r record) error {
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind string `json:"kind"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("ca.replace action: %w", err)
	}
	if r.DurationS != 0 {
		return errors.New("a ca.replace record carries a duration")
	}
	return nil
}

func checkJWTTrustPut(r record) error {
	if r.DurationS != 0 {
		return errors.New("a jwt_trust.put record carries a duration")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind        string            `json:"kind"`
		ID          string            `json:"id"`
		Label       string            `json:"label"`
		Issuer      string            `json:"issuer"`
		JWKSURI     string            `json:"jwks_uri"`
		Profile     string            `json:"profile"`
		Algorithms  []string          `json:"algorithms"`
		RequireTyp  string            `json:"require_typ"`
		RequireJTI  bool              `json:"require_jti"`
		Claims      map[string]string `json:"claims"`
		SubPrefix   string            `json:"sub_prefix"`
		AgentID     string            `json:"agent_id"`
		Credentials []string          `json:"credentials"`
		TTLS        int64             `json:"ttl_s"`
		ControlSub  string            `json:"control_sub"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("jwt_trust.put action: %w", err)
	}
	if a.Credentials == nil {
		return errors.New("a jwt_trust.put record needs a credentials array")
	}
	jt := store.JWTTrust{
		ID:          a.ID,
		Label:       a.Label,
		Issuer:      a.Issuer,
		JWKSURI:     a.JWKSURI,
		Profile:     a.Profile,
		Algorithms:  a.Algorithms,
		RequireTyp:  a.RequireTyp,
		RequireJTI:  a.RequireJTI,
		Claims:      a.Claims,
		SubPrefix:   a.SubPrefix,
		AgentID:     a.AgentID,
		Credentials: a.Credentials,
		TTLS:        a.TTLS,
		ControlSub:  a.ControlSub,
	}
	if err := store.ValidateJWTTrust(jt); err != nil {
		return fmt.Errorf("jwt_trust.put action: %w", err)
	}
	return nil
}

func checkJWTTrustRemove(r record) error {
	if r.DurationS != 0 {
		return errors.New("a jwt_trust.remove record carries a duration")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("jwt_trust.remove action: %w", err)
	}
	if a.ID == "" {
		return errors.New("a jwt_trust.remove record needs id")
	}
	return nil
}

// KindPutMany is the record kind of credential.put_many: one record for all
// its credentials.
const KindPutMany = "credential.put_many"

// maxPutManyItems is credential.put_many's item cap.
const maxPutManyItems = 32

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// putManyItem holds exactly the members of a credential.put_many item. The
// rules stay raw: audit verify checks the record's shape, not the allowlist.
type putManyItem struct {
	Allow            json.RawMessage `json:"allow"`
	Ask              json.RawMessage `json:"ask,omitempty"`
	CiphertextSHA256 string          `json:"ciphertext_sha256"`
	Deny             json.RawMessage `json:"deny"`
	// Env is absent from records written before credentials carried env (D160).
	Env json.RawMessage `json:"env"`
	// Folder, Label and Placeholder are absent for none.
	Folder string `json:"folder"`
	// Fields are absent from a credential with a single secret.
	Fields      []store.Field   `json:"fields"`
	Gate        *string         `json:"gate"`
	Group       *string         `json:"group"`
	ID          string          `json:"id"`
	Inject      json.RawMessage `json:"inject"`
	Label       string          `json:"label"`
	Placeholder string          `json:"placeholder"`
	Replaces    *bool           `json:"replaces"`
}

// putManyIntake holds exactly the members of credential.put_many's intake.
type putManyIntake struct {
	ID      webauthn.Base64URL `json:"id"`
	Entries []struct {
		CredentialID string `json:"credential_id"`
		Index        *int   `json:"index"`
		EnvName      string `json:"env_name"`
	} `json:"entries"`
}

// maxIntakeEntries is an intake plaintext's entry cap.
const maxIntakeEntries = 64

// check accepts an intake member with a 16-byte id and 1 to 64 entries
// sorted by unique index, each naming one of the record's credentials and a
// placeholder name.
func (in *putManyIntake) check(creds []putManyItem) error {
	if len(in.ID) != 16 || len(in.Entries) == 0 || len(in.Entries) > maxIntakeEntries {
		return errors.New("needs a 16-byte id and 1 to 64 entries")
	}
	for i, e := range in.Entries {
		if e.Index == nil || *e.Index < 0 || *e.Index >= maxIntakeEntries || i > 0 && *in.Entries[i-1].Index >= *e.Index {
			return errors.New("entries are not sorted by unique index from 0 to 63")
		}
		if e.EnvName == "" || !slices.ContainsFunc(creds, func(c putManyItem) bool { return c.ID == e.CredentialID }) {
			return fmt.Errorf("entry %d names no credential of the record or no placeholder name", i)
		}
	}
	return nil
}

// checkPutMany accepts a credential.put_many record with no duration whose
// action holds 1 to 32 credentials, sorted by unique id, each with exactly the
// item members and a hex ciphertext_sha256: a record that carries a
// ciphertext, or any member besides those, fails.
func checkPutMany(r record) error {
	if r.DurationS != 0 {
		return errors.New("a credential.put_many record carries a duration")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind        string        `json:"kind"`
		Credentials []putManyItem `json:"credentials"`
		// Intake is absent unless the import sealed an intake (docs/intake.md §4).
		Intake *putManyIntake `json:"intake"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("credential.put_many action: %w", err)
	}
	if len(a.Credentials) == 0 || len(a.Credentials) > maxPutManyItems {
		return fmt.Errorf("credential.put_many action holds %d credentials, want 1 to %d", len(a.Credentials), maxPutManyItems)
	}
	if a.Intake != nil {
		if err := a.Intake.check(a.Credentials); err != nil {
			return fmt.Errorf("credential.put_many intake: %w", err)
		}
	}
	for i, c := range a.Credentials {
		if c.ID == "" || !sha256Hex.MatchString(c.CiphertextSHA256) || c.Allow == nil || c.Deny == nil || c.Inject == nil ||
			c.Gate == nil || c.Group == nil || c.Replaces == nil {
			return fmt.Errorf("credential.put_many credential %d lacks a member", i)
		}
		if c.Env != nil {
			var env []string
			if err := json.Unmarshal(c.Env, &env); err != nil || env == nil {
				return fmt.Errorf("credential.put_many credential %d: env is not a list of names", i)
			}
			if err := store.ValidateEnv(env); err != nil {
				return fmt.Errorf("credential.put_many credential %d: %w", i, err)
			}
		}
		if err := errors.Join(store.ValidatePlaceholder(c.Placeholder), store.ValidateFolder(c.Folder), store.ValidateLabel(c.Label)); err != nil {
			return fmt.Errorf("credential.put_many credential %d: %w", i, err)
		}
		if i > 0 && a.Credentials[i-1].ID >= c.ID {
			return errors.New("credential.put_many credentials are not sorted by unique id")
		}
	}
	return nil
}

// KindTokenSetCredentials is the record kind of token.set_credentials (D135).
const KindTokenSetCredentials = "token.set_credentials"

// checkSetCredentials accepts a token.set_credentials record with no duration
// whose action is exactly kind, a token id and a list of credential ids, []
// for none, with none twice.
func checkSetCredentials(r record) error {
	if r.DurationS != 0 {
		return errors.New("a token.set_credentials record carries a duration")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind        string             `json:"kind"`
		ID          string             `json:"id"`
		Credentials []string           `json:"credentials"`
		Request     webauthn.Base64URL `json:"request,omitempty"`
		Stamp       string             `json:"stamp,omitempty"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("token.set_credentials action: %w", err)
	}
	if a.ID == "" || a.Credentials == nil {
		return errors.New("token.set_credentials action lacks a token id or a credentials list")
	}
	if len(a.Request) > 0 && len(a.Request) != 16 {
		return errors.New("token.set_credentials request id must be 16 bytes")
	}
	seen := map[string]bool{}
	for _, id := range a.Credentials {
		if id == "" || seen[id] {
			return errors.New("token.set_credentials credentials hold an empty or repeated id")
		}
		seen[id] = true
	}
	return nil
}

// Record kinds of credential.set_folder, token.set_label and token.set_cidrs
// (docs/design/import-and-mint.md §3, §4), and credential.set_label (C149).
const (
	KindCredentialSetFolder = "credential.set_folder"
	KindTokenSetLabel       = "token.set_label"
	KindTokenSetCIDRs       = "token.set_cidrs"
	KindCredentialSetLabel  = "credential.set_label"
	// KindTokenSetAlerts is the record kind of token.set_alerts (C179).
	KindTokenSetAlerts = "token.set_alerts"
	// KindCredentialSetRules is the record kind of credential.set_rules (C205).
	KindCredentialSetRules = "credential.set_rules"
	// KindCredentialSetEnv is the record kind of credential.set_env (C209).
	KindCredentialSetEnv = "credential.set_env"
	// KindCredentialSetTokens is the record kind of credential.set_tokens.
	KindCredentialSetTokens = "credential.set_tokens"
	// KindCredentialAdd is the record kind of credential.add (C219).
	KindCredentialAdd = "credential.add"
	// KindCredentialAddMany is the record kind of credential.add_many.
	KindCredentialAddMany = "credential.add_many"
	// KindCredentialReplace is the record kind of credential.replace.
	KindCredentialReplace = "credential.replace"
	// KindSecurityStart records a passkey.add or passkey.remove that became a
	// pending security change; KindSecurityCancel and KindSecurityFinish end
	// one (C289).
	KindSecurityStart  = "security.start"
	KindSecurityCancel = "security.cancel"
	KindSecurityFinish = "security.finish"
)

// decodeEdit decodes the action of an r with no duration into exactly the
// members of A.
func decodeEdit[A any](r record) (A, error) {
	var a A
	if r.DurationS != 0 {
		return a, fmt.Errorf("a %s record carries a duration", r.Kind)
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("%s action: %w", r.Kind, err)
	}
	return a, nil
}

// checkSetFolder accepts a credential.set_folder record with no duration
// whose action is exactly kind, at least one credential id, sorted and
// unique, and a folder by store.ValidateFolder.
func checkSetFolder(r record) error {
	a, err := decodeEdit[struct {
		Kind   string   `json:"kind"`
		IDs    []string `json:"ids"`
		Folder *string  `json:"folder"`
	}](r)
	if err != nil {
		return err
	}
	if len(a.IDs) == 0 || a.Folder == nil {
		return errors.New("credential.set_folder action lacks ids or a folder")
	}
	for i, id := range a.IDs {
		if id == "" || i > 0 && a.IDs[i-1] >= id {
			return errors.New("credential.set_folder ids are empty or not sorted by unique id")
		}
	}
	return store.ValidateFolder(*a.Folder)
}

// checkSetLabel accepts a token.set_label or credential.set_label record with
// no duration whose action is exactly kind, an id and a label by
// store.ValidateLabel.
func checkSetLabel(r record) error {
	a, err := decodeEdit[struct {
		Kind  string  `json:"kind"`
		ID    string  `json:"id"`
		Label *string `json:"label"`
	}](r)
	if err != nil {
		return err
	}
	if a.ID == "" || a.Label == nil {
		return fmt.Errorf("%s action lacks an id or a label", r.Kind)
	}
	return store.ValidateLabel(*a.Label)
}

// checkSetCIDRs accepts a token.set_cidrs record with no duration whose
// action is exactly kind, a token id and canonical prefixes ([] is allowed for
// key-bound tokens), or bind_first_use and no prefix, which sets the token to
// wait for its next first use (C159).
func checkSetCIDRs(r record) error {
	a, err := decodeEdit[struct {
		Kind         string   `json:"kind"`
		ID           string   `json:"id"`
		SourceCIDRs  []string `json:"source_cidrs"`
		BindFirstUse *bool    `json:"bind_first_use"`
	}](r)
	if err != nil {
		return err
	}
	if a.BindFirstUse != nil {
		if !*a.BindFirstUse || a.ID == "" || a.SourceCIDRs == nil || len(a.SourceCIDRs) != 0 {
			return errors.New("token.set_cidrs with bind_first_use carries true, a token id and no source CIDR")
		}
		return nil
	}
	if a.ID == "" || a.SourceCIDRs == nil {
		return errors.New("token.set_cidrs action lacks a token id or source CIDRs")
	}
	for _, c := range a.SourceCIDRs {
		if p, err := netip.ParsePrefix(c); err != nil || p.Masked().String() != c {
			return errors.New("token.set_cidrs source_cidrs hold a prefix that is not canonical")
		}
	}
	return nil
}

// checkSetAlerts accepts a token.set_alerts record with no duration whose
// action is exactly kind, an id and a list of alerts by store.ValidateAlerts,
// [] for none (C179).
func checkSetAlerts(r record) error {
	a, err := decodeEdit[struct {
		Kind   string  `json:"kind"`
		ID     string  `json:"id"`
		Alerts []int64 `json:"alerts_s"`
	}](r)
	if err != nil {
		return err
	}
	if a.ID == "" || a.Alerts == nil {
		return errors.New("token.set_alerts action lacks an id or alerts_s")
	}
	return store.ValidateAlerts(a.Alerts)
}

func checkSetCanaryPolicy(r record) error {
	a, err := decodeEdit[struct {
		Kind   string `json:"kind"`
		ID     string `json:"id"`
		Policy string `json:"canary_policy"`
	}](r)
	if err != nil {
		return err
	}
	if a.ID == "" || a.Policy == "" {
		return errors.New("token.set_canary_policy action lacks an id or canary_policy")
	}
	return store.ValidateCanaryPolicy(a.Policy)
}

func checkAckIncident(r record) error {
	a, err := decodeEdit[struct {
		Kind       string `json:"kind"`
		IncidentID string `json:"incident_id"`
	}](r)
	if err != nil {
		return err
	}
	if a.IncidentID == "" {
		return errors.New("canary.ack_incident action lacks an incident_id")
	}
	return nil
}

func checkRotateRemote(r record) error {
	a, err := decodeEdit[struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	}](r)
	if err != nil {
		return err
	}
	if a.ID == "" {
		return errors.New("canary.rotate_remote action lacks a token id")
	}
	return nil
}

// checkSetRules accepts a credential.set_rules record with no duration whose
// action is exactly kind, an id, an allow list and an optional ask list with
// at least one allow or ask rule between them, a list of deny rules and at
// least one injection (C205), and, when it adds a gate, a non-empty gate and a
// group only beside it (C366). The rules stay raw, as in checkPutMany: audit
// verify checks the record's shape, not the allowlist.
func checkSetRules(r record) error {
	a, err := decodeEdit[struct {
		Kind   string            `json:"kind"`
		ID     string            `json:"id"`
		Allow  []json.RawMessage `json:"allow"`
		Ask    []json.RawMessage `json:"ask,omitempty"`
		Deny   []json.RawMessage `json:"deny"`
		Inject []json.RawMessage `json:"inject"`
		Gate   *string           `json:"gate"`
		Group  *string           `json:"group"`
	}](r)
	if err != nil {
		return err
	}
	if a.ID == "" || a.Allow == nil || (len(a.Allow) == 0 && len(a.Ask) == 0) || a.Deny == nil || len(a.Inject) == 0 {
		return errors.New("credential.set_rules action lacks an id, an allow list, an allow or ask rule, a deny list or an injection")
	}
	if a.Gate != nil && *a.Gate == "" || a.Group != nil && (*a.Group == "" || a.Gate == nil) {
		return errors.New("credential.set_rules action carries an empty gate or group, or a group without a gate")
	}
	return nil
}

// checkSetEnv accepts a credential.set_env record with no duration whose
// action is exactly kind, a non-empty id and env by store.ValidateEnv (C209).
// C204's refused names are the action's check, not the log's: a record
// stays valid whatever names later refuse.
func checkSetEnv(r record) error {
	a, err := decodeEdit[struct {
		Kind string   `json:"kind"`
		ID   string   `json:"id"`
		Env  []string `json:"env"`
	}](r)
	if err != nil {
		return err
	}
	if a.ID == "" || a.Env == nil {
		return errors.New("credential.set_env action lacks an id or an env list")
	}
	return store.ValidateEnv(a.Env)
}

// readToken holds exactly the members of a token a credential.set_tokens
// action names.
type readToken struct {
	ID    string `json:"id"`
	Stamp string `json:"stamp"`
}

var tokenStamp = regexp.MustCompile(`^[0-9a-f]{32}$`)

// checkSetTokens accepts a credential.set_tokens record with no duration
// whose action is exactly kind, a non-empty id, and add or remove or both:
// each one token or more, sorted by unique non-empty id, each with a stamp
// of 32 hex digits, and no token in both.
func checkSetTokens(r record) error {
	a, err := decodeEdit[struct {
		Kind   string      `json:"kind"`
		ID     string      `json:"id"`
		Add    []readToken `json:"add"`
		Remove []readToken `json:"remove"`
	}](r)
	if err != nil {
		return err
	}
	if a.ID == "" || a.Add == nil && a.Remove == nil {
		return errors.New("credential.set_tokens action lacks an id or a token")
	}
	for _, toks := range [][]readToken{a.Add, a.Remove} {
		if toks != nil && len(toks) == 0 {
			return errors.New("credential.set_tokens action carries an empty list")
		}
		for i, t := range toks {
			if t.ID == "" || !tokenStamp.MatchString(t.Stamp) || i > 0 && toks[i-1].ID >= t.ID {
				return errors.New("credential.set_tokens tokens are not sorted by unique id, each with its stamp")
			}
		}
	}
	for _, t := range a.Add {
		if slices.ContainsFunc(a.Remove, func(o readToken) bool { return o.ID == t.ID }) {
			return errors.New("credential.set_tokens action names a token twice")
		}
	}
	return nil
}

// checkAdd accepts a credential.add record with no duration whose action is
// exactly its members, each present but those absent for none, and which
// names the ciphertext the proxy process stored, 64 hex digits (C219). The
// rules stay raw, as in checkPutMany: audit verify checks the record's shape,
// not the allowlist.
func checkAdd(r record) error {
	if r.DurationS != 0 {
		return errors.New("a credential.add record carries a duration")
	}
	if !sha256Hex.MatchString(r.CiphertextSHA256) {
		return errors.New("a credential.add record names no stored ciphertext_sha256")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind string `json:"kind"`
		addedCredential
		Offer webauthn.Base64URL `json:"offer"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("credential.add action: %w", err)
	}
	if err := a.addedCredential.check(); err != nil {
		return fmt.Errorf("credential.add action %w", err)
	}
	if a.Offer != nil && len(a.Offer) != 16 {
		return errors.New("credential.add action: offer must be a 16-byte offer id")
	}
	return nil
}

// addedCredential are the members credential.add and each credential.add_many
// item share.
type addedCredential struct {
	ID           string            `json:"id"`
	SealedSHA256 string            `json:"sealed_sha256"`
	Allow        []json.RawMessage `json:"allow"`
	Ask          []json.RawMessage `json:"ask,omitempty"`
	Deny         []json.RawMessage `json:"deny"`
	Inject       []json.RawMessage `json:"inject"`
	Gate         *string           `json:"gate"`
	Group        *string           `json:"group"`
	Env          []string          `json:"env"`
	Placeholder  *string           `json:"placeholder"`
	Folder       *string           `json:"folder"`
	Label        *string           `json:"label"`
	Fields       []store.Field     `json:"fields"`
	Tokens       []string          `json:"tokens"`
}

func (a addedCredential) check() error {
	if a.ID == "" || !sha256Hex.MatchString(a.SealedSHA256) || a.Allow == nil || (len(a.Allow) == 0 && len(a.Ask) == 0) || a.Deny == nil || len(a.Inject) == 0 || a.Gate == nil || a.Group == nil || a.Env == nil {
		return errors.New("lacks a member")
	}
	if err := store.ValidateEnv(a.Env); err != nil {
		return fmt.Errorf("holds bad names: %w", err)
	}
	if a.Tokens != nil && (len(a.Tokens) == 0 || !slices.IsSorted(a.Tokens) || len(slices.Compact(slices.Clone(a.Tokens))) != len(a.Tokens)) {
		return errors.New("needs tokens to be absent or sorted, unique ids")
	}
	return nil
}

// checkAddMany accepts a credential.add_many record with no duration whose
// action is exactly its members, 2 to maxPutManyItems credentials with unique
// ids, and which names each stored ciphertext, 64 hex digits, in their order.
func checkAddMany(r record) error {
	if r.DurationS != 0 {
		return errors.New("a credential.add_many record carries a duration")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind        string             `json:"kind"`
		Offer       webauthn.Base64URL `json:"offer"`
		Credentials []addedCredential  `json:"credentials"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("credential.add_many action: %w", err)
	}
	if len(a.Offer) != 16 {
		return errors.New("credential.add_many action: offer must be a 16-byte offer id")
	}
	if len(a.Credentials) < 2 || len(a.Credentials) > maxPutManyItems {
		return fmt.Errorf("credential.add_many action holds %d credentials, want 2 to %d", len(a.Credentials), maxPutManyItems)
	}
	if len(r.CiphertextsSHA256) != len(a.Credentials) {
		return errors.New("a credential.add_many record names one stored ciphertext per credential")
	}
	ids := map[string]bool{}
	for i, c := range a.Credentials {
		if err := c.check(); err != nil {
			return fmt.Errorf("credential.add_many credential %d %w", i, err)
		}
		if ids[c.ID] {
			return errors.New("credential.add_many credentials do not have unique ids")
		}
		ids[c.ID] = true
		if !sha256Hex.MatchString(r.CiphertextsSHA256[i]) {
			return fmt.Errorf("a credential.add_many record names no stored ciphertext for credential %d", i)
		}
	}
	return nil
}

// checkReplace accepts a credential.replace record with no duration whose
// action is exactly its members and which names the ciphertext the proxy
// process stored, 64 hex digits.
func checkReplace(r record) error {
	if r.DurationS != 0 {
		return errors.New("a credential.replace record carries a duration")
	}
	if !sha256Hex.MatchString(r.CiphertextSHA256) {
		return errors.New("a credential.replace record names no stored ciphertext_sha256")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a struct {
		Kind         string             `json:"kind"`
		ID           string             `json:"id"`
		SealedSHA256 string             `json:"sealed_sha256"`
		Offer        webauthn.Base64URL `json:"offer"`
	}
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("credential.replace action: %w", err)
	}
	if a.ID == "" || !sha256Hex.MatchString(a.SealedSHA256) {
		return errors.New("credential.replace action lacks a member")
	}
	if a.Offer != nil && len(a.Offer) != 16 {
		return errors.New("credential.replace action: offer must be a 16-byte offer id")
	}
	return nil
}

// checkFetch accepts a fetch.get or fetch.call record that carries nothing a
// passkey signs and exactly a complete action of its kind.
func checkFetch[A fetchAction](r record) error {
	if r.PasskeyID != "" || len(r.Nonce) > 0 || r.Assertion != nil || r.DurationS != 0 {
		return fmt.Errorf("a %s record carries a passkey id, nonce, assertion or duration", r.Kind)
	}
	dec := json.NewDecoder(bytes.NewReader(r.Action))
	dec.DisallowUnknownFields()
	var a A
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("%s action: %w", r.Kind, err)
	}
	return a.check()
}

func verify(path string) (n int, records []record, prev string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, nil, "", err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return 0, nil, "", fmt.Errorf("%w: last line is incomplete", ErrBrokenChain)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, len(data)+1)
	for sc.Scan() {
		line := sc.Bytes()
		n++
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		var r record
		if err := dec.Decode(&r); err != nil {
			return 0, nil, "", fmt.Errorf("%w: record %d: %w", ErrBrokenChain, n, err)
		}
		if _, err := dec.Token(); err != io.EOF {
			return 0, nil, "", fmt.Errorf("%w: record %d has trailing data", ErrBrokenChain, n)
		}
		if r.Prev != prev {
			return 0, nil, "", fmt.Errorf("%w: record %d does not follow record %d", ErrBrokenChain, n, n-1)
		}
		prev = hashLine(line)
		records = append(records, r)
	}
	if err := sc.Err(); err != nil {
		return 0, nil, "", err
	}
	return n, records, prev, nil
}

func encode(r record) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func hashLine(line []byte) string {
	h := sha256.Sum256(line)
	return hex.EncodeToString(h[:])
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
