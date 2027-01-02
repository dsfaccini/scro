package gate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

const (
	// ActionV1Schema identifies the canonical non-HTTP authorization payload.
	ActionV1Schema = "action.v1"
	// ActionV1DecisionSchema identifies the authorization decision payload.
	ActionV1DecisionSchema = "action.v1.decision"
	// ActionV1OutcomeSchema identifies the post-execution outcome receipt payload.
	ActionV1OutcomeSchema = "action.v1.outcome"
	// MaxCanonicalActionBytes bounds the RFC 8785 canonical ActionV1 payload.
	MaxCanonicalActionBytes = 64 << 10

	actionCommitmentDomain    = "scro/action.v1/commitment\x00"
	actionCommitmentKeyDomain = "scro/v1/action-commitment-key"
	actionPermitDomain        = "scro/action.v1/permit\x00"

	maxActionResponseBytes = 64 << 10
)

// ActionV1 is the canonical non-HTTP operation authorization request sent to
// POST /v1/authorize-action.
type ActionV1 struct {
	Schema string `json:"schema"`
	// Gate names the gate that decides, absent for pg.
	Gate      string          `json:"gate,omitempty"`
	Identity  ActionIdentity  `json:"identity"`
	Operation ActionOperation `json:"operation"`
	State     ActionState     `json:"state"`
	Authority ActionAuthority `json:"authority"`
	// SSHNonce is the 32-byte base64url nonce the person's passkey signs for
	// an SSH login. The proxy process mints it and takes it back once.
	SSHNonce string `json:"ssh_nonce,omitempty"`
	// ProxyVerifiedGrantIDs are the grants whose assertion the proxy process
	// verified and still holds: the gate process uses no other for a login.
	ProxyVerifiedGrantIDs []string `json:"proxy_verified_grant_ids,omitempty"`
	// PeerHint is the command line the client's machine reports, unverified.
	// No stored or signed text holds it, not even the body HMAC.
	PeerHint string `json:"peer_hint,omitempty"`
}

// ActionProof is the person's assertion over an SSH login, for the proxy
// process to verify itself.
type ActionProof struct {
	IntentText string          `json:"intent_text"`
	GrantText  string          `json:"grant_text"`
	Assertion  json.RawMessage `json:"assertion"`
}

// ActionIdentity captures proxy-verified caller, target, and protocol metadata.
type ActionIdentity struct {
	TenantID           string `json:"tenant_id"`
	TenantLabel        string `json:"tenant_label"`
	AgentID            string `json:"agent_id"`
	TokenID            string `json:"token_id"`
	InstanceID         string `json:"instance_id,omitempty"`
	SessionGeneration  int64  `json:"session_generation"`
	DisplayHint        string `json:"display_hint,omitempty"`
	AgentAddr          string `json:"agent_addr"`
	OriginTool         string `json:"origin_tool"`
	TargetID           string `json:"target_id"`
	TargetRevision     int64  `json:"target_revision"`
	Environment        string `json:"environment"`
	EndpointHostPortDB string `json:"endpoint_host_port_db"`
	Protocol           string `json:"protocol"`
	DialectVersion     string `json:"dialect_version"`
	AdapterRevision    string `json:"adapter_revision"`
}

// ActionLimits mirrors bounded row, byte, and timeout limits for one operation.
type ActionLimits struct {
	MaxRows   int `json:"max_rows"`
	MaxBytes  int `json:"max_bytes"`
	TimeoutMs int `json:"timeout_ms"`
}

// ActionOperation captures operation metadata, safe display fields, and credential binding.
type ActionOperation struct {
	RequestID          string            `json:"request_id"`
	ActionID           string            `json:"action_id"`
	Sequence           int64             `json:"sequence"`
	Kind               string            `json:"kind"`
	OperationID        string            `json:"operation_id"`
	MCPToolName        string            `json:"mcp_tool_name"`
	ResourceType       string            `json:"resource_type"`
	ResourceID         string            `json:"resource_id"`
	ArgTypes           map[string]string `json:"arg_types"`
	DisplayArgs        json.RawMessage   `json:"display_args"`
	DisplayEffect      string            `json:"display_effect"`
	RequestedRole      string            `json:"requested_role"`
	CredentialID       string            `json:"credential_id"`
	CredentialStamp    string            `json:"credential_stamp"`
	OutputSchemaSHA256 string            `json:"output_schema_sha256"`
	Limits             ActionLimits      `json:"limits"`
}

// ActionState commits the action to contract, object, TLS CA, revision, and idempotency digests.
type ActionState struct {
	ConnectionEpoch      int64  `json:"connection_epoch"`
	ContractSHA256       string `json:"contract_sha256"`
	OpSHA256             string `json:"op_sha256"`
	SQLRevision          string `json:"sql_revision"`
	ExpectedObjectSHA256 string `json:"expected_object_sha256"`
	TLSCASHA256          string `json:"tls_ca_sha256"`
	ExpectedRevision     string `json:"expected_revision,omitempty"`
	IdempotencyKeySHA256 string `json:"idempotency_key_sha256,omitempty"`
	RequestCommitment    string `json:"request_commitment"`
}

// ActionAuthority carries timing and grant policy constraints.
type ActionAuthority struct {
	IssuedAtMs   int64  `json:"issued_at_ms"`
	DeadlineAtMs int64  `json:"deadline_at_ms"`
	GrantMode    string `json:"grant_mode"`
}

// ActionV1Decision is the gate response from POST /v1/authorize-action.
type ActionV1Decision struct {
	Schema             string `json:"schema"`
	Decision           string `json:"decision"`
	ActionID           string `json:"action_id"`
	RequestID          string `json:"request_id"`
	CredentialID       string `json:"credential_id,omitempty"`
	CredentialStamp    string `json:"credential_stamp,omitempty"`
	PolicyVersion      int64  `json:"policy_version,omitempty"`
	ApprovalID         string `json:"approval_id,omitempty"`
	GrantID            string `json:"grant_id,omitempty"`
	DispatchDeadlineMs int64  `json:"dispatch_deadline_ms,omitempty"`
	PermitHash         string `json:"permit_hash,omitempty"`
	Status             int    `json:"status,omitempty"`
	Reason             string `json:"reason,omitempty"`
	Message            string `json:"message,omitempty"`
	PendingApproval    bool   `json:"pending_approval,omitempty"`
	ApprovalURL        string `json:"approval_url,omitempty"`
	// Proof comes with an SSH login the person just approved, and only then.
	Proof *ActionProof `json:"proof,omitempty"`
}

// ActionOutcomeReport is sent to POST /v1/action-outcome after execution settles.
type ActionOutcomeReport struct {
	Schema        string `json:"schema"`
	ActionID      string `json:"action_id"`
	RequestID     string `json:"request_id"`
	State         string `json:"state"`
	RowCount      *int   `json:"row_count,omitempty"`
	ResultBytes   *int   `json:"result_bytes,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
	RefusalReason string `json:"refusal_reason,omitempty"`
}

// ActionCommitmentFields holds the exact inputs to ActionDigest and ActionRequestCommitment.
type ActionCommitmentFields struct {
	TenantID             string
	AgentID              string
	InstanceID           string
	TargetID             string
	TargetRevision       int64
	EndpointHostPortDB   string
	TLSCASHA256          string
	OperationID          string
	Kind                 string
	RequestedRole        string
	CredentialID         string
	CredentialStamp      string
	ContractSHA256       string
	OpSHA256             string
	SQLRevision          string
	ExpectedObjectSHA256 string
	ExpectedRevision     string
	IdempotencyKeySHA256 string
	CanonicalParamsJSON  string
}

func appendLP(dst []byte, s string) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, s...)
}

// ActionDigest computes the domain-separated, length-prefixed SHA-256 digest
// over all security-relevant fields of an action.
func ActionDigest(f ActionCommitmentFields) [32]byte {
	var buf []byte
	buf = append(buf, actionCommitmentDomain...)
	buf = appendLP(buf, f.TenantID)
	buf = appendLP(buf, f.AgentID)
	buf = appendLP(buf, f.InstanceID)
	buf = appendLP(buf, f.TargetID)
	buf = appendLP(buf, strconv.FormatInt(f.TargetRevision, 10))
	buf = appendLP(buf, f.EndpointHostPortDB)
	buf = appendLP(buf, f.TLSCASHA256)
	buf = appendLP(buf, f.OperationID)
	buf = appendLP(buf, f.Kind)
	buf = appendLP(buf, f.RequestedRole)
	buf = appendLP(buf, f.CredentialID)
	buf = appendLP(buf, f.CredentialStamp)
	buf = appendLP(buf, f.ContractSHA256)
	buf = appendLP(buf, f.OpSHA256)
	buf = appendLP(buf, f.SQLRevision)
	buf = appendLP(buf, f.ExpectedObjectSHA256)
	buf = appendLP(buf, f.ExpectedRevision)
	buf = appendLP(buf, f.IdempotencyKeySHA256)
	buf = appendLP(buf, f.CanonicalParamsJSON)
	return sha256.Sum256(buf)
}

// ActionCommitmentKey derives the HMAC key for request_commitment from the seam secret.
func ActionCommitmentKey(seamSecret string) []byte {
	mac := hmac.New(sha256.New, []byte(seamSecret))
	mac.Write([]byte(actionCommitmentKeyDomain))
	return mac.Sum(nil)
}

// ActionRequestCommitment computes hex(HMAC-SHA256(ActionCommitmentKey(seamSecret), action_digest)).
func ActionRequestCommitment(seamSecret string, digest [32]byte) string {
	mac := hmac.New(sha256.New, ActionCommitmentKey(seamSecret))
	mac.Write(digest[:])
	return hex.EncodeToString(mac.Sum(nil))
}

// ActionPermitHash computes the length-prefixed SHA-256 permit hash verified by pgbroker.
func ActionPermitHash(actionID, credentialID, credentialStamp string, policyVersion int64, requestCommitment string) string {
	var buf []byte
	buf = append(buf, actionPermitDomain...)
	buf = appendLP(buf, actionID)
	buf = appendLP(buf, credentialID)
	buf = appendLP(buf, credentialStamp)
	buf = appendLP(buf, strconv.FormatInt(policyVersion, 10))
	buf = appendLP(buf, requestCommitment)
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

// CanonicalActionV1 encodes a into RFC 8785 canonical JSON and enforces the 64 KiB cap.
func CanonicalActionV1(a ActionV1) ([]byte, error) {
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	canon, err := webauthn.CanonicalObject(raw)
	if err != nil {
		return nil, err
	}
	if len(canon) > MaxCanonicalActionBytes {
		return nil, fmt.Errorf("canonical action.v1 exceeds %d bytes", MaxCanonicalActionBytes)
	}
	return canon, nil
}

// ActionDigestFromAction computes ActionDigest from a populated ActionV1 struct.
func ActionDigestFromAction(a ActionV1) ([32]byte, error) {
	params := a.Operation.DisplayArgs
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	canonParams, err := webauthn.CanonicalObject(params)
	if err != nil {
		return [32]byte{}, err
	}
	return ActionDigest(ActionCommitmentFields{
		TenantID:             a.Identity.TenantID,
		AgentID:              a.Identity.AgentID,
		InstanceID:           a.Identity.InstanceID,
		TargetID:             a.Identity.TargetID,
		TargetRevision:       a.Identity.TargetRevision,
		EndpointHostPortDB:   a.Identity.EndpointHostPortDB,
		TLSCASHA256:          a.State.TLSCASHA256,
		OperationID:          a.Operation.OperationID,
		Kind:                 a.Operation.Kind,
		RequestedRole:        a.Operation.RequestedRole,
		CredentialID:         a.Operation.CredentialID,
		CredentialStamp:      a.Operation.CredentialStamp,
		ContractSHA256:       a.State.ContractSHA256,
		OpSHA256:             a.State.OpSHA256,
		SQLRevision:          a.State.SQLRevision,
		ExpectedObjectSHA256: a.State.ExpectedObjectSHA256,
		ExpectedRevision:     a.State.ExpectedRevision,
		IdempotencyKeySHA256: a.State.IdempotencyKeySHA256,
		CanonicalParamsJSON:  string(canonParams),
	}), nil
}

// actionSurface is the gate and the request URL an action's record names.
func actionSurface(a ActionV1) (gateID, url string) {
	if a.Gate == "" {
		return "pg", "https://pg.scro.agent/mcp/" + a.Identity.TargetID
	}
	return a.Gate, "https://" + a.Gate + ".scro.agent/v1/" + a.Operation.MCPToolName
}

// ActionBodyHMAC is the body HMAC that an action's request record and signed
// intent carry, which leaves PeerHint out.
func ActionBodyHMAC(seamSecret string, a ActionV1) (string, error) {
	a.Schema, a.PeerHint = ActionV1Schema, ""
	canon, err := CanonicalActionV1(a)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return BodyHMAC(BodyKey(seamSecret), hex.EncodeToString(sum[:])), nil
}

// ErrActionTooLarge indicates the canonical ActionV1 payload exceeded 64 KiB.
var ErrActionTooLarge = errors.New("action.v1 payload exceeds 64 KiB")

// ActionClient calls POST /v1/authorize-action and POST /v1/action-outcome on Gate.
type ActionClient struct {
	authURL    string
	outcomeURL string
	secret     config.Secret
	timeout    time.Duration
	clock      vault.Clock
	http       *http.Client
	records    Recorder
}

// NewActionClient constructs an ActionClient for Gate.
func NewActionClient(p config.GateProcess, timeout time.Duration, hc *http.Client, records Recorder) *ActionClient {
	var c http.Client
	if hc != nil {
		c = *hc
	} else {
		c.Transport = GateTransportFor(p)
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	au := *p.URL
	au.Path += "/v1/authorize-action"
	au.RawPath = ""
	ou := *p.URL
	ou.Path += "/v1/action-outcome"
	ou.RawPath = ""
	return &ActionClient{
		authURL:    au.String(),
		outcomeURL: ou.String(),
		secret:     p.SeamSecret,
		timeout:    timeout,
		http:       &c,
		records:    records,
	}
}

func (c *ActionClient) clk() vault.Clock {
	if c != nil && c.clock != nil {
		return c.clock
	}
	return vault.SystemClock()
}

// AuthorizeAction records the canonical request in scro-proxy's requests table,
// posts it to POST /v1/authorize-action, and strictly validates the response.
func (c *ActionClient) AuthorizeAction(ctx context.Context, action ActionV1) (ActionV1Decision, error) {
	action.Schema = ActionV1Schema
	canon, err := CanonicalActionV1(action)
	if err != nil {
		return ActionV1Decision{}, fmt.Errorf("%w: %v", ErrActionTooLarge, err)
	}
	bodyHMAC, err := ActionBodyHMAC(c.secret.Reveal(), action)
	if err != nil {
		return ActionV1Decision{}, err
	}
	gateID, recordURL := actionSurface(action)

	if c.records != nil {
		c.records.Held(requests.Record{
			RequestID:     action.Operation.RequestID,
			Gate:          gateID,
			AgentID:       action.Identity.AgentID,
			InstanceID:    action.Identity.InstanceID,
			DisplayHint:   action.Identity.DisplayHint,
			AgentAddr:     action.Identity.AgentAddr,
			CredentialIDs: []string{action.Operation.CredentialID},
			Method:        http.MethodPost,
			URL:           recordURL,
			Headers:       map[string]string{"content-type": "application/json"},
			BodyHMAC:      bodyHMAC,
			BodyTruncated: false,
		})
	}
	outcome := requests.OutcomeOther
	defer func() {
		if c.records != nil {
			_ = c.records.Answered(action.Operation.RequestID, outcome)
		}
	}()

	callCtx, cancel := vault.WithSuspendTimeout(ctx, c.clk(), c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.authURL, bytes.NewReader(canon))
	if err != nil {
		return ActionV1Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.secret.Reveal())

	resp, err := c.http.Do(req)
	if err != nil {
		return ActionV1Decision{}, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxActionResponseBytes+1))
	if err != nil || len(respBody) > maxActionResponseBytes {
		return ActionV1Decision{}, errors.New("action decision response unreadable or too large")
	}
	if resp.StatusCode != http.StatusOK {
		return ActionV1Decision{}, fmt.Errorf("authorize-action returned HTTP %d", resp.StatusCode)
	}
	// Reject duplicate keys strictly before decoding.
	canonResp, err := webauthn.CanonicalObject(respBody)
	if err != nil {
		return ActionV1Decision{}, errors.New("action decision response is not canonical JSON")
	}
	var dec ActionV1Decision
	d := json.NewDecoder(bytes.NewReader(canonResp))
	d.DisallowUnknownFields()
	if err := d.Decode(&dec); err != nil {
		return ActionV1Decision{}, errors.New("action decision response failed strict decode")
	}
	if dec.Schema != ActionV1DecisionSchema || dec.ActionID != action.Operation.ActionID || dec.RequestID != action.Operation.RequestID {
		return ActionV1Decision{}, errors.New("action decision binding mismatch")
	}
	if dec.Proof != nil && (action.SSHNonce == "" || dec.Decision != "allow") {
		return ActionV1Decision{}, errors.New("action decision carries a proof no login asked for")
	}
	switch dec.Decision {
	case "allow":
		if dec.CredentialID != action.Operation.CredentialID || dec.CredentialStamp != action.Operation.CredentialStamp {
			return ActionV1Decision{}, errors.New("action decision credential binding mismatch")
		}
		wantPermit := ActionPermitHash(action.Operation.ActionID, dec.CredentialID, dec.CredentialStamp, dec.PolicyVersion, action.State.RequestCommitment)
		if !hmac.Equal([]byte(dec.PermitHash), []byte(wantPermit)) {
			return ActionV1Decision{}, errors.New("action decision permit_hash mismatch")
		}
		outcome = requests.OutcomeAllow
	case "deny":
		if dec.PendingApproval {
			outcome = requests.OutcomePending
		} else {
			outcome = requests.OutcomeOther
		}
	default:
		return ActionV1Decision{}, errors.New("action decision has unknown decision value")
	}
	return dec, nil
}

// ReportOutcome posts a post-execution receipt to POST /v1/action-outcome.
func (c *ActionClient) ReportOutcome(ctx context.Context, report ActionOutcomeReport) error {
	report.Schema = ActionV1OutcomeSchema
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	callCtx, cancel := vault.WithSuspendTimeout(ctx, c.clk(), c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.outcomeURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.secret.Reveal())
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("action-outcome returned HTTP %d", resp.StatusCode)
	}
	return nil
}
