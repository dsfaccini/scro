package pgbroker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/jackc/pgx/v5"
)

// CallerContext carries the proxy-verified identity of the calling agent session.
type CallerContext struct {
	AgentID           string
	TokenID           string
	InstanceID        string
	DisplayHint       string
	AgentAddr         string
	SessionGeneration int64
	AllowedCreds      []string
	IsSubsession      bool
	Ephemeral         bool
	// CheckStillAllowed rechecks live vault unlock, token validity, and blocks
	// immediately before opening a credentialed PostgreSQL connection.
	CheckStillAllowed func(credID string) error
}

// StoreReader exposes enrolled PostgreSQL targets and credentials.
type StoreReader interface {
	PGTarget(targetID string) (store.PGTarget, bool)
	Credential(id string) (store.Credential, bool)
}

// VaultOpener unlocks a vaulted credential secret (zeroed immediately after connect).
type VaultOpener interface {
	Unlocked() bool
	OpenSecret(c store.Credential) ([]byte, error)
}

// ActionAuthorizer is the seam client to Gate's /v1/authorize-action and /v1/action-outcome.
type ActionAuthorizer interface {
	AuthorizeAction(ctx context.Context, action gate.ActionV1) (gate.ActionV1Decision, error)
	ReportOutcome(ctx context.Context, report gate.ActionOutcomeReport) error
}

// CallResult is the structured result of one named PostgreSQL operation call.
type CallResult struct {
	Structured      json.RawMessage
	PendingApproval bool
	ApprovalID      string
	ApprovalURL     string
	Refusal         *SafeError
}

// readOutcome is the typed result returned by runReadTx so preflight works
// identically for both zero_or_one and exact_one read operations.
type readOutcome struct {
	Found bool
	Rows  []ProjectedRow
}

type zeroOrOnePayload struct {
	Found bool          `json:"found"`
	Row   *ProjectedRow `json:"row"`
}

type rowsPayload struct {
	Rows []ProjectedRow `json:"rows"`
}

// Options wires the Broker.
type Options struct {
	Store             StoreReader
	Vault             VaultOpener
	Authorizer        ActionAuthorizer
	SeamSecret        string
	Now               func() time.Time
	AllowLoopbackTest bool
	BlockedPrefixes   []netip.Prefix
	// IsBlocked reports a local service endpoint no connection may reach; nil
	// blocks none.
	IsBlocked func(netip.AddrPort) bool
	Resolver  interface {
		LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	}
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// SimulatePostSendDrop is a test-only fault hook invoked after sending a
	// mutation query and before returning the result (used to verify
	// SCRO_OUTCOME_UNKNOWN and read-receipt reconciliation with zero double write).
	SimulatePostSendDrop func(ctx context.Context, target store.PGTarget, op store.PGOperation) bool
}

// Broker executes passkey-signed named PostgreSQL operations with strict custody,
// pre-hold read preflight, catalog verification, and crash reconciliation.
type Broker struct {
	opts    Options
	limiter *rateLimiter
	sem     *connPoolSem
	seq     atomic.Int64
}

// New creates a Broker.
func New(opts Options) *Broker {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Broker{
		opts:    opts,
		limiter: newRateLimiter(opts.Now),
		sem:     newConnPoolSem(),
	}
}

// Clear drops all transient rate-limiter state (wired to Vault.OnClose).
func (b *Broker) Clear() {
	b.limiter.clear()
}

func randomID(prefix string) string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return prefix + base64.RawURLEncoding.EncodeToString(buf[:])
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (b *Broker) nowMs() int64 {
	return b.opts.Now().UnixMilli()
}

func checkPGCredential(c store.Credential, role, dbUser string) error {
	if c.Gate != "pg" || c.PGPrincipal == nil {
		return safeErr(CodeTargetDrift, "credential is not bound to a PostgreSQL principal")
	}
	if c.PGPrincipal.RoleKind != role || c.PGPrincipal.DBUser != dbUser {
		return safeErr(CodeTargetDrift, "credential role or database user does not match enrolled target")
	}
	return nil
}

func (b *Broker) connect(ctx context.Context, target store.PGTarget, cred store.Credential, dbUser string) (*pgx.Conn, error) {
	if !b.opts.Vault.Unlocked() {
		return nil, safeErr(CodeUnavailable, "vault is locked")
	}
	secret, err := b.opts.Vault.OpenSecret(cred)
	if err != nil {
		return nil, safeErr(CodeUnavailable, "failed to open vaulted credential")
	}
	cfg, cfgErr := BuildPGConnConfig(target, dbUser, secret, DialOptions{
		AllowLoopbackTest: b.opts.AllowLoopbackTest,
		BlockedPrefixes:   b.opts.BlockedPrefixes,
		IsBlocked:         b.opts.IsBlocked,
		Resolver:          b.opts.Resolver,
		Dial:              b.opts.Dial,
	})
	clear(secret)
	if cfgErr != nil {
		return nil, MapPgError(cfgErr)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	// Wipe password copy inside pgx config immediately after connect attempt.
	cfg.Password = ""
	if err != nil {
		return nil, MapPgError(err)
	}
	return conn, nil
}

func (b *Broker) buildParams(op store.PGOperation, tenantID, idemKey string, args ValidatedArgs) []any {
	out := make([]any, len(op.ParamOrder))
	for i, name := range op.ParamOrder {
		switch name {
		case "$tenant_id":
			out[i] = tenantID
		case "$idempotency_key":
			out[i] = idemKey
		default:
			if v, ok := args.Get(name); ok {
				out[i] = v.DriverValue()
			}
		}
	}
	return out
}

func encodeReadOutcome(op store.PGOperation, outcome readOutcome) (json.RawMessage, int, int, error) {
	var raw []byte
	var err error
	var rowCount int
	switch op.OutputSchema.Cardinality {
	case "zero_or_one":
		if !outcome.Found || len(outcome.Rows) == 0 {
			raw, err = json.Marshal(zeroOrOnePayload{Found: false, Row: nil})
			rowCount = 0
		} else {
			r := outcome.Rows[0]
			raw, err = json.Marshal(zeroOrOnePayload{Found: true, Row: &r})
			rowCount = 1
		}
	case "exact_one":
		if len(outcome.Rows) != 1 {
			return nil, 0, 0, safeErr(CodeConflict, "expected exactly one row")
		}
		raw, err = outcome.Rows[0].MarshalJSON()
		rowCount = 1
	default:
		rows := outcome.Rows
		if rows == nil {
			rows = []ProjectedRow{}
		}
		raw, err = json.Marshal(rowsPayload{Rows: rows})
		rowCount = len(rows)
	}
	if err != nil {
		return nil, 0, 0, safeErr(CodeUnavailable, "failed to encode query result")
	}
	return json.RawMessage(raw), rowCount, len(raw), nil
}

func (b *Broker) runReadTx(
	ctx context.Context,
	target store.PGTarget,
	op store.PGOperation,
	cred store.Credential,
	tenantID string,
	args ValidatedArgs,
) (readOutcome, int, error) {
	release, ok := b.sem.acquireRead(target.TargetID)
	if !ok {
		return readOutcome{}, 0, safeErr(CodeRateLimited, "read concurrency cap reached for target")
	}
	defer release()

	timeout := time.Duration(op.Limits.TimeoutMs) * time.Millisecond
	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := b.connect(qCtx, target, cred, target.Principals.ReadDBUser)
	if err != nil {
		return readOutcome{}, 0, err
	}
	defer conn.Close(context.Background())

	if _, err := conn.Exec(qCtx, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"); err != nil {
		return readOutcome{}, 0, MapPgError(err)
	}
	tx, err := conn.BeginTx(qCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return readOutcome{}, 0, MapPgError(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if err := setLocalTimeouts(qCtx, tx, op.Limits.TimeoutMs); err != nil {
		return readOutcome{}, 0, MapPgError(err)
	}
	if err := verifyCatalog(qCtx, tx, target, op.TargetObject, target.Principals.ReadDBUser, target.Principals.ExecDBUser); err != nil {
		return readOutcome{}, 0, err
	}

	params := b.buildParams(op, tenantID, "", args)
	rows, err := tx.Query(qCtx, op.SQLTemplate, params...)
	if err != nil {
		return readOutcome{}, 0, MapPgError(err)
	}
	defer rows.Close()

	fields := rows.FieldDescriptions()
	colNames := make([]string, len(fields))
	for i, f := range fields {
		colNames[i] = string(f.Name)
	}

	var projected []ProjectedRow
	totalBytes := 0
	for rows.Next() {
		if len(projected) >= op.Limits.MaxRows {
			return readOutcome{}, 0, safeErr(CodeTargetDrift, "query returned more rows than max_rows")
		}
		vals, err := rows.Values()
		if err != nil {
			return readOutcome{}, 0, MapPgError(err)
		}
		rowObj, err := ProjectOutputRow(op, colNames, vals)
		if err != nil {
			return readOutcome{}, 0, err
		}
		enc, _ := rowObj.MarshalJSON()
		totalBytes += len(enc)
		if totalBytes > op.Limits.MaxBytes {
			return readOutcome{}, 0, safeErr(CodeTargetDrift, "query result exceeded max_bytes")
		}
		projected = append(projected, rowObj)
	}
	if err := rows.Err(); err != nil {
		return readOutcome{}, 0, MapPgError(err)
	}
	if err := tx.Commit(qCtx); err != nil {
		return readOutcome{}, 0, MapPgError(err)
	}

	if op.OutputSchema.Cardinality == "exact_one" && len(projected) != 1 {
		return readOutcome{}, 0, safeErr(CodeConflict, "expected exactly one row")
	}
	return readOutcome{Found: len(projected) > 0, Rows: projected}, totalBytes, nil
}

func (b *Broker) lookupReceipt(
	ctx context.Context,
	target store.PGTarget,
	op store.PGOperation,
	readCred store.Credential,
	tenantID, idemKey string,
) (ProjectedRow, bool, error) {
	if op.Idempotency == nil {
		return ProjectedRow{}, false, nil
	}
	release, ok := b.sem.acquireRead(target.TargetID)
	if !ok {
		return ProjectedRow{}, false, safeErr(CodeUnavailable, "receipt lookup capacity exhausted")
	}
	defer release()

	qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := b.connect(qCtx, target, readCred, target.Principals.ReadDBUser)
	if err != nil {
		return ProjectedRow{}, false, err
	}
	defer conn.Close(context.Background())

	if _, err := conn.Exec(qCtx, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"); err != nil {
		return ProjectedRow{}, false, MapPgError(err)
	}
	tx, err := conn.BeginTx(qCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return ProjectedRow{}, false, MapPgError(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	lv := op.Idempotency.LookupView
	obj := store.PGTargetObject{
		Kind:                 "view",
		Schema:               lv.Schema,
		Name:                 lv.Name,
		ExpectedOwner:        lv.ExpectedOwner,
		ExpectedObjectSHA256: lv.ExpectedObjectSHA256,
	}
	if err := verifyCatalog(qCtx, tx, target, obj, target.Principals.ReadDBUser, target.Principals.ExecDBUser); err != nil {
		return ProjectedRow{}, false, err
	}
	rows, err := tx.Query(qCtx, op.Idempotency.LookupSQL, tenantID, op.OperationID, idemKey)
	if err != nil {
		return ProjectedRow{}, false, MapPgError(err)
	}
	defer rows.Close()
	if !rows.Next() {
		return ProjectedRow{}, false, rows.Err()
	}
	fields := rows.FieldDescriptions()
	colNames := make([]string, len(fields))
	for i, f := range fields {
		colNames[i] = string(f.Name)
	}
	vals, err := rows.Values()
	if err != nil {
		return ProjectedRow{}, false, MapPgError(err)
	}
	if rows.Next() {
		return ProjectedRow{}, false, safeErr(CodeTargetDrift, "receipt lookup returned unexpected second row")
	}
	if err := rows.Err(); err != nil {
		return ProjectedRow{}, false, MapPgError(err)
	}
	rowObj, err := ProjectOutputRow(op, colNames, vals)
	if err != nil {
		return ProjectedRow{}, false, err
	}
	return rowObj, true, nil
}

func setLocalTimeouts(ctx context.Context, tx pgx.Tx, timeoutMs int) error {
	for _, stmt := range []string{
		fmt.Sprintf("SET LOCAL statement_timeout = %d", timeoutMs),
		fmt.Sprintf("SET LOCAL lock_timeout = %d", timeoutMs),
		fmt.Sprintf("SET LOCAL idle_in_transaction_session_timeout = %d", timeoutMs),
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (b *Broker) verifyPreflight(
	ctx context.Context,
	agentID string,
	target store.PGTarget,
	op store.PGOperation,
	readCred store.Credential,
	tenant store.PGTenantEntry,
	args ValidatedArgs,
	chargeRateLimit bool,
) (*ProjectedRow, *SafeError) {
	readOp, exists := target.OperationByID(op.Preflight.ReadOperationID)
	if !exists {
		return nil, safeErr(CodeTargetDrift, "preflight read operation missing")
	}
	if chargeRateLimit && readOp.Limits.RatePerMinute > 0 {
		pfKey := strings.ToLower(agentID) + "\x00" + target.TargetID + "\x00" + readOp.OperationID
		if !b.limiter.allow(pfKey, readOp.Limits.RatePerMinute, readOp.Limits.RateBurst) {
			return nil, safeErr(CodeRateLimited, "rate limit exceeded for preflight read operation")
		}
	}
	var pfFields []FieldValue
	pfTypes := make(map[string]string, len(op.Preflight.KeyMap))
	for dst, src := range op.Preflight.KeyMap {
		if v, found := args.Get(src); found {
			pfFields = append(pfFields, FieldValue{Name: dst, Value: v})
			pfTypes[dst] = args.ArgTypes[src]
		}
	}
	pfArgs := ValidatedArgs{Fields: pfFields, ArgTypes: pfTypes}
	// Preflight opens, queries, verifies, and CLOSES its read connection
	// strictly before returning so zero DB connection/lock is held during hold.
	outcome, _, err := b.runReadTx(ctx, target, readOp, readCred, tenant.TenantID, pfArgs)
	if err != nil {
		return nil, asSafeErr(err)
	}
	if op.Preflight.RequireRow && !outcome.Found {
		return nil, safeErr(CodePreconditionFailed, "target record not found for tenant")
	}
	if outcome.Found && len(outcome.Rows) > 0 {
		row := outcome.Rows[0]
		if op.Preflight.RevisionColumn != "" && op.Preflight.ExpectedRevisionArg != "" {
			gotScalar, hasGot := row.Get(op.Preflight.RevisionColumn)
			wantScalar, hasWant := args.Get(op.Preflight.ExpectedRevisionArg)
			gotRev, ok1 := gotScalar.AsInt64()
			wantRev, ok2 := wantScalar.AsInt64()
			if !hasGot || !hasWant || !ok1 || !ok2 || gotRev != wantRev {
				return nil, safeErr(CodeConflict, "expected revision does not match current record revision")
			}
		}
		for col, want := range op.Preflight.Equals {
			got, hasCol := row.Get(col)
			if !hasCol || got.String() != want {
				return nil, safeErr(CodePreconditionFailed, fmt.Sprintf("precondition %s=%s not satisfied", col, want))
			}
		}
		for _, pair := range op.Preflight.LtColumns {
			leftScalar, hasL := row.Get(pair[0])
			rightScalar, hasR := row.Get(pair[1])
			left, ok1 := leftScalar.AsInt64()
			right, ok2 := rightScalar.AsInt64()
			if !hasL || !hasR || !ok1 || !ok2 || !(left < right) {
				return nil, safeErr(CodePreconditionFailed, "precondition bound exceeded")
			}
		}
		return &row, nil
	}
	return nil, nil
}

// CallTool executes one validated MCP tools/call on targetID.
func (b *Broker) CallTool(ctx context.Context, caller CallerContext, targetID, toolName string, rawArgs json.RawMessage) CallResult {
	start := b.opts.Now()
	if !b.opts.Vault.Unlocked() {
		return CallResult{Refusal: safeErr(CodeUnavailable, "vault is locked")}
	}
	target, ok := b.opts.Store.PGTarget(targetID)
	if !ok {
		return CallResult{Refusal: safeErr(CodeForbidden, "unknown PostgreSQL target")}
	}
	tenant, ok := target.TenantByAgent[strings.ToLower(caller.AgentID)]
	if !ok {
		return CallResult{Refusal: safeErr(CodeForbidden, "agent is not mapped to any tenant on this target")}
	}
	op, ok := target.OperationByTool(toolName)
	if !ok {
		return CallResult{Refusal: safeErr(CodeInvalidRequest, "unknown tool on target")}
	}
	needCredID := target.Principals.ReadCredentialID
	requestedRole := store.PGRoleRead
	if op.Kind == store.PGOpMutation {
		needCredID = target.Principals.ExecCredentialID
		requestedRole = store.PGRoleExec
	}
	if !slices.Contains(caller.AllowedCreds, needCredID) {
		return CallResult{Refusal: safeErr(CodeForbidden, "token does not grant access to this operation's credential")}
	}
	readCred, ok := b.opts.Store.Credential(target.Principals.ReadCredentialID)
	if !ok {
		return CallResult{Refusal: safeErr(CodeUnavailable, "read credential missing")}
	}
	if err := checkPGCredential(readCred, store.PGRoleRead, target.Principals.ReadDBUser); err != nil {
		return CallResult{Refusal: asSafeErr(err)}
	}
	execCred, ok := b.opts.Store.Credential(target.Principals.ExecCredentialID)
	if !ok {
		return CallResult{Refusal: safeErr(CodeUnavailable, "exec credential missing")}
	}
	if err := checkPGCredential(execCred, store.PGRoleExec, target.Principals.ExecDBUser); err != nil {
		return CallResult{Refusal: asSafeErr(err)}
	}
	args, valErr := ValidateAndExtractArgs(op, rawArgs)
	if valErr != nil {
		return CallResult{Refusal: asSafeErr(valErr)}
	}
	idemKey := args.IdemKey
	if op.Kind == store.PGOpRead && op.Limits.RatePerMinute > 0 {
		key := strings.ToLower(caller.AgentID) + "\x00" + target.TargetID + "\x00" + op.OperationID
		if !b.limiter.allow(key, op.Limits.RatePerMinute, op.Limits.RateBurst) {
			return CallResult{Refusal: safeErr(CodeRateLimited, "rate limit exceeded for read operation")}
		}
	}

	contractSHA, err := target.ContractSHA256()
	if err != nil {
		return CallResult{Refusal: safeErr(CodeTargetDrift, "failed to hash target contract")}
	}
	opSHA, err := op.OpSHA256()
	if err != nil {
		return CallResult{Refusal: safeErr(CodeTargetDrift, "failed to hash operation contract")}
	}
	outSHA, err := op.OutputSchemaSHA256()
	if err != nil {
		return CallResult{Refusal: safeErr(CodeTargetDrift, "failed to hash output schema")}
	}

	var preflightRow *ProjectedRow
	if op.Kind == store.PGOpMutation && op.Preflight != nil {
		var pfErr *SafeError
		preflightRow, pfErr = b.verifyPreflight(ctx, caller.AgentID, target, op, readCred, tenant, args, true)
		if pfErr != nil {
			return CallResult{Refusal: pfErr}
		}
	}

	var expectedRevStr, idemSHA string
	if op.Kind == store.PGOpMutation {
		if idemKey == "" {
			idemKey, err = DeriveIdempotencyKey(tenant.TenantID, target.TargetID, op.OperationID, args)
			if err != nil {
				return CallResult{Refusal: safeErr(CodeInvalidRequest, "failed to derive idempotency key")}
			}
		}
		idemSHA = sha256Hex(idemKey)
		if op.Preflight != nil && op.Preflight.ExpectedRevisionArg != "" {
			if revScalar, ok := args.Get(op.Preflight.ExpectedRevisionArg); ok {
				if rev, okInt := revScalar.AsInt64(); okInt {
					expectedRevStr = strconv.FormatInt(rev, 10)
				}
			}
		}
	}

	activeCred := readCred
	if op.Kind == store.PGOpMutation {
		activeCred = execCred
	}
	resourceType := op.Kind
	resourceID := ""
	if op.ApprovalCard != nil {
		resourceType = op.ApprovalCard.ResourceType
		if rid, ok := args.Get(op.ApprovalCard.ResourceIDArg); ok {
			resourceID = rid.String()
		}
	}

	displayArgsRaw, err := args.MarshalJSON()
	if err != nil {
		return CallResult{Refusal: safeErr(CodeInvalidRequest, "failed to encode arguments")}
	}

	actionID := randomID("act_")
	reqID := randomID("req_")
	grantMode := "policy_or_grant"
	if op.Kind == store.PGOpMutation {
		grantMode = "single_use_only"
	}
	action := gate.ActionV1{
		Schema: gate.ActionV1Schema,
		Identity: gate.ActionIdentity{
			TenantID:           tenant.TenantID,
			TenantLabel:        tenant.DisplayName,
			AgentID:            strings.ToLower(caller.AgentID),
			TokenID:            caller.TokenID,
			InstanceID:         caller.InstanceID,
			SessionGeneration:  caller.SessionGeneration,
			DisplayHint:        caller.DisplayHint,
			AgentAddr:          caller.AgentAddr,
			OriginTool:         "mcp.streamable_http",
			TargetID:           target.TargetID,
			TargetRevision:     target.TargetRevision,
			Environment:        target.Environment,
			EndpointHostPortDB: target.Endpoint.HostPortDB(),
			Protocol:           "postgresql",
			DialectVersion:     "17",
			AdapterRevision:    "pgbroker.v1",
		},
		Operation: gate.ActionOperation{
			RequestID:          reqID,
			ActionID:           actionID,
			Sequence:           b.seq.Add(1),
			Kind:               op.Kind,
			OperationID:        op.OperationID,
			MCPToolName:        op.MCPToolName,
			ResourceType:       resourceType,
			ResourceID:         resourceID,
			ArgTypes:           args.ArgTypes,
			DisplayArgs:        json.RawMessage(displayArgsRaw),
			DisplayEffect:      RenderHeadline(target, op, tenant, args, preflightRow),
			RequestedRole:      requestedRole,
			CredentialID:       activeCred.ID,
			CredentialStamp:    activeCred.Stamp(),
			OutputSchemaSHA256: outSHA,
			Limits: gate.ActionLimits{
				MaxRows:   op.Limits.MaxRows,
				MaxBytes:  op.Limits.MaxBytes,
				TimeoutMs: op.Limits.TimeoutMs,
			},
		},
		State: gate.ActionState{
			ConnectionEpoch:      0,
			ContractSHA256:       contractSHA,
			OpSHA256:             opSHA,
			SQLRevision:          op.SQLRevision,
			ExpectedObjectSHA256: op.TargetObject.ExpectedObjectSHA256,
			TLSCASHA256:          target.TLS.CASHA256,
			ExpectedRevision:     expectedRevStr,
			IdempotencyKeySHA256: idemSHA,
		},
		Authority: gate.ActionAuthority{
			IssuedAtMs:   b.nowMs(),
			DeadlineAtMs: b.nowMs() + 60_000,
			GrantMode:    grantMode,
		},
	}
	digest, err := gate.ActionDigestFromAction(action)
	if err != nil {
		return CallResult{Refusal: safeErr(CodeInvalidRequest, "failed to canonicalize action")}
	}
	action.State.RequestCommitment = gate.ActionRequestCommitment(b.opts.SeamSecret, digest)

	decision, err := b.opts.Authorizer.AuthorizeAction(ctx, action)
	if err != nil {
		if errors.Is(err, gate.ErrActionTooLarge) {
			return CallResult{Refusal: safeErr(CodeInvalidRequest, "action payload exceeds 64 KiB limit")}
		}
		return CallResult{Refusal: safeErr(CodeUnavailable, "authorization gate unavailable")}
	}
	if decision.Decision != "allow" {
		if decision.PendingApproval {
			return CallResult{
				PendingApproval: true,
				ApprovalID:      decision.ApprovalID,
				ApprovalURL:     decision.ApprovalURL,
				Refusal:         safeErr(CodePendingApproval, decision.Message),
			}
		}
		code := CodeDenied
		if decision.Reason == "contract_drift" {
			code = CodeTargetDrift
		}
		msg := decision.Message
		if msg == "" {
			msg = "operation denied by policy"
		}
		return CallResult{Refusal: safeErr(code, msg)}
	}

	// Post-approval live authority recheck before opening credentialed DB connection.
	if !b.opts.Vault.Unlocked() {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "vault_locked")
		return CallResult{Refusal: safeErr(CodeUnavailable, "vault locked before dispatch")}
	}
	if caller.CheckStillAllowed != nil {
		if err := caller.CheckStillAllowed(activeCred.ID); err != nil {
			b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "authority_revoked")
			return CallResult{Refusal: safeErr(CodeForbidden, "session authority revoked before dispatch")}
		}
	}
	if decision.DispatchDeadlineMs > 0 && b.nowMs() > decision.DispatchDeadlineMs {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "dispatch_deadline_expired")
		return CallResult{Refusal: safeErr(CodeUnavailable, "authorization dispatch deadline expired before execution")}
	}
	liveTarget, ok := b.opts.Store.PGTarget(target.TargetID)
	if !ok || liveTarget.TargetRevision != target.TargetRevision {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "target contract changed or was removed during approval hold")}
	}
	liveContractSHA, err := liveTarget.ContractSHA256()
	if err != nil || liveContractSHA != contractSHA {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "target contract digest changed during approval hold")}
	}
	liveTenant, ok := liveTarget.TenantByAgent[strings.ToLower(caller.AgentID)]
	if !ok || liveTenant.TenantID != tenant.TenantID {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "agent tenant mapping changed during approval hold")}
	}
	liveOp, ok := liveTarget.OperationByID(op.OperationID)
	if !ok {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "target operation removed during approval hold")}
	}
	liveOpSHA, err := liveOp.OpSHA256()
	if err != nil || liveOpSHA != opSHA {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "target operation digest changed during approval hold")}
	}
	liveReadCred, ok := b.opts.Store.Credential(liveTarget.Principals.ReadCredentialID)
	if !ok || checkPGCredential(liveReadCred, store.PGRoleRead, liveTarget.Principals.ReadDBUser) != nil {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "read credential changed or was removed during approval hold")}
	}
	liveExecCred, ok := b.opts.Store.Credential(liveTarget.Principals.ExecCredentialID)
	if !ok || checkPGCredential(liveExecCred, store.PGRoleExec, liveTarget.Principals.ExecDBUser) != nil {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "exec credential changed or was removed during approval hold")}
	}
	liveActiveCred := liveReadCred
	if liveOp.Kind == store.PGOpMutation {
		liveActiveCred = liveExecCred
	}
	if liveActiveCred.Stamp() != activeCred.Stamp() {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "contract_or_credential_drift")
		return CallResult{Refusal: safeErr(CodeTargetDrift, "credential rotated during approval hold")}
	}

	if liveOp.Kind == store.PGOpRead {
		outcome, _, err := b.runReadTx(ctx, liveTarget, liveOp, liveReadCred, liveTenant.TenantID, args)
		if err != nil {
			se := asSafeErr(err)
			state := "failed_safe"
			if se.Code == CodeTargetDrift || se.Code == CodeForbidden {
				state = "refused_pre_exec"
			}
			b.report(ctx, actionID, reqID, state, nil, nil, start, se.Code)
			return CallResult{Refusal: se}
		}
		encoded, rowCount, byteCount, encErr := encodeReadOutcome(liveOp, outcome)
		if encErr != nil {
			se := asSafeErr(encErr)
			b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, se.Code)
			return CallResult{Refusal: se}
		}
		b.report(ctx, actionID, reqID, "succeeded", &rowCount, &byteCount, start, "")
		return CallResult{Structured: encoded}
	}

	if liveOp.Preflight != nil {
		postHoldRow, pfErr := b.verifyPreflight(ctx, caller.AgentID, liveTarget, liveOp, liveReadCred, liveTenant, args, false)
		if pfErr != nil {
			state := "failed_safe"
			if pfErr.Code == CodeConflict {
				state = "conflict"
			} else if pfErr.Code == CodeTargetDrift || pfErr.Code == CodeForbidden {
				state = "refused_pre_exec"
			}
			b.report(ctx, actionID, reqID, state, nil, nil, start, pfErr.Code)
			return CallResult{Refusal: pfErr}
		}
		if RenderHeadline(liveTarget, liveOp, liveTenant, args, postHoldRow) != action.Operation.DisplayEffect {
			b.report(ctx, actionID, reqID, "conflict", nil, nil, start, "post_hold_headline_drift")
			return CallResult{Refusal: safeErr(CodeConflict, "approved effect drifted before execution")}
		}
	}

	// Mutation execution: open a FRESH exec connection, execute once, close immediately.
	release, ok := b.sem.acquireExec()
	if !ok {
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, "exec_pool_full")
		return CallResult{Refusal: safeErr(CodeUnavailable, "execution capacity exhausted")}
	}
	defer release()

	timeout := time.Duration(liveOp.Limits.TimeoutMs) * time.Millisecond
	eCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	conn, err := b.connect(eCtx, liveTarget, liveExecCred, liveTarget.Principals.ExecDBUser)
	if err != nil {
		se := asSafeErr(err)
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}
	defer conn.Close(context.Background())

	tx, err := conn.Begin(eCtx)
	if err != nil {
		se := MapPgError(err)
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}
	if err := setLocalTimeouts(eCtx, tx, liveOp.Limits.TimeoutMs); err != nil {
		_ = tx.Rollback(context.Background())
		se := MapPgError(err)
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}
	if err := verifyCatalog(eCtx, tx, liveTarget, liveOp.TargetObject, liveTarget.Principals.ExecDBUser, liveTarget.Principals.ReadDBUser); err != nil {
		_ = tx.Rollback(context.Background())
		se := asSafeErr(err)
		b.report(ctx, actionID, reqID, "refused_pre_exec", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}

	params := b.buildParams(liveOp, liveTenant.TenantID, idemKey, args)
	rows, err := tx.Query(eCtx, liveOp.SQLTemplate, params...)
	if err != nil {
		_ = tx.Rollback(context.Background())
		se := MapPgError(err)
		b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}
	fields := rows.FieldDescriptions()
	colNames := make([]string, len(fields))
	for i, f := range fields {
		colNames[i] = string(f.Name)
	}
	if !rows.Next() {
		rowErr := rows.Err()
		rows.Close()
		_ = tx.Rollback(context.Background())
		if rowErr != nil {
			se := MapPgError(rowErr)
			b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, se.Code)
			return CallResult{Refusal: se}
		}
		b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, CodeConflict)
		return CallResult{Refusal: safeErr(CodeConflict, "mutation returned no result row")}
	}
	vals, err := rows.Values()
	if err != nil {
		rows.Close()
		_ = tx.Rollback(context.Background())
		se := MapPgError(err)
		b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}
	if rows.Next() {
		rows.Close()
		_ = tx.Rollback(context.Background())
		b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, CodeTargetDrift)
		return CallResult{Refusal: safeErr(CodeTargetDrift, "mutation returned unexpected second row")}
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		_ = tx.Rollback(context.Background())
		se := MapPgError(rowErr)
		b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}
	rowObj, projErr := ProjectOutputRow(liveOp, colNames, vals)
	if projErr != nil {
		_ = tx.Rollback(context.Background())
		se := asSafeErr(projErr)
		b.report(ctx, actionID, reqID, "failed_safe", nil, nil, start, se.Code)
		return CallResult{Refusal: se}
	}
	enc, _ := rowObj.MarshalJSON()
	rowCount, byteCount := 1, len(enc)
	if liveOp.OutputSchema.StatusColumn != "" {
		stScalar, _ := rowObj.Get(liveOp.OutputSchema.StatusColumn)
		stVal := stScalar.String()
		if slices.Contains(liveOp.OutputSchema.ConflictValues, stVal) {
			_ = tx.Rollback(context.Background())
			b.report(ctx, actionID, reqID, "conflict", &rowCount, &byteCount, start, stVal)
			return CallResult{Refusal: safeErr(CodeConflict, fmt.Sprintf("operation reported %s", stVal))}
		}
	}
	if liveOp.Preflight != nil && liveOp.Preflight.ExpectedRevisionArg != "" {
		newRevCol := liveOp.OutputSchema.NewRevisionColumn
		if newRevCol == "" {
			newRevCol = "new_revision"
		}
		wantScalar, hasWant := args.Get(liveOp.Preflight.ExpectedRevisionArg)
		wantRev, okWant := wantScalar.AsInt64()
		gotScalar, hasGot := rowObj.Get(newRevCol)
		gotNewRev, okGot := gotScalar.AsInt64()
		if !hasWant || !okWant || !hasGot || !okGot || gotNewRev != wantRev+1 {
			_ = tx.Rollback(context.Background())
			b.report(ctx, actionID, reqID, "conflict", &rowCount, &byteCount, start, "post_exec_revision_mismatch")
			return CallResult{Refusal: safeErr(CodeConflict, "mutation result revision did not advance expected_revision by 1; transaction rolled back")}
		}
	}
	if err := tx.Commit(eCtx); err != nil {
		// Commit outcome may be ambiguous if transport dropped after send.
		return b.reconcileAmbiguous(ctx, liveTarget, liveOp, liveReadCred, liveTenant.TenantID, idemKey, actionID, reqID, start)
	}
	if b.opts.SimulatePostSendDrop != nil && b.opts.SimulatePostSendDrop(ctx, liveTarget, liveOp) {
		return b.reconcileAmbiguous(ctx, liveTarget, liveOp, liveReadCred, liveTenant.TenantID, idemKey, actionID, reqID, start)
	}

	b.report(ctx, actionID, reqID, "succeeded", &rowCount, &byteCount, start, "")
	return CallResult{Structured: json.RawMessage(enc)}
}

func (b *Broker) reconcileAmbiguous(
	ctx context.Context,
	target store.PGTarget,
	op store.PGOperation,
	readCred store.Credential,
	tenantID, idemKey, actionID, reqID string,
	start time.Time,
) CallResult {
	// Never re-run exec_credential_id on post-send drop. Run one read-only
	// idempotency receipt lookup if configured.
	if rowObj, found, err := b.lookupReceipt(ctx, target, op, readCred, tenantID, idemKey); err == nil && found {
		enc, _ := rowObj.MarshalJSON()
		rc, bc := 1, len(enc)
		b.report(ctx, actionID, reqID, "succeeded_reconciled", &rc, &bc, start, "")
		return CallResult{Structured: json.RawMessage(enc)}
	}
	b.report(ctx, actionID, reqID, "outcome_unknown", nil, nil, start, CodeOutcomeUnknown)
	return CallResult{Refusal: safeErr(CodeOutcomeUnknown, "execution outcome is uncertain after transport interruption; check read-only status before retrying")}
}

func (b *Broker) report(ctx context.Context, actionID, reqID, state string, rowCount, resultBytes *int, start time.Time, refusalReason string) {
	if b.opts.Authorizer == nil {
		return
	}
	rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = b.opts.Authorizer.ReportOutcome(rCtx, gate.ActionOutcomeReport{
		ActionID:      actionID,
		RequestID:     reqID,
		State:         state,
		RowCount:      rowCount,
		ResultBytes:   resultBytes,
		DurationMs:    b.opts.Now().Sub(start).Milliseconds(),
		RefusalReason: refusalReason,
	})
}

func asSafeErr(err error) *SafeError {
	var se *SafeError
	if errors.As(err, &se) {
		return se
	}
	return MapPgError(err)
}
