package store

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// PGTargetSchema is the declarative contract schema identifier for PostgreSQL targets.
const PGTargetSchema = "pg.target.v1"

// PG role kinds for vaulted pg_password credentials.
const (
	PGRoleRead = "read"
	PGRoleExec = "exec"
)

// PG operation kinds.
const (
	PGOpRead     = "read"
	PGOpMutation = "mutation"
)

// Hard safety bounds for named PostgreSQL operations.
const (
	PGMaxRows       = 100
	PGMaxBytes      = 65536
	PGMaxTimeoutMs  = 30000
	PGMaxOperations = 64
	PGMaxFields     = 16
	PGMaxColumns    = 32
	PGMaxCAPEMBytes = 64 << 10
)

var (
	pgTargetIDPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
	pgToolNamePattern  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	pgOpIDPattern      = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	pgIdentPattern     = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	pgArgNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	pgEnvPattern       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	pgSHA256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pgSQLRevPattern    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	pgTenantIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	pgForbiddenSQLRe   = regexp.MustCompile(`(?i)\b(copy|do|prepare|execute)\b|\bset\s+role\b`)
	pgPlaceholderRe    = regexp.MustCompile(`\$([0-9]+)`)
	pgTemplateTokenRe  = regexp.MustCompile(`\{([a-z0-9_.]+)\}`)
)

// PGPrincipal binds a vaulted pg_password credential to a single DB user and role kind.
type PGPrincipal struct {
	DBUser   string `json:"db_user"`
	RoleKind string `json:"role_kind"`
}

// ValidatePGPrincipal checks a Credential's PGPrincipal invariants.
func ValidatePGPrincipal(p *PGPrincipal) error {
	if p == nil {
		return nil
	}
	if !pgIdentPattern.MatchString(p.DBUser) {
		return errors.New("pg_principal.db_user must be a lowercase PostgreSQL identifier (1-63 chars)")
	}
	if p.RoleKind != PGRoleRead && p.RoleKind != PGRoleExec {
		return errors.New(`pg_principal.role_kind must be "read" or "exec"`)
	}
	return nil
}

// PGTarget is a passkey-signed declarative PostgreSQL operation target (pg.target.v1).
type PGTarget struct {
	Schema         string                   `json:"schema"`
	TargetID       string                   `json:"target_id"`
	TargetRevision int64                    `json:"target_revision"`
	Environment    string                   `json:"environment"`
	Endpoint       PGEndpoint               `json:"endpoint"`
	TLS            PGTLSConfig              `json:"tls"`
	Auth           PGAuthConfig             `json:"auth"`
	Principals     PGPrincipals             `json:"principals"`
	TenantByAgent  map[string]PGTenantEntry `json:"tenant_by_agent"`
	Operations     []PGOperation            `json:"operations"`
	MAC            []byte                   `json:"mac,omitempty"`
}

// PGEndpoint identifies the PostgreSQL network endpoint and database name.
type PGEndpoint struct {
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	Database             string `json:"database"`
	AllowPrivateEndpoint bool   `json:"allow_private_endpoint"`
}

// HostPortDB returns the canonical "host:port/database" string used in commitments.
func (e PGEndpoint) HostPortDB() string {
	return fmt.Sprintf("%s:%d/%s", strings.ToLower(e.Host), e.Port, e.Database)
}

// PGTLSConfig pins TLS verification for PostgreSQL connections.
type PGTLSConfig struct {
	Mode       string `json:"mode"`
	ServerName string `json:"server_name"`
	CAPEM      string `json:"ca_pem"`
	CASHA256   string `json:"ca_sha256"`
}

// PGAuthConfig pins SCRAM-SHA-256 authentication.
type PGAuthConfig struct {
	Method         string `json:"method"`
	ChannelBinding string `json:"channel_binding"`
}

// PGPrincipals pairs distinct vaulted read and exec credentials.
type PGPrincipals struct {
	ReadCredentialID string `json:"read_credential_id"`
	ReadDBUser       string `json:"read_db_user"`
	ExecCredentialID string `json:"exec_credential_id"`
	ExecDBUser       string `json:"exec_db_user"`
}

// PGTenantEntry maps an agent id to its server-resolved tenant identity.
type PGTenantEntry struct {
	TenantID    string `json:"tenant_id"`
	DisplayName string `json:"display_name"`
}

// PGOperation declares one bounded parameterized read or mutation operation.
type PGOperation struct {
	OperationID  string          `json:"operation_id"`
	MCPToolName  string          `json:"mcp_tool_name"`
	Kind         string          `json:"kind"`
	Description  string          `json:"description"`
	SQLRevision  string          `json:"sql_revision"`
	TargetObject PGTargetObject  `json:"target_object"`
	Preflight    *PGPreflight    `json:"preflight,omitempty"`
	Idempotency  *PGIdempotency  `json:"idempotency,omitempty"`
	ApprovalCard *PGApprovalCard `json:"approval_card,omitempty"`
	SQLTemplate  string          `json:"sql_template"`
	ParamOrder   []string        `json:"param_order"`
	InputSchema  PGInputSchema   `json:"input_schema"`
	OutputSchema PGOutputSchema  `json:"output_schema"`
	Limits       PGLimits        `json:"limits"`
}

// PGTargetObject identifies the PostgreSQL view or function verified in pg_catalog.
type PGTargetObject struct {
	Kind                   string   `json:"kind"`
	Schema                 string   `json:"schema"`
	Name                   string   `json:"name"`
	ArgTypes               []string `json:"arg_types,omitempty"`
	ExpectedOwner          string   `json:"expected_owner"`
	RequireSecurityDefiner bool     `json:"require_security_definer,omitempty"`
	ExpectedSearchPath     string   `json:"expected_search_path,omitempty"`
	ExpectedObjectSHA256   string   `json:"expected_object_sha256"`
}

// PGPreflight defines the pre-hold read-only precondition check for a mutation.
type PGPreflight struct {
	ReadOperationID     string            `json:"read_operation_id"`
	KeyMap              map[string]string `json:"key_map"`
	RequireRow          bool              `json:"require_row"`
	RevisionColumn      string            `json:"revision_column,omitempty"`
	ExpectedRevisionArg string            `json:"expected_revision_arg,omitempty"`
	Equals              map[string]string `json:"equals,omitempty"`
	LtColumns           [][2]string       `json:"lt_columns,omitempty"`
}

// PGIdempotency defines the read-only receipt lookup for ambiguous crash recovery.
type PGIdempotency struct {
	LookupSQL  string       `json:"lookup_sql"`
	LookupView PGLookupView `json:"lookup_view"`
}

// PGLookupView pins the view scanned by Idempotency.LookupSQL.
type PGLookupView struct {
	Schema               string `json:"schema"`
	Name                 string `json:"name"`
	ExpectedOwner        string `json:"expected_owner"`
	ExpectedObjectSHA256 string `json:"expected_object_sha256"`
}

// PGApprovalCard defines safe display templates for the phone approval card.
type PGApprovalCard struct {
	ResourceType     string `json:"resource_type"`
	ResourceIDArg    string `json:"resource_id_arg"`
	HeadlineTemplate string `json:"headline_template"`
}

// PGInputSchema holds typed parameter definitions.
type PGInputSchema struct {
	Fields []PGInputField `json:"fields"`
}

// PGInputField describes one validated argument.
type PGInputField struct {
	Name                string `json:"name"`
	Type                string `json:"type"`
	Min                 *int64 `json:"min,omitempty"`
	Max                 *int64 `json:"max,omitempty"`
	MinLen              *int   `json:"min_len,omitempty"`
	MaxLen              *int   `json:"max_len,omitempty"`
	OptionalClientToken bool   `json:"optional_client_token,omitempty"`
}

// PGOutputSchema defines the bounded scalar projection returned by the broker.
type PGOutputSchema struct {
	Cardinality       string           `json:"cardinality"`
	StatusColumn      string           `json:"status_column,omitempty"`
	ConflictValues    []string         `json:"conflict_values,omitempty"`
	NewRevisionColumn string           `json:"new_revision_column,omitempty"`
	Columns           []PGOutputColumn `json:"columns"`
}

// PGOutputColumn describes one scalar output column.
type PGOutputColumn struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	MaxLen *int   `json:"max_len,omitempty"`
}

// PGLimits bounds rows, response size, execution timeout, and optional read rate limit.
type PGLimits struct {
	MaxRows       int `json:"max_rows"`
	MaxBytes      int `json:"max_bytes"`
	TimeoutMs     int `json:"timeout_ms"`
	RatePerMinute int `json:"rate_per_minute,omitempty"`
	RateBurst     int `json:"rate_burst,omitempty"`
}

// PGTargetSummary is the non-secret projection returned by GET /v1/pg-targets.
type PGTargetSummary struct {
	TargetID       string                   `json:"target_id"`
	TargetRevision int64                    `json:"target_revision"`
	Environment    string                   `json:"environment"`
	Endpoint       PGEndpoint               `json:"endpoint"`
	TLSCASHA256    string                   `json:"tls_ca_sha256"`
	Principals     PGPrincipals             `json:"principals"`
	TenantByAgent  map[string]PGTenantEntry `json:"tenant_by_agent"`
	ContractSHA256 string                   `json:"contract_sha256"`
	Operations     []PGOperationSummary     `json:"operations"`
}

// PGOperationSummary is the non-secret per-operation projection in PGTargetSummary.
type PGOperationSummary struct {
	OperationID          string `json:"operation_id"`
	MCPToolName          string `json:"mcp_tool_name"`
	Kind                 string `json:"kind"`
	SQLRevision          string `json:"sql_revision"`
	ExpectedObjectSHA256 string `json:"expected_object_sha256"`
	OpSHA256             string `json:"op_sha256"`
	OutputSchemaSHA256   string `json:"output_schema_sha256"`
	MaxRows              int    `json:"max_rows"`
	MaxBytes             int    `json:"max_bytes"`
	TimeoutMs            int    `json:"timeout_ms"`
}

// PGTargetWithoutMAC marshals t without its mac field for contract hashing.
type pgTargetUnsigned struct {
	Schema         string                   `json:"schema"`
	TargetID       string                   `json:"target_id"`
	TargetRevision int64                    `json:"target_revision"`
	Environment    string                   `json:"environment"`
	Endpoint       PGEndpoint               `json:"endpoint"`
	TLS            PGTLSConfig              `json:"tls"`
	Auth           PGAuthConfig             `json:"auth"`
	Principals     PGPrincipals             `json:"principals"`
	TenantByAgent  map[string]PGTenantEntry `json:"tenant_by_agent"`
	Operations     []PGOperation            `json:"operations"`
}

// OpSHA256 returns the deterministic lowercase hex SHA-256 of op's RFC 8785 canonical JSON.
func (op PGOperation) OpSHA256() (string, error) {
	raw, err := json.Marshal(op)
	if err != nil {
		return "", err
	}
	canon, err := webauthn.CanonicalObject(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// OutputSchemaSHA256 returns the deterministic lowercase hex SHA-256 of op.OutputSchema.
func (op PGOperation) OutputSchemaSHA256() (string, error) {
	raw, err := json.Marshal(op.OutputSchema)
	if err != nil {
		return "", err
	}
	canon, err := webauthn.CanonicalObject(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// ContractSHA256 returns the deterministic lowercase hex SHA-256 of t without mac.
func (t PGTarget) ContractSHA256() (string, error) {
	u := pgTargetUnsigned{
		Schema:         t.Schema,
		TargetID:       t.TargetID,
		TargetRevision: t.TargetRevision,
		Environment:    t.Environment,
		Endpoint:       t.Endpoint,
		TLS:            t.TLS,
		Auth:           t.Auth,
		Principals:     t.Principals,
		TenantByAgent:  t.TenantByAgent,
		Operations:     t.Operations,
	}
	raw, err := json.Marshal(u)
	if err != nil {
		return "", err
	}
	canon, err := webauthn.CanonicalObject(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Summary builds the non-secret PGTargetSummary for GET /v1/pg-targets.
func (t PGTarget) Summary() (PGTargetSummary, error) {
	contractSHA, err := t.ContractSHA256()
	if err != nil {
		return PGTargetSummary{}, err
	}
	ops := make([]PGOperationSummary, 0, len(t.Operations))
	for _, op := range t.Operations {
		opSHA, err := op.OpSHA256()
		if err != nil {
			return PGTargetSummary{}, err
		}
		outSHA, err := op.OutputSchemaSHA256()
		if err != nil {
			return PGTargetSummary{}, err
		}
		ops = append(ops, PGOperationSummary{
			OperationID:          op.OperationID,
			MCPToolName:          op.MCPToolName,
			Kind:                 op.Kind,
			SQLRevision:          op.SQLRevision,
			ExpectedObjectSHA256: op.TargetObject.ExpectedObjectSHA256,
			OpSHA256:             opSHA,
			OutputSchemaSHA256:   outSHA,
			MaxRows:              op.Limits.MaxRows,
			MaxBytes:             op.Limits.MaxBytes,
			TimeoutMs:            op.Limits.TimeoutMs,
		})
	}
	return PGTargetSummary{
		TargetID:       t.TargetID,
		TargetRevision: t.TargetRevision,
		Environment:    t.Environment,
		Endpoint:       t.Endpoint,
		TLSCASHA256:    t.TLS.CASHA256,
		Principals:     t.Principals,
		TenantByAgent:  maps.Clone(t.TenantByAgent),
		ContractSHA256: contractSHA,
		Operations:     ops,
	}, nil
}

// OperationByID returns the operation with id.
func (t PGTarget) OperationByID(id string) (PGOperation, bool) {
	for _, op := range t.Operations {
		if op.OperationID == id {
			return op, true
		}
	}
	return PGOperation{}, false
}

// OperationByTool returns the operation with mcp_tool_name.
func (t PGTarget) OperationByTool(name string) (PGOperation, bool) {
	for _, op := range t.Operations {
		if op.MCPToolName == name {
			return op, true
		}
	}
	return PGOperation{}, false
}

// Clone returns a deep copy of t.
func (t PGTarget) Clone() PGTarget {
	out := t
	out.TenantByAgent = maps.Clone(t.TenantByAgent)
	out.MAC = bytes.Clone(t.MAC)
	out.Operations = make([]PGOperation, len(t.Operations))
	for i, op := range t.Operations {
		op.TargetObject.ArgTypes = slices.Clone(op.TargetObject.ArgTypes)
		if op.Preflight != nil {
			pf := *op.Preflight
			pf.KeyMap = maps.Clone(pf.KeyMap)
			pf.Equals = maps.Clone(pf.Equals)
			pf.LtColumns = slices.Clone(pf.LtColumns)
			op.Preflight = &pf
		}
		if op.Idempotency != nil {
			id := *op.Idempotency
			op.Idempotency = &id
		}
		if op.ApprovalCard != nil {
			ac := *op.ApprovalCard
			op.ApprovalCard = &ac
		}
		op.ParamOrder = slices.Clone(op.ParamOrder)
		op.InputSchema.Fields = slices.Clone(op.InputSchema.Fields)
		for j := range op.InputSchema.Fields {
			if op.InputSchema.Fields[j].Min != nil {
				v := *op.InputSchema.Fields[j].Min
				op.InputSchema.Fields[j].Min = &v
			}
			if op.InputSchema.Fields[j].Max != nil {
				v := *op.InputSchema.Fields[j].Max
				op.InputSchema.Fields[j].Max = &v
			}
			if op.InputSchema.Fields[j].MinLen != nil {
				v := *op.InputSchema.Fields[j].MinLen
				op.InputSchema.Fields[j].MinLen = &v
			}
			if op.InputSchema.Fields[j].MaxLen != nil {
				v := *op.InputSchema.Fields[j].MaxLen
				op.InputSchema.Fields[j].MaxLen = &v
			}
		}
		op.OutputSchema.ConflictValues = slices.Clone(op.OutputSchema.ConflictValues)
		op.OutputSchema.Columns = slices.Clone(op.OutputSchema.Columns)
		for j := range op.OutputSchema.Columns {
			if op.OutputSchema.Columns[j].MaxLen != nil {
				v := *op.OutputSchema.Columns[j].MaxLen
				op.OutputSchema.Columns[j].MaxLen = &v
			}
		}
		out.Operations[i] = op
	}
	return out
}

// ValidatePGTarget checks all structural and safety invariants of a pg.target.v1 contract.
func ValidatePGTarget(t PGTarget) error {
	if t.Schema != PGTargetSchema {
		return fmt.Errorf("schema must be %q", PGTargetSchema)
	}
	if !pgTargetIDPattern.MatchString(t.TargetID) {
		return errors.New("target_id must match ^[a-z][a-z0-9-]{1,47}$")
	}
	if t.TargetRevision < 1 {
		return errors.New("target_revision must be >= 1")
	}
	if !pgEnvPattern.MatchString(t.Environment) {
		return errors.New("environment must be 1 to 32 of A-Z, a-z, 0-9, '.', '_', '-'")
	}
	if t.Endpoint.Host == "" || strings.HasPrefix(t.Endpoint.Host, "/") || strings.IndexFunc(t.Endpoint.Host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("endpoint.host must be a non-empty network host without leading '/' or whitespace")
	}
	if t.Endpoint.Port < 1 || t.Endpoint.Port > 65535 {
		return errors.New("endpoint.port must be between 1 and 65535")
	}
	if !pgIdentPattern.MatchString(t.Endpoint.Database) {
		return errors.New("endpoint.database must be a lowercase PostgreSQL identifier (1-63 chars)")
	}
	if t.TLS.Mode != "verify-full" {
		return errors.New(`tls.mode must be "verify-full"`)
	}
	if t.TLS.ServerName == "" || strings.IndexFunc(t.TLS.ServerName, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("tls.server_name must be non-empty")
	}
	if len(t.TLS.CAPEM) == 0 || len(t.TLS.CAPEM) > PGMaxCAPEMBytes {
		return errors.New("tls.ca_pem must be a non-empty PEM bundle <= 64 KiB")
	}
	if !pgSHA256HexPattern.MatchString(t.TLS.CASHA256) {
		return errors.New("tls.ca_sha256 must be 64 lowercase hex characters")
	}
	caSum := sha256.Sum256([]byte(t.TLS.CAPEM))
	if hex.EncodeToString(caSum[:]) != t.TLS.CASHA256 {
		return errors.New("tls.ca_sha256 does not match SHA-256 of tls.ca_pem")
	}
	if err := validatePEMBundle(t.TLS.CAPEM); err != nil {
		return fmt.Errorf("tls.ca_pem: %w", err)
	}
	if t.Auth.Method != "scram-sha-256" {
		return errors.New(`auth.method must be "scram-sha-256"`)
	}
	if t.Auth.ChannelBinding != "require" {
		return errors.New(`auth.channel_binding must be "require"`)
	}
	if t.Principals.ReadCredentialID == "" || t.Principals.ExecCredentialID == "" {
		return errors.New("principals credential ids must be non-empty")
	}
	if t.Principals.ReadCredentialID == t.Principals.ExecCredentialID {
		return errors.New("principals.read_credential_id and exec_credential_id must differ")
	}
	if !pgIdentPattern.MatchString(t.Principals.ReadDBUser) || !pgIdentPattern.MatchString(t.Principals.ExecDBUser) {
		return errors.New("principals db_user values must be valid lowercase PostgreSQL identifiers")
	}
	if t.Principals.ReadDBUser == t.Principals.ExecDBUser {
		return errors.New("principals.read_db_user and exec_db_user must differ")
	}
	for agentID, entry := range t.TenantByAgent {
		if agentID == "" || strings.ToLower(agentID) != agentID {
			return fmt.Errorf("tenant_by_agent key %q must be non-empty lowercase", agentID)
		}
		if !pgTenantIDPattern.MatchString(entry.TenantID) {
			return fmt.Errorf("tenant_by_agent[%q].tenant_id is invalid", agentID)
		}
		if entry.DisplayName == "" || !utf8.ValidString(entry.DisplayName) || utf8.RuneCountInString(entry.DisplayName) > 64 || strings.IndexFunc(entry.DisplayName, unicode.IsControl) >= 0 {
			return fmt.Errorf("tenant_by_agent[%q].display_name must be 1-64 UTF-8 chars without control chars", agentID)
		}
	}
	if len(t.Operations) == 0 || len(t.Operations) > PGMaxOperations {
		return fmt.Errorf("operations must hold 1 to %d entries", PGMaxOperations)
	}
	opsByID := make(map[string]PGOperation, len(t.Operations))
	seenTool := make(map[string]bool, len(t.Operations))
	for _, op := range t.Operations {
		if err := validatePGOperation(op); err != nil {
			return fmt.Errorf("operation %q: %w", op.OperationID, err)
		}
		if _, dup := opsByID[op.OperationID]; dup {
			return fmt.Errorf("duplicate operation_id %q", op.OperationID)
		}
		if seenTool[op.MCPToolName] {
			return fmt.Errorf("duplicate mcp_tool_name %q", op.MCPToolName)
		}
		opsByID[op.OperationID] = op
		seenTool[op.MCPToolName] = true
	}
	// Cross-operation preflight checks.
	for _, op := range t.Operations {
		if op.Preflight == nil {
			continue
		}
		readOp, ok := opsByID[op.Preflight.ReadOperationID]
		if !ok || readOp.Kind != PGOpRead {
			return fmt.Errorf("operation %q: preflight.read_operation_id %q must name a read operation on this target", op.OperationID, op.Preflight.ReadOperationID)
		}
		readCols := make(map[string]bool, len(readOp.OutputSchema.Columns))
		for _, c := range readOp.OutputSchema.Columns {
			readCols[c.Name] = true
		}
		readArgs := make(map[string]bool, len(readOp.InputSchema.Fields))
		for _, f := range readOp.InputSchema.Fields {
			readArgs[f.Name] = true
		}
		opArgs := make(map[string]bool, len(op.InputSchema.Fields))
		for _, f := range op.InputSchema.Fields {
			opArgs[f.Name] = true
		}
		for dst, src := range op.Preflight.KeyMap {
			if !readArgs[dst] || !opArgs[src] {
				return fmt.Errorf("operation %q: preflight.key_map %q -> %q references unknown arg", op.OperationID, dst, src)
			}
		}
		if op.Preflight.RevisionColumn != "" && !readCols[op.Preflight.RevisionColumn] {
			return fmt.Errorf("operation %q: preflight.revision_column %q not in read output", op.OperationID, op.Preflight.RevisionColumn)
		}
		if op.Preflight.ExpectedRevisionArg != "" && !opArgs[op.Preflight.ExpectedRevisionArg] {
			return fmt.Errorf("operation %q: preflight.expected_revision_arg %q not in operation input", op.OperationID, op.Preflight.ExpectedRevisionArg)
		}
		if op.Preflight.ExpectedRevisionArg != "" && !slices.Contains(op.ParamOrder, op.Preflight.ExpectedRevisionArg) {
			return fmt.Errorf("operation %q: param_order must contain preflight.expected_revision_arg %q", op.OperationID, op.Preflight.ExpectedRevisionArg)
		}
		for col := range op.Preflight.Equals {
			if !readCols[col] {
				return fmt.Errorf("operation %q: preflight.equals column %q not in read output", op.OperationID, col)
			}
		}
		for _, pair := range op.Preflight.LtColumns {
			if !readCols[pair[0]] || !readCols[pair[1]] {
				return fmt.Errorf("operation %q: preflight.lt_columns references unknown column", op.OperationID)
			}
		}
	}
	return nil
}

func validatePEMBundle(pemStr string) error {
	rest := []byte(pemStr)
	count := 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				return errors.New("trailing non-PEM data")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("invalid certificate: %w", err)
		}
		count++
		rest = next
	}
	if count == 0 {
		return errors.New("no certificates found")
	}
	return nil
}

func validatePGSQLTemplate(sqlStr string) error {
	if strings.TrimSpace(sqlStr) == "" {
		return errors.New("sql_template must be non-empty")
	}
	if len(sqlStr) > 4096 {
		return errors.New("sql_template exceeds 4096 bytes")
	}
	if strings.ContainsAny(sqlStr, ";\x00") || strings.Contains(sqlStr, "--") || strings.Contains(sqlStr, "/*") || strings.Contains(sqlStr, "*/") {
		return errors.New("sql_template must be a single statement with no ';', '--', '/*', '*/', or NUL")
	}
	if pgForbiddenSQLRe.MatchString(sqlStr) {
		return errors.New("sql_template contains forbidden keyword (COPY, SET ROLE, DO, PREPARE, or EXECUTE)")
	}
	return nil
}

func validatePGOperation(op PGOperation) error {
	if !pgOpIDPattern.MatchString(op.OperationID) {
		return errors.New("operation_id must match ^[a-z][a-z0-9._-]{0,63}$")
	}
	if !pgToolNamePattern.MatchString(op.MCPToolName) {
		return errors.New("mcp_tool_name must match ^[a-z][a-z0-9_-]{0,63}$")
	}
	if op.Kind != PGOpRead && op.Kind != PGOpMutation {
		return errors.New(`kind must be "read" or "mutation"`)
	}
	if err := checkText("description", op.Description, 256); err != nil || op.Description == "" {
		return errors.New("description must be 1-256 UTF-8 chars without control chars")
	}
	if !pgSQLRevPattern.MatchString(op.SQLRevision) {
		return errors.New("sql_revision must be 1-32 of A-Z, a-z, 0-9, '.', '_', '-'")
	}
	if err := validatePGTargetObject(op.TargetObject, op.Kind); err != nil {
		return fmt.Errorf("target_object: %w", err)
	}
	if err := validatePGSQLTemplate(op.SQLTemplate); err != nil {
		return err
	}
	if op.Idempotency != nil {
		if op.Kind != PGOpMutation {
			return errors.New("idempotency is only valid for mutations")
		}
		if err := validatePGSQLTemplate(op.Idempotency.LookupSQL); err != nil {
			return fmt.Errorf("idempotency.lookup_sql: %w", err)
		}
		if err := validateLookupSQLPlaceholders(op.Idempotency.LookupSQL); err != nil {
			return fmt.Errorf("idempotency.lookup_sql: %w", err)
		}
		lv := op.Idempotency.LookupView
		if !pgIdentPattern.MatchString(lv.Schema) || !pgIdentPattern.MatchString(lv.Name) || !pgIdentPattern.MatchString(lv.ExpectedOwner) {
			return errors.New("idempotency.lookup_view schema, name, and expected_owner must be lowercase PostgreSQL identifiers")
		}
		if !pgSHA256HexPattern.MatchString(lv.ExpectedObjectSHA256) {
			return errors.New("idempotency.lookup_view.expected_object_sha256 must be 64 lowercase hex chars")
		}
	}
	if op.Limits.MaxRows < 1 || op.Limits.MaxRows > PGMaxRows {
		return fmt.Errorf("limits.max_rows must be 1..%d", PGMaxRows)
	}
	if op.Limits.MaxBytes < 1 || op.Limits.MaxBytes > PGMaxBytes {
		return fmt.Errorf("limits.max_bytes must be 1..%d", PGMaxBytes)
	}
	if op.Limits.TimeoutMs < 1 || op.Limits.TimeoutMs > PGMaxTimeoutMs {
		return fmt.Errorf("limits.timeout_ms must be 1..%d", PGMaxTimeoutMs)
	}
	if len(op.InputSchema.Fields) > PGMaxFields {
		return fmt.Errorf("input_schema.fields must hold at most %d entries", PGMaxFields)
	}
	argSet := make(map[string]bool, len(op.InputSchema.Fields))
	for _, f := range op.InputSchema.Fields {
		if !pgArgNamePattern.MatchString(f.Name) {
			return fmt.Errorf("input field %q has invalid name", f.Name)
		}
		if argSet[f.Name] {
			return fmt.Errorf("duplicate input field %q", f.Name)
		}
		argSet[f.Name] = true
		switch f.Type {
		case "int64", "int32":
			if f.Min != nil && f.Max != nil && *f.Min > *f.Max {
				return fmt.Errorf("input field %q min > max", f.Name)
			}
		case "text", "token":
			if f.MinLen != nil && *f.MinLen < 0 {
				return fmt.Errorf("input field %q min_len < 0", f.Name)
			}
			if f.MaxLen != nil && (*f.MaxLen < 1 || *f.MaxLen > 4096) {
				return fmt.Errorf("input field %q max_len must be 1..4096", f.Name)
			}
			if f.MinLen != nil && f.MaxLen != nil && *f.MinLen > *f.MaxLen {
				return fmt.Errorf("input field %q min_len > max_len", f.Name)
			}
		case "bool":
		default:
			return fmt.Errorf("input field %q has unsupported type %q", f.Name, f.Type)
		}
	}
	// Validate param_order matches placeholders $1..$N.
	matches := pgPlaceholderRe.FindAllStringSubmatch(op.SQLTemplate, -1)
	maxIdx := 0
	for _, m := range matches {
		idx := 0
		for i := 0; i < len(m[1]); i++ {
			idx = idx*10 + int(m[1][i]-'0')
		}
		if idx < 1 || idx > len(op.ParamOrder) {
			return fmt.Errorf("sql_template placeholder $%d out of range for param_order length %d", idx, len(op.ParamOrder))
		}
		if idx > maxIdx {
			maxIdx = idx
		}
	}
	if maxIdx != len(op.ParamOrder) {
		return fmt.Errorf("param_order length %d does not match highest placeholder $%d", len(op.ParamOrder), maxIdx)
	}
	for _, p := range op.ParamOrder {
		if p == "$tenant_id" || p == "$idempotency_key" {
			if p == "$idempotency_key" && op.Kind != PGOpMutation {
				return errors.New("$idempotency_key is only valid for mutations")
			}
			continue
		}
		if !argSet[p] {
			return fmt.Errorf("param_order entry %q not declared in input_schema.fields", p)
		}
	}
	if op.ApprovalCard != nil {
		if !pgArgNamePattern.MatchString(op.ApprovalCard.ResourceType) {
			return errors.New("approval_card.resource_type must be a valid identifier")
		}
		if !argSet[op.ApprovalCard.ResourceIDArg] {
			return fmt.Errorf("approval_card.resource_id_arg %q not in input_schema.fields", op.ApprovalCard.ResourceIDArg)
		}
		if op.ApprovalCard.HeadlineTemplate == "" || utf8.RuneCountInString(op.ApprovalCard.HeadlineTemplate) > 160 {
			return errors.New("approval_card.headline_template must be 1-160 chars")
		}
		for _, m := range pgTemplateTokenRe.FindAllStringSubmatch(op.ApprovalCard.HeadlineTemplate, -1) {
			tok := m[1]
			if strings.HasPrefix(tok, "arg.") || strings.HasPrefix(tok, "target.") || strings.HasPrefix(tok, "tenant.") || strings.HasPrefix(tok, "preflight.") {
				continue
			}
			return fmt.Errorf("approval_card.headline_template contains unsupported placeholder {%s}", tok)
		}
	}
	switch op.OutputSchema.Cardinality {
	case "zero_or_one", "exact_one", "bounded_list":
	default:
		return errors.New(`output_schema.cardinality must be "zero_or_one", "exact_one", or "bounded_list"`)
	}
	if len(op.OutputSchema.Columns) == 0 || len(op.OutputSchema.Columns) > PGMaxColumns {
		return fmt.Errorf("output_schema.columns must hold 1 to %d entries", PGMaxColumns)
	}
	colSet := make(map[string]bool, len(op.OutputSchema.Columns))
	colTypes := make(map[string]string, len(op.OutputSchema.Columns))
	for _, col := range op.OutputSchema.Columns {
		if !pgIdentPattern.MatchString(col.Name) {
			return fmt.Errorf("output column %q has invalid name", col.Name)
		}
		if colSet[col.Name] {
			return fmt.Errorf("duplicate output column %q", col.Name)
		}
		colSet[col.Name] = true
		colTypes[col.Name] = col.Type
		switch col.Type {
		case "int64", "int32", "bool":
		case "text":
			if col.MaxLen != nil && (*col.MaxLen < 1 || *col.MaxLen > 4096) {
				return fmt.Errorf("output column %q max_len must be 1..4096", col.Name)
			}
		default:
			return fmt.Errorf("output column %q has unsupported scalar type %q", col.Name, col.Type)
		}
	}
	if op.OutputSchema.StatusColumn != "" && !colSet[op.OutputSchema.StatusColumn] {
		return fmt.Errorf("output_schema.status_column %q not in output_schema.columns", op.OutputSchema.StatusColumn)
	}
	if op.OutputSchema.NewRevisionColumn != "" && !colSet[op.OutputSchema.NewRevisionColumn] {
		return fmt.Errorf("output_schema.new_revision_column %q not in output_schema.columns", op.OutputSchema.NewRevisionColumn)
	}
	if op.Kind == PGOpMutation {
		if op.OutputSchema.Cardinality != "exact_one" {
			return errors.New(`mutation output_schema.cardinality must be "exact_one"`)
		}
		if op.OutputSchema.StatusColumn == "" {
			return errors.New("mutation output_schema.status_column must be non-empty")
		}
		if colTypes[op.OutputSchema.StatusColumn] != "text" {
			return fmt.Errorf("mutation output_schema.status_column %q must have type \"text\"", op.OutputSchema.StatusColumn)
		}
		if len(op.OutputSchema.ConflictValues) == 0 {
			return errors.New("mutation output_schema.conflict_values must be non-empty")
		}
		if op.Preflight != nil && op.Preflight.ExpectedRevisionArg != "" {
			if !slices.Contains(op.ParamOrder, op.Preflight.ExpectedRevisionArg) {
				return fmt.Errorf("mutation param_order must contain preflight.expected_revision_arg %q", op.Preflight.ExpectedRevisionArg)
			}
			newRevCol := op.OutputSchema.NewRevisionColumn
			if newRevCol == "" {
				newRevCol = "new_revision"
			}
			revType, ok := colTypes[newRevCol]
			if !ok || (revType != "int64" && revType != "int32") {
				return fmt.Errorf("mutation output_schema column %q must exist with type \"int64\" or \"int32\"", newRevCol)
			}
		}
	}
	return nil
}

func validateLookupSQLPlaceholders(sqlStr string) error {
	var seen [4]bool
	matches := pgPlaceholderRe.FindAllStringSubmatch(sqlStr, -1)
	for _, m := range matches {
		idx := 0
		for i := 0; i < len(m[1]); i++ {
			idx = idx*10 + int(m[1][i]-'0')
		}
		if idx < 1 || idx > 3 {
			return fmt.Errorf("placeholder $%d out of range; expected $1, $2, and $3", idx)
		}
		seen[idx] = true
	}
	if !seen[1] || !seen[2] || !seen[3] {
		return errors.New("must reference placeholders $1, $2, and $3")
	}
	return nil
}

func validatePGTargetObject(obj PGTargetObject, opKind string) error {
	if obj.Kind != "view" && obj.Kind != "function" {
		return errors.New(`kind must be "view" or "function"`)
	}
	if opKind == PGOpMutation && obj.Kind != "function" {
		return errors.New(`mutation target_object.kind must be "function"`)
	}
	if !pgIdentPattern.MatchString(obj.Schema) || !pgIdentPattern.MatchString(obj.Name) || !pgIdentPattern.MatchString(obj.ExpectedOwner) {
		return errors.New("schema, name, and expected_owner must be lowercase PostgreSQL identifiers")
	}
	if !pgSHA256HexPattern.MatchString(obj.ExpectedObjectSHA256) {
		return errors.New("expected_object_sha256 must be 64 lowercase hex chars")
	}
	if obj.Kind == "function" && len(obj.ArgTypes) > PGMaxFields {
		return errors.New("arg_types exceeds max field count")
	}
	return nil
}

// CheckPGTargets verifies each target's schema invariants and that its read/exec
// credentials exist in creds with Gate "pg", matching db_user, and role_kind.
func CheckPGTargets(targets []PGTarget, creds []Credential) error {
	byID := make(map[string]Credential, len(creds))
	for _, c := range creds {
		byID[c.ID] = c
	}
	seen := make(map[string]bool, len(targets))
	for _, t := range targets {
		if seen[t.TargetID] {
			return fmt.Errorf("pg_target %q is a duplicate", t.TargetID)
		}
		seen[t.TargetID] = true
		if len(t.MAC) != 32 {
			return fmt.Errorf("pg_target %q has an empty or invalid MAC", t.TargetID)
		}
		if err := ValidatePGTarget(t); err != nil {
			return fmt.Errorf("pg_target %q: %w", t.TargetID, err)
		}
		readCred, ok := byID[t.Principals.ReadCredentialID]
		if !ok {
			return fmt.Errorf("pg_target %q: read_credential_id %q does not exist", t.TargetID, t.Principals.ReadCredentialID)
		}
		if readCred.Gate != "pg" || readCred.PGPrincipal == nil || readCred.PGPrincipal.RoleKind != PGRoleRead || readCred.PGPrincipal.DBUser != t.Principals.ReadDBUser {
			return fmt.Errorf("pg_target %q: read_credential_id %q must be a pg read credential for db_user %q", t.TargetID, readCred.ID, t.Principals.ReadDBUser)
		}
		execCred, ok := byID[t.Principals.ExecCredentialID]
		if !ok {
			return fmt.Errorf("pg_target %q: exec_credential_id %q does not exist", t.TargetID, t.Principals.ExecCredentialID)
		}
		if execCred.Gate != "pg" || execCred.PGPrincipal == nil || execCred.PGPrincipal.RoleKind != PGRoleExec || execCred.PGPrincipal.DBUser != t.Principals.ExecDBUser {
			return fmt.Errorf("pg_target %q: exec_credential_id %q must be a pg exec credential for db_user %q", t.TargetID, execCred.ID, t.Principals.ExecDBUser)
		}
	}
	return nil
}
