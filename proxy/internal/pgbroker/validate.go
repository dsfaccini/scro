package pgbroker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
	"github.com/jackc/pgx/v5/pgconn"
)

// Safe closed-enum broker error codes returned to MCP callers.
const (
	CodeInvalidRequest     = "SCRO_PG_INVALID_REQUEST"
	CodeUnavailable        = "SCRO_PG_UNAVAILABLE"
	CodeForbidden          = "SCRO_PG_PERMISSION_DENIED"
	CodeTargetDrift        = "SCRO_PG_TARGET_DRIFT"
	CodeRateLimited        = "SCRO_PG_RATE_LIMITED"
	CodeConflict           = "SCRO_PG_CONFLICT"
	CodePreconditionFailed = "SCRO_PG_PRECONDITION_FAILED"
	CodeOutcomeUnknown     = "SCRO_OUTCOME_UNKNOWN"
	CodePendingApproval    = "SCRO_PENDING_APPROVAL"
	CodeDenied             = "SCRO_PG_DENIED"
	CodeEndpoint           = "SCRO_PG_ENDPOINT_BLOCKED"
)

var tokenValuePattern = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// SafeError wraps a closed-enum code and safe message with zero raw DB detail.
type SafeError struct {
	Code    string
	Message string
}

func (e *SafeError) Error() string {
	return fmt.Sprintf("scro: [%s] %s", e.Code, e.Message)
}

func safeErr(code, msg string) *SafeError {
	return &SafeError{Code: code, Message: msg}
}

// ScalarKind identifies the typed value stored in a Scalar.
type ScalarKind uint8

const (
	ScalarNull ScalarKind = iota
	ScalarInt64
	ScalarInt32
	ScalarText
	ScalarBool
)

// Scalar is a strictly typed JSON/SQL scalar value used for validated arguments
// and projected output columns.
type Scalar struct {
	Kind  ScalarKind
	Int64 int64
	Int32 int32
	Text  string
	Bool  bool
}

// NullScalar returns a typed SQL/JSON null scalar.
func NullScalar() Scalar { return Scalar{Kind: ScalarNull} }

// Int64Scalar returns a typed int64 scalar.
func Int64Scalar(v int64) Scalar { return Scalar{Kind: ScalarInt64, Int64: v} }

// Int32Scalar returns a typed int32 scalar.
func Int32Scalar(v int32) Scalar { return Scalar{Kind: ScalarInt32, Int32: v} }

// TextScalar returns a typed text scalar.
func TextScalar(v string) Scalar { return Scalar{Kind: ScalarText, Text: v} }

// BoolScalar returns a typed boolean scalar.
func BoolScalar(v bool) Scalar { return Scalar{Kind: ScalarBool, Bool: v} }

// AsInt64 returns the integer value when s holds an int32 or int64.
func (s Scalar) AsInt64() (int64, bool) {
	switch s.Kind {
	case ScalarInt64:
		return s.Int64, true
	case ScalarInt32:
		return int64(s.Int32), true
	default:
		return 0, false
	}
}

// String renders s without Go type tags for headline templates and precondition checks.
func (s Scalar) String() string {
	switch s.Kind {
	case ScalarInt64:
		return strconv.FormatInt(s.Int64, 10)
	case ScalarInt32:
		return strconv.FormatInt(int64(s.Int32), 10)
	case ScalarText:
		return s.Text
	case ScalarBool:
		return strconv.FormatBool(s.Bool)
	default:
		return ""
	}
}

// MarshalJSON serializes s to its strict JSON representation.
func (s Scalar) MarshalJSON() ([]byte, error) {
	switch s.Kind {
	case ScalarInt64:
		return json.Marshal(s.Int64)
	case ScalarInt32:
		return json.Marshal(s.Int32)
	case ScalarText:
		return json.Marshal(s.Text)
	case ScalarBool:
		return json.Marshal(s.Bool)
	default:
		return []byte("null"), nil
	}
}

// DriverValue converts s at the pgx.Tx.Query parameter boundary.
func (s Scalar) DriverValue() any {
	switch s.Kind {
	case ScalarInt64:
		return s.Int64
	case ScalarInt32:
		return s.Int32
	case ScalarText:
		return s.Text
	case ScalarBool:
		return s.Bool
	default:
		return nil
	}
}

// FieldValue pairs a declared argument or output column name with its typed Scalar.
type FieldValue struct {
	Name  string
	Value Scalar
}

// ProjectedRow holds a strictly projected output row in declared column order.
type ProjectedRow struct {
	Fields []FieldValue
}

// Get looks up a field by column name.
func (r ProjectedRow) Get(name string) (Scalar, bool) {
	for _, f := range r.Fields {
		if f.Name == name {
			return f.Value, true
		}
	}
	return NullScalar(), false
}

// MarshalJSON encodes r as a JSON object preserving declared field order.
func (r ProjectedRow) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, f := range r.Fields {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(f.Name)
		if err != nil {
			return nil, err
		}
		vb, err := f.Value.MarshalJSON()
		if err != nil {
			return nil, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// ValidatedArgs stores strictly validated operation arguments.
type ValidatedArgs struct {
	Fields   []FieldValue
	ArgTypes map[string]string
	IdemKey  string
}

// Get looks up a validated argument by name.
func (a ValidatedArgs) Get(name string) (Scalar, bool) {
	for _, f := range a.Fields {
		if f.Name == name {
			return f.Value, true
		}
	}
	return NullScalar(), false
}

// MarshalJSON encodes validated arguments as a canonical JSON object.
func (a ValidatedArgs) MarshalJSON() ([]byte, error) {
	return (ProjectedRow{Fields: a.Fields}).MarshalJSON()
}

// MapPgError converts any PostgreSQL driver error to a safe closed-enum error
// without leaking raw SQL, schema names, or server diagnostic strings.
func MapPgError(err error) *SafeError {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501":
			return safeErr(CodeForbidden, "database role denied permission for this operation")
		case "28P01", "28000":
			return safeErr(CodeUnavailable, "database authentication refused")
		case "40001", "40P01":
			return safeErr(CodeConflict, "database transaction conflict; retry after checking status")
		case "57014":
			return safeErr(CodeConflict, "operation exceeded its database timeout")
		default:
			return safeErr(CodeUnavailable, "database operation failed safely")
		}
	}
	if errors.Is(err, ErrEndpointBlocked) {
		return safeErr(CodeEndpoint, "database endpoint is blocked by network policy")
	}
	return safeErr(CodeUnavailable, "database connection or protocol failed")
}

// ValidateAndExtractArgs strictly validates caller JSON arguments against op.InputSchema,
// rejecting extra fields, duplicate keys, missing required fields, type coercion, and out-of-range values.
func ValidateAndExtractArgs(op store.PGOperation, rawJSON json.RawMessage) (ValidatedArgs, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	canon, err := webauthn.CanonicalObject(trimmed)
	if err != nil {
		return ValidatedArgs{}, safeErr(CodeInvalidRequest, "arguments must be a canonical JSON object without duplicate keys")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(canon, &rawMap); err != nil || rawMap == nil {
		return ValidatedArgs{}, safeErr(CodeInvalidRequest, "arguments must be a JSON object")
	}
	declared := make(map[string]store.PGInputField, len(op.InputSchema.Fields))
	for _, f := range op.InputSchema.Fields {
		declared[f.Name] = f
	}
	for k := range rawMap {
		if _, ok := declared[k]; !ok {
			return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("unexpected argument %q", k))
		}
	}
	fields := make([]FieldValue, 0, len(op.InputSchema.Fields))
	argTypes := make(map[string]string, len(op.InputSchema.Fields))
	var idemKey string
	for _, f := range op.InputSchema.Fields {
		rawVal, present := rawMap[f.Name]
		if !present {
			if f.OptionalClientToken {
				continue
			}
			return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("missing required argument %q", f.Name))
		}
		argTypes[f.Name] = f.Type
		switch f.Type {
		case "int64", "int32":
			n, ok := parseStrictJSONInt(rawVal)
			if !ok {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q must be an integer", f.Name))
			}
			if f.Type == "int32" && (n < math.MinInt32 || n > math.MaxInt32) {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q exceeds int32 range", f.Name))
			}
			if f.Min != nil && n < *f.Min {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q is below minimum", f.Name))
			}
			if f.Max != nil && n > *f.Max {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q exceeds maximum", f.Name))
			}
			if f.Type == "int32" {
				fields = append(fields, FieldValue{Name: f.Name, Value: Int32Scalar(int32(n))})
			} else {
				fields = append(fields, FieldValue{Name: f.Name, Value: Int64Scalar(n)})
			}
		case "text", "token":
			s, ok := parseStrictJSONString(rawVal)
			if !ok {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q must be a string", f.Name))
			}
			if f.MinLen != nil && len(s) < *f.MinLen {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q is too short", f.Name))
			}
			if f.MaxLen != nil && len(s) > *f.MaxLen {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q is too long", f.Name))
			}
			if f.Type == "token" && !tokenValuePattern.MatchString(s) {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q has invalid token characters", f.Name))
			}
			fields = append(fields, FieldValue{Name: f.Name, Value: TextScalar(s)})
			if f.Name == "idempotency_key" {
				idemKey = s
			}
		case "bool":
			b, ok := parseStrictJSONBool(rawVal)
			if !ok {
				return ValidatedArgs{}, safeErr(CodeInvalidRequest, fmt.Sprintf("argument %q must be a boolean", f.Name))
			}
			fields = append(fields, FieldValue{Name: f.Name, Value: BoolScalar(b)})
		default:
			return ValidatedArgs{}, safeErr(CodeInvalidRequest, "unsupported argument schema type")
		}
	}
	return ValidatedArgs{Fields: fields, ArgTypes: argTypes, IdemKey: idemKey}, nil
}

func parseStrictJSONInt(raw json.RawMessage) (int64, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s[0] == '"' || strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func parseStrictJSONString(raw json.RawMessage) (string, bool) {
	s := bytes.TrimSpace(raw)
	if len(s) < 2 || s[0] != '"' {
		return "", false
	}
	var out string
	if err := json.Unmarshal(s, &out); err != nil {
		return "", false
	}
	return out, true
}

func parseStrictJSONBool(raw json.RawMessage) (bool, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "true" {
		return true, true
	}
	if s == "false" {
		return false, true
	}
	return false, false
}

// DeriveIdempotencyKey computes the deterministic retry-stable key when omitted by caller.
func DeriveIdempotencyKey(tenantID, targetID, operationID string, args ValidatedArgs) (string, error) {
	raw, err := args.MarshalJSON()
	if err != nil {
		return "", err
	}
	canon, err := webauthn.CanonicalObject(raw)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("scro/pg/idem\x00"))
	h.Write([]byte(tenantID))
	h.Write([]byte{0})
	h.Write([]byte(targetID))
	h.Write([]byte{0})
	h.Write([]byte(operationID))
	h.Write([]byte{0})
	h.Write(canon)
	sum := h.Sum(nil)
	return "idem_" + hex.EncodeToString(sum[:16]), nil
}

// RenderHeadline substitutes safe placeholders ({arg.*}, {target.*}, {tenant.*}, {preflight.*})
// into op.ApprovalCard.HeadlineTemplate.
func RenderHeadline(target store.PGTarget, op store.PGOperation, tenant store.PGTenantEntry, args ValidatedArgs, preflightRow *ProjectedRow) string {
	if op.ApprovalCard == nil || op.ApprovalCard.HeadlineTemplate == "" {
		return fmt.Sprintf("%s · %s / %s", op.OperationID, target.Environment, tenant.DisplayName)
	}
	out := op.ApprovalCard.HeadlineTemplate
	replace := func(k, v string) {
		out = strings.ReplaceAll(out, "{"+k+"}", v)
	}
	replace("target.id", target.TargetID)
	replace("target.environment", target.Environment)
	replace("tenant.id", tenant.TenantID)
	replace("tenant.display_name", tenant.DisplayName)
	for _, f := range args.Fields {
		replace("arg."+f.Name, f.Value.String())
	}
	if preflightRow != nil {
		for _, f := range preflightRow.Fields {
			replace("preflight."+f.Name, f.Value.String())
			if n, ok := f.Value.AsInt64(); ok {
				replace("preflight."+f.Name+"_plus_1", strconv.FormatInt(n+1, 10))
			}
		}
	}
	return out
}

// ProjectOutputRow validates and projects a single row strictly to op.OutputSchema.
func ProjectOutputRow(op store.PGOperation, colNames []string, values []any) (ProjectedRow, error) {
	if len(values) != len(colNames) {
		return ProjectedRow{}, safeErr(CodeTargetDrift, "column count mismatch in query output")
	}
	idxByName := make(map[string]int, len(colNames))
	for i, name := range colNames {
		idxByName[name] = i
	}
	fields := make([]FieldValue, 0, len(op.OutputSchema.Columns))
	for _, col := range op.OutputSchema.Columns {
		idx, ok := idxByName[col.Name]
		if !ok {
			return ProjectedRow{}, safeErr(CodeTargetDrift, fmt.Sprintf("missing declared output column %q", col.Name))
		}
		v := values[idx]
		if v == nil {
			fields = append(fields, FieldValue{Name: col.Name, Value: NullScalar()})
			continue
		}
		switch col.Type {
		case "int64":
			switch x := v.(type) {
			case int64:
				fields = append(fields, FieldValue{Name: col.Name, Value: Int64Scalar(x)})
			case int32:
				fields = append(fields, FieldValue{Name: col.Name, Value: Int64Scalar(int64(x))})
			default:
				return ProjectedRow{}, safeErr(CodeTargetDrift, fmt.Sprintf("output column %q type mismatch", col.Name))
			}
		case "int32":
			switch x := v.(type) {
			case int32:
				fields = append(fields, FieldValue{Name: col.Name, Value: Int32Scalar(x)})
			case int64:
				if x < math.MinInt32 || x > math.MaxInt32 {
					return ProjectedRow{}, safeErr(CodeTargetDrift, fmt.Sprintf("output column %q overflows int32", col.Name))
				}
				fields = append(fields, FieldValue{Name: col.Name, Value: Int32Scalar(int32(x))})
			default:
				return ProjectedRow{}, safeErr(CodeTargetDrift, fmt.Sprintf("output column %q type mismatch", col.Name))
			}
		case "text":
			s, ok := v.(string)
			if !ok {
				return ProjectedRow{}, safeErr(CodeTargetDrift, fmt.Sprintf("output column %q type mismatch", col.Name))
			}
			if col.MaxLen != nil && len(s) > *col.MaxLen {
				return ProjectedRow{}, safeErr(CodeTargetDrift, fmt.Sprintf("output column %q exceeds max_len", col.Name))
			}
			fields = append(fields, FieldValue{Name: col.Name, Value: TextScalar(s)})
		case "bool":
			b, ok := v.(bool)
			if !ok {
				return ProjectedRow{}, safeErr(CodeTargetDrift, fmt.Sprintf("output column %q type mismatch", col.Name))
			}
			fields = append(fields, FieldValue{Name: col.Name, Value: BoolScalar(b)})
		default:
			return ProjectedRow{}, safeErr(CodeTargetDrift, "unsupported output column type")
		}
	}
	return ProjectedRow{Fields: fields}, nil
}
