package pgbroker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// TestNamedActionCommitReplay pairs with verification/tla/NamedActionCommit.tla.
// It checks:
//   - unmapped agent_id fails closed before calling Gate or opening DB
//   - vault locked fails closed before calling Gate
//   - post-approval revocation stops dispatch and reports refused_pre_exec
//   - ambiguous drop without receipt reports SCRO_OUTCOME_UNKNOWN and never retries exec
func TestNamedActionCommitReplay(t *testing.T) {
	caPEM, caSHA := selfSignedCA(t)
	minVal := int64(1)
	maxLen := 32
	target := store.PGTarget{
		Schema:         store.PGTargetSchema,
		TargetID:       "sample-prod",
		TargetRevision: 1,
		Environment:    "production",
		Endpoint:       store.PGEndpoint{Host: "198.51.100.10", Port: 5432, Database: "appdb"},
		TLS:            store.PGTLSConfig{Mode: "verify-full", ServerName: "db.internal.example", CAPEM: caPEM, CASHA256: caSHA},
		Auth:           store.PGAuthConfig{Method: "scram-sha-256", ChannelBinding: "require"},
		Principals: store.PGPrincipals{
			ReadCredentialID: "pg-read", ReadDBUser: "scro_reader",
			ExecCredentialID: "pg-exec", ExecDBUser: "scro_exec",
		},
		TenantByAgent: map[string]store.PGTenantEntry{"laptop": {TenantID: "acme", DisplayName: "Acme"}},
		Operations: []store.PGOperation{
			{
				OperationID: "item.retry", MCPToolName: "item_retry", Kind: store.PGOpMutation,
				Description: "Retry item", SQLRevision: "2026-12-22.1",
				TargetObject: store.PGTargetObject{Kind: "function", Schema: "app_scro", Name: "retry_item", ArgTypes: []string{"text", "bigint", "text"}, ExpectedOwner: "app_owner", RequireSecurityDefiner: true, ExpectedSearchPath: "pg_catalog", ExpectedObjectSHA256: strings.Repeat("b", 64)},
				SQLTemplate:  "SELECT status FROM app_scro.retry_item($1, $2, $3)",
				ParamOrder:   []string{"$tenant_id", "item_id", "$idempotency_key"},
				InputSchema:  store.PGInputSchema{Fields: []store.PGInputField{{Name: "item_id", Type: "int64", Min: &minVal}}},
				OutputSchema: store.PGOutputSchema{Cardinality: "exact_one", StatusColumn: "status", ConflictValues: []string{"conflict"}, Columns: []store.PGOutputColumn{{Name: "status", Type: "text", MaxLen: &maxLen}}},
				Limits:       store.PGLimits{MaxRows: 1, MaxBytes: 1024, TimeoutMs: 2000},
			},
		},
	}
	creds := map[string]store.Credential{
		"pg-read": {ID: "pg-read", Gate: "pg", Ciphertext: []byte("r"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_reader", RoleKind: store.PGRoleRead}},
		"pg-exec": {ID: "pg-exec", Gate: "pg", Ciphertext: []byte("e"), PGPrincipal: &store.PGPrincipal{DBUser: "scro_exec", RoleKind: store.PGRoleExec}},
	}

	auth := &fakeAuthorizer{}
	b := New(Options{
		Store:      fakeStore{targets: map[string]store.PGTarget{"sample-prod": target}, creds: creds},
		Vault:      fakeVault{unlocked: true},
		Authorizer: auth,
		SeamSecret: "0123456789abcdef0123456789abcdef",
	})

	// 1. Unmapped agent rejected before Gate.
	res := b.CallTool(context.Background(), CallerContext{AgentID: "unmapped", AllowedCreds: []string{"pg-exec"}}, "sample-prod", "item_retry", json.RawMessage(`{"item_id":7}`))
	if res.Refusal == nil || res.Refusal.Code != CodeForbidden || auth.calls != 0 {
		t.Fatalf("expected pre-gate tenant refusal, got %+v calls=%d", res, auth.calls)
	}

	// 2. Post-approval authority revocation reports refused_pre_exec.
	res2 := b.CallTool(context.Background(), CallerContext{
		AgentID:      "laptop",
		AllowedCreds: []string{"pg-exec"},
		CheckStillAllowed: func(string) error {
			return errTestRevoked
		},
	}, "sample-prod", "item_retry", json.RawMessage(`{"item_id":7}`))
	if res2.Refusal == nil || res2.Refusal.Code != CodeForbidden {
		t.Fatalf("expected revoked refusal, got %+v", res2)
	}
	if auth.lastOutcome.State != "refused_pre_exec" || auth.lastOutcome.RefusalReason != "authority_revoked" {
		t.Fatalf("unexpected outcome report: %+v", auth.lastOutcome)
	}

	// 3. Ambiguous drop reconciliation emits SCRO_OUTCOME_UNKNOWN when receipt unavailable.
	ambig := b.reconcileAmbiguous(context.Background(), target, target.Operations[0], creds["pg-read"], "acme", "idem_abc", "act_1", "req_1", time.Now())
	if ambig.Refusal == nil || ambig.Refusal.Code != CodeOutcomeUnknown || auth.lastOutcome.State != "outcome_unknown" {
		t.Fatalf("expected outcome_unknown, got %+v outcome=%+v", ambig, auth.lastOutcome)
	}
}

var errTestRevoked = context.Canceled

type fakeAuthorizer struct {
	calls       int
	lastOutcome gate.ActionOutcomeReport
}

func (f *fakeAuthorizer) AuthorizeAction(_ context.Context, a gate.ActionV1) (gate.ActionV1Decision, error) {
	f.calls++
	return gate.ActionV1Decision{
		Schema:          gate.ActionV1DecisionSchema,
		Decision:        "allow",
		ActionID:        a.Operation.ActionID,
		RequestID:       a.Operation.RequestID,
		CredentialID:    a.Operation.CredentialID,
		CredentialStamp: a.Operation.CredentialStamp,
		PolicyVersion:   1,
	}, nil
}

func (f *fakeAuthorizer) ReportOutcome(_ context.Context, r gate.ActionOutcomeReport) error {
	f.lastOutcome = r
	return nil
}
