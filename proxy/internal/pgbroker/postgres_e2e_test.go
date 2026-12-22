//go:build e2e

package pgbroker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestLivePostgres17EndToEnd(t *testing.T) {
	targetFile := os.Getenv("SCRO_E2E_PG_TARGET_FILE")
	container := os.Getenv("SCRO_E2E_PG_CONTAINER")
	if targetFile == "" {
		t.Skip("SCRO_E2E_PG_TARGET_FILE not set")
	}
	raw, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatalf("read target file: %v", err)
	}
	var target store.PGTarget
	if err := json.Unmarshal(raw, &target); err != nil {
		t.Fatalf("unmarshal target: %v", err)
	}
	if err := store.ValidatePGTarget(target); err != nil {
		t.Fatalf("ValidatePGTarget: %v", err)
	}

	creds := map[string]store.Credential{
		target.Principals.ReadCredentialID: {
			ID:          target.Principals.ReadCredentialID,
			Gate:        "pg",
			Ciphertext:  []byte("reader_test_pw_only"),
			PGPrincipal: &store.PGPrincipal{DBUser: target.Principals.ReadDBUser, RoleKind: store.PGRoleRead},
		},
		target.Principals.ExecCredentialID: {
			ID:          target.Principals.ExecCredentialID,
			Gate:        "pg",
			Ciphertext:  []byte("exec_test_pw_only"),
			PGPrincipal: &store.PGPrincipal{DBUser: target.Principals.ExecDBUser, RoleKind: store.PGRoleExec},
		},
	}

	vault := &liveTestVault{
		unlocked: true,
		secrets: map[string][]byte{
			target.Principals.ReadCredentialID: []byte("reader_test_pw_only"),
			target.Principals.ExecCredentialID: []byte("exec_test_pw_only"),
		},
	}
	auth := &liveTestAuthorizer{allowMutation: false}
	b := New(Options{
		Store:             fakeStore{targets: map[string]store.PGTarget{target.TargetID: target}, creds: creds},
		Vault:             vault,
		Authorizer:        auth,
		SeamSecret:        "0123456789abcdef0123456789abcdef",
		AllowLoopbackTest: true,
	})
	caller := CallerContext{
		AgentID:      "laptop-claude",
		TokenID:      "tok_e2e",
		AgentAddr:    "203.0.113.10",
		AllowedCreds: []string{target.Principals.ReadCredentialID, target.Principals.ExecCredentialID},
	}

	// 1. Read job_status(742) over verified TLS + SCRAM-SHA-256.
	statusRes := b.CallTool(context.Background(), caller, target.TargetID, "job_status", json.RawMessage(`{"job_id":742}`))
	if statusRes.Refusal != nil {
		t.Fatalf("job_status(742) refused: %v", statusRes.Refusal)
	}
	statusJSON := statusRes.Structured
	t.Logf("job_status(742) = %s", statusJSON)
	if strings.Contains(string(statusJSON), "CANARY_") {
		t.Fatalf("canary leaked in job_status: %s", statusJSON)
	}
	var statusPayload struct {
		Found bool `json:"found"`
		Row   struct {
			State    string `json:"state"`
			Revision int64  `json:"revision"`
			Attempt  int32  `json:"attempt"`
		} `json:"row"`
	}
	if err := json.Unmarshal(statusJSON, &statusPayload); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !statusPayload.Found || statusPayload.Row.State != "failed" || statusPayload.Row.Revision != 2 || statusPayload.Row.Attempt != 2 {
		t.Fatalf("unexpected row: %+v", statusPayload)
	}

	// 2. Cross-tenant isolation: job 901 belongs to tenant 'beta', invisible to acme.
	crossRes := b.CallTool(context.Background(), caller, target.TargetID, "job_status", json.RawMessage(`{"job_id":901}`))
	var crossPayload struct {
		Found bool `json:"found"`
	}
	if crossRes.Refusal != nil || json.Unmarshal(crossRes.Structured, &crossPayload) != nil || crossPayload.Found {
		t.Fatalf("expected job 901 invisible to tenant acme, got %+v %s", crossRes, crossRes.Structured)
	}

	// 3. Stale expected_revision refused pre-hold with SCRO_PG_CONFLICT (no Gate call).
	callsBefore := auth.calls
	staleRes := b.CallTool(context.Background(), caller, target.TargetID, "job_retry", json.RawMessage(`{"job_id":742,"expected_revision":99}`))
	if staleRes.Refusal == nil || staleRes.Refusal.Code != CodeConflict || auth.calls != callsBefore {
		t.Fatalf("expected pre-hold SCRO_PG_CONFLICT with 0 gate calls, got %+v calls=%d/%d", staleRes, auth.calls, callsBefore)
	}
	t.Logf("REFUSAL_CONFLICT=%s", staleRes.Refusal.Error())

	// 4. Pending approval returns SCRO_PENDING_APPROVAL with exact headline.
	pendRes := b.CallTool(context.Background(), caller, target.TargetID, "job_retry", json.RawMessage(`{"job_id":742,"expected_revision":2}`))
	if !pendRes.PendingApproval || pendRes.Refusal == nil || pendRes.Refusal.Code != CodePendingApproval {
		t.Fatalf("expected SCRO_PENDING_APPROVAL, got %+v", pendRes)
	}
	wantHeadline := "Retry failed job 742 · production / Acme · attempt 2 → 3 · once"
	if auth.lastAction.Operation.DisplayEffect != wantHeadline {
		t.Fatalf("headline = %q, want %q", auth.lastAction.Operation.DisplayEffect, wantHeadline)
	}
	t.Logf("REFUSAL_PENDING=%s", pendRes.Refusal.Error())

	// 5. Simulated post-send drop WITH receipt lookup reconciles cleanly (1 commit, 0 double write).
	auth.allowMutation = true
	dropOnce := true
	b.opts.SimulatePostSendDrop = func(context.Context, store.PGTarget, store.PGOperation) bool {
		if dropOnce {
			dropOnce = false
			return true
		}
		return false
	}
	retryRes := b.CallTool(context.Background(), caller, target.TargetID, "job_retry", json.RawMessage(`{"job_id":742,"expected_revision":2}`))
	if retryRes.Refusal != nil {
		t.Fatalf("reconciled job_retry failed: %v", retryRes.Refusal)
	}
	if auth.lastOutcome.State != "succeeded_reconciled" {
		t.Fatalf("expected succeeded_reconciled, got %+v", auth.lastOutcome)
	}
	var retryPayload struct {
		NewAttempt  int32 `json:"new_attempt"`
		NewRevision int64 `json:"new_revision"`
	}
	if err := json.Unmarshal(retryRes.Structured, &retryPayload); err != nil || retryPayload.NewAttempt != 3 || retryPayload.NewRevision != 3 {
		t.Fatalf("unexpected retry result: %s err=%v", retryRes.Structured, err)
	}

	// Verify exactly 1 outbox row in Postgres.
	if container != "" {
		out, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-tAc", "SELECT count(*) FROM app_core.job_outbox").Output()
		if err != nil {
			t.Fatalf("count outbox: %v", err)
		}
		if strings.TrimSpace(string(out)) != "1" {
			t.Fatalf("expected 1 outbox row, got %q", strings.TrimSpace(string(out)))
		}
	}

	// 6. Simulated ambiguous drop with receipt lookup disabled reports SCRO_OUTCOME_UNKNOWN.
	noLookupTarget := target.Clone()
	noLookupTarget.Operations[1].Idempotency = nil
	ambigRes := b.reconcileAmbiguous(context.Background(), noLookupTarget, noLookupTarget.Operations[1], creds[target.Principals.ReadCredentialID], "acme", "idem_missing", "act_amb", "req_amb", b.opts.Now())
	if ambigRes.Refusal == nil || ambigRes.Refusal.Code != CodeOutcomeUnknown {
		t.Fatalf("expected SCRO_OUTCOME_UNKNOWN, got %+v", ambigRes)
	}
	t.Logf("REFUSAL_OUTCOME_UNKNOWN=%s", ambigRes.Refusal.Error())

	// 7. Rogue plaintext TCP server rejected before sending credentials.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr == nil {
			// Reply 'N' (SSL refused) to SSLRequest.
			buf := make([]byte, 8)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("N"))
			_ = c.Close()
		}
	}()
	rogueTarget := target.Clone()
	rogueTarget.Endpoint.Port = ln.Addr().(*net.TCPAddr).Port
	rogueBroker := New(Options{
		Store:             fakeStore{targets: map[string]store.PGTarget{target.TargetID: rogueTarget}, creds: creds},
		Vault:             vault,
		Authorizer:        auth,
		SeamSecret:        "0123456789abcdef0123456789abcdef",
		AllowLoopbackTest: true,
	})
	rogueRes := rogueBroker.CallTool(context.Background(), caller, rogueTarget.TargetID, "job_status", json.RawMessage(`{"job_id":742}`))
	if rogueRes.Refusal == nil {
		t.Fatal("expected rogue plaintext server to be rejected")
	}

	// 8. Mid-hold row revision bump caught by post-approval preflight re-check before exec connect.
	if container != "" {
		// Insert a fresh failed job (job_id=801, revision=1, attempt=1).
		seedSQL := `INSERT INTO app_core.jobs (tenant_id, job_id, state, attempt, max_attempts, revision, payload_secret, raw_error) VALUES ('acme', 801, 'failed', 1, 5, 1, 'CANARY_PREFLIGHT', 'CANARY_PREFLIGHT_ERR')`
		if out, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-c", seedSQL).CombinedOutput(); err != nil {
			t.Fatalf("seed job 801: %v %s", err, out)
		}
		bumpedOnce := false
		authBump := &hookLiveAuthorizer{
			onAllow: func() {
				if bumpedOnce {
					return
				}
				bumpedOnce = true
				_ = exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-c",
					"UPDATE app_core.jobs SET revision = 2 WHERE tenant_id = 'acme' AND job_id = 801").Run()
			},
		}
		bBump := New(Options{
			Store:             fakeStore{targets: map[string]store.PGTarget{target.TargetID: target}, creds: creds},
			Vault:             vault,
			Authorizer:        authBump,
			SeamSecret:        "0123456789abcdef0123456789abcdef",
			AllowLoopbackTest: true,
		})
		bumpRes := bBump.CallTool(context.Background(), caller, target.TargetID, "job_retry", json.RawMessage(`{"job_id":801,"expected_revision":1}`))
		if bumpRes.Refusal == nil || bumpRes.Refusal.Code != CodeConflict || authBump.lastOutcome.State != "conflict" {
			t.Fatalf("expected post-hold preflight SCRO_PG_CONFLICT, got %+v outcome=%+v", bumpRes, authBump.lastOutcome)
		}
		outCnt, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-tAc",
			"SELECT count(*) FROM app_core.job_outbox WHERE job_id = 801").Output()
		if err != nil || strings.TrimSpace(string(outCnt)) != "0" {
			t.Fatalf("expected 0 outbox rows for job 801, got %q err=%v", strings.TrimSpace(string(outCnt)), err)
		}
	}

	// 9. Defective mutation function returning bad new_revision or conflict status is rolled back before COMMIT.
	if container != "" {
		badFnSQL := `
CREATE OR REPLACE FUNCTION app_scro.retry_job_bad_rev(
  p_tenant_id text, p_job_id bigint, p_expected_revision bigint, p_idem_key text
) RETURNS TABLE(status text, job_id bigint, previous_attempt int, new_attempt int, new_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO app_core.job_outbox (tenant_id, job_id, attempt, idempotency_key)
    VALUES (p_tenant_id, p_job_id, 99, p_idem_key);
  RETURN QUERY SELECT 'enqueued'::text, p_job_id, 1::int, 2::int, (p_expected_revision + 99)::bigint;
END;
$$;
ALTER FUNCTION app_scro.retry_job_bad_rev(text, bigint, bigint, text) OWNER TO app_owner;
REVOKE ALL ON FUNCTION app_scro.retry_job_bad_rev(text, bigint, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_scro.retry_job_bad_rev(text, bigint, bigint, text) TO scro_jobs_retry_exec;
`
		if out, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-c", badFnSQL).CombinedOutput(); err != nil {
			t.Fatalf("create bad fn: %v %s", err, out)
		}
		badFnDef, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-tA", "-c",
			"SELECT pg_catalog.pg_get_functiondef(pg_catalog.to_regprocedure('app_scro.retry_job_bad_rev(text, bigint, bigint, text)'))").Output()
		if err != nil {
			t.Fatalf("hash bad fn: %v", err)
		}
		badSum := sha256.Sum256([]byte(strings.TrimSuffix(string(badFnDef), "\n")))
		badTarget := target.Clone()
		badTarget.Operations[1].OperationID = "job.retry_bad"
		badTarget.Operations[1].MCPToolName = "job_retry_bad"
		badTarget.Operations[1].TargetObject.Name = "retry_job_bad_rev"
		badTarget.Operations[1].TargetObject.ExpectedObjectSHA256 = hex.EncodeToString(badSum[:])
		badTarget.Operations[1].SQLTemplate = "SELECT status, job_id, previous_attempt, new_attempt, new_revision FROM app_scro.retry_job_bad_rev($1, $2, $3, $4)"
		badTarget.Operations[1].Idempotency = nil
		authBad := &liveTestAuthorizer{allowMutation: true}
		bBad := New(Options{
			Store:             fakeStore{targets: map[string]store.PGTarget{target.TargetID: badTarget}, creds: creds},
			Vault:             vault,
			Authorizer:        authBad,
			SeamSecret:        "0123456789abcdef0123456789abcdef",
			AllowLoopbackTest: true,
		})
		badRes := bBad.CallTool(context.Background(), caller, badTarget.TargetID, "job_retry_bad", json.RawMessage(`{"job_id":801,"expected_revision":2}`))
		if badRes.Refusal == nil || badRes.Refusal.Code != CodeConflict || authBad.lastOutcome.RefusalReason != "post_exec_revision_mismatch" {
			t.Fatalf("expected post_exec_revision_mismatch rollback, got %+v outcome=%+v", badRes, authBad.lastOutcome)
		}
		outCnt, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-tAc",
			"SELECT count(*) FROM app_core.job_outbox WHERE job_id = 801 AND attempt = 99").Output()
		if err != nil || strings.TrimSpace(string(outCnt)) != "0" {
			t.Fatalf("expected rolled-back bad mutation to commit 0 outbox rows, got %q err=%v", strings.TrimSpace(string(outCnt)), err)
		}

		// Conflict status returned after a side-effect write must also roll back before COMMIT.
		confFnSQL := `
CREATE OR REPLACE FUNCTION app_scro.retry_job_conflict(
  p_tenant_id text, p_job_id bigint, p_expected_revision bigint, p_idem_key text
) RETURNS TABLE(status text, job_id bigint, previous_attempt int, new_attempt int, new_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO app_core.job_outbox (tenant_id, job_id, attempt, idempotency_key)
    VALUES (p_tenant_id, p_job_id, 88, p_idem_key);
  RETURN QUERY SELECT 'conflict'::text, p_job_id, 1::int, 2::int, (p_expected_revision + 1)::bigint;
END;
$$;
ALTER FUNCTION app_scro.retry_job_conflict(text, bigint, bigint, text) OWNER TO app_owner;
REVOKE ALL ON FUNCTION app_scro.retry_job_conflict(text, bigint, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_scro.retry_job_conflict(text, bigint, bigint, text) TO scro_jobs_retry_exec;
`
		if out, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-c", confFnSQL).CombinedOutput(); err != nil {
			t.Fatalf("create conflict fn: %v %s", err, out)
		}
		confFnDef, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-tA", "-c",
			"SELECT pg_catalog.pg_get_functiondef(pg_catalog.to_regprocedure('app_scro.retry_job_conflict(text, bigint, bigint, text)'))").Output()
		if err != nil {
			t.Fatalf("hash conflict fn: %v", err)
		}
		confSum := sha256.Sum256([]byte(strings.TrimSuffix(string(confFnDef), "\n")))
		confTarget := target.Clone()
		confTarget.Operations[1].OperationID = "job.retry_conf"
		confTarget.Operations[1].MCPToolName = "job_retry_conf"
		confTarget.Operations[1].TargetObject.Name = "retry_job_conflict"
		confTarget.Operations[1].TargetObject.ExpectedObjectSHA256 = hex.EncodeToString(confSum[:])
		confTarget.Operations[1].SQLTemplate = "SELECT status, job_id, previous_attempt, new_attempt, new_revision FROM app_scro.retry_job_conflict($1, $2, $3, $4)"
		confTarget.Operations[1].Idempotency = nil
		authConf := &liveTestAuthorizer{allowMutation: true}
		bConf := New(Options{
			Store:             fakeStore{targets: map[string]store.PGTarget{target.TargetID: confTarget}, creds: creds},
			Vault:             vault,
			Authorizer:        authConf,
			SeamSecret:        "0123456789abcdef0123456789abcdef",
			AllowLoopbackTest: true,
		})
		confRes := bConf.CallTool(context.Background(), caller, confTarget.TargetID, "job_retry_conf", json.RawMessage(`{"job_id":801,"expected_revision":2}`))
		if confRes.Refusal == nil || confRes.Refusal.Code != CodeConflict || authConf.lastOutcome.RefusalReason != "conflict" {
			t.Fatalf("expected conflict status rollback, got %+v outcome=%+v", confRes, authConf.lastOutcome)
		}
		confCnt, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-tAc",
			"SELECT count(*) FROM app_core.job_outbox WHERE job_id = 801 AND attempt = 88").Output()
		if err != nil || strings.TrimSpace(string(confCnt)) != "0" {
			t.Fatalf("expected rolled-back conflict mutation to commit 0 outbox rows, got %q err=%v", strings.TrimSpace(string(confCnt)), err)
		}
	}

	// 10. Live CREATE OR REPLACE VIEW triggers SCRO_PG_TARGET_DRIFT.
	if container != "" {
		cmd := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-d", "appdb", "-c",
			"CREATE OR REPLACE VIEW app_scro.v_jobs_status AS SELECT tenant_id, job_id, state, attempt, max_attempts, revision FROM app_core.jobs WHERE true")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("alter view: %v %s", err, out)
		}
		driftRes := b.CallTool(context.Background(), caller, target.TargetID, "job_status", json.RawMessage(`{"job_id":742}`))
		if driftRes.Refusal == nil || driftRes.Refusal.Code != CodeTargetDrift {
			t.Fatalf("expected SCRO_PG_TARGET_DRIFT after live view change, got %+v", driftRes)
		}
		t.Logf("REFUSAL_DRIFT=%s", driftRes.Refusal.Error())
	}
}

type liveTestVault struct {
	unlocked bool
	secrets  map[string][]byte
}

func (v *liveTestVault) Unlocked() bool { return v.unlocked }
func (v *liveTestVault) OpenSecret(c store.Credential) ([]byte, error) {
	s := v.secrets[c.ID]
	out := make([]byte, len(s))
	copy(out, s)
	return out, nil
}

type liveTestAuthorizer struct {
	allowMutation bool
	calls         int
	lastAction    gate.ActionV1
	lastOutcome   gate.ActionOutcomeReport
}

func (a *liveTestAuthorizer) AuthorizeAction(_ context.Context, act gate.ActionV1) (gate.ActionV1Decision, error) {
	a.calls++
	a.lastAction = act
	if act.Operation.Kind == "mutation" && !a.allowMutation {
		return gate.ActionV1Decision{
			Schema:          gate.ActionV1DecisionSchema,
			Decision:        "deny",
			ActionID:        act.Operation.ActionID,
			RequestID:       act.Operation.RequestID,
			Status:          403,
			Reason:          "pending_approval",
			Message:         "approval required (apr_e2e_1) — approve in scro and retry with identical arguments",
			PendingApproval: true,
			ApprovalID:      "apr_e2e_1",
			ApprovalURL:     "https://gate.example/approvals/apr_e2e_1",
		}, nil
	}
	return gate.ActionV1Decision{
		Schema:          gate.ActionV1DecisionSchema,
		Decision:        "allow",
		ActionID:        act.Operation.ActionID,
		RequestID:       act.Operation.RequestID,
		CredentialID:    act.Operation.CredentialID,
		CredentialStamp: act.Operation.CredentialStamp,
		PolicyVersion:   1,
	}, nil
}

func (a *liveTestAuthorizer) ReportOutcome(_ context.Context, r gate.ActionOutcomeReport) error {
	a.lastOutcome = r
	return nil
}

type hookLiveAuthorizer struct {
	onAllow     func()
	lastOutcome gate.ActionOutcomeReport
}

func (a *hookLiveAuthorizer) AuthorizeAction(_ context.Context, act gate.ActionV1) (gate.ActionV1Decision, error) {
	if a.onAllow != nil {
		a.onAllow()
	}
	return gate.ActionV1Decision{
		Schema:          gate.ActionV1DecisionSchema,
		Decision:        "allow",
		ActionID:        act.Operation.ActionID,
		RequestID:       act.Operation.RequestID,
		CredentialID:    act.Operation.CredentialID,
		CredentialStamp: act.Operation.CredentialStamp,
		PolicyVersion:   1,
	}, nil
}

func (a *hookLiveAuthorizer) ReportOutcome(_ context.Context, r gate.ActionOutcomeReport) error {
	a.lastOutcome = r
	return nil
}
