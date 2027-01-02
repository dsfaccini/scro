/**
 * Paired TypeScript schedule replay tests for `verification/tla/NamedActionCommit.tla`.
 *
 * Verifies:
 * 1. Atomic single-use approval consumption allows at most one dispatched mutation.
 * 2. Policy epoch change between approval and dispatch fails closed.
 * 3. Overdue dispatched rows transition to `outcome_unknown` on sweep.
 * 4. Cross-tenant or binding digest drift refuses dispatch.
 * 5. Duplicate-key payloads are rejected cleanly before processing.
 */
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  ActionV1,
  actionDigestFromAction,
  actionRequestCommitment,
  actionV1Schema,
  approvalSchemas,
  canonicalJson,
} from "@scro/core"
import {
  buildPgIntentFromAction,
  classifyPgActionV1,
  evaluatePgAction,
  pgActionFingerprint,
  pgIntentSubject,
  PgPolicy,
  pgStandingDenyKey,
} from "@scro/core/pg"
import { Deferred, Effect, Fiber, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { afterEach, assert, describe, it } from "vitest"
import { appLayer } from "../app-layer"
import { ApprovalSignals } from "../approvals/signals"
import { ActionExecutions } from "../authorize/action-executions"
import { actionOutcome, authorizeAction } from "../authorize/authorize-action"
import { pendingApprovalsCap } from "../authorize/flow"
import { WebConfig } from "../config"
import { ProxyPgTargets, type ProxyPgTargetSummary } from "../proxy-pg-targets"
import { ProxyVaultState, type VaultState } from "../proxy-vault-state"
import { pgStores } from "./pages"

const seamSecret = "0123456789abcdef0123456789abcdef"
const tempDirs: Array<string> = []

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true })
  }
})

const makeAction = async (overrides: {
  readonly actionId: string
  readonly requestId: string
  readonly tenantId?: string
  readonly expectedRevision?: string
  readonly expectedObjectSha256?: string
}): Promise<ActionV1> => {
  const base: ActionV1 = {
    schema: actionV1Schema,
    identity: {
      tenant_id: overrides.tenantId ?? "acme",
      tenant_label: "Acme",
      agent_id: "laptop-claude",
      token_id: "tok_001",
      session_generation: 1,
      agent_addr: "203.0.113.10",
      origin_tool: "mcp.streamable_http",
      target_id: "sample-prod",
      target_revision: 1,
      environment: "production",
      endpoint_host_port_db: "db.internal.example:5432/appdb",
      protocol: "postgresql",
      dialect_version: "17",
      adapter_revision: "pgbroker.v1",
    },
    operation: {
      request_id: overrides.requestId,
      action_id: overrides.actionId,
      sequence: 1,
      kind: "mutation",
      operation_id: "item.retry",
      mcp_tool_name: "item_retry",
      resource_type: "item",
      resource_id: "742",
      arg_types: { job_id: "int64", expected_revision: "int64" },
      display_args: { job_id: 742, expected_revision: Number(overrides.expectedRevision ?? "2") },
      display_effect: "Retry failed job 742 · production / Acme · attempt 2 → 3 · once",
      requested_role: "exec",
      credential_id: "pg-sample-exec",
      credential_stamp: "a".repeat(32),
      output_schema_sha256: "6".repeat(64),
      limits: { max_rows: 1, max_bytes: 4096, timeout_ms: 5000 },
    },
    state: {
      connection_epoch: 0,
      contract_sha256: "2".repeat(64),
      op_sha256: "3".repeat(64),
      sql_revision: "2026-12-22.1",
      expected_object_sha256: overrides.expectedObjectSha256 ?? "4".repeat(64),
      tls_ca_sha256: "1".repeat(64),
      expected_revision: overrides.expectedRevision ?? "2",
      idempotency_key_sha256: "5".repeat(64),
      request_commitment: "0".repeat(64),
    },
    authority: {
      issued_at_ms: 1734890000000,
      deadline_at_ms: 1734890060000,
      grant_mode: "single_use_only",
    },
  }
  const digest = await Effect.runPromise(actionDigestFromAction(base))
  const commitment = await Effect.runPromise(actionRequestCommitment(seamSecret, digest))
  return { ...base, state: { ...base.state, request_commitment: commitment } }
}

const samplePolicy = Schema.decodeUnknownSync(PgPolicy)({
  targets: [
    {
      targetId: "sample-prod",
      targetRevision: 1,
      environment: "production",
      endpointHostPortDb: "db.internal.example:5432/appdb",
      tlsCaSha256: "1".repeat(64),
      readCredentialId: "pg-sample-reader",
      readDbUser: "scro_reader",
      execCredentialId: "pg-sample-exec",
      execDbUser: "scro_exec",
      contractSha256: "2".repeat(64),
      operations: [
        {
          operationId: "item.retry",
          kind: "mutation",
          opSha256: "3".repeat(64),
          sqlRevision: "2026-12-22.1",
          expectedObjectSha256: "4".repeat(64),
          mode: "ask",
        },
      ],
    },
  ],
  rules: [],
  grantCaps: [],
})

const defaultTargets: ReadonlyArray<ProxyPgTargetSummary> = [
  {
    target_id: "sample-prod",
    target_revision: 1,
    environment: "production",
    endpoint: {
      host: "db.internal.example",
      port: 5432,
      database: "appdb",
      allow_private_endpoint: false,
    },
    tls_ca_sha256: "1".repeat(64),
    principals: {
      read_credential_id: "pg-sample-reader",
      read_db_user: "scro_reader",
      exec_credential_id: "pg-sample-exec",
      exec_db_user: "scro_exec",
    },
    tenant_by_agent: {
      "laptop-claude": { tenant_id: "acme", display_name: "Acme" },
    },
    contract_sha256: "2".repeat(64),
    operations: [
      {
        operation_id: "item.retry",
        mcp_tool_name: "item_retry",
        kind: "mutation",
        sql_revision: "2026-12-22.1",
        expected_object_sha256: "4".repeat(64),
        op_sha256: "3".repeat(64),
        output_schema_sha256: "6".repeat(64),
        max_rows: 1,
        max_bytes: 4096,
        timeout_ms: 5000,
      },
      {
        operation_id: "item.status",
        mcp_tool_name: "item_status",
        kind: "read",
        sql_revision: "2026-12-22.1",
        expected_object_sha256: "7".repeat(64),
        op_sha256: "8".repeat(64),
        output_schema_sha256: "9".repeat(64),
        max_rows: 1,
        max_bytes: 4096,
        timeout_ms: 5000,
      },
    ],
  },
]

const defaultVaultState: VaultState = {
  vault: "unlocked",
  since: "2026-12-22T00:00:00Z",
  window_ends_at: "2099-01-01T00:00:00Z",
  locked_by: null,
  state_seq: 5,
  audit_records: 5,
  vault_id: "a".repeat(64),
  blocks: [],
}

const makeLayer = (opts?: {
  readonly targets?: () => Option.Option<ReadonlyArray<ProxyPgTargetSummary>>
  readonly vaultState?: () => Option.Option<VaultState>
}) => {
  const dir = mkdtempSync(join(tmpdir(), "scro-pg-commit-"))
  tempDirs.push(dir)
  const cfg = Layer.succeed(
    WebConfig,
    WebConfig.of({
      origin: "https://gate.example",
      databasePath: join(dir, "gate.db"),
      seamSecret: Redacted.make(seamSecret),
      secureCookies: false,
      sessionIdleMillis: 60_000,
      uiOnly: false,
      trustProxy: true,
      cookieFreeSession: false,
    }),
  )
  return appLayer(cfg, {
    proxyPgTargets: ProxyPgTargets.layerFixed(opts?.targets ?? (() => Option.some(defaultTargets))),
    vaultState: ProxyVaultState.layerFixed(opts?.vaultState ?? (() => Option.some(defaultVaultState))),
  })
}

const seedPolicy = (policy: PgPolicy, now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const policyText = Result.getOrThrow(canonicalJson(policy))
    yield* sql`
      INSERT INTO policy_versions (version, gate, policy, change, signed_by, signature, created_at)
      VALUES (1, 'pg', ${policyText}, 'initial', 'pk1', '{}', ${now})
    `
    yield* sql`
      INSERT INTO vault_witness (id, vault_id, state_seq, audit_records)
      VALUES (1, ${defaultVaultState.vault_id ?? null}, ${defaultVaultState.state_seq}, ${defaultVaultState.audit_records})
      ON CONFLICT (id) DO UPDATE SET
        vault_id = excluded.vault_id, state_seq = excluded.state_seq, audit_records = excluded.audit_records
    `
    yield* sql`
      UPDATE poll_watermark
      SET vault_id = ${defaultVaultState.vault_id ?? null},
          legacy_authority_observed = 1,
          state_seq = ${defaultVaultState.state_seq},
          audit_records = ${defaultVaultState.audit_records}
      WHERE id = 1
    `
  })

const makeReadAction = async (overrides: {
  readonly actionId: string
  readonly requestId: string
  readonly instanceId?: string
  readonly grantMode?: "policy_or_grant" | "single_use_only"
}): Promise<ActionV1> => {
  const base: ActionV1 = {
    schema: actionV1Schema,
    identity: {
      tenant_id: "acme",
      tenant_label: "Acme",
      agent_id: "laptop-claude",
      token_id: "tok_001",
      ...(overrides.instanceId === undefined ? {} : { instance_id: overrides.instanceId }),
      session_generation: 1,
      agent_addr: "203.0.113.10",
      origin_tool: "mcp.streamable_http",
      target_id: "sample-prod",
      target_revision: 1,
      environment: "production",
      endpoint_host_port_db: "db.internal.example:5432/appdb",
      protocol: "postgresql",
      dialect_version: "17",
      adapter_revision: "pgbroker.v1",
    },
    operation: {
      request_id: overrides.requestId,
      action_id: overrides.actionId,
      sequence: 1,
      kind: "read",
      operation_id: "item.status",
      mcp_tool_name: "item_status",
      resource_type: "item",
      resource_id: "742",
      arg_types: { job_id: "int64" },
      display_args: { job_id: 742 },
      display_effect: "Read job 742 · production / Acme",
      requested_role: "read",
      credential_id: "pg-sample-reader",
      credential_stamp: "b".repeat(32),
      output_schema_sha256: "9".repeat(64),
      limits: { max_rows: 1, max_bytes: 4096, timeout_ms: 5000 },
    },
    state: {
      connection_epoch: 0,
      contract_sha256: "2".repeat(64),
      op_sha256: "8".repeat(64),
      sql_revision: "2026-12-22.1",
      expected_object_sha256: "7".repeat(64),
      tls_ca_sha256: "1".repeat(64),
      request_commitment: "0".repeat(64),
    },
    authority: {
      issued_at_ms: 1734890000000,
      deadline_at_ms: 1734890060000,
      grant_mode: overrides.grantMode ?? "policy_or_grant",
    },
  }
  const digest = await Effect.runPromise(actionDigestFromAction(base))
  const commitment = await Effect.runPromise(actionRequestCommitment(seamSecret, digest))
  return { ...base, state: { ...base.state, request_commitment: commitment } }
}

describe("NamedActionCommit replay (TypeScript)", () => {
  it("enforces whole-version policy drift denial and overdue sweep to outcome_unknown", async () => {
    const drifted = await makeAction({
      actionId: "act_drift",
      requestId: "req_drift",
      expectedObjectSha256: "f".repeat(64),
    })
    assert.strictEqual(evaluatePgAction(samplePolicy, classifyPgActionV1(drifted)).reason, "contract_drift")

    const layer = makeLayer()
    const swept = await Effect.runPromise(
      Effect.gen(function* () {
        const execs = yield* ActionExecutions
        yield* execs.recordDispatch({
          actionId: "act_overdue",
          requestId: "req_overdue",
          gate: "pg",
          agentId: "laptop-claude",
          instanceId: null,
          tenantId: "acme",
          tokenId: "tok_001",
          credentialId: "pg-sample-exec",
          targetId: "sample-prod",
          targetRevision: 1,
          operationId: "item.retry",
          requestedRole: "exec",
          resourceRef: "item:742",
          policyVersion: 1,
          opSha256: "3".repeat(64),
          sqlRevision: "2026-12-22.1",
          idempotencyKeySha256: "5".repeat(64),
          requestCommitment: "c".repeat(64),
          approvalId: null,
          authorizedAt: 1000,
          dispatchDeadlineMs: 2000,
        })
        const changed = yield* execs.sweepOverdue(20_000)
        const rows = yield* execs.listRecent(10)
        return { changed, state: rows[0]?.state, reason: rows[0]?.refusal_reason }
      }).pipe(Effect.provide(layer)),
    )
    assert.strictEqual(swept.changed, 1)
    assert.strictEqual(swept.state, "outcome_unknown")
    assert.strictEqual(swept.reason, "dispatch_timeout")
  })

  it("consumes a single-use approval at most once and rejects duplicate-key JSON", async () => {
    const layer = makeLayer()
    const badReq = new Request("https://gate.example/v1/authorize-action", {
      method: "POST",
      headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
      body: '{"schema":"action.v1","schema":"action.v1"}',
    })
    const badRes = await Effect.runPromise(authorizeAction(badReq).pipe(Effect.provide(layer)))
    assert.strictEqual(badRes.status, 400)

    const action = await makeAction({ actionId: "act_once", requestId: "req_once" })
    const call = classifyPgActionV1(action)
    const intent = buildPgIntentFromAction({
      agentId: action.identity.agent_id,
      requestId: action.operation.request_id,
      url: "https://pg.scro.agent/mcp/sample-prod",
      bodyHmac: "0".repeat(64),
      action: call,
      credential: { id: action.operation.credential_id },
    })
    const intentText = Result.getOrThrow(canonicalJson(intent))
    const now = Date.now()

    await Effect.runPromise(
      Effect.gen(function* () {
        yield* seedPolicy(samplePolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const rec = yield* approvals.create({
          agentId: action.identity.agent_id,
          fingerprint: pgActionFingerprint(call),
          denyKey: pgStandingDenyKey(call),
          subject: pgIntentSubject(intent),
          intentText,
          intent,
          requestId: action.operation.request_id,
          now,
        })
        const approvedState = JSON.stringify({
          _tag: "Approved",
          createdAt: now,
          approvedAt: now,
          grant: null,
        })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}
          WHERE id = ${rec.id}
        `
      }).pipe(Effect.provide(layer)),
    )

    const req1 = new Request("https://gate.example/v1/authorize-action", {
      method: "POST",
      headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
      body: JSON.stringify(action),
    })
    const res1 = await Effect.runPromise(authorizeAction(req1).pipe(Effect.provide(layer)))
    const body1 = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, permit_hash: Schema.optionalKey(Schema.String) }),
    )(await res1.json())
    assert.strictEqual(body1.decision, "allow", JSON.stringify(body1))
    assert.isString(body1.permit_hash)

    // Second request with identical action must NOT consume again.
    const action2 = await makeAction({ actionId: "act_twice", requestId: "req_twice" })
    const req2 = new Request("https://gate.example/v1/authorize-action", {
      method: "POST",
      headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
      body: JSON.stringify(action2),
    })
    // Abort immediately so the hold returns without waiting 50 s.
    const ac = new AbortController()
    ac.abort()
    const abortedReq = new Request(req2, { signal: ac.signal })
    const res2 = await Effect.runPromise(authorizeAction(abortedReq).pipe(Effect.provide(layer)))
    const body2 = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String }))(await res2.json())
    assert.strictEqual(body2.decision, "deny")

    // Report outcome for act_once cleanly.
    const outcomeReq = new Request("https://gate.example/v1/action-outcome", {
      method: "POST",
      headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
      body: JSON.stringify({
        schema: "action.v1.outcome",
        action_id: "act_once",
        request_id: "req_once",
        state: "succeeded",
        row_count: 1,
        result_bytes: 64,
        duration_ms: 12,
      }),
    })
    const outRes = await Effect.runPromise(actionOutcome(outcomeReq).pipe(Effect.provide(layer)))
    assert.strictEqual(outRes.status, 200)

    // The consumed approval keeps its dates and grant, so History can still read it.
    const consumed = await Effect.runPromise(
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        return yield* sql`SELECT state FROM approvals WHERE status = 'consumed'`
      }).pipe(Effect.provide(layer)),
    )
    const [record] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ state: Schema.fromJsonString(approvalSchemas(Schema.Unknown).ApprovalState) })))(consumed)
    assert.strictEqual(record?.state._tag, "Consumed")
  })

  it("fails closed with 503 targets_unavailable when proxyTargets.list is unavailable", async () => {
    const layer = makeLayer({ targets: () => Option.none() })
    const action = await makeAction({ actionId: "act_no_targets", requestId: "req_no_targets" })
    const req = new Request("https://gate.example/v1/authorize-action", {
      method: "POST",
      headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
      body: JSON.stringify(action),
    })
    const res = await Effect.runPromise(authorizeAction(req).pipe(Effect.provide(layer)))
    const body = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
    )(await res.json())
    assert.strictEqual(body.decision, "deny")
    assert.strictEqual(body.status, 503)
    assert.strictEqual(body.reason, "targets_unavailable")
  })

  it("aborts consumeAndDispatchInTx when vault authority changes between hold and consume", async () => {
    const layer = makeLayer()
    const action = await makeAction({ actionId: "act_auth_change", requestId: "req_auth_change" })
    const call = classifyPgActionV1(action)
    const intent = buildPgIntentFromAction({
      agentId: action.identity.agent_id,
      requestId: action.operation.request_id,
      url: "https://pg.scro.agent/mcp/sample-prod",
      bodyHmac: "0".repeat(64),
      action: call,
      credential: { id: action.operation.credential_id },
    })
    const intentText = Result.getOrThrow(canonicalJson(intent))
    const now = Date.now()

    const body = await Effect.runPromise(
      Effect.gen(function* () {
        yield* seedPolicy(samplePolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const signals = yield* ApprovalSignals
        const rec = yield* approvals.create({
          agentId: action.identity.agent_id,
          fingerprint: pgActionFingerprint(call),
          denyKey: pgStandingDenyKey(call),
          subject: pgIntentSubject(intent),
          intentText,
          intent,
          requestId: action.operation.request_id,
          now,
        })

        const req = new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(action),
        })
        const authFiber = yield* Effect.forkChild(authorizeAction(req))
        // Wait until the call is holding on this approval.
        let wasHeld = false
        for (let i = 0; i < 50; i++) {
          if (yield* signals.held(rec.id)) {
            wasHeld = true
            break
          }
          yield* Effect.sleep(10)
        }
        assert.isTrue(wasHeld, "expected authorizeAction to hold on pending approval")
        // Simulate vault start-over / fence transition AND approval landing while held.
        const approvedState = JSON.stringify({
          _tag: "Approved",
          createdAt: now,
          approvedAt: now,
          grant: null,
        })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}
          WHERE id = ${rec.id}
        `
        yield* sql`
          UPDATE gate_meta SET enforcement_mode = 'fenced' WHERE id = 1
        `
        yield* signals.wake(rec.id)
        const res = yield* Fiber.join(authFiber)
        const parsed = yield* Effect.promise(() => res.json())
        const execRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        const appRow = yield* approvals.find(rec.id)
        return { parsed, execCount: execRows[0]?.n ?? -1, appStatus: Option.isSome(appRow) ? appRow.value.state._tag : "missing" }
      }).pipe(Effect.provide(layer)),
    )

    const dec = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
    )(body.parsed)
    assert.strictEqual(dec.decision, "deny")
    assert.strictEqual(dec.status, 503)
    assert.strictEqual(dec.reason, "start-over-uncertain")
    assert.strictEqual(body.execCount, 0)
    assert.strictEqual(body.appStatus, "Approved")
  })

  it("refuses new holds on standing deny cool-off and pendingApprovalsCap", async () => {
    const layer = makeLayer()
    const action = await makeAction({ actionId: "act_denied", requestId: "req_denied" })
    const call = classifyPgActionV1(action)
    const intent = buildPgIntentFromAction({
      agentId: action.identity.agent_id,
      requestId: action.operation.request_id,
      url: "https://pg.scro.agent/mcp/sample-prod",
      bodyHmac: "0".repeat(64),
      action: call,
      credential: { id: action.operation.credential_id },
    })
    const intentText = Result.getOrThrow(canonicalJson(intent))
    const now = Date.now()

    await Effect.runPromise(
      Effect.gen(function* () {
        yield* seedPolicy(samplePolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const rec = yield* approvals.create({
          agentId: action.identity.agent_id,
          fingerprint: pgActionFingerprint(call),
          denyKey: pgStandingDenyKey(call),
          subject: pgIntentSubject(intent),
          intentText,
          intent,
          requestId: action.operation.request_id,
          now,
        })
        const deniedState = JSON.stringify({ _tag: "Denied", createdAt: now, deniedAt: now })
        yield* sql`
          UPDATE approvals SET status = 'denied', state = ${deniedState}, denied_until = ${now + 3_600_000}
          WHERE id = ${rec.id}
        `
      }).pipe(Effect.provide(layer)),
    )

    const denyReq = new Request("https://gate.example/v1/authorize-action", {
      method: "POST",
      headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
      body: JSON.stringify(action),
    })
    const denyRes = await Effect.runPromise(authorizeAction(denyReq).pipe(Effect.provide(layer)))
    const denyBody = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
    )(await denyRes.json())
    assert.strictEqual(denyBody.decision, "deny")
    assert.strictEqual(denyBody.reason, "denied_by_person")

    // Separate database for pendingApprovalsCap test.
    const capLayer = makeLayer()
    const capAction = await makeAction({ actionId: "act_cap", requestId: "req_cap" })
    await Effect.runPromise(
      Effect.gen(function* () {
        yield* seedPolicy(samplePolicy, now)
        const approvals = yield* pgStores.approvals
        for (let i = 0; i < pendingApprovalsCap; i++) {
          yield* approvals.create({
            agentId: capAction.identity.agent_id,
            fingerprint: `fp_cap_${i}`,
            denyKey: `dk_cap_${i}`,
            subject: pgIntentSubject(intent),
            intentText,
            intent,
            requestId: `req_cap_${i}`,
            now,
          })
        }
      }).pipe(Effect.provide(capLayer)),
    )
    const capReq = new Request("https://gate.example/v1/authorize-action", {
      method: "POST",
      headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
      body: JSON.stringify(capAction),
    })
    const capRes = await Effect.runPromise(authorizeAction(capReq).pipe(Effect.provide(capLayer)))
    const capBody = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
    )(await capRes.json())
    assert.strictEqual(capBody.decision, "deny")
    assert.strictEqual(capBody.status, 429)
    assert.strictEqual(capBody.reason, "pending-cap")
  })

  it("honors a valid pg.read grant when mode is ask and debits remaining uses atomically", async () => {
    const readAskPolicy = Schema.decodeUnknownSync(PgPolicy)({
      targets: [
        {
          targetId: "sample-prod",
          targetRevision: 1,
          environment: "production",
          endpointHostPortDb: "db.internal.example:5432/appdb",
          tlsCaSha256: "1".repeat(64),
          readCredentialId: "pg-sample-reader",
          readDbUser: "scro_reader",
          execCredentialId: "pg-sample-exec",
          execDbUser: "scro_exec",
          contractSha256: "2".repeat(64),
          operations: [
            {
              operationId: "item.status",
              kind: "read",
              opSha256: "8".repeat(64),
              sqlRevision: "2026-12-22.1",
              expectedObjectSha256: "7".repeat(64),
              mode: "ask",
            },
          ],
        },
      ],
      rules: [],
      grantCaps: [],
    })
    const layer = makeLayer()
    const now = Date.now()
    const grantId = await Effect.runPromise(
      Effect.gen(function* () {
        yield* seedPolicy(readAskPolicy, now)
        const sql = yield* SqlClient.SqlClient
        yield* sql`
          INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, created_at)
          VALUES ('apr_seed_read', 'pg', 'laptop-claude', 'fp_seed_read', 'dk_seed_read', 'sample-prod:item.status', '{}', 'req_seed_read', 'consumed', '{}', ${now})
        `
        const grants = yield* pgStores.grants
        const created = yield* grants.create({
          approvalId: "apr_seed_read",
          scope: {
            agentId: "laptop-claude",
            action: "pg.read",
            targetId: "sample-prod",
            operationId: "item.status",
            limit: { minutes: 15, uses: 1 },
          },
          now,
        })
        return created.id
      }).pipe(Effect.provide(layer)),
    )

    const read1 = await makeReadAction({ actionId: "act_read_1", requestId: "req_read_1" })
    const res1 = await Effect.runPromise(
      authorizeAction(
        new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(read1),
        }),
      ).pipe(Effect.provide(layer)),
    )
    const body1 = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, grant_id: Schema.optionalKey(Schema.String) }),
    )(await res1.json())
    assert.strictEqual(body1.decision, "allow", JSON.stringify(body1))
    assert.strictEqual(body1.grant_id, grantId)

    const usedAfter = await Effect.runPromise(
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const rows = yield* sql<{ readonly used: number }>`SELECT used FROM grants WHERE id = ${grantId}`
        return rows[0]?.used ?? -1
      }).pipe(Effect.provide(layer)),
    )
    assert.strictEqual(usedAfter, 1)

    // Second read after grant uses exhausted must NOT be allowed by grant.
    const read2 = await makeReadAction({ actionId: "act_read_2", requestId: "req_read_2" })
    const ac = new AbortController()
    ac.abort()
    const res2 = await Effect.runPromise(
      authorizeAction(
        new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(read2),
          signal: ac.signal,
        }),
      ).pipe(Effect.provide(layer)),
    )
    const body2 = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, reason: Schema.optionalKey(Schema.String) }),
    )(await res2.json())
    assert.strictEqual(body2.decision, "deny")
    assert.strictEqual(body2.reason, "pending_approval")
  })

  it("stops matching an active pg.read grant when policy.grantCaps tightens (including none) or grant_mode is single_use_only", async () => {
    const readTarget = {
      targetId: "sample-prod",
      targetRevision: 1,
      environment: "production",
      endpointHostPortDb: "db.internal.example:5432/appdb",
      tlsCaSha256: "1".repeat(64),
      readCredentialId: "pg-sample-reader",
      readDbUser: "scro_reader",
      execCredentialId: "pg-sample-exec",
      execDbUser: "scro_exec",
      contractSha256: "2".repeat(64),
      operations: [
        {
          operationId: "item.status",
          kind: "read" as const,
          opSha256: "8".repeat(64),
          sqlRevision: "2026-12-22.1",
          expectedObjectSha256: "7".repeat(64),
          mode: "ask" as const,
        },
      ],
    }
    const seedWithGrant = (policy: PgPolicy) => {
      const layer = makeLayer()
      const now = Date.now()
      return Effect.runPromise(
        Effect.gen(function* () {
          yield* seedPolicy(policy, now)
          const sql = yield* SqlClient.SqlClient
          yield* sql`
            INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, created_at)
            VALUES ('apr_seed_tight', 'pg', 'laptop-claude', 'fp_seed_tight', 'dk_seed_tight', 'sample-prod:item.status', '{}', 'req_seed_tight', 'consumed', '{}', ${now})
          `
          const grants = yield* pgStores.grants
          const created = yield* grants.create({
            approvalId: "apr_seed_tight",
            scope: {
              agentId: "laptop-claude",
              action: "pg.read",
              targetId: "sample-prod",
              operationId: "item.status",
              limit: { minutes: 30, uses: 10 },
            },
            now,
          })
          return { layer, grantId: created.id }
        }).pipe(Effect.provide(layer)),
      )
    }

    const assertNotGranted = async (
      layer: ReturnType<typeof makeLayer>,
      grantId: string,
      action: ActionV1,
    ) => {
      const ac = new AbortController()
      const res = await Effect.runPromise(
        Effect.gen(function* () {
          const signals = yield* ApprovalSignals
          const listened = yield* signals.nextListen
          const abortOnHold = yield* Effect.forkChild(
            Deferred.await(listened).pipe(Effect.andThen(Effect.sync(() => ac.abort()))),
          )
          const response = yield* authorizeAction(
            new Request("https://gate.example/v1/authorize-action", {
              method: "POST",
              headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
              body: JSON.stringify(action),
              signal: ac.signal,
            }),
          )
          yield* Fiber.interrupt(abortOnHold)
          return response
        }).pipe(Effect.provide(layer)),
      )
      const body = Schema.decodeUnknownSync(
        Schema.Struct({ decision: Schema.String, reason: Schema.optionalKey(Schema.String) }),
      )(await res.json())
      assert.strictEqual(body.decision, "deny")
      assert.strictEqual(body.reason, "pending_approval")
      const used = await Effect.runPromise(
        Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient
          const rows = yield* sql<{ readonly used: number }>`SELECT used FROM grants WHERE id = ${grantId}`
          return rows[0]?.used ?? -1
        }).pipe(Effect.provide(layer)),
      )
      assert.strictEqual(used, 0)
    }

    // 0. Positive control: openCapPolicy + policy_or_grant matches and debits the active grant.
    const openCapPolicy = Schema.decodeUnknownSync(PgPolicy)({
      targets: [readTarget],
      rules: [],
      grantCaps: [],
    })
    const positive = await seedWithGrant(openCapPolicy)
    const posRes = await Effect.runPromise(
      authorizeAction(
        new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(await makeReadAction({ actionId: "act_pos_read", requestId: "req_pos_read" })),
        }),
      ).pipe(Effect.provide(positive.layer)),
    )
    const posBody = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, grant_id: Schema.optionalKey(Schema.String) }),
    )(await posRes.json())
    assert.strictEqual(posBody.decision, "allow")
    assert.strictEqual(posBody.grant_id, positive.grantId)
    const posUsed = await Effect.runPromise(
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const rows = yield* sql<{ readonly used: number }>`SELECT used FROM grants WHERE id = ${positive.grantId}`
        return rows[0]?.used ?? -1
      }).pipe(Effect.provide(positive.layer)),
    )
    assert.strictEqual(posUsed, 1)

    // 1. Tightened grantCaps (15 min cap < 30 min grant) stops matching the active grant.
    const tighterCapPolicy = Schema.decodeUnknownSync(PgPolicy)({
      targets: [readTarget],
      rules: [],
      grantCaps: [{ action: "pg.read", cap: { minutes: 15, uses: 10 } }],
    })
    const tight = await seedWithGrant(tighterCapPolicy)
    await assertNotGranted(
      tight.layer,
      tight.grantId,
      await makeReadAction({ actionId: "act_tight_cap", requestId: "req_tight_cap" }),
    )

    // 2. grantCaps set to "none" stops matching the active grant.
    const noneCapPolicy = Schema.decodeUnknownSync(PgPolicy)({
      targets: [readTarget],
      rules: [],
      grantCaps: [{ action: "pg.read", cap: "none" }],
    })
    const none = await seedWithGrant(noneCapPolicy)
    await assertNotGranted(
      none.layer,
      none.grantId,
      await makeReadAction({ actionId: "act_none_cap", requestId: "req_none_cap" }),
    )

    // 3. grant_mode: "single_use_only" on pg.read skips grants even under default grantCaps.
    const singleUse = await seedWithGrant(openCapPolicy)
    await assertNotGranted(
      singleUse.layer,
      singleUse.grantId,
      await makeReadAction({
        actionId: "act_single_use_read",
        requestId: "req_single_use_read",
        grantMode: "single_use_only",
      }),
    )

    // 4. Aborted caller during grant dispatch returns 403 abandoned without debiting or opening a pending approval.
    const aborted = await seedWithGrant(openCapPolicy)
    const preAborted = new AbortController()
    preAborted.abort()
    const abortRes = await Effect.runPromise(
      authorizeAction(
        new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(await makeReadAction({ actionId: "act_aborted_grant", requestId: "req_aborted_grant" })),
          signal: preAborted.signal,
        }),
      ).pipe(Effect.provide(aborted.layer)),
    )
    const abortBody = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
    )(await abortRes.json())
    assert.strictEqual(abortBody.decision, "deny")
    assert.strictEqual(abortBody.status, 403)
    assert.strictEqual(abortBody.reason, "abandoned")
    const abortCheck = await Effect.runPromise(
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const grantRows = yield* sql<{ readonly used: number }>`SELECT used FROM grants WHERE id = ${aborted.grantId}`
        const pendingRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM approvals WHERE status = 'pending'`
        return { used: grantRows[0]?.used ?? -1, pending: pendingRows[0]?.n ?? -1 }
      }).pipe(Effect.provide(aborted.layer)),
    )
    assert.deepStrictEqual(abortCheck, { used: 0, pending: 0 })
  })

  it("refuses post-hold target drift without consuming approval, blocks duplicate idempotency keys, and audits recordOutcome once", async () => {
    // 1. Post-hold target drift inside tryConsumeApproved returns 403 contract_drift and leaves approval approved.
    let targetCalls = 0
    const driftLayer = makeLayer({
      targets: () => {
        targetCalls++
        if (targetCalls === 1) return Option.some(defaultTargets)
        const firstTarget = defaultTargets[0]
        if (firstTarget === undefined) return Option.some([])
        return Option.some([
          {
            ...firstTarget,
            target_revision: 2,
          },
        ])
      },
    })
    const driftAction = await makeAction({ actionId: "act_hold_drift", requestId: "req_hold_drift" })
    const driftCall = classifyPgActionV1(driftAction)
    const driftIntent = buildPgIntentFromAction({
      agentId: driftAction.identity.agent_id,
      requestId: driftAction.operation.request_id,
      url: "https://pg.scro.agent/mcp/sample-prod",
      bodyHmac: "0".repeat(64),
      action: driftCall,
      credential: { id: driftAction.operation.credential_id },
    })
    const driftIntentText = Result.getOrThrow(canonicalJson(driftIntent))
    const now = Date.now()
    const driftApprovalId = await Effect.runPromise(
      Effect.gen(function* () {
        yield* seedPolicy(samplePolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const rec = yield* approvals.create({
          agentId: driftAction.identity.agent_id,
          fingerprint: pgActionFingerprint(driftCall),
          denyKey: pgStandingDenyKey(driftCall),
          subject: pgIntentSubject(driftIntent),
          intentText: driftIntentText,
          intent: driftIntent,
          requestId: driftAction.operation.request_id,
          now,
        })
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}
          WHERE id = ${rec.id}
        `
        return rec.id
      }).pipe(Effect.provide(driftLayer)),
    )
    const driftRes = await Effect.runPromise(
      authorizeAction(
        new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(driftAction),
        }),
      ).pipe(Effect.provide(driftLayer)),
    )
    const driftBody = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
    )(await driftRes.json())
    assert.strictEqual(driftBody.decision, "deny")
    assert.strictEqual(driftBody.status, 403)
    assert.strictEqual(driftBody.reason, "contract_drift")
    const approvalStatusAfterDrift = await Effect.runPromise(
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const rows = yield* sql<{ readonly status: string }>`SELECT status FROM approvals WHERE id = ${driftApprovalId}`
        return rows[0]?.status ?? ""
      }).pipe(Effect.provide(driftLayer)),
    )
    assert.strictEqual(approvalStatusAfterDrift, "approved")

    // 2. Duplicate mutation idempotency key returns 409 duplicate_idempotency_key.
    const dupLayer = makeLayer()
    await Effect.runPromise(
      Effect.gen(function* () {
        yield* seedPolicy(samplePolicy, now)
        const execs = yield* ActionExecutions
        yield* execs.recordDispatch({
          actionId: "act_idem_1",
          requestId: "req_idem_1",
          gate: "pg",
          agentId: "laptop-claude",
          instanceId: null,
          tenantId: "acme",
          tokenId: "tok_001",
          credentialId: "pg-sample-exec",
          targetId: "sample-prod",
          targetRevision: 1,
          operationId: "item.retry",
          requestedRole: "exec",
          resourceRef: "item:742",
          policyVersion: 1,
          opSha256: "3".repeat(64),
          sqlRevision: "2026-12-22.1",
          idempotencyKeySha256: "5".repeat(64),
          requestCommitment: "c".repeat(64),
          approvalId: null,
          authorizedAt: now,
          dispatchDeadlineMs: now + 60_000,
        })
      }).pipe(Effect.provide(dupLayer)),
    )
    const dupAction = await makeAction({ actionId: "act_idem_2", requestId: "req_idem_2" })
    const dupRes = await Effect.runPromise(
      authorizeAction(
        new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(dupAction),
        }),
      ).pipe(Effect.provide(dupLayer)),
    )
    const dupBody = Schema.decodeUnknownSync(
      Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
    )(await dupRes.json())
    assert.strictEqual(dupBody.decision, "deny")
    assert.strictEqual(dupBody.status, 409)
    assert.strictEqual(dupBody.reason, "duplicate_idempotency_key")

    // 3. Concurrent recordOutcome emits exactly 1 action.outcome audit record.
    const outcomeBody = JSON.stringify({
      schema: "action.v1.outcome",
      action_id: "act_idem_1",
      request_id: "req_idem_1",
      state: "succeeded",
      row_count: 1,
      result_bytes: 64,
      duration_ms: 12,
    })
    const makeOutcomeReq = () =>
      new Request("https://gate.example/v1/action-outcome", {
        method: "POST",
        headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
        body: outcomeBody,
      })
    const [outRes1, outRes2] = await Effect.runPromise(
      Effect.all([actionOutcome(makeOutcomeReq()), actionOutcome(makeOutcomeReq())], { concurrency: "unbounded" }).pipe(
        Effect.provide(dupLayer),
      ),
    )
    assert.deepStrictEqual([outRes1.status, outRes2.status].sort((a, b) => a - b), [200, 409])
    const auditCount = await Effect.runPromise(
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const rows = yield* sql<{ readonly n: number }>`SELECT count(*) AS n FROM audit WHERE kind = 'action.outcome'`
        return rows[0]?.n ?? 0
      }).pipe(Effect.provide(dupLayer)),
    )
    assert.strictEqual(auditCount, 1)
  })
})
