/**
 * Deterministic `TestClock` suspend/wake replay tests for wall-clock deadline
 * waiters and overdue-approval handling across OS sleep.
 */
import { createServer } from "node:http"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import {
  ActionV1,
  actionDigestFromAction,
  actionRequestCommitment,
  actionV1Schema,
  approvedTtlMs,
  AuthorizeRequest,
  canonicalJson,
  pendingTtlMs,
} from "@scro/core"
import {
  buildPgIntentFromAction,
  classifyPgActionV1,
  pgActionFingerprint,
  pgIntentSubject,
  PgPolicy,
  pgStandingDenyKey,
} from "@scro/core/pg"
import { Clock, Deferred, Effect, Fiber, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { afterEach } from "vitest"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  callFor,
  denyReason,
  holding,
  pendingApprovals,
  runOutHold,
  settle,
  setUpPhone,
  TestBrowser,
  TestVault,
  TestWorld,
  worldLayer,
} from "../../test/harness"
import { held, world as sshWorld } from "../../test/ssh-login"
import { appLayer } from "./app-layer"
import { findApprovalOn } from "./approvals/approvals"
import { waitOnCliSignal } from "./approvals/comms"
import { restartCheck } from "./approvals/restart-check"
import { ApprovalSignals } from "./approvals/signals"
import { authorizeAction } from "./authorize/authorize-action"
import { handlerFor } from "./authorize/flow"
import { WebConfig } from "./config"
import { githubGate, githubModule } from "./github/gate"
import { ProxyPgTargets, type ProxyPgTargetSummary } from "./proxy-pg-targets"
import { ProxyRequestRecords } from "./proxy-request-records"
import { ProxyVaultState, type VaultState } from "./proxy-vault-state"
import { pgGate } from "./pg/gate"
import { pgStores } from "./pg/pages"
import { sshGate } from "./ssh/gate"
import { sshStores } from "./ssh/pages"
import { Sessions } from "./sessions"
import { getWaitingEvents } from "./waiting-handlers"
import { awaitUntilWallClock, awaitUntilWallClockDeadline, sleepUntilWallClock } from "./wall-clock"

/** Wraps the active Clock so wall time can jump independently of sleep timers (simulating OS suspend). */
const makeSuspendClock = Effect.gen(function* () {
  const base = yield* Clock.Clock
  let wallOffsetMs = 0
  const clock: Clock.Clock = {
    currentTimeMillisUnsafe: () => base.currentTimeMillisUnsafe() + wallOffsetMs,
    currentTimeMillis: base.currentTimeMillis.pipe(Effect.map((now) => now + wallOffsetMs)),
    currentTimeNanosUnsafe: () => base.currentTimeNanosUnsafe() + BigInt(wallOffsetMs) * 1_000_000n,
    currentTimeNanos: base.currentTimeNanos.pipe(Effect.map((now) => now + BigInt(wallOffsetMs) * 1_000_000n)),
    monotonicTimeNanosUnsafe: () => base.monotonicTimeNanosUnsafe(),
    monotonicTimeNanos: base.monotonicTimeNanos,
    sleep: (duration) => base.sleep(duration),
  }
  return {
    clock,
    jumpWallClock: (ms: number) =>
      Effect.sync(() => {
        wallOffsetMs += ms
      }),
    adjustTimers: (ms: number) => TestClock.adjust(ms).pipe(Effect.provideService(Clock.Clock, base)),
  }
})

const shaA = "a".repeat(40)
const merge: AgentRequest = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
}

const githubWorldLayer = () => {
  const world = new TestWorld()
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  return { world, layer: worldLayer(world) }
}

const seamSecret = "0123456789abcdef0123456789abcdef"
const tempDirs: Array<string> = []

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true })
  }
})

const makePgAction = async (overrides: { readonly actionId: string; readonly requestId: string }): Promise<ActionV1> => {
  const base: ActionV1 = {
    schema: actionV1Schema,
    identity: {
      tenant_id: "acme",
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
      display_args: { job_id: 742, expected_revision: 2 },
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
      expected_object_sha256: "4".repeat(64),
      tls_ca_sha256: "1".repeat(64),
      expected_revision: "2",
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

const samplePgPolicy = Schema.decodeUnknownSync(PgPolicy)({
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

const defaultPgTargets: ReadonlyArray<ProxyPgTargetSummary> = [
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

const makePgLayer = (opts?: { readonly targets?: () => Option.Option<ReadonlyArray<ProxyPgTargetSummary>> }) => {
  const dir = mkdtempSync(join(tmpdir(), "scro-suspend-pg-"))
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
    proxyPgTargets: ProxyPgTargets.layerFixed(opts?.targets ?? (() => Option.some(defaultPgTargets))),
    vaultState: ProxyVaultState.layerFixed(() => Option.some(defaultVaultState)),
  })
}

const seedPgPolicy = (policy: PgPolicy, now: number) =>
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

describe("wall-clock deadline waiters", () => {
  it.effect("returns Option.some when wait finishes before the deadline", () =>
    Effect.gen(function* () {
      const done = yield* Deferred.make<string>()
      const waiter = yield* Effect.forkChild(awaitUntilWallClock(50_000, Deferred.await(done)))
      yield* TestClock.adjust(5_000)
      yield* Deferred.succeed(done, "woken")
      assert.deepStrictEqual(yield* Fiber.join(waiter), Option.some("woken"))
    }),
  )

  it.effect("returns Option.none immediately when durationMs <= 0", () =>
    Effect.gen(function* () {
      const before = yield* Clock.currentTimeMillis
      const never = yield* Deferred.make<void>()
      assert.deepStrictEqual(yield* awaitUntilWallClock(0, Deferred.await(never)), Option.none())
      assert.deepStrictEqual(yield* awaitUntilWallClock(-10, Deferred.await(never)), Option.none())
      assert.strictEqual(yield* Clock.currentTimeMillis, before)
    }),
  )

  it.effect("returns Option.none when TestClock advances to deadlineMs", () =>
    Effect.gen(function* () {
      const never = yield* Deferred.make<void>()
      const waiter = yield* Effect.forkChild(awaitUntilWallClock(5_000, Deferred.await(never)))
      yield* TestClock.adjust(4_999)
      assert.isUndefined(waiter.pollUnsafe())
      yield* TestClock.adjust(1)
      assert.deepStrictEqual(yield* Fiber.join(waiter), Option.none())
    }),
  )

  it.effect("returns Option.none after one tick when wall clock jumps past deadlineMs during OS sleep", () =>
    Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const baseClock = yield* Clock.Clock
      const startTimer = yield* baseClock.currentTimeMillis
      const never = yield* Deferred.make<void>()
      const waiter = yield* Effect.forkChild(
        awaitUntilWallClock(50_000, Deferred.await(never)).pipe(
          Effect.provideService(Clock.Clock, suspend.clock),
        ),
      )
      yield* Effect.yieldNow
      // Laptop lid closes for 2 hours while libuv sleep timers pause.
      yield* suspend.jumpWallClock(2 * 60 * 60_000)
      yield* TestClock.adjust(1_000)
      assert.deepStrictEqual(yield* Fiber.join(waiter), Option.none())
      // Timer clock advanced by only a single 1s tick, not a fresh 50s hold budget.
      assert.strictEqual((yield* baseClock.currentTimeMillis) - startTimer, 1_000)
    }),
  )

  it.effect("returns Option.none when wall clock jumps past deadlineMs before a racing signal resolves", () =>
    Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const signal = yield* Deferred.make<string>()
      const startWall = yield* suspend.clock.currentTimeMillis
      const waiter = yield* Effect.forkChild(
        awaitUntilWallClockDeadline(startWall + 50_000, Deferred.await(signal)).pipe(
          Effect.provideService(Clock.Clock, suspend.clock),
        ),
      )
      yield* Effect.yieldNow
      // Wall clock jumps past the deadline while libuv timers stay frozen, then the signal wins the race.
      yield* suspend.jumpWallClock(51_000)
      yield* Deferred.succeed(signal, "late-woken")
      assert.deepStrictEqual(yield* Fiber.join(waiter), Option.none())
    }),
  )

  it.effect("awaitUntilWallClock returns Option.none when wall clock jumps past deadlineMs before a signal resolves", () =>
    Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const signal = yield* Deferred.make<string>()
      const waiter = yield* Effect.forkChild(
        awaitUntilWallClock(50_000, Deferred.await(signal)).pipe(
          Effect.provideService(Clock.Clock, suspend.clock),
        ),
      )
      yield* Effect.yieldNow
      yield* suspend.jumpWallClock(51_000)
      yield* Deferred.succeed(signal, "late-woken")
      assert.deepStrictEqual(yield* Fiber.join(waiter), Option.none())
    }),
  )

  it.effect("sleepUntilWallClock exits after one tick when wall clock jumps past deadlineMs", () =>
    Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const baseClock = yield* Clock.Clock
      const startTimer = yield* baseClock.currentTimeMillis
      const startWall = yield* suspend.clock.currentTimeMillis
      const sleeper = yield* Effect.forkChild(
        sleepUntilWallClock(startWall + 30_000).pipe(
          Effect.provideService(Clock.Clock, suspend.clock),
        ),
      )
      yield* Effect.yieldNow
      yield* suspend.jumpWallClock(60_000)
      yield* TestClock.adjust(1_000)
      yield* Fiber.join(sleeper)
      assert.strictEqual((yield* baseClock.currentTimeMillis) - startTimer, 1_000)
    }),
  )
})

describe("flow.ts suspend/wake deadlines", () => {
  it.effect("returns expired (not waiting) when sleep crosses the 1 h pending TTL during a hold", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const held = yield* Effect.forkChild(brokerCall(merge))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* holding(1)
        // Sleep past the 1 h pending TTL while only 1 tick elapses on sleep timers.
        yield* suspend.jumpWallClock(pendingTtlMs + 5_000)
        yield* suspend.adjustTimers(1_000)
        const reply = yield* Fiber.join(held)
        assert.strictEqual(reply.decision, "deny")
        assert.match(denyReason(reply), /expired/)
        assert.notMatch(denyReason(reply), /is waiting for approval/)
        assert.strictEqual((yield* approvalDetail(browser, id)).status, "expired")
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })

  it.effect("returns expired (not used or allow) when an approved approval crosses its 15 m TTL during sleep", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const sql = yield* SqlClient.SqlClient
        const signals = yield* ApprovalSignals
        const held = yield* Effect.forkChild(brokerCall(merge))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* holding(1)
        // Persist approval at current wall time, jump wall clock past 15 m consume TTL,
        // and only then wake the held call. `hold` must expire before re-reading.
        const now = yield* Clock.currentTimeMillis
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}, deadline = ${now + approvedTtlMs}
          WHERE id = ${id}
        `
        yield* suspend.jumpWallClock(approvedTtlMs + 5_000)
        yield* signals.wake(id)
        const reply = yield* Fiber.join(held)
        assert.strictEqual(reply.decision, "deny")
        assert.match(denyReason(reply), /expired/)
        assert.notMatch(denyReason(reply), /was already used/)
        assert.strictEqual((yield* approvalDetail(browser, id)).status, "expired")
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })

  it.effect("returns expired (not used or allow) when consumeApproved hits DeadlinePassed after findApproved", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        const held = yield* Effect.forkChild(brokerCall(merge))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* holding(1)
        yield* settle
        yield* suspend.adjustTimers(githubModule.holdMillis)
        yield* Fiber.join(held)
        assert.strictEqual((yield* approve(browser, phone, id)).status, 200)

        // Wrap `findApproved` so wall clock jumps past approvedTtlMs strictly AFTER
        // `store.findApproved` returns the approved row and BEFORE `approvals.apply("Consume")`.
        const baseApprovals = yield* githubGate.approvals
        let jumped = false
        const spyGate: typeof githubGate = {
          ...githubGate,
          approvals: Effect.succeed({
            ...baseApprovals,
            findApproved: (fingerprint, now) =>
              Effect.tap(baseApprovals.findApproved(fingerprint, now), (found) =>
                Option.isSome(found) && !jumped
                  ? Effect.sync(() => {
                      jumped = true
                    }).pipe(Effect.andThen(suspend.jumpWallClock(approvedTtlMs + 5_000)))
                  : Effect.void,
              ),
          }),
        }

        const call = Schema.decodeUnknownSync(AuthorizeRequest)(callFor(merge))
        const retry = yield* handlerFor(spyGate).decide(call, new AbortController().signal)
        assert.isTrue(jumped)
        assert.strictEqual(retry.outcome._tag, "Deny")
        if (retry.outcome._tag === "Deny") {
          assert.strictEqual(retry.outcome.reason, "expired")
          assert.strictEqual(retry.outcome.status, 403)
          assert.match(retry.outcome.message, /expired/)
          assert.notMatch(retry.outcome.message, /was already used/)
        }
        assert.strictEqual((yield* approvalDetail(browser, id)).status, "expired")
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })

  it.effect("returns waiting (without consuming) when sleep passes holdMillis before approval wakes the hold, then one retry succeeds", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        const held = yield* Effect.forkChild(brokerCall(merge))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* holding(1)
        // Jump past holdMillis with timers frozen, then approve via phone so the signal wakes first.
        yield* suspend.jumpWallClock(githubModule.holdMillis + 1_000)
        assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
        const reply = yield* Fiber.join(held)
        assert.strictEqual(reply.decision, "deny")
        assert.match(denyReason(reply), /is waiting for approval/)
        assert.strictEqual((yield* approvalDetail(browser, id)).status, "approved")

        // First retry consumes the preserved approval.
        const retry1 = yield* brokerCall(merge)
        assert.strictEqual(retry1.decision, "allow")

        // Second retry must NOT get allow; it opens a new pending approval.
        const retry2Fiber = yield* Effect.forkChild(brokerCall(merge))
        yield* holding(1)
        yield* suspend.adjustTimers(githubModule.holdMillis)
        const retry2 = yield* Fiber.join(retry2Fiber)
        assert.strictEqual(retry2.decision, "deny")
        assert.match(denyReason(retry2), /is waiting for approval/)
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })

  it.effect("returns waiting (without consuming) when wall clock passes holdDeadlineMs between wake and consumeApproved tx, then one retry succeeds", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        let armJump = false
        let jumped = false
        const baseFresh = githubGate.withFreshLookups ?? githubGate.withLookups
        const spyGate: typeof githubGate = {
          ...githubGate,
          withFreshLookups: (eff, call, policy) =>
            baseFresh(
              Effect.gen(function* () {
                if (armJump && !jumped) {
                  jumped = true
                  yield* suspend.jumpWallClock(githubModule.holdMillis + 1_000)
                }
                return yield* eff
              }),
              call,
              policy,
            ),
        }
        const call = Schema.decodeUnknownSync(AuthorizeRequest)(callFor(merge))
        const held = yield* Effect.forkChild(handlerFor(spyGate).decide(call, new AbortController().signal))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* holding(1)
        armJump = true
        assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
        const first = yield* Fiber.join(held)
        assert.isTrue(jumped)
        assert.strictEqual(first.outcome._tag, "Deny")
        if (first.outcome._tag === "Deny") {
          assert.strictEqual(first.outcome.reason, "waiting")
          assert.isTrue(first.outcome.pendingApproval)
        }
        assert.strictEqual((yield* approvalDetail(browser, id)).status, "approved")

        const retry = yield* brokerCall(merge)
        assert.strictEqual(retry.decision, "allow")
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })
})

describe("authorize-action.ts suspend/wake deadlines", () => {
  it.effect("refuses an approved action overdue by > 15 m and never dispatches it", () =>
    Effect.gen(function* () {
      const action = yield* Effect.promise(() => makePgAction({ actionId: "act_overdue_entry", requestId: "req_overdue_entry" }))
      const layer = makePgLayer()
      const suspend = yield* makeSuspendClock
      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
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
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}, deadline = ${now + approvedTtlMs}
          WHERE id = ${rec.id}
        `

        // Laptop sleeps 20 min after approval (> 15 m consume window).
        yield* suspend.jumpWallClock(approvedTtlMs + 5 * 60_000)

        const ac = new AbortController()
        ac.abort()
        const req = new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(action),
          signal: ac.signal,
        })
        const res = yield* authorizeAction(req)
        const body = Schema.decodeUnknownSync(
          Schema.Struct({ decision: Schema.String, reason: Schema.String }),
        )(yield* Effect.promise(() => res.json()))
        assert.strictEqual(body.decision, "deny")
        assert.notStrictEqual(body.reason, "allow")

        const execRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows[0]?.n, 0)
        const after = yield* approvals.find(rec.id)
        assert.strictEqual(Option.isSome(after) ? after.value.state._tag : "missing", "Expired")
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(layer))
    }),
  )

  it.effect("refuses consumption inside consumeAndDispatchInTx when wall clock jumps past 15 m before dispatch", () =>
    Effect.gen(function* () {
      const action = yield* Effect.promise(() => makePgAction({ actionId: "act_overdue_tx", requestId: "req_overdue_tx" }))
      let suspendRef: { jumpWallClock: (ms: number) => Effect.Effect<void> } | undefined
      let targetReads = 0
      const layer = makePgLayer({
        targets: () => {
          targetReads += 1
          // Jump wall clock on the second read (inside tryConsumeApproved right before consumeAndDispatchInTx).
          if (targetReads === 2 && suspendRef !== undefined) {
            Effect.runSync(suspendRef.jumpWallClock(approvedTtlMs + 1_000))
          }
          return Option.some(defaultPgTargets)
        },
      })
      const suspend = yield* makeSuspendClock
      suspendRef = suspend

      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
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
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}, deadline = ${now + approvedTtlMs}
          WHERE id = ${rec.id}
        `

        const req = new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(action),
        })
        const res = yield* authorizeAction(req)
        const body = Schema.decodeUnknownSync(
          Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
        )(yield* Effect.promise(() => res.json()))
        assert.strictEqual(body.decision, "deny")
        assert.strictEqual(body.status, 403)
        assert.strictEqual(body.reason, "expired")

        const execRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows[0]?.n, 0)
        const after = yield* approvals.find(rec.id)
        assert.strictEqual(Option.isSome(after) ? after.value.state._tag : "missing", "Expired")
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(layer))
    }),
  )

  it.effect("returns expired on the post-hold woken path when approval became overdue during sleep", () =>
    Effect.gen(function* () {
      const action = yield* Effect.promise(() => makePgAction({ actionId: "act_overdue_wake", requestId: "req_overdue_wake" }))
      const layer = makePgLayer()
      const suspend = yield* makeSuspendClock
      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const signals = yield* ApprovalSignals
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
        yield* holding(1)

        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}, deadline = ${now + approvedTtlMs}
          WHERE id = ${rec.id}
        `
        yield* suspend.jumpWallClock(approvedTtlMs + 1_000)
        yield* signals.wake(rec.id)

        const res = yield* Fiber.join(authFiber)
        const body = Schema.decodeUnknownSync(
          Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
        )(yield* Effect.promise(() => res.json()))
        assert.strictEqual(body.decision, "deny")
        assert.strictEqual(body.status, 403)
        assert.strictEqual(body.reason, "expired")

        const execRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows[0]?.n, 0)
        const after = yield* approvals.find(rec.id)
        assert.strictEqual(Option.isSome(after) ? after.value.state._tag : "missing", "Expired")
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(layer))
    }),
  )

  it.effect("returns pending_approval (0 dispatches) when sleep passes holdMillis before wake, then one retry dispatches", () =>
    Effect.gen(function* () {
      const action = yield* Effect.promise(() => makePgAction({ actionId: "act_hold_timeout", requestId: "req_hold_timeout" }))
      const layer = makePgLayer()
      const suspend = yield* makeSuspendClock
      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const signals = yield* ApprovalSignals

        const makeReq = () =>
          new Request("https://gate.example/v1/authorize-action", {
            method: "POST",
            headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
            body: JSON.stringify(action),
          })

        const authFiber = yield* Effect.forkChild(authorizeAction(makeReq()))
        yield* holding(1)
        const [approvalId = ""] = yield* approvals.pendingIds(action.identity.agent_id)
        assert.notStrictEqual(approvalId, "")

        // Jump past holdMillis with timers frozen, then approve within the 15m TTL and wake the hold.
        yield* suspend.jumpWallClock(pgGate.module.holdMillis + 1_000)
        const approvedAt = yield* Clock.currentTimeMillis
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${approvedAt}, deadline = ${approvedAt + approvedTtlMs}
          WHERE id = ${approvalId}
        `
        yield* signals.wake(approvalId)

        const res = yield* Fiber.join(authFiber)
        const body = Schema.decodeUnknownSync(
          Schema.Struct({
            decision: Schema.String,
            status: Schema.Number,
            reason: Schema.String,
            pending_approval: Schema.Boolean,
          }),
        )(yield* Effect.promise(() => res.json()))
        assert.strictEqual(body.decision, "deny")
        assert.strictEqual(body.status, 403)
        assert.strictEqual(body.reason, "pending_approval")
        assert.isTrue(body.pending_approval)

        const execRows0 = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows0[0]?.n, 0)
        const afterHold = yield* approvals.find(approvalId)
        assert.strictEqual(Option.isSome(afterHold) ? afterHold.value.state._tag : "missing", "Approved")

        // First retry consumes the preserved approval and inserts exactly 1 dispatch row.
        const retry1Res = yield* authorizeAction(makeReq())
        const retry1 = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String }))(
          yield* Effect.promise(() => retry1Res.json()),
        )
        assert.strictEqual(retry1.decision, "allow")
        const execRows1 = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows1[0]?.n, 1)

        // Second retry is refused as duplicate idempotency key.
        const retry2Res = yield* authorizeAction(makeReq())
        const retry2 = Schema.decodeUnknownSync(
          Schema.Struct({ decision: Schema.String, status: Schema.Number, reason: Schema.String }),
        )(yield* Effect.promise(() => retry2Res.json()))
        assert.strictEqual(retry2.decision, "deny")
        assert.strictEqual(retry2.status, 409)
        assert.strictEqual(retry2.reason, "duplicate_idempotency_key")
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(layer))
    }),
  )

  it.effect("returns pending_approval (0 dispatches) when wall clock passes holdDeadlineMs right before consumeAndDispatchInTx, then retry succeeds", () =>
    Effect.gen(function* () {
      const action = yield* Effect.promise(() => makePgAction({ actionId: "act_hold_tx_timeout", requestId: "req_hold_tx_timeout" }))
      let suspendRef: { jumpWallClock: (ms: number) => Effect.Effect<void> } | undefined
      let targetReads = 0
      const layer = makePgLayer({
        targets: () => {
          targetReads += 1
          // Jump past holdDeadlineMs (still < 15m approval TTL) strictly after wake and before consumeAndDispatchInTx.
          if (targetReads === 2 && suspendRef !== undefined) {
            Effect.runSync(suspendRef.jumpWallClock(pgGate.module.holdMillis + 1_000))
          }
          return Option.some(defaultPgTargets)
        },
      })
      const suspend = yield* makeSuspendClock
      suspendRef = suspend

      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const signals = yield* ApprovalSignals

        const makeReq = () =>
          new Request("https://gate.example/v1/authorize-action", {
            method: "POST",
            headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
            body: JSON.stringify(action),
          })

        const authFiber = yield* Effect.forkChild(authorizeAction(makeReq()))
        yield* holding(1)
        const [approvalId = ""] = yield* approvals.pendingIds(action.identity.agent_id)
        assert.notStrictEqual(approvalId, "")

        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}, deadline = ${now + approvedTtlMs}
          WHERE id = ${approvalId}
        `
        yield* signals.wake(approvalId)

        const res = yield* Fiber.join(authFiber)
        assert.strictEqual(targetReads, 2)
        const body = Schema.decodeUnknownSync(
          Schema.Struct({
            decision: Schema.String,
            status: Schema.Number,
            reason: Schema.String,
            pending_approval: Schema.Boolean,
          }),
        )(yield* Effect.promise(() => res.json()))
        assert.strictEqual(body.decision, "deny")
        assert.strictEqual(body.status, 403)
        assert.strictEqual(body.reason, "pending_approval")
        assert.isTrue(body.pending_approval)

        const execRows0 = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows0[0]?.n, 0)
        const afterHold = yield* approvals.find(approvalId)
        assert.strictEqual(Option.isSome(afterHold) ? afterHold.value.state._tag : "missing", "Approved")

        // Retry consumes the preserved approval and inserts 1 dispatch row.
        const retryRes = yield* authorizeAction(makeReq())
        const retry = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String }))(
          yield* Effect.promise(() => retryRes.json()),
        )
        assert.strictEqual(retry.decision, "allow")
        const execRows1 = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows1[0]?.n, 1)
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(layer))
    }),
  )

  it.effect("returns denied_by_person (not pending_approval) when a deny wakes after sleep passed holdMillis", () =>
    Effect.gen(function* () {
      const action = yield* Effect.promise(() => makePgAction({ actionId: "act_deny_after_sleep", requestId: "req_deny_after_sleep" }))
      const layer = makePgLayer()
      const suspend = yield* makeSuspendClock
      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const signals = yield* ApprovalSignals

        const req = new Request("https://gate.example/v1/authorize-action", {
          method: "POST",
          headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
          body: JSON.stringify(action),
        })
        const authFiber = yield* Effect.forkChild(authorizeAction(req))
        yield* holding(1)
        const [approvalId = ""] = yield* approvals.pendingIds(action.identity.agent_id)
        assert.notStrictEqual(approvalId, "")

        // Sleep past holdMillis with timers frozen, then deny and wake the hold.
        yield* suspend.jumpWallClock(pgGate.module.holdMillis + 1_000)
        const deniedAt = yield* Clock.currentTimeMillis
        yield* approvals.apply(approvalId, { _tag: "Deny", at: deniedAt })
        yield* signals.wake(approvalId)

        const res = yield* Fiber.join(authFiber)
        const body = Schema.decodeUnknownSync(
          Schema.Struct({
            decision: Schema.String,
            status: Schema.Number,
            reason: Schema.String,
            pending_approval: Schema.optional(Schema.Boolean),
          }),
        )(yield* Effect.promise(() => res.json()))
        assert.strictEqual(body.decision, "deny")
        assert.strictEqual(body.status, 403)
        assert.strictEqual(body.reason, "denied_by_person")
        assert.notStrictEqual(body.pending_approval, true)

        const execRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows[0]?.n, 0)
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(layer))
    }),
  )

  it.effect("enforces holdDeadlineMs on both sides of the decisive post-validation consume sample inside consumeAndDispatchInTx", () =>
    Effect.gen(function* () {
      // Helper: wraps SqlClient so we can observe the exact idempotency validation
      // query (`FROM action_executions`) running INSIDE `consumeAndDispatchInTx`'s
      // SQLite transaction — strictly AFTER transaction entry and policy/approval
      // reads, and strictly BEFORE the post-validation `Clock.currentTimeMillis`
      // sample. Moving the clock sample back to transaction entry causes Side 1
      // to fail immediately because the clock only advances during validation.
      const instrumentConsumeValidationSql = (
        baseSql: SqlClient.SqlClient,
        isArmed: () => boolean,
        onIdempotencyValidation: () => void,
      ): SqlClient.SqlClient =>
        new Proxy(baseSql, {
          apply(target, thisArg, argArray) {
            const first: unknown = argArray[0]
            if (isArmed() && Array.isArray(first) && first.join(" ").includes("FROM action_executions")) {
              onIdempotencyValidation()
            }
            return Reflect.apply(target, thisArg, argArray)
          },
        })

      // Side 1: advance wall clock past holdDeadlineMs DURING final validation
      // inside `consumeAndDispatchInTx` (right at the idempotency check, strictly
      // after transaction entry and strictly before the post-validation Clock
      // sample) -> MUST refuse with pending_approval, 0 dispatches, and approval
      // preserved as Approved.
      const beforeAction = yield* Effect.promise(() =>
        makePgAction({ actionId: "act_decisive_before", requestId: "req_decisive_before" }),
      )
      let inConsumeTx1 = false
      let targetReads1 = 0
      const layer1 = makePgLayer({
        targets: () => {
          targetReads1 += 1
          if (targetReads1 === 2) inConsumeTx1 = true
          return Option.some(defaultPgTargets)
        },
      })
      const suspend1 = yield* makeSuspendClock
      let jumpedDuringValidation = false

      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const signals = yield* ApprovalSignals

        const hookedSql1 = instrumentConsumeValidationSql(
          sql,
          () => inConsumeTx1 && !jumpedDuringValidation,
          () => {
            jumpedDuringValidation = true
            Effect.runSync(suspend1.jumpWallClock(pgGate.module.holdMillis + 1_000))
          },
        )

        const makeReq = () =>
          new Request("https://gate.example/v1/authorize-action", {
            method: "POST",
            headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
            body: JSON.stringify(beforeAction),
          })

        const authFiber = yield* Effect.forkChild(
          authorizeAction(makeReq()).pipe(Effect.provideService(SqlClient.SqlClient, hookedSql1)),
        )
        yield* holding(1)
        const [approvalId = ""] = yield* approvals.pendingIds(beforeAction.identity.agent_id)
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}, deadline = ${now + approvedTtlMs}
          WHERE id = ${approvalId}
        `
        yield* signals.wake(approvalId)

        const res = yield* Fiber.join(authFiber)
        assert.strictEqual(targetReads1, 2)
        assert.isTrue(jumpedDuringValidation)
        const body = Schema.decodeUnknownSync(
          Schema.Struct({ decision: Schema.String, reason: Schema.String, pending_approval: Schema.Boolean }),
        )(yield* Effect.promise(() => res.json()))
        assert.strictEqual(body.decision, "deny")
        assert.strictEqual(body.reason, "pending_approval")
        assert.isTrue(body.pending_approval)
        const execRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows[0]?.n, 0)
        const after = yield* approvals.find(approvalId)
        assert.strictEqual(Option.isSome(after) ? after.value.state._tag : "missing", "Approved")
      }).pipe(Effect.provideService(Clock.Clock, suspend1.clock), Effect.provide(layer1))

      // Side 2: advance wall clock past holdDeadlineMs IMMEDIATELY AFTER the
      // decisive post-validation Clock sample returns (before Consume UPDATE and
      // dispatch INSERT commit) -> MUST allow with 1 dispatch row and Consumed state.
      const afterAction = yield* Effect.promise(() =>
        makePgAction({ actionId: "act_decisive_after", requestId: "req_decisive_after" }),
      )
      let inConsumeTx2 = false
      let validationRan2 = false
      let jumpedAfterSample = false
      let targetReads2 = 0
      const layer2 = makePgLayer({
        targets: () => {
          targetReads2 += 1
          if (targetReads2 === 2) inConsumeTx2 = true
          return Option.some(defaultPgTargets)
        },
      })
      const suspend2 = yield* makeSuspendClock
      const originalClock2 = suspend2.clock
      const hookedClock2: Clock.Clock = {
        ...originalClock2,
        currentTimeMillis: Effect.gen(function* () {
          const sampled = yield* originalClock2.currentTimeMillis
          if (inConsumeTx2 && validationRan2 && !jumpedAfterSample) {
            jumpedAfterSample = true
            // Advance wall clock immediately AFTER the decisive sample returned.
            yield* suspend2.jumpWallClock(pgGate.module.holdMillis + 1_000)
          }
          return sampled
        }),
      }

      yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* seedPgPolicy(samplePgPolicy, now)
        const sql = yield* SqlClient.SqlClient
        const approvals = yield* pgStores.approvals
        const signals = yield* ApprovalSignals

        const hookedSql2 = instrumentConsumeValidationSql(
          sql,
          () => inConsumeTx2 && !validationRan2,
          () => {
            validationRan2 = true
          },
        )

        const makeReq = () =>
          new Request("https://gate.example/v1/authorize-action", {
            method: "POST",
            headers: { authorization: `Bearer ${seamSecret}`, "content-type": "application/json" },
            body: JSON.stringify(afterAction),
          })

        const authFiber = yield* Effect.forkChild(
          authorizeAction(makeReq()).pipe(Effect.provideService(SqlClient.SqlClient, hookedSql2)),
        )
        yield* holding(1)
        const [approvalId = ""] = yield* approvals.pendingIds(afterAction.identity.agent_id)
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals SET status = 'approved', state = ${approvedState}, approved_at = ${now}, deadline = ${now + approvedTtlMs}
          WHERE id = ${approvalId}
        `
        yield* signals.wake(approvalId)
        const res = yield* Fiber.join(authFiber)

        assert.strictEqual(targetReads2, 2)
        assert.isTrue(validationRan2)
        assert.isTrue(jumpedAfterSample)
        const body = Schema.decodeUnknownSync(Schema.Struct({ decision: Schema.String }))(
          yield* Effect.promise(() => res.json()),
        )
        assert.strictEqual(body.decision, "allow")
        const execRows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
        assert.strictEqual(execRows[0]?.n, 1)
        const after = yield* approvals.find(approvalId)
        assert.strictEqual(Option.isSome(after) ? after.value.state._tag : "missing", "Consumed")
      }).pipe(Effect.provideService(Clock.Clock, hookedClock2), Effect.provide(layer2))
    }),
  )
})

describe("authorize-ssh.ts suspend/wake deadlines", () => {
  /** Past the hold and the moment a last tap may take, far within an approval's own 15 minutes. */
  const pastTheLogin = sshGate.module.holdMillis + 2_000

  const dispatches = Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const rows = yield* sql<{ readonly n: number }>`SELECT COUNT(*) AS n FROM action_executions`
    return rows[0]?.n
  })

  const assertEnded = (approvalId: string) =>
    Effect.gen(function* () {
      assert.strictEqual(yield* dispatches, 0)
      const record = yield* (yield* sshStores.approvals).find(approvalId)
      assert.strictEqual(Option.isSome(record) ? record.value.state._tag : "missing", "Expired")
    })

  it.effect("ends the login one tick after a sleep that outlived the hold", () =>
    Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      yield* Effect.gen(function* () {
        yield* setUpPhone
        const { call, approvalId } = yield* held()
        yield* settle
        yield* suspend.jumpWallClock(pastTheLogin)
        yield* suspend.adjustTimers(1_000)
        const decision = yield* Fiber.join(call)
        assert.strictEqual(decision.decision, "deny")
        assert.strictEqual(decision.reason, "not_approved_in_time")
        yield* assertEnded(approvalId)
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(sshWorld()))
    }),
  )

  it.effect("signs no login whose approval wakes the hold after the sleep outlived it", () =>
    Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        const { call, approvalId } = yield* held()
        yield* settle
        yield* suspend.jumpWallClock(pastTheLogin)
        assert.strictEqual((yield* approve(browser, phone, approvalId)).status, 200)
        const decision = yield* Fiber.join(call)
        assert.strictEqual(decision.decision, "deny")
        assert.strictEqual(decision.reason, "not_approved_in_time")
        yield* assertEnded(approvalId)
      }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(sshWorld()))
    }),
  )

  for (const [name, jump] of [
    ["the hold", pastTheLogin],
    ["the approval itself", approvedTtlMs + 1_000],
  ] as const) {
    it.effect(`signs no login when the clock passes ${name} inside the transaction that uses the approval`, () =>
      Effect.gen(function* () {
        const suspend = yield* makeSuspendClock
        yield* Effect.gen(function* () {
          const { browser, phone } = yield* setUpPhone
          const sql = yield* SqlClient.SqlClient
          let armed = false
          let jumped = false
          // The policy version is the last of the unchanged-basis reads, inside the transaction and before the clock sample.
          const hooked: SqlClient.SqlClient = new Proxy(sql, {
            apply(target, thisArg, argArray) {
              const first: unknown = argArray[0]
              if (armed && !jumped && Array.isArray(first) && first.join(" ").includes("FROM policy_versions")) {
                jumped = true
                Effect.runSync(suspend.jumpWallClock(jump))
              }
              return Reflect.apply(target, thisArg, argArray)
            },
          })
          const { call, approvalId } = yield* held().pipe(Effect.provideService(SqlClient.SqlClient, hooked))
          // Only the held login reads through `hooked`, so the next policy read there is the transaction's.
          armed = true
          assert.strictEqual((yield* approve(browser, phone, approvalId)).status, 200)
          const decision = yield* Fiber.join(call)
          assert.isTrue(jumped)
          assert.strictEqual(decision.decision, "deny")
          assert.strictEqual(decision.reason, "not_approved_in_time")
          yield* assertEnded(approvalId)
        }).pipe(Effect.provideService(Clock.Clock, suspend.clock), Effect.provide(sshWorld()))
      }),
    )
  }
})

describe("restart-check.ts suspend/wake deadlines", () => {
  it.effect("preserves a pending approval after 30 min sleep without a proxy restart, and expires it after > 1 h", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const vault = yield* TestVault
      const held = yield* Effect.forkChild(brokerCall(merge))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.match(denyReason(yield* Fiber.join(held)), /is waiting for approval/)

      // 30 min sleep without proxy restart: record is still held, approval stays pending.
      yield* TestClock.adjust(30 * 60_000)
      assert.deepStrictEqual(yield* restartCheck, [])
      const mid = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([mid.status, mid.expiredBy], ["pending", null])

      // Now sleep past the 1 h pending TTL, even if the proxy request record is gone:
      // must expire by deadline (expiredBy: null), never reason "restart".
      const reqId = Option.getOrThrow(
        yield* findApprovalOn(id, (_gate, record) => Effect.succeed(record.requestId)),
      )
      vault.recordsGone = Option.some(new Set([reqId]))
      yield* TestClock.adjust(31 * 60_000)
      assert.deepStrictEqual(yield* restartCheck, [])
      const after = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([after.status, after.expiredBy], ["expired", null])
    }).pipe(Effect.provide(layer))
  })

  it.effect("reads GET /v1/request-records/{id} over HTTP and expires as normal expiry (never restart) when proxy reports reason expired after NTP rollback", () =>
    Effect.gen(function* () {
      let currentMode: "expired" | "missing" = "expired"
      const server = createServer((req, res) => {
        if (req.headers.authorization !== `Bearer ${seamSecret}`) {
          res.writeHead(401, { "content-type": "application/json" })
          res.end(JSON.stringify({ error: "unauthorized" }))
          return
        }
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" })
        res.end(
          currentMode === "expired"
            ? JSON.stringify({ kept: false, reason: "expired" })
            : JSON.stringify({ kept: false }),
        )
      })
      const port = yield* Effect.promise(
        () =>
          new Promise<number>((resolve, reject) => {
            server.once("error", reject)
            server.listen(0, "127.0.0.1", () => {
              const addr = server.address()
              resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
            })
          }),
      )
      try {
        const { layer } = githubWorldLayer()
        const httpRecords = ProxyRequestRecords.layer.pipe(
          Layer.provide(
            Layer.orDie(
              Layer.effect(
                WebConfig,
                WebConfig.make({
                  origin: "http://localhost:3000",
                  databasePath: ":memory:",
                  brokerFetchUrl: `http://127.0.0.1:${port}`,
                  seamSecret: Redacted.make(seamSecret),
                }),
              ),
            ),
          ),
        )
        yield* Effect.gen(function* () {
          const { browser } = yield* setUpPhone
          const held = yield* Effect.forkChild(brokerCall(merge))
          const [id = ""] = yield* pendingApprovals(browser)
          yield* runOutHold()
          assert.match(denyReason(yield* Fiber.join(held)), /is waiting for approval/)

          // Proxy returns {"kept":false,"reason":"expired"} -> expires without reason "restart".
          currentMode = "expired"
          assert.deepStrictEqual(yield* restartCheck.pipe(Effect.provide(httpRecords)), [id])
          const expiredDetail = yield* approvalDetail(browser, id)
          assert.deepStrictEqual([expiredDetail.status, expiredDetail.expiredBy], ["expired", null])

          // Contrast: proxy returns {"kept":false} after a real restart -> expires with reason "restart".
          const held2 = yield* Effect.forkChild(brokerCall(merge))
          const [id2 = ""] = yield* pendingApprovals(browser)
          yield* runOutHold()
          assert.match(denyReason(yield* Fiber.join(held2)), /is waiting for approval/)
          currentMode = "missing"
          assert.deepStrictEqual(yield* restartCheck.pipe(Effect.provide(httpRecords)), [id2])
          const restartDetail = yield* approvalDetail(browser, id2)
          assert.deepStrictEqual([restartDetail.status, restartDetail.expiredBy], ["expired", "restart"])
        }).pipe(Effect.provide(layer))
      } finally {
        yield* Effect.promise(() => new Promise<void>((resolve) => server.close(() => resolve())))
      }
    }),
  )

  it.effect("does not stamp question_delivered_at or return waiting_for_agent instructions when an approved approval's hold expires", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const sql = yield* SqlClient.SqlClient
        const signals = yield* ApprovalSignals
        const held = yield* Effect.forkChild(brokerCall(merge))
        const [id = ""] = yield* pendingApprovals(browser)
        yield* holding(1)
        const now = yield* Clock.currentTimeMillis
        const approvedState = JSON.stringify({ _tag: "Approved", createdAt: now, approvedAt: now, grant: null })
        yield* sql`
          UPDATE approvals
          SET status = 'approved',
              state = ${approvedState},
              approved_at = ${now},
              deadline = ${now + approvedTtlMs},
              turn_state = 'waiting_for_agent',
              turn_count = 1,
              question_delivered_at = NULL
          WHERE id = ${id}
        `
        yield* sql`
          INSERT INTO approval_messages (id, target_kind, target_id, kind, text, created_at)
          VALUES ('msg_test_q', 'approval', ${id}, 'question', 'Is this safe to merge?', ${now})
        `
        yield* suspend.jumpWallClock(githubModule.holdMillis + 1_000)
        yield* signals.wake(id)
        const reply = yield* Fiber.join(held)
        assert.strictEqual(reply.decision, "deny")
        assert.match(denyReason(reply), /is waiting for approval/)
        assert.notMatch(denyReason(reply), /scro approval reply/)
        assert.notMatch(denyReason(reply), /asked a question/)
        const rows = yield* sql`
          SELECT question_delivered_at FROM approvals WHERE id = ${id}
        `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ question_delivered_at: Schema.NullOr(Schema.Number) })))))
        assert.strictEqual(rows[0]?.question_delivered_at, null)
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })

  it.effect("waitOnCliSignal exits promptly when wall clock jumps past waitSeconds across sleep", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const ac = new AbortController()
        const waited = yield* Effect.forkChild(
          waitOnCliSignal({
            targetId: "apr_sleep_test",
            agentId: "box1",
            instanceId: null,
            waitSeconds: 60,
            stillPending: Effect.succeed(true),
            signal: ac.signal,
          }),
        )
        yield* Effect.yieldNow
        yield* suspend.adjustTimers(1_000)
        assert.isUndefined(waited.pollUnsafe())
        yield* suspend.jumpWallClock(65_000)
        yield* suspend.adjustTimers(1_000)
        yield* Fiber.join(waited)
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })

  it.effect("getWaitingEvents ends at its wall-clock deadline across sleep, and reports a wake that lands after it", () => {
    const { layer } = githubWorldLayer()
    return Effect.gen(function* () {
      const suspend = yield* makeSuspendClock
      const run = Effect.gen(function* () {
        const signals = yield* ApprovalSignals
        const browser = new TestBrowser()
        browser.cookie = `scro-session=${yield* (yield* Sessions).start("pk_owner", "owner")}`
        const poll = (since: number) =>
          Effect.forkChild(browser.get(getWaitingEvents, `/api/waiting/events?since=${since}&wait=25`))

        const since = yield* signals.waitingSeq
        const quiet = yield* poll(since)
        yield* suspend.adjustTimers(1_000)
        assert.isUndefined(quiet.pollUnsafe())
        yield* suspend.jumpWallClock(60_000)
        yield* suspend.adjustTimers(1_000)
        assert.deepStrictEqual((yield* Fiber.join(quiet)).body, { seq: since, changed: false })

        const late = yield* poll(since)
        yield* suspend.adjustTimers(1_000)
        assert.isUndefined(late.pollUnsafe())
        yield* suspend.jumpWallClock(60_000)
        yield* signals.wake("apr_late")
        const reply = yield* Fiber.join(late)
        assert.deepStrictEqual(reply.body, { seq: yield* signals.waitingSeq, changed: true })
      })
      yield* run.pipe(Effect.provideService(Clock.Clock, suspend.clock))
    }).pipe(Effect.provide(layer))
  })
})
