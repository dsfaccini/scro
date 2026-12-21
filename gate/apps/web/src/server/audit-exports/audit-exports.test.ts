import { assert, describe, it } from "@effect/vitest"
import { AuditExportCreated, AuditExportPage, AuditExportStatusReply, canonicalJson } from "@scro/core"
import { AgentApprovals, agentPaths } from "@scro/core/github"
import { Clock, Duration, Effect, Option, Result, Schema } from "effect"
import { TestClock } from "effect/testing"
import { SqlClient } from "effect/sql"
import {
  begin,
  brokerSecret,
  newAuthenticator,
  setUp,
  tap,
  TestBrowser,
  TestWorld,
  testLayer,
  vaultCall,
  worldLayer,
} from "../../../test/harness"

const decode =
  <T>(schema: Schema.Decoder<T>) =>
  (res: Response) =>
    Effect.promise(() => res.json()).pipe(Effect.flatMap(Schema.decodeUnknownEffect(schema)), Effect.orDie)
import { agentApi } from "../agent/api"
import { agentSignature } from "../agent/signature"
import { Audit } from "../audit"
import { sha256Base64Url } from "../crypto"
import { AuditExports } from "./store"

const callAgent = (
  method: "GET" | "POST",
  pathAndQuery: string,
  opts: { readonly agentId: string; readonly instanceId?: string; readonly body?: unknown } = { agentId: "laptop" },
) =>
  Effect.gen(function* () {
    yield* TestClock.adjust(1000)
    const bodyBytes = opts.body === undefined ? new Uint8Array() : new TextEncoder().encode(JSON.stringify(opts.body))
    const ts = String(Math.floor((yield* Clock.currentTimeMillis) / 1000))
    const sig = agentSignature(brokerSecret, {
      agentId: opts.agentId,
      ...(opts.instanceId === undefined ? {} : { instanceId: opts.instanceId }),
      agentAddr: "127.0.0.1",
      agentCredentials: "",
      timestamp: ts,
      method,
      pathAndQuery,
      body: bodyBytes,
    })
    const headers: Record<string, string> = {
      "x-scro-agent-id": opts.agentId,
      "x-scro-agent-addr": "127.0.0.1",
      "x-scro-timestamp": ts,
      "x-scro-signature": sig,
      "x-scro-agent-credentials": "",
      ...(opts.instanceId === undefined ? {} : { "x-scro-instance-id": opts.instanceId }),
      ...(opts.body === undefined ? {} : { "content-type": "application/json" }),
    }
    return yield* agentApi(
      method === "GET" || opts.body === undefined
        ? new Request(`http://localhost${pathAndQuery}`, { method, headers })
        : new Request(`http://localhost${pathAndQuery}`, { method: "POST", headers, body: bodyBytes }),
    )
  })

const BegunExport = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({
    signed: Schema.Struct({ change: Schema.String, nonce: Schema.String }),
  }),
})

describe("self-scoped approval pagination and passkey audit exports", () => {
  it.effect("GET /v1/agent/approvals paginates with before/limit and never widens across sibling sessions", () =>
    Effect.gen(function* () {
      yield* TestClock.adjust(1_793_533_320_000)
      const sql = yield* SqlClient.SqlClient
      const insertApproval = (id: string, agentId: string, instanceId: string | null, gate: string, createdAt: number) => {
        const intent = Result.getOrThrow(
          canonicalJson({
            version: 3,
            agentId,
            ...(instanceId === null ? {} : { instanceId }),
            request: {
              method: "POST",
              url: "https://api.github.com/repos/octo/hello/issues",
              sentUrl: "https://api.github.com/repos/octo/hello/issues",
              bodyTruncated: false,
              bodyHmac: "0".repeat(64),
            },
            credential: { id: "github-main", owner: "octo" },
            actions: [{ action: "issue.create", mode: "ask", targets: { repo: "octo/hello" } }],
            facts: [],
            agentText: [],
          }),
        )
        return sql`INSERT INTO approvals (id, gate, agent_id, instance_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
            VALUES (${id}, ${gate}, ${agentId}, ${instanceId}, ${`fp_${id}`}, 'test', ${intent}, ${`req_${id.padEnd(22, "a").slice(0, 22)}`}, 'pending', ${JSON.stringify({ _tag: "Pending", createdAt })}, ${createdAt + 3_600_000}, ${createdAt})`
      }

      const base = yield* Clock.currentTimeMillis
      yield* insertApproval("apr_sess1_0000000001", "laptop", "fw:t1:g_grp/m_1", "github", base - 3000)
      yield* insertApproval("apr_sess1_0000000002", "laptop", "fw:t1:g_grp/m_1", "github", base - 2000)
      yield* insertApproval("apr_sess1_0000000003", "laptop", "fw:t1:g_grp/m_1", "github", base - 2000)
      yield* insertApproval("apr_sess2_0000000004", "laptop", "fw:t1:g_grp/m_2", "github", base - 1000)
      yield* insertApproval("apr_mach_00000000005", "laptop", null, "github", base - 500)

      const page1Res = yield* callAgent("GET", `${agentPaths.approvals}?limit=2`, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_1",
      })
      assert.strictEqual(page1Res.status, 200)
      const page1 = yield* decode(AgentApprovals)(page1Res)
      assert.strictEqual(page1.approvals.length, 2)
      assert.deepStrictEqual(
        page1.approvals.map((a) => a.id),
        ["apr_sess1_0000000003", "apr_sess1_0000000002"],
      )
      assert.isString(page1.next)

      const page2Res = yield* callAgent("GET", `${agentPaths.approvals}?limit=2&before=${encodeURIComponent(page1.next ?? "")}`, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_1",
      })
      assert.strictEqual(page2Res.status, 200)
      const page2 = yield* decode(AgentApprovals)(page2Res)
      assert.deepStrictEqual(
        page2.approvals.map((a) => a.id),
        ["apr_sess1_0000000001"],
      )
      assert.strictEqual(page2.next, null)

      // Sibling group member m_2 sees only its own approval.
      const sibRes = yield* callAgent("GET", agentPaths.approvals, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_2",
      })
      const sib = yield* decode(AgentApprovals)(sibRes)
      assert.deepStrictEqual(sib.approvals.map((a) => a.id), ["apr_sess2_0000000004"])

      // Machine-wide caller sees only instance_id IS NULL.
      const machRes = yield* callAgent("GET", agentPaths.approvals, { agentId: "laptop" })
      const mach = yield* decode(AgentApprovals)(machRes)
      assert.deepStrictEqual(mach.approvals.map((a) => a.id), ["apr_mach_00000000005"])
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("enforces creator binding, pending cap, passkey snapshot freeze, cursor binding, single collection, and lazy expiry", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const passkey = newAuthenticator()
      const browser = new TestBrowser()
      yield* setUp(browser, passkey)
      const audit = yield* Audit
      const exports = yield* AuditExports

      // Seed one decision event + one permanently excluded session.start event.
      yield* audit.record({
        kind: "decision",
        gate: "github",
        agentId: "laptop",
        data: { decision: "deny", reason: "policy denied", url: "https://api.github.com/repos/octo/hello?token=secret" },
      })
      yield* audit.record({
        kind: "session.start",
        agentId: "laptop",
        data: { origin: "https://scro.example" },
      })

      // Restricted session submits an export request.
      const createdRes = yield* callAgent("POST", agentPaths.auditExports, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_1",
        body: {
          reason: "Investigate denied PR calls",
          kinds: ["decisions"],
          gates: ["github"],
          displayHint: "worker-1",
        },
      })
      assert.strictEqual(createdRes.status, 201)
      const created = yield* decode(AuditExportCreated)(createdRes)
      assert.isTrue(created.id.startsWith("exp_"))

      // Pending cap: 4 more succeed, 6th returns 429.
      for (let i = 0; i < 4; i++) {
        const res = yield* callAgent("POST", agentPaths.auditExports, {
          agentId: "laptop",
          instanceId: "fw:t1:g_grp/m_1",
          body: { reason: `cap test ${i}` },
        })
        assert.strictEqual(res.status, 201)
      }
      const capped = yield* callAgent("POST", agentPaths.auditExports, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_1",
        body: { reason: "over cap" },
      })
      assert.strictEqual(capped.status, 429)

      // Exact creator binding: sibling session gets 404 on poll, withdraw, and data.
      assert.strictEqual(
        (yield* callAgent("GET", `${agentPaths.auditExports}/${created.id}`, {
          agentId: "laptop",
          instanceId: "fw:t1:g_grp/m_2",
        })).status,
        404,
      )
      assert.strictEqual(
        (yield* callAgent("POST", `${agentPaths.auditExports}/${created.id}/withdraw`, {
          agentId: "laptop",
          instanceId: "fw:t1:g_grp/m_2",
        })).status,
        404,
      )
      assert.strictEqual(
        (yield* callAgent("GET", `${agentPaths.auditExports}/${created.id}/data`, {
          agentId: "laptop",
          instanceId: "fw:t1:g_grp/m_2",
        })).status,
        404,
      )

      // Foreign afterApprovalId returns 404 without revealing existence.
      assert.strictEqual(
        (yield* callAgent("POST", agentPaths.auditExports, {
          agentId: "other-agent",
          body: { reason: "probe", afterApprovalId: "apr_nonexistent00001" },
        })).status,
        404,
      )

      // Excluded kind rejected at audit_export.begin.
      const badKind = yield* begin("audit_export.begin", {
        export_id: created.id,
        scope: {
          agents: ["laptop"],
          gates: "all",
          kinds: ["session.start"],
          since: null,
          until: null,
          includeDenyReasons: false,
        },
      })
      assert.isTrue(Result.isFailure(badKind))

      // Valid begin produces gate-side snapshotAuditId while row stays pending with null snapshot.
      const begunRaw = Result.getOrThrow(yield* begin("audit_export.begin", { export_id: created.id }))
      const begun = Schema.decodeUnknownSync(BegunExport)(begunRaw)
      const beforeFinish = yield* exports.find(created.id)
      assert.isTrue(Option.isSome(beforeFinish))
      assert.strictEqual(Option.getOrThrow(beforeFinish).snapshotAuditId, null)

      // Bad assertion (wrong challenge) aborts finish and leaves no snapshot.
      const badAssertion = yield* tap(passkey, sha256Base64Url("wrong-challenge"))
      const failedFinish = yield* vaultCall("audit_export.finish", {
        ceremony_id: begun.ceremony_id,
        assertion: badAssertion,
      })
      assert.strictEqual(failedFinish.status, 403)
      const afterFail = yield* exports.find(created.id)
      assert.strictEqual(Option.getOrThrow(afterFail).snapshotAuditId, null)

      // Fresh begin + valid passkey finish freezes snapshot gate-side.
      const begun2Raw = Result.getOrThrow(yield* begin("audit_export.begin", { export_id: created.id }))
      const begun2 = Schema.decodeUnknownSync(BegunExport)(begun2Raw)
      const okFinish = yield* vaultCall("audit_export.finish", {
        ceremony_id: begun2.ceremony_id,
        assertion: yield* tap(passkey, sha256Base64Url(begun2.model.signed.change)),
      })
      assert.strictEqual(okFinish.status, 200)

      // Event written AFTER approval must NOT appear in the frozen snapshot!
      yield* audit.record({
        kind: "decision",
        gate: "github",
        agentId: "laptop",
        data: { decision: "allow", reason: "after snapshot" },
      })

      // Scope override param on /data is rejected with 400.
      assert.strictEqual(
        (yield* callAgent("GET", `${agentPaths.auditExports}/${created.id}/data?agents=all`, {
          agentId: "laptop",
          instanceId: "fw:t1:g_grp/m_1",
        })).status,
        400,
      )

      // Creator collects the snapshot; session.start and post-snapshot decision are absent.
      const dataRes = yield* callAgent("GET", `${agentPaths.auditExports}/${created.id}/data`, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_1",
      })
      assert.strictEqual(dataRes.status, 200)
      const page = yield* decode(AuditExportPage)(dataRes)
      assert.strictEqual(page.collected, true)
      assert.strictEqual(page.next, null)
      assert.strictEqual(page.rows.length, 1)
      assert.strictEqual(page.rows[0]?.kind, "decision")
      assert.strictEqual(page.rows[0]?.path, "/repos/octo/hello")
      assert.isFalse(page.rows.some((r) => r.kind.startsWith("session.")))
      assert.isFalse(page.rows.some((r) => r.reason === "after snapshot"))

      // Re-fetch after collected returns 410.
      const refetch = yield* callAgent("GET", `${agentPaths.auditExports}/${created.id}/data`, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_1",
      })
      assert.strictEqual(refetch.status, 410)

      // Status reports collected.
      const statusRes = yield* callAgent("GET", `${agentPaths.auditExports}/${created.id}`, {
        agentId: "laptop",
        instanceId: "fw:t1:g_grp/m_1",
      })
      const status = yield* decode(AuditExportStatusReply)(statusRes)
      assert.strictEqual(status.status, "collected")

      // Empty-scope export collects cleanly on first page, and re-fetch returns 410.
      const emptyRes = yield* callAgent("POST", agentPaths.auditExports, {
        agentId: "other-agent",
        body: { reason: "empty check", kinds: ["policy"] },
      })
      assert.strictEqual(emptyRes.status, 201)
      const emptyCreated = yield* decode(AuditExportCreated)(emptyRes)
      const emptyBegun = Schema.decodeUnknownSync(BegunExport)(
        Result.getOrThrow(yield* begin("audit_export.begin", { export_id: emptyCreated.id })),
      )
      assert.strictEqual(
        (yield* vaultCall("audit_export.finish", {
          ceremony_id: emptyBegun.ceremony_id,
          assertion: yield* tap(passkey, sha256Base64Url(emptyBegun.model.signed.change)),
        })).status,
        200,
      )
      const emptyPageRes = yield* callAgent("GET", `${agentPaths.auditExports}/${emptyCreated.id}/data`, {
        agentId: "other-agent",
      })
      assert.strictEqual(emptyPageRes.status, 200)
      const emptyPage = yield* decode(AuditExportPage)(emptyPageRes)
      assert.deepStrictEqual(emptyPage.rows, [])
      assert.strictEqual(emptyPage.collected, true)
      assert.strictEqual(emptyPage.next, null)
      assert.strictEqual(
        (yield* callAgent("GET", `${agentPaths.auditExports}/${emptyCreated.id}/data`, {
          agentId: "other-agent",
        })).status,
        410,
      )

      // Lazy expiry: overdue approved export returns 410 and status transitions to expired.
      const expRes = yield* callAgent("POST", agentPaths.auditExports, {
        agentId: "other-agent",
        body: { reason: "expiry check", kinds: ["decisions"] },
      })
      assert.strictEqual(expRes.status, 201)
      const expCreated = yield* decode(AuditExportCreated)(expRes)
      const expBegun = Schema.decodeUnknownSync(BegunExport)(
        Result.getOrThrow(yield* begin("audit_export.begin", { export_id: expCreated.id })),
      )
      assert.strictEqual(
        (yield* vaultCall("audit_export.finish", {
          ceremony_id: expBegun.ceremony_id,
          assertion: yield* tap(passkey, sha256Base64Url(expBegun.model.signed.change)),
        })).status,
        200,
      )
      yield* TestClock.adjust(Duration.minutes(16))
      assert.strictEqual(
        (yield* callAgent("GET", `${agentPaths.auditExports}/${expCreated.id}/data`, {
          agentId: "other-agent",
        })).status,
        410,
      )
      const expiredStatus = yield* decode(AuditExportStatusReply)(
        yield* callAgent("GET", `${agentPaths.auditExports}/${expCreated.id}`, { agentId: "other-agent" }),
      )
      assert.strictEqual(expiredStatus.status, "expired")
    }).pipe(Effect.provide(worldLayer(world)))
  })
})
