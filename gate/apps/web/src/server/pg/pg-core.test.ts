import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { assert, describe, it } from "vitest"
import { Effect, Schema } from "effect"
import { Hex } from "effect/encoding"
import {
  ActionV1,
  actionDigestFromAction,
  actionPermitHash,
  actionRequestCommitment,
  canonicalActionV1Bytes,
  canonicalJson,
  decodeRenderModel,
  hasDuplicateJsonKeys,
  maxCanonicalActionBytes,
  sentenceText,
} from "@scro/core"
import {
  buildPgIntentFromAction,
  classifyPgActionV1,
  evaluatePgAction,
  pgActions,
  pgApprovalContext,
  pgCredentialChoice,
  pgGrantOffer,
  pgNoGrantReason,
  PgOperationPin,
  PgPolicy,
  pgPolicyChangeLines,
  pgPolicyChangePresentation,
  pgPresenter,
  PgRule,
} from "@scro/core/pg"
import { Result } from "effect"
import { pgModule } from "./gate"
import { pgApprovalPages, pgPolicyPages } from "./pages"

const VectorSchema = Schema.Struct({
  seam_secret: Schema.String,
  policy_version: Schema.Int,
  action: ActionV1,
  expected_action_digest: Schema.String,
  expected_request_commitment: Schema.String,
  expected_permit_hash: Schema.String,
})

describe("action.v1 and pg gate", () => {
  it("matches shared cross-language vectors in proxy/docs/testdata/action_v1.json", async () => {
    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const raw = readFileSync(vectorPath, "utf8")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(raw))

    const digest = await Effect.runPromise(actionDigestFromAction(vec.action))
    assert.strictEqual(Hex.encode(digest), vec.expected_action_digest)

    const commitment = await Effect.runPromise(actionRequestCommitment(vec.seam_secret, digest))
    assert.strictEqual(commitment, vec.expected_request_commitment)

    const permit = await Effect.runPromise(
      actionPermitHash(
        vec.action.operation.action_id,
        vec.action.operation.credential_id,
        vec.action.operation.credential_stamp,
        vec.policy_version,
        vec.expected_request_commitment,
      ),
    )
    assert.strictEqual(permit, vec.expected_permit_hash)
  })

  it("rejects duplicate JSON keys and oversized canonical actions", () => {
    assert.isTrue(hasDuplicateJsonKeys('{"a":1,"a":2}'))
    assert.isTrue(hasDuplicateJsonKeys('{"outer":{"k":1,"k":2}}'))
    assert.isFalse(hasDuplicateJsonKeys('{"outer":{"k1":1,"k2":2}}'))

    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))
    const oversized: ActionV1 = {
      ...vec.action,
      operation: {
        ...vec.action.operation,
        display_effect: "x".repeat(maxCanonicalActionBytes),
      },
    }
    const res = canonicalActionV1Bytes(oversized)
    assert.strictEqual(res._tag, "Failure")
  })

  it("enforces pg.mutation standing-allow floor and whole-version contract pinning", () => {
    const badOp = Schema.decodeUnknownOption(PgOperationPin)({
      operationId: "item.retry",
      kind: "mutation",
      opSha256: "3".repeat(64),
      sqlRevision: "2026-12-22.1",
      expectedObjectSha256: "4".repeat(64),
      mode: "allow",
    })
    assert.strictEqual(badOp._tag, "None")

    const badRule = Schema.decodeUnknownOption(PgRule)({
      action: "pg.mutation",
      mode: "allow",
    })
    assert.strictEqual(badRule._tag, "None")

    const policy = Schema.decodeUnknownSync(PgPolicy)({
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

    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))
    const call = classifyPgActionV1(vec.action)
    assert.strictEqual(evaluatePgAction(policy, call).mode, "ask")

    const drifted = classifyPgActionV1({
      ...vec.action,
      state: { ...vec.action.state, expected_object_sha256: "9".repeat(64) },
    })
    const driftRes = evaluatePgAction(policy, drifted)
    assert.strictEqual(driftRes.mode, "deny")
    assert.strictEqual(driftRes.reason, "contract_drift")

    assert.deepStrictEqual(pgCredentialChoice(["pg-sample-exec"]), { _tag: "Chosen", credential: { id: "pg-sample-exec" } })
    assert.strictEqual(pgCredentialChoice(["pg-sample-reader", "pg-sample-exec"])._tag, "Refused")

    const wrongCred = classifyPgActionV1({
      ...vec.action,
      operation: { ...vec.action.operation, credential_id: "pg-other-exec" },
    })
    const wrongCredRes = evaluatePgAction(policy, wrongCred)
    assert.strictEqual(wrongCredRes.mode, "deny")
    assert.strictEqual(wrongCredRes.reason, "contract_drift")
  })

  it("wires pg.read timed grants end-to-end while keeping pg.mutation single-use", () => {
    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))

    const readActionV1: ActionV1 = {
      ...vec.action,
      identity: {
        ...vec.action.identity,
        environment: "staging",
        tenant_label: "Acme Staging",
      },
      operation: {
        ...vec.action.operation,
        operation_id: "item.lookup",
        kind: "read",
        requested_role: "read",
        credential_id: "pg-sample-reader",
        resource_type: "order",
        resource_id: "ord_42",
        display_effect: "Look up order ord_42",
      },
    }
    const readCall = classifyPgActionV1(readActionV1)
    const mutationCall = classifyPgActionV1(vec.action)

    const policy = Schema.decodeUnknownSync(PgPolicy)({
      targets: [
        {
          targetId: readCall.targetId,
          targetRevision: readCall.targetRevision,
          environment: readCall.environment,
          endpointHostPortDb: readCall.endpointHostPortDb,
          tlsCaSha256: readCall.tlsCaSha256,
          readCredentialId: "pg-sample-reader",
          readDbUser: "scro_reader",
          execCredentialId: "pg-sample-exec",
          execDbUser: "scro_exec",
          contractSha256: readCall.contractSha256,
          operations: [
            {
              operationId: readCall.operationId,
              kind: "read",
              opSha256: readCall.opSha256,
              sqlRevision: readCall.sqlRevision,
              expectedObjectSha256: readCall.expectedObjectSha256,
              mode: "ask",
            },
            {
              operationId: mutationCall.operationId,
              kind: "mutation",
              opSha256: mutationCall.opSha256,
              sqlRevision: mutationCall.sqlRevision,
              expectedObjectSha256: mutationCall.expectedObjectSha256,
              mode: "ask",
            },
          ],
        },
      ],
      rules: [],
      grantCaps: [],
    })

    const readIntent = buildPgIntentFromAction({
      agentId: "laptop",
      instanceId: "inst-1",
      requestId: "req_abcdefghijklmnopqrstuv",
      url: `https://pg.scro.agent/mcp/${readCall.targetId}`,
      bodyHmac: "a".repeat(64),
      action: readCall,
      credential: { id: "pg-sample-reader" },
    })
    const mutationIntent = buildPgIntentFromAction({
      agentId: "laptop",
      requestId: "req_abcdefghijklmnopqrstuw",
      url: `https://pg.scro.agent/mcp/${mutationCall.targetId}`,
      bodyHmac: "b".repeat(64),
      action: mutationCall,
      credential: { id: "pg-sample-exec" },
    })

    // pg.read gets a timed grant offer honoring pgActions["pg.read"].grantCap and valid RenderModel.
    const offer = pgApprovalPages.grantOffer(policy, readIntent)
    assert.isNotNull(offer)
    assert.deepStrictEqual(offer?.cap, pgActions["pg.read"].grantCap)
    assert.strictEqual(offer?.choices.length, 1)
    assert.strictEqual(offer?.choices[0]?.width, "operation")
    assert.isNull(pgApprovalPages.noGrantReason(policy, readIntent))

    const renderModel = decodeRenderModel({
      v: 1,
      gate: "pg",
      ceremony: "approval",
      request_id: "req_abcdefghijklmnopqrstuv",
      signed: { change: Result.getOrThrow(canonicalJson(readIntent)), nonce: "A".repeat(42) + "A" },
      view: pgPresenter.approval(readIntent),
      context: pgApprovalPages.approvalContext(policy, readIntent, offer),
      grant: offer,
    })
    assert.isTrue(Result.isSuccess(renderModel), Result.isFailure(renderModel) ? renderModel.failure : "")

    const opts = pgApprovalPages.options(policy, readIntent)
    assert.isNotNull(opts?.forAWhile)
    assert.deepStrictEqual(opts?.forAWhile?.widths.map((w) => w.key), ["operation"])
    assert.strictEqual(
      sentenceText(opts?.forAWhile?.widths[0]?.parts ?? []),
      `run ${readCall.operationId} on ${readCall.targetId}`,
    )

    const signedScope = Result.getOrThrow(
      canonicalJson({
        agentId: "laptop",
        action: "pg.read",
        targetId: readCall.targetId,
        operationId: readCall.operationId,
        limit: { minutes: 60, uses: 100 },
      }),
    )
    const checked = pgApprovalPages.checkedGrant(policy, readIntent, signedScope)
    assert.isTrue(Result.isSuccess(checked))
    if (Result.isFailure(checked)) return

    // Over-cap pg.read grant is rejected.
    const overCap = Result.getOrThrow(
      canonicalJson({
        agentId: "laptop",
        action: "pg.read",
        targetId: readCall.targetId,
        operationId: readCall.operationId,
        limit: { minutes: 9999, uses: 100 },
      }),
    )
    assert.isTrue(Result.isFailure(pgApprovalPages.checkedGrant(policy, readIntent, overCap)))

    // coveringGrants honors active pg.read grant and never covers pg.mutation.
    const grant = { id: "g-read-1", scope: checked.success, createdAt: 1000, used: 0 }
    const readDecision = {
      mode: "ask" as const,
      actions: [{ action: readCall, mode: "ask" as const, because: { _tag: "Rules" as const, rules: [] } }],
    }
    assert.isDefined(pgModule.coveringGrants(policy, readDecision, [grant], { agentId: "laptop", now: 2000 }))
    assert.isTrue(pgApprovalPages.letsThrough(policy, readIntent, [grant], 2000))

    const tightenedCapPolicy: PgPolicy = { ...policy, grantCaps: [{ action: "pg.read", cap: "none" }] }
    assert.strictEqual(pgApprovalPages.policyEnds(tightenedCapPolicy, readIntent, grant, 2000), "forbidden")
    assert.strictEqual(
      pgNoGrantReason(tightenedCapPolicy, readIntent),
      "pg.read gets no grant: each execution needs its own approval",
    )

    // pg.mutation stays strictly single-use with accurate copy.
    assert.isNull(pgGrantOffer(policy, mutationIntent))
    assert.isNull(pgApprovalPages.options(policy, mutationIntent))
    assert.include(pgApprovalPages.noGrantReason(policy, mutationIntent) ?? "", "pg.mutation gets no grant")
    assert.isTrue(Result.isFailure(pgApprovalPages.checkedGrant(policy, mutationIntent, signedScope)))
    const mutDecision = {
      mode: "ask" as const,
      actions: [{ action: mutationCall, mode: "ask" as const, because: { _tag: "Rules" as const, rules: [] } }],
    }
    assert.isUndefined(pgModule.coveringGrants(policy, mutDecision, [grant], { agentId: "laptop", now: 2000 }))
  })

  it("surfaces DB context with warning tone for production and diffs individual PgOperationPin modes", () => {
    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))

    const prodCall = classifyPgActionV1({
      ...vec.action,
      identity: {
        ...vec.action.identity,
        environment: "production",
        endpoint_host_port_db: "prod-db.internal.example:5432/billing",
        tenant_label: "Acme Prod",
      },
      operation: {
        ...vec.action.operation,
        resource_type: "invoice",
        resource_id: "inv_99",
      },
    })
    const prodIntent = buildPgIntentFromAction({
      agentId: "laptop",
      requestId: "req_abcdefghijklmnopqrstux",
      url: `https://pg.scro.agent/mcp/${prodCall.targetId}`,
      bodyHmac: "c".repeat(64),
      action: prodCall,
      credential: { id: prodCall.credentialId },
    })

    const heroLabels = pgPresenter.approval(prodIntent)[0]?.items.map((i) => i.label) ?? []
    assert.includeMembers(heroLabels, ["Environment", "Target", "Database", "Tenant", "Resource", "Operation", "Role"])
    assert.strictEqual(prodIntent.facts.find((f) => f.key === "pg:environment")?.value, "production")
    assert.strictEqual(prodIntent.facts.find((f) => f.key === "pg:endpoint")?.value, "prod-db.internal.example:5432/billing")
    assert.strictEqual(prodIntent.facts.find((f) => f.key === "pg:tenant")?.value, "Acme Prod")
    assert.strictEqual(prodIntent.facts.find((f) => f.key === "pg:resource")?.value, "invoice:inv_99")
    assert.strictEqual(prodIntent.facts.find((f) => f.key === "pg:role")?.value, "exec")

    const chips = pgApprovalPages.targetChips?.(prodIntent) ?? []
    assert.deepInclude(chips, { label: "Environment", text: "production", tone: "warning" })
    assert.deepInclude(chips, { label: "Resource", text: "invoice:inv_99", tone: "c" })

    const basePolicy = Schema.decodeUnknownSync(PgPolicy)({
      targets: [
        {
          targetId: "sample-prod",
          targetRevision: 1,
          environment: "production",
          endpointHostPortDb: "prod-db.internal.example:5432/billing",
          tlsCaSha256: "1".repeat(64),
          readCredentialId: "pg-sample-reader",
          readDbUser: "scro_reader",
          execCredentialId: "pg-sample-exec",
          execDbUser: "scro_exec",
          contractSha256: "2".repeat(64),
          operations: [
            {
              operationId: "item.lookup",
              kind: "read",
              opSha256: "3".repeat(64),
              sqlRevision: "2026-12-22.1",
              expectedObjectSha256: "4".repeat(64),
              mode: "allow",
            },
            {
              operationId: "item.retry",
              kind: "mutation",
              opSha256: "5".repeat(64),
              sqlRevision: "2026-12-22.1",
              expectedObjectSha256: "6".repeat(64),
              mode: "ask",
            },
          ],
        },
      ],
      rules: [],
      grantCaps: [],
    })

    const ctx = pgApprovalContext(basePolicy, prodIntent, null)
    assert.isTrue(ctx.some((line) => line.label === "Environment" && line.tone === "warning" && line.text.includes("prod-db.internal.example:5432/billing")))
    assert.isTrue(ctx.some((line) => line.label === "No grant" && line.tone === "info"))

    // Tightening allow -> ask and ask -> deny reports loosens: false and tightening_count: 2.
    const tightened: PgPolicy = {
      ...basePolicy,
      targets: basePolicy.targets.map((t) => ({
        ...t,
        operations: t.operations.map((op) => ({
          ...op,
          mode: op.operationId === "item.lookup" ? ("ask" as const) : ("deny" as const),
        })),
      })),
    }
    const tightPres = pgPolicyChangePresentation(basePolicy, tightened)
    assert.isFalse(tightPres.summary.loosens)
    assert.deepStrictEqual(tightPres.summary.loosening, [])
    assert.strictEqual(tightPres.summary.tightening_count, 2)

    const comp = pgPolicyPages.comparer().review(basePolicy, tightened)
    assert.isFalse(comp.loosens)
    const tightLines = pgPolicyChangeLines(basePolicy, tightened)
    assert.strictEqual(tightLines.length, 2)
    assert.isTrue(tightLines.every((line) => !line.loosens))

    // Loosening ask -> allow and deny -> ask reports loosens: true and tightening_count: 0.
    const loosePres = pgPolicyChangePresentation(tightened, basePolicy)
    assert.isTrue(loosePres.summary.loosens)
    assert.strictEqual(loosePres.summary.tightening_count, 0)
    assert.strictEqual(loosePres.summary.loosening.length, 2)
  })

  it("labels a cloud job's pg grant as Cloud job and Run, and a forwarder session group as Machine name and Session group", () => {
    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))
    const call = classifyPgActionV1(vec.action)
    const labels = (instanceId: string) => {
      const intent = buildPgIntentFromAction({
        agentId: "ci-hello",
        instanceId,
        requestId: "req_abcdefghijklmnopqrstuy",
        url: `https://pg.scro.agent/mcp/${call.targetId}`,
        bodyHmac: "c".repeat(64),
        action: call,
        credential: { id: call.credentialId },
      })
      return pgPresenter
        .grant(intent, "operation", {
          action: "pg.read",
          agentId: "ci-hello",
          groupId: instanceId,
          targetId: call.targetId,
          operationId: call.operationId,
          limit: { minutes: 60, uses: 10 },
        })
        .items.filter((item) => item.ref === "/agentId" || item.ref === "/groupId")
        .map((item) => [item.ref, item.label])
    }
    assert.deepStrictEqual(labels("jwt:ci:repo:octo/hello:run:42"), [
      ["/groupId", "Run"],
      ["/agentId", "Cloud job"],
    ])
    assert.deepStrictEqual(labels("fw:AAECAwQFBgc:g_sess01"), [
      ["/groupId", "Session group"],
      ["/agentId", "Machine name"],
    ])
  })
})
