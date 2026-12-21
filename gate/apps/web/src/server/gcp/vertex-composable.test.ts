/**
 * Server-side HTTP route checks for GCP `vertex.invoke` composable scopes and
 * generalized multi-gate `ScopeAxis` / `targetChips` (`#69` Part 2b):
 * - `POST /api/approvals/choose` enforces explicit `widthCaps` with 409 (no silent clamping).
 * - `POST /api/approvals/stop-asking` drafts all 8 `(model x location x machine)` combinations.
 * - `gcpTargetChips` and `awsTargetChips` (S3, Secrets, Bedrock) strictly read verified structured fields (D29).
 * - `buildComposableDofState` consumes gate-owned `ScopeAxis` descriptors for GCP `vertex.invoke`.
 */
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { AuthorizeRequest, authorizeRequestBody, sha256 } from "@scro/core"
import {
  awsCallActions,
  awsCredentialChoice,
  type AwsPolicy,
  buildAwsIntent,
  callAccount,
  classifyAwsCall,
  evaluateAws,
  gatherAwsIntent,
} from "@scro/core/aws"
import {
  buildGcpIntent,
  classifyGcpCall,
  evaluateGcp,
  gatherGcpIntent,
  type GcpPolicy,
  gcpDefaultPolicy,
} from "@scro/core/gcp"
import { Effect, Fiber, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { utf8 } from "@scro/core"
import { call as testAwsCall } from "../../../../../packages/core/src/aws/read/test-call"
import { awsAccount, awsPolicy, testAws } from "../../../test/aws-gate"
import { gcpGate } from "./gate"
import { newAuthenticator, pendingApprovals, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { buildComposableDofState } from "../../lib/approval-dof"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { awsTargetChips } from "../aws/pages"
import { createPolicyDraft } from "../policy/handlers"
import { gcpApprovalPages, gcpTargetChips } from "./pages"

const gcpLayer = () => worldLayer(new TestWorld())
const gcpFlow = handlerFor(gcpGate)

const vertexPolicy: GcpPolicy = {
  ...gcpDefaultPolicy,
  rules: [...gcpDefaultPolicy.rules, { action: "vertex.invoke", project: "p1", mode: "ask" }],
}

const seedVertexApproval = (id: string) =>
  Effect.gen(function* () {
    const body = JSON.stringify({ contents: [{ role: "user", parts: [{ text: "hello" }] }] })
    const hash = yield* sha256(utf8(body))
    const call = Schema.decodeUnknownSync(AuthorizeRequest)({
      request_id: `req_${id.padEnd(22, "0").slice(0, 22)}`,
      gate: "gcp",
      agent_id: "laptop-claude",
      agent_addr: "192.0.2.10",
      credential_ids: ["gcp-main"],
      credential_stamps: { "gcp-main": "5a".repeat(16) },
      method: "POST",
      url: "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
      headers: { "content-type": "application/json", "x-goog-user-project": "p1" },
      body_b64: Base64Url.encode(utf8(body)),
      body_truncated: false,
      body_sha256: Hex.encode(hash),
      signing: null,
    })
    const classified = Result.getOrThrow(classifyGcpCall(call))
    const decision = evaluateGcp(vertexPolicy, { agentId: call.agent_id, actions: classified.actions })
    const gathered = yield* gatherGcpIntent(call, decision, vertexPolicy)
    const intent = buildGcpIntent({ call, url: classified.url, decision, gathered, credential: { id: "gcp-main" }, bodyHmac: "0".repeat(64) })
    const held = yield* Effect.forkChild(
      Effect.gen(function* () {
        const { outcome } = yield* gcpFlow.decide(call, new AbortController().signal)
        return yield* gcpFlow.answer(call, outcome)
      }),
    )
    yield* runOutHold()
    const answer = yield* Fiber.join(held)
    if (answer.decision !== "deny") return assert.fail(`expected deny, got ${answer.decision}`)
    assert.isTrue(answer.pending_approval, answer.body)
    return intent
  })

describe("GCP vertex.invoke composable server routes (#69 Part 2b)", () => {
  beforeEach(() => testAws.reset())

  it.effect("enforces explicit widthCaps with 409, drafts 8 Stop-asking combos, and exposes gate-owned ScopeAxis", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", {
        gate: "gcp",
        base: null,
        policy: vertexPolicy,
      })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      const intent = yield* seedVertexApproval("apr_vertex_routes")
      const [approvalId] = yield* pendingApprovals(browser)
      if (approvalId === undefined) return assert.fail("expected pending approval")

      // D29 boundary: agentText never leaks into verified targetChips.
      const chips = gcpTargetChips({
        ...intent,
        agentText: [{ key: "agent:note", label: "Note", text: "spoofed-model" }],
      })
      assert.deepStrictEqual(chips, [
        { tone: "a", label: "Model", text: "google/gemini-2.5-flash" },
        { tone: "b", label: "Location", text: "us-central1" },
        { tone: "c", label: "Operation", text: "generateContent" },
      ])

      const options = gcpApprovalPages.options?.(vertexPolicy, intent) ?? null
      assert.isNotNull(options)
      assert.strictEqual(options?.forAWhile?.widths.length, 5)
      assert.isDefined(options?.scopeAxes?.find((a) => a.id === "model" && a.observable?.dimension === "model"))
      assert.isDefined(options?.scopeAxes?.find((a) => a.id === "location" && a.observable?.dimension === "location"))

      // Composable DoF state locks Operation to Any vertex.invoke method on widened widths and in From now on.
      if (options !== null) {
        const exactDof = buildComposableDofState(options, "exact", false)
        assert.strictEqual(exactDof?.kind, "vertex")
        assert.deepStrictEqual(exactDof?.switches.map((s) => s.id), ["model", "location"])
        assert.strictEqual(exactDof?.secondary?.lockedActiveLabel, undefined)
        const widenedDof = buildComposableDofState(options, "anyModel", false)
        assert.strictEqual(widenedDof?.secondary?.lockedActiveLabel, "Any vertex.invoke method")
        const policyDof = buildComposableDofState(options, "exact", true)
        assert.strictEqual(policyDof?.secondary?.lockedActiveLabel, "Any vertex.invoke method")
      }

      // Over-cap returns 409 (no silent clamping!).
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModelAnyLocation", minutes: 61 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModelAnyLocation", minutes: 60, uses: 2_001 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModel", minutes: 241, uses: 10_000 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "exactAnyLocation", minutes: 240, uses: 10_001 } })).status, 409)

      // Within-cap succeeds.
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModelAnyLocation", minutes: 60, uses: 2_000 } })).status, 200)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "exact", minutes: 480, uses: 50_000 } })).status, 200)

      // All 8 (model x location x machine) Stop-asking drafts succeed with zero "whole project"/"whole account" mislabel.
      const reaches = ["exact", "exactAnyLocation", "anyModel", "anyModelAnyLocation"] as const
      const machines = ["thisMachine", "everyMachine"] as const
      for (const reach of reaches) {
        for (const machine of machines) {
          const reply = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId, reach, machine })
          assert.strictEqual(reply.status, 200, `${reach} / ${machine}`)
        }
      }
      for (const r of options?.stopAsking?.reaches ?? []) {
        assert.notInclude(r.chip.toLowerCase(), "whole project")
        assert.notInclude(r.sentence.toLowerCase(), "whole project")
        assert.notInclude(r.sentence.toLowerCase(), "whole account")
      }
    }).pipe(Effect.provide(gcpLayer())),
  )

  it.effect("derives AWS S3 and Secrets targetChips from gate-owned ScopeAxis descriptors", () =>
    Effect.gen(function* () {
      const s3Policy: AwsPolicy = {
        ...awsPolicy,
        rules: [...awsPolicy.rules, { action: "object.put", account: awsAccount, mode: "ask" }, { action: "secret.read", account: awsAccount, mode: "ask" }],
      }
      const makeIntent = (raw: ReturnType<typeof testAwsCall>) =>
        Effect.gen(function* () {
          const hash = yield* sha256(authorizeRequestBody(raw))
          const call = Schema.decodeUnknownSync(AuthorizeRequest)({
            ...raw,
            request_id: `req_${"s".repeat(22)}`,
            gate: "aws",
            agent_id: "laptop",
            agent_addr: "192.0.2.10",
            credential_ids: ["aws-main"],
            credential_stamps: { "aws-main": "5a".repeat(16) },
            body_sha256: Hex.encode(hash),
          })
          const credAcc = callAccount(s3Policy, call.credential_ids)
          const classified = Result.getOrThrow(classifyAwsCall(call, credAcc === undefined ? {} : { credentialAccount: credAcc }))
          const decision = evaluateAws(s3Policy, { agentId: call.agent_id, actions: awsCallActions(classified, credAcc) })
          const gathered = yield* gatherAwsIntent(call, decision, s3Policy)
          const choice = awsCredentialChoice(s3Policy, call.credential_ids)
          if (choice._tag === "Refused") return assert.fail(choice.message)
          return buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })
        })

      const s3Intent = yield* makeIntent(
        testAwsCall("s3", "PUT", "https://my-bucket.s3.us-east-1.amazonaws.com/reports/out.json", {
          region: "us-east-1",
          headers: { "x-amz-expected-bucket-owner": awsAccount },
          body: "{}",
        }),
      )
      assert.deepStrictEqual(awsTargetChips(s3Intent), [
        { tone: "a", label: "Bucket", text: "my-bucket" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "PutObject" },
      ])

      const secretIntent = yield* makeIntent(
        testAwsCall("secretsmanager", "POST", "https://secretsmanager.us-east-1.amazonaws.com/", {
          region: "us-east-1",
          headers: {
            "content-type": "application/x-amz-json-1.1",
            "x-amz-target": "secretsmanager.GetSecretValue",
          },
          body: JSON.stringify({ SecretId: "prod/app-config" }),
        }),
      )
      assert.deepStrictEqual(awsTargetChips(secretIntent), [
        { tone: "a", label: "Secret", text: "prod/app-config" },
        { tone: "b", label: "Region", text: "us-east-1" },
      ])
    }),
  )
})
