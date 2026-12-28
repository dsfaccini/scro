/**
 * Server-side HTTP route checks for AWS Bedrock composable scopes (`#69` Part 2a):
 * - `POST /api/approvals/choose` enforces explicit per-width `widthCaps` with 409 (no silent clamping).
 * - `POST /api/approvals/stop-asking` drafts all 12 `(model x region x machine)` Bedrock combinations cleanly
 *   with zero `"whole account"` mislabel.
 * - `awsApprovalPages.options` omits `Model` axis for guardrail-only `ApplyGuardrail`.
 */
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { AuthorizeRequest, authorizeRequestBody, sentenceText, sha256 } from "@scro/core"
import {
  awsCallActions,
  awsCredentialChoice,
  type AwsPolicy,
  buildAwsIntent,
  callAccount,
  callCredentialKey,
  classifyAwsCall,
  evaluateAws,
  gatherAwsIntent,
} from "@scro/core/aws"
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { call as testCall } from "../../../../../packages/core/src/aws/read/test-call"
import { awsAccount, awsPolicy, testAws, testAwsGate, withAwsGate } from "../../../test/aws-gate"
import { newAuthenticator, pendingApprovals, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { saidOf } from "../../../test/sentence"
import { formParts } from "../../lib/approval-form"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"
import { awsApprovalPages, awsTargetChips } from "./pages"

const layer = () => worldLayer(new TestWorld(), undefined, withAwsGate)
const flow = handlerFor(testAwsGate)
const policy: AwsPolicy = {
  ...awsPolicy,
  rules: [...awsPolicy.rules, { action: "bedrock.invoke", account: awsAccount, mode: "ask" }],
}

const seedBedrockApproval = (id: string, model: string, guardrail?: string) =>
  Effect.gen(function* () {
    const raw =
      guardrail !== undefined
        ? testCall("bedrock-runtime", "POST", `https://bedrock-runtime.us-east-1.amazonaws.com/guardrail/${guardrail}/version/DRAFT/apply`, {
            region: "us-east-1",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ source: "INPUT", content: [{ text: { text: "hello" } }] }),
          })
        : testCall("bedrock-runtime", "POST", `https://bedrock-runtime.us-east-1.amazonaws.com/model/${encodeURIComponent(model)}/converse`, {
            region: "us-east-1",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ messages: [{ role: "user", content: [{ text: "hello" }] }] }),
          })
    const hash = yield* sha256(authorizeRequestBody(raw))
    const call = Schema.decodeUnknownSync(AuthorizeRequest)({
      ...raw,
      request_id: `req_${id.padEnd(22, "0").slice(0, 22)}`,
      gate: "aws",
      agent_id: "laptop-claude",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": "5a".repeat(16) },
      body_sha256: Hex.encode(hash),
    })
    const credAcc = callAccount(policy, call.credential_ids)
    const classified = Result.getOrThrow(classifyAwsCall(call, credAcc === undefined ? {} : { credentialAccount: credAcc }))
    const decision = evaluateAws(policy, { agentId: call.agent_id, actions: awsCallActions(classified, credAcc, callCredentialKey(policy, call)) })
    const gathered = yield* gatherAwsIntent(call, decision, policy)
    const choice = awsCredentialChoice(policy, call.credential_ids, call.credential_stamps)
    if (choice._tag === "Refused") return assert.fail(choice.message)
    const intent = buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    const answer = yield* flow.answer(call, outcome)
    if (answer.decision !== "deny") return assert.fail(`expected deny, got ${answer.decision}`)
    assert.isTrue(answer.pending_approval, answer.body)
    return { intent, call }
  })

describe("AWS Bedrock composable server routes (#69 Part 2a)", () => {
  beforeEach(() => testAws.reset())

  it.effect("enforces explicit widthCaps with 409 on /api/approvals/choose and drafts all 12 Stop-asking combinations", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", {
        gate: "aws",
        base: null,
        policy,
        regions: { "aws-main": "us-east-1" },
      })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      const { intent } = yield* seedBedrockApproval("apr_bedrock_routes", "global.amazon.ergo-1.0")
      const [approvalId] = yield* pendingApprovals(browser)
      if (approvalId === undefined) return assert.fail("expected pending approval")
      const chips = awsTargetChips({
        ...intent,
        agentText: [{ key: "agent:note", label: "Agent note", text: "evil-spoofed-model" }],
      })
      assert.deepStrictEqual(chips, [
        { tone: "a", label: "Model", text: "global.amazon.ergo-1.0" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "Converse" },
      ])
      const options = awsApprovalPages.options?.(policy, intent) ?? null
      assert.isNotNull(options)
      assert.strictEqual(options?.forAWhile?.widths.length, 7)
      if (options !== null) {
        const says = saidOf("aws", awsApprovalPages, intent, options)
        assert.lengthOf(new Set(says.widths), 7)
        assert.lengthOf(new Set(says.reaches), 6)
        assert.isAtLeast(says.choices("exact", "model").length, 3)
      }

      // Zero "whole account" mislabel in any Stop-asking chip or sentence.
      for (const reach of options?.stopAsking?.reaches ?? []) {
        assert.notInclude(reach.chip.toLowerCase(), "whole account")
        assert.notInclude(reach.sentence.toLowerCase(), "whole account")
      }

      // Over-cap on widened widths returns 409 (no silent clamping!).
      const overMin = yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModelAnyRegion", minutes: 61 } })
      assert.strictEqual(overMin.status, 409, JSON.stringify(overMin))
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModelAnyRegion", minutes: 60, uses: 2_001 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModel", minutes: 241, uses: 10_000 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModel", minutes: 240, uses: 10_001 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "exactAnyRegion", minutes: 240, uses: 10_001 } })).status, 409)

      // Within-cap succeeds.
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModelAnyRegion", minutes: 60, uses: 2_000 } })).status, 200)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "baseModel", minutes: 480, uses: 50_000 } })).status, 200)

      // All 12 (model x region x machine) Stop-asking combinations draft cleanly via POST /api/approvals/stop-asking.
      const reaches = ["exact", "exactAnyRegion", "baseModel", "baseModelAnyRegion", "anyModel", "anyModelAnyRegion"] as const
      const machines = ["thisMachine", "everyMachine"] as const
      let drafted = 0
      for (const reach of reaches) {
        for (const machine of machines) {
          const reply = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId, reach, machine })
          assert.strictEqual(reply.status, 200, `${reach} / ${machine}`)
          drafted += 1
        }
      }
      assert.strictEqual(drafted, 12)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("omits Model switch for guardrail-only ApplyGuardrail approvals", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", {
        gate: "aws",
        base: null,
        policy,
        regions: { "aws-main": "us-east-1" },
      })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      const { intent } = yield* seedBedrockApproval("apr_guardrail_only", "", "g-123")
      const options = awsApprovalPages.options?.(policy, intent) ?? null
      assert.isNotNull(options)
      assert.deepStrictEqual(options?.forAWhile?.widths.map((w) => w.key), ["exact", "exactAnyOp", "exactAnyRegion"])
      if (options !== null) {
        const says = saidOf("aws", awsApprovalPages, intent, options)
        assert.deepStrictEqual(says.choices("exact", "model"), [])
        assert.lengthOf(says.choices("exact", "region"), 2)
        const accountReach = options.stopAsking?.reaches.find((r) => r.reach === "account")
        assert.isDefined(accountReach)
        assert.include(sentenceText(accountReach?.parts ?? []), "any model or guardrail")
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("exposes a selectable key axis for bedrock.async_invoke keyPrefix (including trailing-slash keys)", () =>
    Effect.gen(function* () {
      const makeAsyncIntent = (s3Uri: string) =>
        Effect.gen(function* () {
          const raw = testCall("bedrock-runtime", "POST", "https://bedrock-runtime.us-east-1.amazonaws.com/async-invoke", {
            region: "us-east-1",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              modelId: "global.amazon.nova-reel-v1:0",
              modelInput: { prompt: "hi" },
              outputDataConfig: { s3OutputDataConfig: { s3Uri, bucketOwner: awsAccount } },
            }),
          })
          const hash = yield* sha256(authorizeRequestBody(raw))
          const call = Schema.decodeUnknownSync(AuthorizeRequest)({
            ...raw,
            request_id: "req_async_key_prefix_001",
            gate: "aws",
            agent_id: "laptop-claude",
            agent_addr: "192.0.2.10",
            credential_ids: ["aws-main"],
            credential_stamps: { "aws-main": "5a".repeat(16) },
            body_sha256: Hex.encode(hash),
          })
          const credAcc = callAccount(awsPolicy, call.credential_ids)
          const classified = Result.getOrThrow(classifyAwsCall(call, credAcc === undefined ? {} : { credentialAccount: credAcc }))
          const decision = evaluateAws(awsPolicy, { agentId: call.agent_id, actions: awsCallActions(classified, credAcc, callCredentialKey(awsPolicy, call)) })
          const gathered = yield* gatherAwsIntent(call, decision, awsPolicy)
          const choice = awsCredentialChoice(awsPolicy, call.credential_ids, call.credential_stamps)
          if (choice._tag === "Refused") return assert.fail(choice.message)
          return buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })
        })

      const asyncCases: ReadonlyArray<readonly [string, string, string]> = [
        ["s3://out-bucket/runs/1/output.mp4", "s3://out-bucket/runs/1/output.mp4", "any key under s3://out-bucket/runs/1/"],
        ["s3://out-bucket/runs/1/", "s3://out-bucket/runs/1/", "any key under s3://out-bucket/runs/1/"],
      ]
      for (const [uri, exactText, prefixText] of asyncCases) {
        const intent = yield* makeAsyncIntent(uri)
        const options = awsApprovalPages.options?.(awsPolicy, intent) ?? null
        assert.isNotNull(options)
        if (options === null) return
        assert.strictEqual(options.forAWhile?.widths.length, 7)
        const says = saidOf("aws", awsApprovalPages, intent, options)
        assert.lengthOf(new Set(says.widths), 7, uri)
        assert.deepStrictEqual(says.choices("exact", "key"), [exactText, prefixText], uri)

        const reqParts = awsApprovalPages.requestSentence?.(intent)
        const detail = {
          agentId: intent.agentId,
          instanceId: null,
          summary: "",
          view: [],
          options,
          ...(reqParts === undefined ? {} : { parts: reqParts }),
        }
        const keyPart = formParts(detail, { _tag: "Once" }).find((p) => p.axis === "key")
        const prefixChoice = keyPart?.choices.find((c) => c.text === prefixText)
        assert.isDefined(prefixChoice, uri)
        assert.strictEqual(prefixChoice?.pick?._tag, "ForAWhile", uri)
        if (prefixChoice?.pick?._tag === "ForAWhile") {
          assert.strictEqual(prefixChoice.pick.key, "keyPrefix", uri)
        }
      }
    }),
  )

  it.effect("surfaces model, escalation reason, and warning chip for >64 KiB or s3:// Bedrock object.read escalations without account-wide stopAsking", () =>
    Effect.gen(function* () {
      const makeEscalation = (body: string, bodyTruncated: boolean) =>
        Effect.gen(function* () {
          const raw = {
            ...testCall(
              "bedrock-runtime",
              "POST",
              "https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4-20250514-v1%3A0/invoke",
              {
                region: "us-east-1",
                headers: { "content-type": "application/json" },
                body,
              },
            ),
            body_truncated: bodyTruncated,
          }
          const hash = yield* sha256(authorizeRequestBody(raw))
          const call = Schema.decodeUnknownSync(AuthorizeRequest)({
            ...raw,
            request_id: "req_bedrock_esc_000001",
            gate: "aws",
            agent_id: "dev-laptop",
            agent_addr: "192.0.2.10",
            credential_ids: ["aws-main"],
            credential_stamps: { "aws-main": "5a".repeat(16) },
            body_sha256: Hex.encode(hash),
          })
          const credAcc = callAccount(awsPolicy, call.credential_ids)
          const classified = Result.getOrThrow(classifyAwsCall(call, credAcc === undefined ? {} : { credentialAccount: credAcc }))
          const decision = evaluateAws(awsPolicy, { agentId: call.agent_id, actions: awsCallActions(classified, credAcc, callCredentialKey(awsPolicy, call)) })
          const gathered = yield* gatherAwsIntent(call, decision, awsPolicy)
          const choice = awsCredentialChoice(awsPolicy, call.credential_ids, call.credential_stamps)
          if (choice._tag === "Refused") return assert.fail(choice.message)
          return buildAwsIntent({ call, url: classified.url, decision, gathered, credential: choice.credential, bodyHmac: "0".repeat(64) })
        })

      const bigIntent = yield* makeEscalation('{"prompt":"truncated"}', true)
      const bigHeadline = sentenceText(awsApprovalPages.requestSentence?.(bigIntent) ?? [])
      assert.include(bigHeadline, "us.anthropic.claude-sonnet-4-20250514-v1:0")
      assert.include(bigHeadline, "body over 64 KiB")
      assert.include(bigHeadline, "may read an S3 object")
      assert.deepStrictEqual(awsTargetChips(bigIntent), [
        { tone: "a", label: "Model", text: "us.anthropic.claude-sonnet-4-20250514-v1:0" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "InvokeModel" },
        { tone: "warning", label: "S3 read", text: "Body over 64 KiB — may read an S3 object" },
      ])
      assert.strictEqual(
        awsApprovalPages.noGrantReason(awsPolicy, bigIntent),
        "an object.read grant needs the bucket and key, and this request names no object",
      )
      assert.isNull(awsApprovalPages.options?.(awsPolicy, bigIntent) ?? null)

      const s3Intent = yield* makeEscalation(JSON.stringify({ prompt: "check s3://bucket/data.csv" }), false)
      const s3Headline = sentenceText(awsApprovalPages.requestSentence?.(s3Intent) ?? [])
      assert.include(s3Headline, "us.anthropic.claude-sonnet-4-20250514-v1:0")
      assert.include(s3Headline, "body mentions s3://")
      assert.isTrue(awsTargetChips(s3Intent).some((c) => c.tone === "warning" && c.text.includes("s3://")))
      assert.isNull(awsApprovalPages.options?.(awsPolicy, s3Intent) ?? null)

      const nonJsonIntent = yield* makeEscalation("not valid json {", false)
      const nonJsonHeadline = sentenceText(awsApprovalPages.requestSentence?.(nonJsonIntent) ?? [])
      assert.include(nonJsonHeadline, "us.anthropic.claude-sonnet-4-20250514-v1:0")
      assert.include(nonJsonHeadline, "body is not JSON")
      assert.isTrue(awsTargetChips(nonJsonIntent).some((c) => c.tone === "warning" && c.text.includes("not JSON")))
      assert.isNull(awsApprovalPages.options?.(awsPolicy, nonJsonIntent) ?? null)
    }),
  )
})
