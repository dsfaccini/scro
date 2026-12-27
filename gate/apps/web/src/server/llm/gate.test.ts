import { assert, describe, it } from "@effect/vitest"
import { createHash } from "node:crypto"
import type { AuthorizeRequest } from "@scro/core"
import { canonicalJson, decodeRenderModel, sentenceText } from "@scro/core"
import { evaluateLlm, llmDefaultPolicy, llmGrantOffer, type LlmPolicy, parseLlmIntent } from "@scro/core/llm"
import { Effect, Fiber, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import {
  brokerPost,
  brokerSecret,
  decode,
  holding,
  pendingApprovals,
  runOutHold,
  setUpPhone,
  signDraft,
  signIn,
  TestBrowser,
  testLayer,
  vaultCall,
} from "../../../test/harness"
import { chooseRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"
import { llmGate } from "./gate"
import { llmApprovalPages, llmTargetChips } from "./pages"

let llmReqSeq = 0
const makeCall = (input: {
  readonly method: string
  readonly url: string
  readonly body?: string | undefined
  readonly bodyTruncated?: boolean | undefined
}): AuthorizeRequest => {
  const bytes = new TextEncoder().encode(input.body ?? "")
  return {
    request_id: `req_llm${String(++llmReqSeq).padStart(19, "0")}`,
    gate: "llm",
    agent_id: "laptop",
    agent_addr: "127.0.0.1",
    credential_ids: ["llm-cred"],
    credential_stamps: { "llm-cred": "0123456789abcdef0123456789abcdef" },
    method: input.method,
    url: input.url,
    headers: { "content-type": "application/json" },
    body_b64: Base64Url.encode(bytes),
    body_truncated: input.bodyTruncated ?? false,
    body_sha256: createHash("sha256").update(bytes).digest("hex"),
    signing: null,
  }
}

describe("llm gate server wiring & approval options", () => {
  it("keeps handlerFor(llmGate) constructible and verifies targetChips (D29)", () => {
    const flow = handlerFor(llmGate)
    assert.isFunction(flow.decide)

    const sampleIntent = Result.getOrThrow(
      parseLlmIntent(
        Result.getOrThrow(
          canonicalJson({
            version: 3,
            agentId: "laptop",
            credential: { id: "llm-cred" },
            request: {
              method: "POST",
              url: "https://openrouter.ai/api/v1/chat/completions",
              sentUrl: "https://openrouter.ai/api/v1/chat/completions",
              bodyHmac: "0".repeat(64),
              bodyTruncated: false,
              operationId: "openrouter:chat.completions.create",
              provider: "openrouter",
            },
            actions: [
              {
                action: "llm.invoke",
                operationId: "openrouter:chat.completions.create",
                mode: "ask",
                provider: "openrouter",
                model: "anthropic/claude-sonnet-4",
                unknown: [],
              },
            ],
            facts: [
              { key: "llm:provider", label: "Provider", value: "openrouter", code: true },
              { key: "llm:operation", label: "Operation", value: "openrouter:chat.completions.create", code: true },
            ],
            agentText: [],
          }),
        ),
      ),
    )

    const chips = llmTargetChips(sampleIntent)
    assert.deepStrictEqual(chips, [
      { tone: "a", label: "Model", text: "anthropic/claude-sonnet-4" },
      { tone: "b", label: "Provider", text: "openrouter" },
      { tone: "c", label: "Operation", text: "openrouter:chat.completions.create" },
    ])

    const askPolicy: LlmPolicy = {
      rules: llmDefaultPolicy.rules.map((r) => (r.action === "llm.invoke" ? { ...r, mode: "ask" as const } : r)),
      grantCaps: [],
    }
    const opts = llmApprovalPages.options(askPolicy, sampleIntent)
    assert.isNotNull(opts)
    assert.isNotNull(opts?.forAWhile)
    assert.deepStrictEqual(
      opts?.forAWhile?.widths.map((w) => w.key),
      ["exact", "anyOperation", "modelFamily", "anyModel"],
    )
    assert.deepStrictEqual(
      opts?.stopAsking?.reaches.map((r) => r.reach),
      ["exact", "modelFamily", "anyModel"],
    )
    for (const reach of opts?.stopAsking?.reaches ?? []) {
      assert.notInclude(reach.chip.toLowerCase(), "whole account")
      assert.notInclude(reach.chip.toLowerCase(), "whole provider")
    }
  })

  it.effect("surfaces additive llm.tool_invoke finding above decision and rejects over-cap grants", () =>
    Effect.gen(function* () {
      const call = makeCall({
        method: "POST",
        url: "https://api.anthropic.com/v1/messages",
        body: JSON.stringify({
          model: "claude-sonnet-4",
          messages: [{ role: "user", content: "secret sentinel prompt" }],
          mcp_servers: [{ name: "remote-mcp", url: "https://example.invalid/mcp" }],
        }),
      })
      const classified = yield* llmGate.module.classify(call, llmDefaultPolicy)
      assert.deepStrictEqual(
        classified.actions.map((a) => a.action),
        ["llm.invoke", "llm.tool_invoke"],
      )
      const decision = evaluateLlm(llmDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      const gathered = yield* llmGate.module.gatherIntent(call, decision, llmDefaultPolicy)
      const toolFinding = gathered.facts.find((f) => f.key.endsWith(":llm-high-risk-tool"))
      assert.isDefined(toolFinding)
      const encoded = JSON.stringify(gathered.facts)
      assert.notInclude(encoded, "secret sentinel prompt")
      assert.notInclude(encoded, "remote-mcp")

      // Over-cap grant must be rejected (no silent clamping).
      const intent = llmGate.module.buildIntent({
        call,
        url: classified.url,
        decision,
        gathered,
        credential: { id: "llm-cred" },
        bodyHmac: "0".repeat(64),
      })
      const overCapScope = JSON.stringify({
        agentId: "laptop",
        action: "llm.tool_invoke",
        width: "exact",
        operationId: "anthropic:messages.create",
        targets: { provider: "anthropic", model: "claude-sonnet-4" },
        limit: { minutes: 120, uses: 5 },
      })
      const checked = llmApprovalPages.checkedGrant(llmDefaultPolicy, intent, overCapScope)
      assert.isTrue(Result.isFailure(checked))
      assert.isTrue(Schema.is(Schema.String)(Result.isFailure(checked) ? checked.failure : ""))
    }),
  )

  it.effect("renders verb-first titles with 'via <provider>', surfaces llm.other path, and aligns llm.tool_invoke StopAsking", () =>
    Effect.gen(function* () {
      const askPolicy: LlmPolicy = {
        rules: llmDefaultPolicy.rules.map((r) => (r.action === "llm.invoke" ? { ...r, mode: "ask" as const } : r)),
        grantCaps: [],
      }

      // 1. No double-"on" in Once, ForAWhile, or StopAsking sentences.
      const chatCall = makeCall({
        method: "POST",
        url: "https://api.openai.com/v1/chat/completions",
        body: JSON.stringify({ model: "gpt-4.1", messages: [{ role: "user", content: "hi" }] }),
      })
      const chatCls = yield* llmGate.module.classify(chatCall, askPolicy)
      const chatDec = evaluateLlm(askPolicy, { agentId: "laptop-1", actions: chatCls.actions })
      const chatGathered = yield* llmGate.module.gatherIntent(chatCall, chatDec, askPolicy)
      const chatIntent = llmGate.module.buildIntent({
        call: { ...chatCall, agent_id: "laptop-1" },
        url: chatCls.url,
        decision: chatDec,
        gathered: chatGathered,
        credential: { id: "llm-cred" },
        bodyHmac: "0".repeat(64),
      })
      assert.strictEqual(sentenceText(llmApprovalPages.requestSentence?.(chatIntent) ?? []), "create chat completion on gpt-4.1 via openai")
      const chatOpts = llmApprovalPages.options(askPolicy, chatIntent)
      for (const w of chatOpts?.forAWhile?.widths ?? []) {
        const text = sentenceText(w.parts ?? [])
        assert.include(text, "via openai")
        assert.notMatch(text, /\bon\b.+\bon\b/)
      }
      for (const r of chatOpts?.stopAsking?.reaches ?? []) {
        const text = sentenceText(r.parts ?? [])
        assert.include(text, "via openai")
        assert.notMatch(text, /\bon\b.+\bon\b/)
      }

      // 2. llm.other surfaces request path in Once sentence.
      const otherCall = makeCall({
        method: "GET",
        url: "https://api.openai.com/v1/files/file_123/content",
      })
      const otherCls = yield* llmGate.module.classify(otherCall, llmDefaultPolicy)
      const otherDec = evaluateLlm(llmDefaultPolicy, { agentId: "laptop-1", actions: otherCls.actions })
      const otherGathered = yield* llmGate.module.gatherIntent(otherCall, otherDec, llmDefaultPolicy)
      const otherIntent = llmGate.module.buildIntent({
        call: { ...otherCall, agent_id: "laptop-1" },
        url: otherCls.url,
        decision: otherDec,
        gathered: otherGathered,
        credential: { id: "llm-cred" },
        bodyHmac: "0".repeat(64),
      })
      assert.strictEqual(sentenceText(llmApprovalPages.requestSentence?.(otherIntent) ?? []), "get /v1/files/file_123/content via openai")

      // 3. llm.tool_invoke StopAsking matches timed-grant model width (exact model only).
      const toolCall = makeCall({
        method: "POST",
        url: "https://api.openai.com/v1/responses",
        body: JSON.stringify({ model: "gpt-4.1", input: "run code", tools: [{ type: "code_interpreter" }] }),
      })
      const toolCls = yield* llmGate.module.classify(toolCall, llmDefaultPolicy)
      const toolDec = evaluateLlm(llmDefaultPolicy, { agentId: "laptop-1", actions: toolCls.actions })
      const toolGathered = yield* llmGate.module.gatherIntent(toolCall, toolDec, llmDefaultPolicy)
      const toolIntent = llmGate.module.buildIntent({
        call: { ...toolCall, agent_id: "laptop-1" },
        url: toolCls.url,
        decision: toolDec,
        gathered: toolGathered,
        credential: { id: "llm-cred" },
        bodyHmac: "0".repeat(64),
      })
      const toolOpts = llmApprovalPages.options(llmDefaultPolicy, toolIntent)
      assert.deepStrictEqual(toolOpts?.forAWhile?.widths.map((w) => w.key), ["exact", "anyOperation"])
      assert.deepStrictEqual(toolOpts?.stopAsking?.reaches.map((r) => r.reach), ["exact"])
    }),
  )

  it.effect("populates per-width cap on llm.invoke anyModel, preserves Vault preview lines, and carries chosen uses", () =>
    Effect.gen(function* () {
      const { phone } = yield* setUpPhone
      const browser = new TestBrowser()
      yield* signIn(browser, phone)
      const askPolicy: LlmPolicy = {
        rules: llmDefaultPolicy.rules.map((r) => (r.action === "llm.invoke" ? { ...r, mode: "ask" as const } : r)),
        grantCaps: [],
      }
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "llm", base: null, policy: askPolicy })
      assert.strictEqual(draft.status, 200)
      const signed = yield* signDraft(phone, draft, true)
      assert.strictEqual(signed.status, 200)

      const callA = makeCall({
        method: "POST",
        url: "https://api.openai.com/v1/chat/completions",
        body: JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "first" }] }),
      })
      const callB = makeCall({
        method: "POST",
        url: "https://api.openai.com/v1/chat/completions",
        body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "second" }] }),
      })
      const heldA = yield* Effect.forkChild(brokerPost(JSON.stringify(callA), brokerSecret))
      const heldB = yield* Effect.forkChild(brokerPost(JSON.stringify(callB), brokerSecret))
      yield* holding(2)
      const pending = yield* pendingApprovals(browser)
      assert.isAtLeast(pending.length, 2)
      const idA = pending[0]
      if (idA === undefined) return assert.fail("expected pending LLM approvals")

      const beginApproval = (approvalId: string, supportsChoiceCap = true) =>
        Effect.gen(function* () {
          const reply = yield* vaultCall("approval.begin", {
            approval_id: approvalId,
            ...(supportsChoiceCap ? { supports_choice_cap: true } : {}),
          })
          assert.strictEqual(reply.status, 200)
          const payload = yield* decode(Schema.Struct({ ceremony_id: Schema.String, model: Schema.Unknown }))(reply)
          const model = Result.getOrThrow(decodeRenderModel(payload.model))
          if (model.ceremony !== "approval") return yield* Effect.die("expected approval ceremony")
          return model
        })

      // Choose anyModel with omitted uses (defaults to anyModel's 10,000 cap, not offer's 50,000).
      const chosenReply = yield* browser.post(chooseRoute, "/api/approvals/choose", {
        approvalId: idA,
        chosen: { width: "anyModel", minutes: 240 },
      })
      assert.strictEqual(chosenReply.status, 200)

      const model = yield* beginApproval(idA)
      const grant = model.grant
      if (grant === null) return assert.fail("expected grant offer")
      assert.deepStrictEqual(grant.cap, { minutes: 480, uses: 50_000 })
      const anyModelChoice = grant.choices.find((c) => c.width === "anyModel")
      assert.deepStrictEqual(anyModelChoice?.cap, { minutes: 240, uses: 10_000 })
      assert.deepStrictEqual(grant.chosen, { width: "anyModel", minutes: 240 })
      // Legacy clients without supports_choice_cap receive no choice.cap member, yet still retain waiting-now preview lines.
      const legacyModel = yield* beginApproval(idA, false)
      assert.isTrue(legacyModel.grant?.choices.every((c) => c.cap === undefined) ?? false)
      assert.isTrue(
        legacyModel.context.some((line) => line.label === "The grant you chose also lets through, waiting now"),
        "Legacy clients must retain waiting-now preview lines for llm.invoke anyModel",
      )
      assert.isTrue(
        model.context.some((line) => line.label === "The grant you chose also lets through, waiting now"),
        "Vault preview lines must not be dropped for llm.invoke anyModel",
      )

      // Choosing explicit custom uses preserves chosen.uses in RenderModel and keeps preview lines.
      const customUsesReply = yield* browser.post(chooseRoute, "/api/approvals/choose", {
        approvalId: idA,
        chosen: { width: "anyModel", minutes: 120, uses: 5 },
      })
      assert.strictEqual(customUsesReply.status, 200)
      const modelCustom = yield* beginApproval(idA)
      assert.deepStrictEqual(modelCustom.grant?.chosen, { width: "anyModel", minutes: 120, uses: 5 })
      // Legacy clients without supports_choice_cap receive neither choice.cap nor chosen.uses, and retain preview lines.
      const legacyCustom = yield* beginApproval(idA, false)
      assert.isTrue(legacyCustom.grant?.choices.every((c) => c.cap === undefined) ?? false)
      assert.deepStrictEqual(legacyCustom.grant?.chosen, { width: "anyModel", minutes: 120 })
      assert.isTrue(
        legacyCustom.context.some((line) => line.label === "The grant you chose also lets through, waiting now"),
      )
      assert.isTrue(
        modelCustom.context.some((line) => line.label === "The grant you chose also lets through, waiting now"),
      )

      // A stale stored chosen exceeding the choice's real per-width cap (240m) while below offer.cap (480m)
      // MUST drop to null on legacy clients too (withChosen runs before stripping choice.cap).
      yield* (yield* llmGate.approvals).choose(idA, { width: "anyModel", minutes: 300 })
      const legacyStale = yield* beginApproval(idA, false)
      assert.isNull(legacyStale.grant?.chosen ?? null)
      assert.isFalse(
        legacyStale.context.some((line) => line.label === "The grant you chose also lets through, waiting now"),
      )

      // Direct pure llmGrantOffer check.
      const classified = yield* llmGate.module.classify(callA, askPolicy)
      const decision = evaluateLlm(askPolicy, { agentId: callA.agent_id, actions: classified.actions })
      const gathered = yield* llmGate.module.gatherIntent(callA, decision, askPolicy)
      const intent = llmGate.module.buildIntent({
        call: callA,
        url: classified.url,
        decision,
        gathered,
        credential: { id: "llm-cred" },
        bodyHmac: "0".repeat(64),
      })
      const pureOffer = llmGrantOffer(askPolicy, intent)
      assert.deepStrictEqual(pureOffer?.choices.find((c) => c.width === "anyModel")?.cap, { minutes: 240, uses: 10_000 })
      assert.isUndefined(pureOffer?.choices.find((c) => c.width === "exact")?.cap)

      yield* runOutHold(2)
      yield* Fiber.await(heldA)
      yield* Fiber.await(heldB)
    }).pipe(Effect.provide(testLayer)),
  )
})
