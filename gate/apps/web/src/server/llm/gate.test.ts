import { assert, describe, it } from "@effect/vitest"
import { createHash } from "node:crypto"
import type { AuthorizeRequest } from "@scro/core"
import { canonicalJson, sentenceText } from "@scro/core"
import { evaluateLlm, llmDefaultPolicy, type LlmPolicy, parseLlmIntent } from "@scro/core/llm"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { handlerFor } from "../authorize/flow"
import { llmGate } from "./gate"
import { llmApprovalPages, llmTargetChips } from "./pages"

const makeCall = (input: {
  readonly method: string
  readonly url: string
  readonly body?: string | undefined
  readonly bodyTruncated?: boolean | undefined
}): AuthorizeRequest => {
  const bytes = new TextEncoder().encode(input.body ?? "")
  return {
    request_id: `req-${Math.random().toString(36).slice(2, 10)}`,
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
})
