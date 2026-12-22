import { assert, describe, it } from "@effect/vitest"
import { createHash } from "node:crypto"
import type { AuthorizeRequest } from "@scro/core"
import { canonicalJson } from "@scro/core"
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
})
