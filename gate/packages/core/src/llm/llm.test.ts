import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { canonicalJson } from "../intent"
import {
  applyLlmEdits,
  buildLlmIntent,
  classifyLlmCall,
  coveringLlmGrants,
  evaluateLlm,
  gatherLlmIntent,
  isValidLlmModel,
  llmActions,
  llmCredentialChoice,
  llmDefaultPolicy,
  llmDiffLoosens,
  llmGrantCapFor,
  llmGrantScopeFor,
  llmGrantWidthsFor,
  llmModelFamily,
  llmOperationWords,
  llmPayloadVisibilityOf,
  type LlmPolicy,
  llmPolicyDiff,
  llmPolicyEnds,
  llmPresenter,
  llmRuleReach,
  llmStopAskingDrafts,
} from "./index"

const makeCall = (input: {
  readonly method: string
  readonly url: string
  readonly body?: string | undefined
  readonly bodyTruncated?: boolean | undefined
  readonly bodyStreamed?: boolean | undefined
  readonly headers?: Readonly<Record<string, string>> | undefined
}): AuthorizeRequest => {
  const bytes = utf8(input.body ?? "")
  const truncated = input.bodyTruncated ?? false
  const streamed = input.bodyStreamed ?? false
  return {
    request_id: "req-1",
    gate: "llm",
    agent_id: "laptop",
    agent_addr: "127.0.0.1",
    credential_ids: ["llm-cred"],
    credential_stamps: { "llm-cred": "0123456789abcdef0123456789abcdef" },
    method: input.method,
    url: input.url,
    headers: input.headers ?? { "content-type": "application/json" },
    body_b64: streamed ? "" : Base64Url.encode(bytes),
    body_truncated: streamed ? true : truncated,
    body_sha256: streamed ? "" : "0".repeat(64),
    ...(streamed ? { body_streamed: true } : {}),
    signing: null,
  }
}

const classifyOk = (call: AuthorizeRequest) => {
  const res = classifyLlmCall(call)
  assert.isTrue(Result.isSuccess(res), Result.isFailure(res) ? res.failure.message : "")
  return Result.getOrThrow(res)
}

describe("direct llm model grammar & structural family", () => {
  it("validates model ids strictly and rejects traversal, globs, whitespace, control chars, and >200 chars", () => {
    assert.isTrue(isValidLlmModel("gpt-5"))
    assert.isTrue(isValidLlmModel("claude-sonnet-4-20250514"))
    assert.isTrue(isValidLlmModel("gemini-2.5-pro"))
    assert.isTrue(isValidLlmModel("anthropic/claude-sonnet-4:free"))
    assert.isFalse(isValidLlmModel(""))
    assert.isFalse(isValidLlmModel(" gpt-5"))
    assert.isFalse(isValidLlmModel("gpt-*"))
    assert.isFalse(isValidLlmModel("a/../b"))
    assert.isFalse(isValidLlmModel("a//b"))
    assert.isFalse(isValidLlmModel("/leading"))
    assert.isFalse(isValidLlmModel("trailing/"))
    assert.isFalse(isValidLlmModel("bad\nmodel"))
    assert.isFalse(isValidLlmModel("x".repeat(201)))
  })

  it("derives structural vendor/* family for OpenRouter only", () => {
    assert.strictEqual(llmModelFamily("openrouter", "anthropic/claude-sonnet-4"), "anthropic/*")
    assert.strictEqual(llmModelFamily("openrouter", "meta-llama/llama-3.3-70b:free"), "meta-llama/*")
    assert.strictEqual(llmModelFamily("openrouter", "single-segment"), undefined)
    assert.strictEqual(llmModelFamily("openrouter", "a/b/c"), undefined)
    assert.strictEqual(llmModelFamily("openai", "openai/gpt-5"), undefined)
    assert.strictEqual(llmModelFamily("anthropic", "anthropic/claude-sonnet-4"), undefined)
    assert.strictEqual(llmModelFamily("gemini", "google/gemini-2.5-pro"), undefined)
  })
})

describe("direct llm closed route classification & Q1/Q2/Q3 fail-closed invariants", () => {
  it("rejects non-Tier-1 hosts and non-443 ports as Unclassified", () => {
    assert.isTrue(Result.isFailure(classifyLlmCall(makeCall({ method: "GET", url: "https://api.groq.com/openai/v1/models" }))))
    assert.isTrue(Result.isFailure(classifyLlmCall(makeCall({ method: "GET", url: "https://api.openai.com:8443/v1/models" }))))
    assert.isTrue(Result.isFailure(classifyLlmCall(makeCall({ method: "GET", url: "https://example.com/v1/models" }))))
  })

  it("keeps llm.read strictly closed metadata-only and routes unlisted GETs and content downloads to llm.other", () => {
    const readCases = [
      ["GET", "https://api.openai.com/v1/models"],
      ["GET", "https://api.openai.com/v1/models/gpt-5"],
      ["GET", "https://api.openai.com/v1/batches"],
      ["GET", "https://api.openai.com/v1/files"],
      ["GET", "https://api.openai.com/v1/files/file-123"],
      ["GET", "https://api.anthropic.com/v1/models"],
      ["POST", "https://api.anthropic.com/v1/messages/count_tokens"],
      ["GET", "https://api.anthropic.com/v1/messages/batches/b1"],
      ["GET", "https://generativelanguage.googleapis.com/v1beta/models"],
      ["POST", "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:countTokens"],
      ["GET", "https://openrouter.ai/api/v1/models"],
      ["GET", "https://openrouter.ai/api/v1/key"],
    ] as const
    for (const [method, url] of readCases) {
      const c = classifyOk(makeCall({ method, url, body: method === "POST" ? JSON.stringify({ model: "claude-sonnet-4", messages: [] }) : "" }))
      assert.strictEqual(c.actions[0]?.action, "llm.read", `${method} ${url}`)
    }

    const otherCases = [
      ["GET", "https://api.openai.com/v1/files/file-123/content"],
      ["GET", "https://api.openai.com/v1/containers/c1/files/f1/content"],
      ["GET", "https://api.openai.com/v1/organization/usage"],
      ["GET", "https://api.anthropic.com/v1/files/file-123/content"],
      ["GET", "https://api.anthropic.com/v1/messages/batches/b1/results"],
      ["GET", "https://generativelanguage.googleapis.com/v1beta/files/f1:download"],
      ["GET", "https://openrouter.ai/api/v1/generations"],
    ] as const
    for (const [method, url] of otherCases) {
      const c = classifyOk(makeCall({ method, url }))
      assert.strictEqual(c.actions[0]?.action, "llm.other", `${method} ${url}`)
      assert.strictEqual(evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: c.actions }).mode, "ask")
    }
  })

  it("classifies file writes, job creates, and Realtime token mints", () => {
    assert.strictEqual(classifyOk(makeCall({ method: "POST", url: "https://api.openai.com/v1/files" })).actions[0]?.action, "llm.file_write")
    assert.strictEqual(classifyOk(makeCall({ method: "DELETE", url: "https://api.anthropic.com/v1/files/f1" })).actions[0]?.action, "llm.file_write")
    assert.strictEqual(classifyOk(makeCall({ method: "POST", url: "https://generativelanguage.googleapis.com/upload/v1beta/files" })).actions[0]?.action, "llm.file_write")
    assert.strictEqual(classifyOk(makeCall({ method: "POST", url: "https://api.openai.com/v1/batches" })).actions[0]?.action, "llm.job_create")
    assert.strictEqual(classifyOk(makeCall({ method: "POST", url: "https://api.anthropic.com/v1/messages/batches" })).actions[0]?.action, "llm.job_create")
    assert.strictEqual(classifyOk(makeCall({ method: "POST", url: "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:batchGenerateContent" })).actions[0]?.action, "llm.job_create")
    const mint = classifyOk(makeCall({ method: "POST", url: "https://api.openai.com/v1/realtime/client_secrets" }))
    assert.strictEqual(mint.actions[0]?.action, "llm.token_mint")
    assert.isDefined(llmActions["llm.token_mint"].loophole)
    assert.strictEqual(llmActions["llm.token_mint"].grantCap, "none")
  })

  it("allows known-model llm.invoke by default, forces ask on unknown model, and preserves explicit deny (Q1)", () => {
    const known = classifyOk(makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: JSON.stringify({ model: "gpt-5", messages: [{ role: "user", content: "hi" }] }) }))
    assert.strictEqual(known.actions.length, 1)
    assert.strictEqual(known.actions[0]?.action, "llm.invoke")
    assert.strictEqual(known.actions[0]?.model, "gpt-5")
    assert.strictEqual(evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: known.actions }).mode, "allow")

    // Unknown model via invalid syntax, missing model, duplicate keys, or truncated body forces ask + additive llm.tool_invoke.
    const badBodies = [
      makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: "{}" }),
      makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: '{"model":"gpt-5","model":"evil"}' }),
      makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: '{"model":"gpt-*"}' }),
      makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: '{"model":"gpt-5"', bodyTruncated: true }),
      makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: "[]" }),
    ]
    for (const call of badBodies) {
      const c = classifyOk(call)
      assert.strictEqual(c.actions[0]?.model, undefined)
      assert.deepStrictEqual(c.actions[0]?.unknown, ["model"])
      assert.isTrue(c.actions.some((a) => a.action === "llm.tool_invoke"))
      assert.strictEqual(evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: c.actions }).mode, "ask")
    }

    // Explicit provider deny wins even when a narrower model-specific allow rule exists and model is unknown.
    const policyWithDeny: LlmPolicy = {
      rules: [
        { action: "llm.invoke", provider: "openai", mode: "deny" },
        { action: "llm.invoke", provider: "openai", model: "gpt-5", mode: "allow" },
      ],
      grantCaps: [],
    }
    const missing = classifyOk(makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: "{}" }))
    const missingInvoke = missing.actions[0]
    assert.isDefined(missingInvoke)
    assert.strictEqual(evaluateLlm(policyWithDeny, { agentId: "laptop", actions: missingInvoke === undefined ? [] : [missingInvoke] }).mode, "deny")
  })

  it("fails closed on OpenRouter models[] fallback array while allowing provider routing prefs with scalar model (Q3)", () => {
    const cases = [
      { model: "anthropic/claude-sonnet-4", models: ["anthropic/claude-sonnet-4"] },
      { models: ["openai/gpt-5"] },
      { model: "anthropic/claude-sonnet-4", models: [] },
    ]
    for (const body of cases) {
      const c = classifyOk(makeCall({ method: "POST", url: "https://openrouter.ai/api/v1/chat/completions", body: JSON.stringify(body) }))
      assert.strictEqual(c.actions[0]?.model, undefined)
      assert.deepStrictEqual(c.actions[0]?.unknown, ["model"])
      assert.isTrue(c.findings.some((f) => f.kind === "openrouter-models-array"))
      assert.strictEqual(evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: c.actions }).mode, "ask")
    }

    const routed = classifyOk(
      makeCall({
        method: "POST",
        url: "https://openrouter.ai/api/v1/chat/completions",
        body: JSON.stringify({ model: "anthropic/claude-sonnet-4", provider: { order: ["Anthropic"], only: ["Anthropic"], ignore: [] } }),
      }),
    )
    assert.strictEqual(routed.actions[0]?.model, "anthropic/claude-sonnet-4")
    assert.deepStrictEqual(routed.actions[0]?.unknown, [])
    assert.strictEqual(evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: routed.actions }).mode, "allow")
  })

  it("emits additive llm.tool_invoke for high-risk tools across OpenAI, Anthropic, and Gemini", () => {
    const toolCalls = [
      makeCall({
        method: "POST",
        url: "https://api.anthropic.com/v1/messages",
        body: JSON.stringify({ model: "claude-sonnet-4", messages: [{ role: "user", content: "hi" }], mcp_servers: [{ name: "srv", url: "https://x" }] }),
      }),
      makeCall({
        method: "POST",
        url: "https://api.openai.com/v1/responses",
        body: JSON.stringify({ model: "gpt-5", input: "hi", tools: [{ type: "computer_use_preview" }] }),
      }),
      makeCall({
        method: "POST",
        url: "https://api.openai.com/v1/responses",
        body: JSON.stringify({ model: "gpt-5", input: "hi", tools: [{ type: "code_interpreter" }] }),
      }),
      makeCall({
        method: "POST",
        url: "https://api.openai.com/v1/responses",
        body: JSON.stringify({ model: "gpt-5", input: "hi", tools: [{ type: "mcp", server_url: "https://x" }] }),
      }),
      makeCall({
        method: "POST",
        url: "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent",
        body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: "hi" }] }], tools: [{ codeExecution: {} }] }),
      }),
      makeCall({
        method: "POST",
        url: "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent",
        body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: "hi" }] }], tools: [{ computer_use: {} }] }),
      }),
    ]
    for (const call of toolCalls) {
      const c = classifyOk(call)
      assert.deepStrictEqual(c.actions.map((a) => a.action), ["llm.invoke", "llm.tool_invoke"], call.url)
      assert.isTrue(c.findings.some((f) => f.kind === "llm-high-risk-tool"))
      assert.strictEqual(evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: c.actions }).mode, "ask")
    }
  })
})

describe("direct llm payloadVisibility sentinel & count_tokens (Q4)", () => {
  it.effect("defaults payloadVisibility to redacted (count-only) and never leaks sentinels on invoke or count_tokens", () =>
    Effect.gen(function* () {
      assert.strictEqual(llmPayloadVisibilityOf(llmDefaultPolicy), "redacted")
      const secretPrompt = "SENTINEL_PROMPT_DO_NOT_LEAK"
      const secretTool = "SENTINEL_TOOL_NAME_DO_NOT_LEAK"
      const secretMime = "application/x-sentinel-mime"
      const secretUri = "https://sentinel.example.invalid/private.pdf"
      const secretKey = "sk-sentinel-secret-value"

      const calls = [
        makeCall({
          method: "POST",
          url: "https://api.anthropic.com/v1/messages/count_tokens",
          body: JSON.stringify({
            model: "claude-sonnet-4",
            system: secretPrompt,
            messages: [{ role: "user", content: [{ type: "text", text: secretPrompt }] }],
            tools: [{ name: secretTool, api_key: secretKey }],
          }),
        }),
        makeCall({
          method: "POST",
          url: "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:countTokens",
          body: JSON.stringify({
            contents: [
              {
                role: "user",
                parts: [
                  { text: secretPrompt },
                  { fileData: { mimeType: secretMime, fileUri: secretUri } },
                ],
              },
            ],
            tools: [{ functionDeclarations: [{ name: secretTool }] }],
          }),
        }),
        makeCall({
          method: "POST",
          url: "https://api.openai.com/v1/chat/completions",
          body: JSON.stringify({
            model: "gpt-5",
            messages: [{ role: "user", content: secretPrompt }],
            tools: [{ type: "function", function: { name: secretTool, authorization: secretKey } }],
          }),
        }),
      ]

      for (const call of calls) {
        const classified = classifyOk(call)
        const decision = evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: classified.actions })
        const gathered = yield* gatherLlmIntent(call, decision, llmDefaultPolicy)
        const intent = buildLlmIntent({
          call,
          url: classified.url,
          decision,
          gathered,
          credential: { id: "llm-cred" },
          bodyHmac: "0".repeat(64),
        })
        const bytes = Result.getOrThrow(canonicalJson(intent))
        for (const sentinel of [secretPrompt, secretTool, secretMime, secretUri, secretKey]) {
          assert.notInclude(bytes, sentinel, `leaked ${sentinel} for ${call.url}`)
        }
      }
    }),
  )

  it("folds payloadVisibility reduction into llmDiffLoosens and preserves visibility across edits", () => {
    const full: LlmPolicy = { ...llmDefaultPolicy, payloadVisibility: "full" }
    const summary: LlmPolicy = { ...llmDefaultPolicy, payloadVisibility: "summary" }
    const redacted: LlmPolicy = { ...llmDefaultPolicy, payloadVisibility: "redacted" }

    assert.isTrue(llmDiffLoosens(llmPolicyDiff(full, summary)))
    assert.isTrue(llmDiffLoosens(llmPolicyDiff(summary, redacted)))
    assert.isFalse(llmDiffLoosens(llmPolicyDiff(redacted, summary)))

    const edited = Result.getOrThrow(applyLlmEdits(summary, [{ _tag: "AddRule", rule: { action: "llm.invoke", provider: "openai", mode: "ask" } }]))
    assert.strictEqual(edited.payloadVisibility, "summary")
  })
})

describe("direct llm composable ScopeAxis grants & stop-asking", () => {
  it("offers modelFamily only on OpenRouter and enforces widthCaps and policy-ends tightening", () => {
    const askPolicy: LlmPolicy = {
      rules: llmDefaultPolicy.rules.map((r) => (r.action === "llm.invoke" ? { ...r, mode: "ask" as const } : r)),
      grantCaps: [],
    }
    const orCall = classifyOk(
      makeCall({ method: "POST", url: "https://openrouter.ai/api/v1/chat/completions", body: JSON.stringify({ model: "anthropic/claude-sonnet-4" }) }),
    )
    const oaCall = classifyOk(
      makeCall({ method: "POST", url: "https://api.openai.com/v1/chat/completions", body: JSON.stringify({ model: "gpt-5" }) }),
    )
    const orAction = orCall.actions[0]
    const oaAction = oaCall.actions[0]
    assert.isDefined(orAction)
    assert.isDefined(oaAction)
    if (orAction === undefined || oaAction === undefined) return
    assert.deepStrictEqual(llmGrantWidthsFor(orAction), ["exact", "anyOperation", "modelFamily", "anyModel"])
    assert.deepStrictEqual(llmGrantWidthsFor(oaAction), ["exact", "anyOperation", "anyModel"])
    assert.deepStrictEqual(llmGrantCapFor(askPolicy, "llm.invoke", "modelFamily"), { minutes: 480, uses: 50_000 })
    assert.deepStrictEqual(llmGrantCapFor(askPolicy, "llm.invoke", "anyModel"), { minutes: 240, uses: 10_000 })

    // Over-cap refusal (no silent clamping).
    const over = llmGrantScopeFor(askPolicy, {
      agentId: "laptop",
      action: oaAction,
      width: "anyModel",
      limit: { minutes: 480, uses: 10 },
    })
    assert.isTrue(Result.isFailure(over))

    // Valid grant covers matching model, and tightening cap to none ends it immediately.
    const valid = Result.getOrThrow(
      llmGrantScopeFor(askPolicy, {
        agentId: "laptop",
        action: orAction,
        width: "modelFamily",
        limit: { minutes: 60, uses: 50 },
      }),
    )
    const grant = { id: "g1", scope: valid, createdAt: 1000, used: 0 }
    const decision = evaluateLlm(askPolicy, { agentId: "laptop", actions: orCall.actions })
    assert.isDefined(coveringLlmGrants(askPolicy, decision, [grant], { agentId: "laptop", now: 2000 }))

    const tightened: LlmPolicy = { ...askPolicy, grantCaps: [{ action: "llm.invoke", cap: "none" }] }
    const intent = buildLlmIntent({
      call: makeCall({ method: "POST", url: "https://openrouter.ai/api/v1/chat/completions", body: JSON.stringify({ model: "anthropic/claude-sonnet-4" }) }),
      url: orCall.url,
      decision,
      gathered: { facts: [], agentText: [], unreviewable: [] },
      credential: { id: "llm-cred" },
      bodyHmac: "0".repeat(64),
    })
    assert.strictEqual(llmPolicyEnds(tightened, intent, grant, 2000), "forbidden")

    const drafts = llmStopAskingDrafts(askPolicy, intent)
    assert.deepStrictEqual(drafts.map((d) => d.reach), ["exact", "modelFamily", "anyModel"])
  })

  it("aligns llm.tool_invoke StopAsking widths with timed grants, uses verb-first titles, and surfaces path on llm.other", () => {
    // 1. llm.tool_invoke stays pinned to the reviewed model in StopAsking (no modelFamily/anyModel).
    const toolCall = classifyOk(
      makeCall({
        method: "POST",
        url: "https://openrouter.ai/api/v1/responses",
        body: JSON.stringify({
          model: "anthropic/claude-sonnet-4",
          input: "run code",
          tools: [{ type: "code_interpreter" }],
        }),
      }),
    )
    const toolDec = evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: toolCall.actions })
    const toolIntent = buildLlmIntent({
      call: makeCall({
        method: "POST",
        url: "https://openrouter.ai/api/v1/responses",
        body: JSON.stringify({ model: "anthropic/claude-sonnet-4", tools: [{ type: "code_interpreter" }] }),
      }),
      url: toolCall.url,
      decision: toolDec,
      gathered: { facts: [], agentText: [], unreviewable: [] },
      credential: { id: "llm-cred" },
      bodyHmac: "0".repeat(64),
    })
    const toolDrafts = llmStopAskingDrafts(llmDefaultPolicy, toolIntent)
    assert.deepStrictEqual(toolDrafts.map((d) => d.reach), ["exact"])
    assert.strictEqual(toolDrafts[0]?.rule.model, "anthropic/claude-sonnet-4")
    assert.strictEqual(
      toolDrafts[0] === undefined ? "" : llmRuleReach(toolDrafts[0].rule),
      "do llm.tool_invoke on anthropic/claude-sonnet-4 via openrouter",
    )

    // Unknown-model request offers no permanent StopAsking rule.
    const unknownCall = classifyOk(
      makeCall({
        method: "POST",
        url: "https://openrouter.ai/api/v1/chat/completions",
        body: JSON.stringify({ models: ["openai/gpt-5"] }),
      }),
    )
    const unknownDec = evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: unknownCall.actions })
    const unknownIntent = buildLlmIntent({
      call: makeCall({
        method: "POST",
        url: "https://openrouter.ai/api/v1/chat/completions",
        body: JSON.stringify({ models: ["openai/gpt-5"] }),
      }),
      url: unknownCall.url,
      decision: unknownDec,
      gathered: { facts: [], agentText: [], unreviewable: [] },
      credential: { id: "llm-cred" },
      bodyHmac: "0".repeat(64),
    })
    assert.deepStrictEqual(llmStopAskingDrafts(llmDefaultPolicy, unknownIntent), [])

    // 2. Verb-first operation titles and llm.other request path in title.
    assert.strictEqual(llmOperationWords("openai:chat.completions.create"), "Create chat completion")
    assert.strictEqual(llmOperationWords("anthropic:messages.create"), "Create message")
    assert.strictEqual(llmOperationWords("gemini:models.generateContent"), "Generate content")
    assert.strictEqual(
      llmOperationWords("openai:other.get", { method: "GET", url: "https://api.openai.com/v1/files/file_123/content" }),
      "Get /v1/files/file_123/content",
    )

    const otherRaw = makeCall({ method: "GET", url: "https://api.openai.com/v1/files/file_123/content" })
    const otherCls = classifyOk(otherRaw)
    const otherDec = evaluateLlm(llmDefaultPolicy, { agentId: "laptop", actions: otherCls.actions })
    const otherGathered = Effect.runSync(gatherLlmIntent(otherRaw, otherDec, llmDefaultPolicy))
    const otherIntent = buildLlmIntent({
      call: otherRaw,
      url: otherCls.url,
      decision: otherDec,
      gathered: otherGathered,
      credential: { id: "llm-cred" },
      bodyHmac: "0".repeat(64),
    })
    const [otherHero] = llmPresenter.approval(otherIntent)
    assert.strictEqual(otherHero?.title, "Get /v1/files/file_123/content")
    assert.isTrue(otherHero?.items.some((item) => item.label === "Path"))
  })

  it("selects a single LLM candidate and refuses multiple candidates with placeholder guidance", () => {
    assert.deepStrictEqual(llmCredentialChoice(["openai-work"]), { _tag: "Chosen", credential: { id: "openai-work" } })
    const refused = llmCredentialChoice(["openai-work", "openai-personal"])
    assert.strictEqual(refused._tag, "Refused")
    if (refused._tag === "Refused") {
      assert.include(refused.message, "placeholder")
    }
  })
})
