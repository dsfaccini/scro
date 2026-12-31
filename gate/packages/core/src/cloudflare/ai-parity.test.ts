/**
 * Cloudflare Workers AI model target parity and composable `ScopeAxis` tests (`#84`):
 * - Uniform fail-closed `body.model` extraction across `/ai/run`,
 *   `/ai/v1/chat/completions`, and `/ai/v1/embeddings`.
 * - Single pinned anchored grammar (zero static vendor/model catalogs).
 * - Unknown resource matches no resource-pattern `allow`, still matches
 *   `ask`/`deny`, and refuses timed grants.
 * - Deterministic structural `cloudflareModelFamily` derivation.
 * - `modelFamily` and `anyModel` grant invariants (never cover Browser
 *   Rendering, web search, or unknown-resource calls).
 * - Explicit per-width `widthCaps` (`480m/50k` narrow & `modelFamily`,
 *   `240m/10k` `anyModel`), `none-wins`, checked-scope canonical equality,
 *   and `coveringCloudflareGrants` / `cloudflarePolicyEnds` tightening.
 * - Honest Stop-asking drafts (zero `"whole account"` mislabel).
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { canonicalJson } from "../intent"
import { isValidObservablePattern } from "../scope-axis"
import { aiInvokeWidthCaps } from "./actions"
import { cloudflareModelFamily, isValidCloudflareModel, stripCloudflareModelPrefix } from "./ai-model"
import { classifyCloudflareCall } from "./classify"
import {
  checkedCloudflareGrant,
  type CloudflareGrant,
  cloudflareGrantContains,
  cloudflareGrantCovers,
  cloudflareGrantIssue,
  cloudflareGrantScopeFor,
  cloudflareGrantWidthsFor,
  coveringCloudflareGrants,
  isCloudflareModelAction,
} from "./grant"
import { buildCloudflareIntent, gatherCloudflareIntent } from "./intent"
import { type CloudflareCallAction, CloudflareResolver, classifyCloudflareWithLookups } from "./lookup"
import { cloudflareDefaultPolicy, cloudflareGrantCapFor, type CloudflarePolicy, evaluateCloudflare } from "./policy"
import { cloudflareAskedAction, cloudflareGrantOffer } from "./present"
import { A, account, authorize, fakeCloudflare } from "./requests.fixture"
import { cloudflareModelAxis } from "./scope-axes"
import { cloudflareLetsThrough, cloudflarePolicyEnds, cloudflareRuleReach, cloudflareStopAskingDrafts } from "./stop-asking"

const model = "@cf/meta/llama-3.1-8b-instruct"
const otherMetaModel = "@cf/meta/llama-3.2-3b-instruct"
const otherVendorModel = "@cf/mistral/mistral-7b-instruct-v0.1"
const hfModel = "@hf/mistral/mistral-7b-instruct-v0.2"
const customModel = "my-org/custom-model:v1"

const resolvers = fakeCloudflare(() => undefined).resolver

const classifyAction = (call: AuthorizeRequest): CloudflareCallAction => {
  const out = classifyCloudflareCall(call)
  if (Result.isFailure(out)) return assert.fail(`unexpected refusal ${out.failure.code}: ${out.failure.message}`)
  const action = out.success.actions[0]
  if (action === undefined) return assert.fail("expected action")
  return action
}

const intentOf = (policy: CloudflarePolicy, call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const out = yield* Effect.result(Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, resolvers))
    if (Result.isFailure(out)) return assert.fail(`${call.method} ${call.url}: ${out.failure.message}`)
    const decision = evaluateCloudflare(policy, { agentId: "laptop", actions: out.success.actions })
    const gathered = yield* gatherCloudflareIntent(call, decision)
    return buildCloudflareIntent({ call, url: call.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
  })

const askAiPolicy: CloudflarePolicy = {
  rules: [...cloudflareDefaultPolicy.rules, { action: "ai.invoke", account, mode: "ask" }],
  grantCaps: [],
}

describe("Cloudflare Workers AI body.model extraction (#84)", () => {
  it("extracts model/<body.model> identically across /ai/run, /ai/v1/chat/completions, and /ai/v1/embeddings", () => {
    const pathCall = classifyAction(authorize({ method: "POST", url: `${A}/ai/run/${model}`, body: { prompt: "hi" } }))
    const genericCall = classifyAction(authorize({ method: "POST", url: `${A}/ai/run`, body: { model, input: { prompt: "hi" }, options: {} } }))
    const chatCall = classifyAction(
      authorize({
        method: "POST",
        url: `${A}/ai/v1/chat/completions`,
        body: {
          model,
          messages: [{ role: "user", content: "hi" }],
          tools: [{ type: "function", function: { name: "ping" } }],
          response_format: { type: "json_object" },
          reasoning_effort: "low",
        },
      }),
    )
    const embedCall = classifyAction(authorize({ method: "POST", url: `${A}/ai/v1/embeddings`, body: { model: hfModel, input: "hello" } }))
    const customCall = classifyAction(authorize({ method: "POST", url: `${A}/ai/v1/chat/completions`, body: { model: customModel, messages: [] } }))

    assert.deepStrictEqual([pathCall.action, pathCall.resource], ["ai.invoke", `model/${model}`])
    assert.deepStrictEqual([genericCall.action, genericCall.resource], ["ai.invoke", `model/${model}`])
    assert.deepStrictEqual([chatCall.action, chatCall.resource], ["ai.invoke", `model/${model}`])
    assert.deepStrictEqual([embedCall.action, embedCall.resource], ["ai.invoke", `model/${hfModel}`])
    assert.deepStrictEqual([customCall.action, customCall.resource], ["ai.invoke", `model/${customModel}`])
    assert.isTrue(isValidObservablePattern(cloudflareModelAxis.observable?.valuePattern ?? ""))
  })

  it("rejects duplicate keys, case-variant model key, and non-JSON strictly", () => {
    const dup = classifyCloudflareCall(
      authorize({
        method: "POST",
        url: `${A}/ai/v1/chat/completions`,
        body: `{"model":"${model}","model":"${otherVendorModel}","messages":[]}`,
        headers: { "content-type": "application/json" },
      }),
    )
    assert.isTrue(Result.isFailure(dup) && dup.failure.code === "bad-json")

    const caseVar = classifyCloudflareCall(
      authorize({
        method: "POST",
        url: `${A}/ai/v1/chat/completions`,
        body: { Model: model, messages: [] },
      }),
    )
    assert.isTrue(Result.isFailure(caseVar) && caseVar.failure.code === "case-variant")

    const badJson = classifyCloudflareCall(
      authorize({
        method: "POST",
        url: `${A}/ai/v1/embeddings`,
        body: "{not json",
        headers: { "content-type": "application/json" },
      }),
    )
    assert.isTrue(Result.isFailure(badJson) && badJson.failure.code === "bad-json")

    const genericArray = classifyCloudflareCall(
      authorize({
        method: "POST",
        url: `${A}/ai/run`,
        body: [model],
      }),
    )
    assert.isTrue(Result.isFailure(genericArray) && genericArray.failure.code === "bad-value")
  })

  it("fails closed with resource=undefined and unknown=['resource'] on cut, non-object, missing, non-string, or invalid body.model", () => {
    const badValues: ReadonlyArray<unknown> = [
      undefined,
      null,
      123,
      true,
      [],
      {},
      "",
      ` ${model}`,
      `${model} `,
      `${model}\n`,
      "a".repeat(201),
      "@cf/meta/*",
      "@cf/meta/../other",
      "foo/../bar",
      "@cf/meta//llama",
      `/${model}`,
      `${model}/`,
      "@cf/meta/a\u0000b",
      "@cf/meta/a\u001fb",
      "@cf/meta/a\u007fb",
      "@CF/meta/llama",
      "@other/meta/llama",
      "@cf/meta/llama/extra",
    ]
    for (const bad of badValues) {
      assert.strictEqual(typeof bad === "string" && isValidCloudflareModel(bad), false, `expected invalid: ${JSON.stringify(bad)}`)
      const body = bad === undefined ? {} : { model: bad }
      for (const url of [`${A}/ai/run`, `${A}/ai/v1/chat/completions`, `${A}/ai/v1/embeddings`]) {
        const action = classifyAction(authorize({ method: "POST", url, body }))
        assert.isUndefined(action.resource, `${url} with ${JSON.stringify(body)}`)
        assert.include(action.unknown, "resource", `${url} with ${JSON.stringify(body)}`)
      }
    }

    // Exact 200-char model succeeds.
    const exact200 = "a".repeat(200)
    assert.isTrue(isValidCloudflareModel(exact200))
    const ok200 = classifyAction(authorize({ method: "POST", url: `${A}/ai/run`, body: { model: exact200 } }))
    assert.strictEqual(ok200.resource, `model/${exact200}`)

    // Non-object JSON array on OpenAI-compat route is refused as bad-value (matching /ai/run).
    const chatArray = classifyCloudflareCall(authorize({ method: "POST", url: `${A}/ai/v1/chat/completions`, body: [model] }))
    assert.isTrue(Result.isFailure(chatArray) && chatArray.failure.code === "bad-value")

    // Cut body (body_truncated: true) fails closed with unknown resource and body-not-read finding.
    for (const url of [`${A}/ai/run`, `${A}/ai/v1/chat/completions`, `${A}/ai/v1/embeddings`]) {
      const cutOut = classifyCloudflareCall(
        authorize({
          method: "POST",
          url,
          body: `{"model":"${model}","messages":[{"role":"user","content":"`,
          headers: { "content-type": "application/json" },
          truncated: true,
        }),
      )
      if (Result.isFailure(cutOut)) return assert.fail(`expected fail-closed unknown resource, got ${cutOut.failure.code}: ${cutOut.failure.message}`)
      assert.isUndefined(cutOut.success.actions[0]?.resource)
      assert.include(cutOut.success.actions[0]?.unknown ?? [], "resource")
      assert.isTrue(cutOut.success.findings.some((f) => f.kind === "body-not-read"))
    }
  })

  it("unknown resource matches NO resource-pattern allow rule, still matches ask/deny, and refuses timed grants", () => {
    const unknownAction = classifyAction(authorize({ method: "POST", url: `${A}/ai/v1/chat/completions`, body: { messages: [] } }))
    const allowMeta: CloudflarePolicy = {
      rules: [
        ...cloudflareDefaultPolicy.rules,
        { action: "ai.invoke", account, mode: "ask" },
        { action: "ai.invoke", account, resource: "model/@cf/meta/*", mode: "allow" },
      ],
      grantCaps: [],
    }
    assert.strictEqual(evaluateCloudflare(allowMeta, { agentId: "laptop", actions: [unknownAction] }).mode, "ask")

    const denyExpensive: CloudflarePolicy = {
      rules: [
        ...cloudflareDefaultPolicy.rules,
        { action: "ai.invoke", account, resource: "model/@cf/expensive/*", mode: "deny" },
      ],
      grantCaps: [],
    }
    assert.strictEqual(evaluateCloudflare(denyExpensive, { agentId: "laptop", actions: [unknownAction] }).mode, "deny")

    assert.isDefined(cloudflareGrantIssue(unknownAction))
    assert.deepStrictEqual(cloudflareGrantWidthsFor(unknownAction), [])
    assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(askAiPolicy, { agentId: "laptop", action: unknownAction, width: "exact", limit: { minutes: 15, uses: 1 } })))
  })

  it("validates path-route /ai/run/{model_name+} with the same pinned grammar and fails closed", () => {
    const validPath = classifyAction(authorize({ method: "POST", url: `${A}/ai/run/${model}`, body: { prompt: "hi" } }))
    assert.deepStrictEqual([validPath.action, validPath.resource, validPath.unknown], ["ai.invoke", `model/${model}`, []])

    const validPlain = classifyAction(authorize({ method: "POST", url: `${A}/ai/run/whisper`, body: { prompt: "hi" } }))
    assert.deepStrictEqual([validPlain.action, validPlain.resource, validPlain.unknown], ["ai.invoke", "model/whisper", []])

    const validCustom = classifyAction(authorize({ method: "POST", url: `${A}/ai/run/${customModel}`, body: { prompt: "hi" } }))
    assert.deepStrictEqual([validCustom.action, validCustom.resource, validCustom.unknown], ["ai.invoke", `model/${customModel}`, []])

    const exact200 = "a".repeat(200)
    const ok200 = classifyAction(authorize({ method: "POST", url: `${A}/ai/run/${exact200}`, body: {} }))
    assert.deepStrictEqual([ok200.resource, ok200.unknown], [`model/${exact200}`, []])

    // Invalid decoded model names that pass URL decoding fail closed to resource=undefined, unknown=["resource"].
    const invalidModels = [
      "@cf/meta/*",
      "foo..bar",
      "%20whisper",
      "whisper%20",
      "a".repeat(201),
      "@CF/meta/llama",
      "@other/meta/llama",
      "@cf/meta/llama/extra",
    ]
    for (const raw of invalidModels) {
      const action = classifyAction(authorize({ method: "POST", url: `${A}/ai/run/${raw}`, body: {} }))
      assert.isUndefined(action.resource, `expected undefined resource for /ai/run/${raw}`)
      assert.include(action.unknown, "resource", `expected unknown resource for /ai/run/${raw}`)
    }

    // Encoded traversal, empty segments, and encoded control chars are refused at URL decoding too.
    for (const raw of ["@cf/meta/%2e%2e/other", "@cf/meta%2f%2fllama", "@cf/meta/a%00b", "@cf/meta/a%1fb", "@cf/meta/a%7fb"]) {
      const out = classifyCloudflareCall(authorize({ method: "POST", url: `${A}/ai/run/${raw}`, body: {} }))
      assert.isTrue(Result.isFailure(out) && out.failure.code === "bad-encoding", `expected bad-encoding refusal for /ai/run/${raw}`)
    }
  })
})

describe("cloudflareModelFamily and display label helper (#84)", () => {
  it("derives structural namespace prefixes without static catalogs", () => {
    assert.strictEqual(cloudflareModelFamily(`model/${model}`), "model/@cf/meta/*")
    assert.strictEqual(cloudflareModelFamily(`model/${hfModel}`), "model/@hf/mistral/*")
    assert.isUndefined(cloudflareModelFamily(`model/${customModel}`))
    assert.isUndefined(cloudflareModelFamily("model/single-model"))
    assert.isUndefined(cloudflareModelFamily("model/@cf/meta/a/b"))
    assert.isUndefined(cloudflareModelFamily("model/@cf/meta/.."))
    assert.isUndefined(cloudflareModelFamily("model/@cf/meta/*"))
    assert.isUndefined(cloudflareModelFamily("worker/api"))
    assert.isUndefined(cloudflareModelFamily(undefined))
    assert.strictEqual(stripCloudflareModelPrefix(`model/${model}`), model)
    assert.strictEqual(stripCloudflareModelPrefix("model/@cf/meta/*"), "@cf/meta/*")
  })
})

describe("Cloudflare ai.invoke composable grants, widthCaps, and Stop-asking (#84)", () => {
  const modelAction = classifyAction(authorize({ method: "POST", url: `${A}/ai/run/${model}`, body: { prompt: "hi" } }))
  const otherMetaAction = classifyAction(authorize({ method: "POST", url: `${A}/ai/v1/chat/completions`, body: { model: otherMetaModel, messages: [] } }))
  const otherVendorAction = classifyAction(authorize({ method: "POST", url: `${A}/ai/v1/embeddings`, body: { model: otherVendorModel, input: "hi" } }))
  const customModelAction = classifyAction(authorize({ method: "POST", url: `${A}/ai/run`, body: { model: customModel, input: {} } }))
  const browserAction = classifyAction(authorize({ method: "POST", url: `${A}/browser-rendering/content`, body: { url: "https://example.com" } }))
  const websearchAction = classifyAction(authorize({ method: "POST", url: `${A}/ai/websearch`, body: { query: "test" } }))

  it("offers <= 4 widths for model calls and omits Model axis for non-model ai.invoke routes", () => {
    assert.deepStrictEqual(cloudflareGrantWidthsFor(modelAction), ["exact", "anyOperation", "modelFamily", "anyModel"])
    assert.deepStrictEqual(cloudflareGrantWidthsFor(customModelAction), ["exact", "anyOperation", "anyModel"])
    assert.isFalse(isCloudflareModelAction(browserAction))
    assert.isFalse(isCloudflareModelAction(websearchAction))
    assert.deepStrictEqual(cloudflareGrantWidthsFor(browserAction), ["exact"])
    assert.deepStrictEqual(cloudflareGrantWidthsFor(websearchAction), ["exact"])
  })

  it("enforces explicit per-width widthCaps (Q5 analogy) and none-wins", () => {
    assert.deepStrictEqual(aiInvokeWidthCaps, {
      exact: { minutes: 480, uses: 50_000 },
      anyOperation: { minutes: 480, uses: 50_000 },
      anyResource: "none",
      modelFamily: { minutes: 480, uses: 50_000 },
      anyModel: { minutes: 240, uses: 10_000 },
      teardown: "none",
    })
    assert.deepStrictEqual(cloudflareGrantCapFor(askAiPolicy, "ai.invoke", "modelFamily"), { minutes: 480, uses: 50_000 })
    assert.deepStrictEqual(cloudflareGrantCapFor(askAiPolicy, "ai.invoke", "anyModel"), { minutes: 240, uses: 10_000 })

    // Over-cap fails closed with cap-exceeded.
    const overAny = cloudflareGrantScopeFor(askAiPolicy, { agentId: "laptop", action: modelAction, width: "anyModel", limit: { minutes: 241, uses: 10_000 } })
    assert.isTrue(Result.isFailure(overAny) && overAny.failure.reason === "cap-exceeded")
    const overUses = cloudflareGrantScopeFor(askAiPolicy, { agentId: "laptop", action: modelAction, width: "anyModel", limit: { minutes: 240, uses: 10_001 } })
    assert.isTrue(Result.isFailure(overUses) && overUses.failure.reason === "cap-exceeded")

    // Policy override tightens both tiers and cannot raise anyModel past 240m/10k.
    const tighter: CloudflarePolicy = { ...askAiPolicy, grantCaps: [{ action: "ai.invoke", cap: { minutes: 120, uses: 500 } }] }
    assert.deepStrictEqual(cloudflareGrantCapFor(tighter, "ai.invoke", "anyModel"), { minutes: 120, uses: 500 })
    assert.deepStrictEqual(cloudflareGrantCapFor(tighter, "ai.invoke", "modelFamily"), { minutes: 120, uses: 500 })

    const nonePolicy: CloudflarePolicy = { ...askAiPolicy, grantCaps: [{ action: "ai.invoke", cap: "none" }] }
    assert.strictEqual(cloudflareGrantCapFor(nonePolicy, "ai.invoke", "anyModel"), "none")
    assert.strictEqual(cloudflareGrantCapFor(nonePolicy, "ai.invoke", "modelFamily"), "none")
  })

  it("never lets modelFamily or anyModel cover /browser-rendering/*, /ai/websearch, or unknown-resource calls", () => {
    const mkGrant = (width: "exact" | "anyOperation" | "modelFamily" | "anyModel", limit = { minutes: 240, uses: 10_000 }): CloudflareGrant => {
      const scope = cloudflareGrantScopeFor(askAiPolicy, { agentId: "laptop", action: modelAction, width, limit })
      if (Result.isFailure(scope)) return assert.fail(scope.failure.message)
      return { id: `grt_${width}`, scope: scope.success, createdAt: 0, used: 0 }
    }
    const familyGrant = mkGrant("modelFamily")
    const anyModelGrant = mkGrant("anyModel")
    const anyOpGrant = mkGrant("anyOperation")

    // Canonical equality check rejects tampered scope text.
    const tamperedText = Result.getOrThrow(canonicalJson({ ...anyModelGrant.scope, targets: { ...anyModelGrant.scope.targets, resource: "model/*" } }))
    assert.isTrue(Result.isFailure(checkedCloudflareGrant(askAiPolicy, { agentId: "laptop", action: modelAction }, anyModelGrant.scope, tamperedText)))
    const validText = Result.getOrThrow(canonicalJson(anyModelGrant.scope))
    assert.isTrue(Result.isSuccess(checkedCloudflareGrant(askAiPolicy, { agentId: "laptop", action: modelAction }, anyModelGrant.scope, validText)))

    // anyOp covers same model on /ai/v1/chat/completions, not another model.
    const sameModelChat = classifyAction(authorize({ method: "POST", url: `${A}/ai/v1/chat/completions`, body: { model, messages: [] } }))
    assert.isTrue(cloudflareGrantCovers(askAiPolicy, anyOpGrant, { agentId: "laptop", action: sameModelChat, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(askAiPolicy, anyOpGrant, { agentId: "laptop", action: otherMetaAction, now: 1 }))

    // modelFamily covers same vendor prefix across ops, never other vendors or non-model routes.
    assert.isTrue(cloudflareGrantCovers(askAiPolicy, familyGrant, { agentId: "laptop", action: modelAction, now: 1 }))
    assert.isTrue(cloudflareGrantCovers(askAiPolicy, familyGrant, { agentId: "laptop", action: otherMetaAction, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(askAiPolicy, familyGrant, { agentId: "laptop", action: otherVendorAction, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(askAiPolicy, familyGrant, { agentId: "laptop", action: browserAction, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(askAiPolicy, familyGrant, { agentId: "laptop", action: websearchAction, now: 1 }))

    // anyModel covers all model/* calls, NEVER non-model or unknown-resource calls.
    assert.isTrue(cloudflareGrantCovers(askAiPolicy, anyModelGrant, { agentId: "laptop", action: otherVendorAction, now: 1 }))
    assert.isTrue(cloudflareGrantCovers(askAiPolicy, anyModelGrant, { agentId: "laptop", action: customModelAction, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(askAiPolicy, anyModelGrant, { agentId: "laptop", action: browserAction, now: 1 }))
    assert.isFalse(cloudflareGrantCovers(askAiPolicy, anyModelGrant, { agentId: "laptop", action: websearchAction, now: 1 }))
    const unknownAction = classifyAction(authorize({ method: "POST", url: `${A}/ai/v1/chat/completions`, body: { messages: [] } }))
    assert.isFalse(cloudflareGrantCovers(askAiPolicy, anyModelGrant, { agentId: "laptop", action: unknownAction, now: 1 }))

    // Containment never lets anyModel contain non-model grants.
    const browserGrant = Result.getOrThrow(
      cloudflareGrantScopeFor(askAiPolicy, { agentId: "laptop", action: browserAction, width: "exact", limit: { minutes: 60, uses: 10 } }),
    )
    assert.isTrue(cloudflareGrantContains(anyModelGrant.scope, familyGrant.scope))
    assert.isTrue(cloudflareGrantContains(familyGrant.scope, anyOpGrant.scope))
    assert.isFalse(cloudflareGrantContains(familyGrant.scope, anyModelGrant.scope))
    assert.isFalse(cloudflareGrantContains(anyModelGrant.scope, browserGrant))
  })

  it.effect("drafts honest Stop-asking rules and immediately ends broader grants when a model rule tightens", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(askAiPolicy, authorize({ method: "POST", url: `${A}/ai/run/${model}`, body: { prompt: "hi" } }))
      const action = cloudflareAskedAction(intent)
      if (action === undefined) return assert.fail("expected asked action")
      const offer = cloudflareGrantOffer(askAiPolicy, intent)
      assert.deepStrictEqual(offer?.choices.map((c) => c.width), ["exact", "anyOperation", "modelFamily", "anyModel"])
      assert.deepStrictEqual(offer?.cap, { minutes: 480, uses: 50_000 })
      assert.isUndefined(offer?.choices.find((c) => c.width === "exact")?.cap)
      assert.deepStrictEqual(offer?.choices.find((c) => c.width === "anyModel")?.cap, { minutes: 240, uses: 10_000 })
      assert.strictEqual(offer?.choices.find((c) => c.width === "modelFamily")?.label, "Send any AI or browser request to @cf/meta/*")
      assert.strictEqual(offer?.choices.find((c) => c.width === "anyModel")?.label, "Send any AI or browser request to any model")

      const drafts = cloudflareStopAskingDrafts(askAiPolicy, intent)
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule]),
        [
          ["exact", { action: "ai.invoke", account, resource: `model/${model}`, mode: "allow" }],
          ["modelFamily", { action: "ai.invoke", account, resource: "model/@cf/meta/*", mode: "allow" }],
          ["anyModel", { action: "ai.invoke", account, resource: "model/*", mode: "allow" }],
        ],
      )
      const anyDraft = drafts.find((d) => d.reach === "anyModel")
      if (anyDraft === undefined) return assert.fail("expected anyModel draft")
      assert.strictEqual(cloudflareRuleReach(anyDraft.rule), `do ai.invoke on any model in account ${account}`)
      // anyModel Stop-asking rule (resource: "model/*") does NOT allow Browser Rendering or web search.
      assert.strictEqual(evaluateCloudflare(anyDraft.policy, { agentId: "other", actions: [browserAction] }).mode, "ask")
      assert.strictEqual(evaluateCloudflare(anyDraft.policy, { agentId: "other", actions: [websearchAction] }).mode, "ask")
      assert.strictEqual(evaluateCloudflare(anyDraft.policy, { agentId: "other", actions: [otherVendorAction] }).mode, "allow")

      // Non-namespaced model omits modelFamily draft.
      const customIntent = yield* intentOf(askAiPolicy, authorize({ method: "POST", url: `${A}/ai/run`, body: { model: customModel, input: {} } }))
      assert.deepStrictEqual(cloudflareStopAskingDrafts(askAiPolicy, customIntent).map((d) => d.reach), ["exact", "anyModel"])

      // Non-model /browser-rendering/* omits Model axis drafts completely.
      const browserIntent = yield* intentOf(askAiPolicy, authorize({ method: "POST", url: `${A}/browser-rendering/content`, body: { url: "https://example.com" } }))
      assert.deepStrictEqual(cloudflareStopAskingDrafts(askAiPolicy, browserIntent).map((d) => d.reach), ["account"])

      // coveringCloudflareGrants + cloudflarePolicyEnds immediately end broader grants when model rule tightens.
      const familyScope = Result.getOrThrow(cloudflareGrantScopeFor(askAiPolicy, { agentId: "laptop", action, width: "modelFamily", limit: { minutes: 480, uses: 50_000 } }))
      const anyScope = Result.getOrThrow(cloudflareGrantScopeFor(askAiPolicy, { agentId: "laptop", action, width: "anyModel", limit: { minutes: 240, uses: 10_000 } }))
      const familyGrant: CloudflareGrant = { id: "grt_family", scope: familyScope, createdAt: 0, used: 0 }
      const anyGrant: CloudflareGrant = { id: "grt_any", scope: anyScope, createdAt: 0, used: 0 }

      const decision = evaluateCloudflare(askAiPolicy, { agentId: "laptop", actions: [action] })
      assert.isDefined(coveringCloudflareGrants(askAiPolicy, decision, [familyGrant], { agentId: "laptop", now: 1 }))
      assert.isDefined(coveringCloudflareGrants(askAiPolicy, decision, [anyGrant], { agentId: "laptop", now: 1 }))
      assert.isTrue(cloudflareLetsThrough(askAiPolicy, intent, [familyGrant], 1))
      assert.isTrue(cloudflareLetsThrough(askAiPolicy, intent, [anyGrant], 1))

      // Tighten just this model to deny -> ends both modelFamily and anyModel grants immediately!
      const denyThisModel: CloudflarePolicy = {
        rules: [...askAiPolicy.rules, { action: "ai.invoke", account, resource: `model/${model}`, mode: "deny" }],
        grantCaps: [],
      }
      assert.strictEqual(cloudflarePolicyEnds(denyThisModel, intent, familyGrant, 1), "forbidden")
      assert.strictEqual(cloudflarePolicyEnds(denyThisModel, intent, anyGrant, 1), "forbidden")

      // Lower grant cap below active grant -> ends both grants immediately!
      const lowered: CloudflarePolicy = { ...askAiPolicy, grantCaps: [{ action: "ai.invoke", cap: { minutes: 120, uses: 500 } }] }
      assert.strictEqual(cloudflarePolicyEnds(lowered, intent, familyGrant, 1), "forbidden")
      assert.strictEqual(cloudflarePolicyEnds(lowered, intent, anyGrant, 1), "forbidden")
    }),
  )
})
