/**
 * Unit tests for GCP `vertex.invoke` composable scopes (`#69` Part 2b):
 * - 5 widths (`<= 8` for `RenderModel` v1) with explicit `widthCaps` (`480m/50k`, `240m/10k`, `60m/2k`).
 * - Fail-closed absent matchers (C1), target-retention omission & schema filter, project always pinned (C2).
 * - Endpoint-only calls omit `anyModel` widths and never match `anyModel` grants.
 * - Destructive GCP actions emit `exact` only (C5).
 * - Honest Stop-asking drafts (8 combinations, zero `"whole project"`/`"whole account"` mislabels).
 * - `coveringGcpGrants` & `gcpPolicyEnds` end broader active grants when tightened (C4).
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { renderBounds } from "../render-model"
import { gcpActions, vertexInvokeWidthCaps } from "./actions"
import { classifyGcpCall, type GcpAction } from "./classify"
import {
  coveringGcpGrants,
  effectiveGcpMatchers,
  type GcpGrant,
  gcpGrantContains,
  gcpGrantCovers,
  GcpGrantScope,
  gcpGrantScopeFor,
  gcpGrantScopeOf,
  offeredGcpGrantWidths,
} from "./grant"
import { buildGcpIntent, gatherGcpIntent } from "./intent"
import { evaluateGcp, gcpDefaultPolicy, gcpGrantCapFor, type GcpPolicy } from "./policy"
import { gcpPolicyDiff } from "./policy-diff"
import { gcpAskedAction, gcpGrantOffer, gcpOperationWords, vertexInvokeGrantSentence } from "./present"
import { gcpLocationAxis } from "./scope-axes"
import { gcpPolicyEnds, gcpRuleChip, gcpRuleReach, gcpStopAskingDrafts } from "./stop-asking"

const call = (method: string, url: string, body: object = {}): AuthorizeRequest => ({
  request_id: "req-vertex-1",
  gate: "gcp",
  agent_id: "laptop",
  agent_addr: "127.0.0.1",
  credential_ids: ["gcp-main"],
  credential_stamps: { "gcp-main": "0".repeat(32) },
  method,
  url,
  headers: { "content-type": "application/json", "x-goog-user-project": "p1" },
  body_b64: Base64Url.encode(utf8(JSON.stringify(body))),
  body_truncated: false,
  body_sha256: "0".repeat(64),
  signing: null,
})

const classifyAction = (req: AuthorizeRequest): GcpAction => {
  const out = classifyGcpCall(req)
  if (Result.isFailure(out)) return assert.fail(out.failure.message)
  const [first] = out.success.actions
  if (first === undefined) return assert.fail("expected action")
  return first
}

const askPolicy: GcpPolicy = {
  ...gcpDefaultPolicy,
  rules: [...gcpDefaultPolicy.rules, { action: "vertex.invoke", project: "p1", mode: "ask" }],
}

const intentOf = (policy: GcpPolicy, req: AuthorizeRequest) =>
  Effect.gen(function* () {
    const out = classifyGcpCall(req)
    if (Result.isFailure(out)) return assert.fail(out.failure.message)
    const decision = evaluateGcp(policy, { agentId: req.agent_id, actions: out.success.actions })
    const gathered = yield* gatherGcpIntent(req, decision, policy)
    return buildGcpIntent({ call: req, url: req.url, decision, gathered, credential: { id: "gcp-main" }, bodyHmac: "1".repeat(64) })
  })

const geminiGenerate = call(
  "POST",
  "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent",
  { contents: [] },
)
const geminiStream = call(
  "POST",
  "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent",
  { contents: [] },
)
const claudeOtherLocation = call(
  "POST",
  "https://us-east5-aiplatform.googleapis.com/v1/projects/p1/locations/us-east5/publishers/anthropic/models/claude-sonnet-4@20250514:rawPredict",
  { messages: [] },
)
const endpointPredict = call(
  "POST",
  "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/endpoints/123456:predict",
  { instances: [] },
)
const writeObj = call("POST", "https://storage.googleapis.com/storage/v1/b/cassettes/o?name=a.yaml", { content: "x" })
const deleteObj = call("DELETE", "https://storage.googleapis.com/storage/v1/b/cassettes/o/a.yaml")

describe("GCP vertex.invoke composable scopes (#69 Part 2b)", () => {
  it("pins explicit widthCaps aligned to #79 base grantCap (480m/50k, 240m/10k, 60m/2k)", () => {
    assert.deepStrictEqual(gcpActions["vertex.invoke"].grantCap, { minutes: 480, uses: 50_000 })
    assert.deepStrictEqual(vertexInvokeWidthCaps, {
      exact: { minutes: 480, uses: 50_000 },
      exactAnyOp: { minutes: 480, uses: 50_000 },
      exactAnyLocation: { minutes: 240, uses: 10_000 },
      anyModel: { minutes: 240, uses: 10_000 },
      anyModelAnyLocation: { minutes: 60, uses: 2_000 },
    })
    assert.deepStrictEqual(gcpGrantCapFor(askPolicy, "vertex.invoke", "anyModelAnyLocation"), { minutes: 60, uses: 2_000 })
    assert.deepStrictEqual(
      gcpGrantCapFor({ grantCaps: [{ action: "vertex.invoke", cap: { minutes: 120, uses: 500 } }] }, "vertex.invoke", "anyModel"),
      { minutes: 120, uses: 500 },
    )
    assert.deepStrictEqual(
      gcpGrantCapFor({ grantCaps: [{ action: "vertex.invoke", cap: { minutes: 120, uses: 500 } }] }, "vertex.invoke", "anyModelAnyLocation"),
      { minutes: 60, uses: 500 },
    )
  })

  it.effect("offers 5 widths (<= 8) for model calls with verbatim signed sentences", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(askPolicy, geminiGenerate)
      const offer = gcpGrantOffer(askPolicy, intent)
      assert.isNotNull(offer)
      assert.isAtMost(offer?.choices.length ?? 0, renderBounds.choices)
      assert.deepStrictEqual(
        offer?.choices.map((c) => c.width),
        ["exact", "exactAnyOp", "exactAnyLocation", "anyModel", "anyModelAnyLocation"],
      )
      assert.deepStrictEqual(offer?.cap, { minutes: 480, uses: 50_000 })
      assert.isUndefined(offer?.choices.find((c) => c.width === "exact")?.cap)
      assert.deepStrictEqual(offer?.choices.find((c) => c.width === "anyModel")?.cap, { minutes: 240, uses: 10_000 })
      assert.deepStrictEqual(offer?.choices.find((c) => c.width === "anyModelAnyLocation")?.cap, { minutes: 60, uses: 2000 })
      const action = gcpAskedAction(intent) ?? assert.fail("no action")
      const sentence = (w: "exact" | "exactAnyOp" | "exactAnyLocation" | "anyModel" | "anyModelAnyLocation") => {
        const s = gcpGrantScopeOf({ agentId: "laptop", action, width: w, limit: { minutes: 60, uses: 10 } })
        if (s === undefined) return assert.fail(`no scope for ${w}`)
        return vertexInvokeGrantSentence(intent, s)
      }
      assert.strictEqual(sentence("exact"), "generateContent (vertex.invoke) on google/gemini-2.5-flash in us-central1 of project p1")
      assert.strictEqual(sentence("exactAnyOp"), "any vertex.invoke method on google/gemini-2.5-flash in us-central1 of project p1")
      assert.strictEqual(sentence("exactAnyLocation"), "any vertex.invoke method on google/gemini-2.5-flash in any location of project p1")
      assert.strictEqual(sentence("anyModel"), "any vertex.invoke method on any model in us-central1 of project p1")
      assert.strictEqual(sentence("anyModelAnyLocation"), "any vertex.invoke method on any model in any location of project p1")
    }),
  )

  it("omits anyModel and exactAnyLocation on endpoint-only calls and keeps destructive/non-inference actions restricted (C5)", () => {
    const endpoint = classifyAction(endpointPredict)
    assert.deepStrictEqual(offeredGcpGrantWidths(askPolicy, endpoint), ["exact", "exactAnyOp"])
    const wr = classifyAction(writeObj)
    assert.deepStrictEqual(offeredGcpGrantWidths(askPolicy, wr), ["exact"])
    // `object.delete` has built-in `grantCap: "none"`, so none-wins rejects overrides.
    const del = classifyAction(deleteObj)
    assert.deepStrictEqual(offeredGcpGrantWidths({ grantCaps: [{ action: "object.delete", cap: { minutes: 60, uses: 5 } }] }, del), [])
    assert.isTrue(Result.isFailure(gcpGrantScopeFor(askPolicy, { agentId: "laptop", action: endpoint, width: "anyModel", limit: { minutes: 60, uses: 10 } })))
    assert.isTrue(Result.isFailure(gcpGrantScopeFor(askPolicy, { agentId: "laptop", action: endpoint, width: "exactAnyLocation", limit: { minutes: 60, uses: 10 } })))
  })

  it("enforces fail-closed matchers and target-retention schema invariants (C1, C2)", () => {
    assert.deepStrictEqual(effectiveGcpMatchers({}), { modelMatch: "exact", locationMatch: "exact", operationMatch: "exact" })
    const decode = Schema.decodeUnknownSync(GcpGrantScope)
    // Rejects anyModel that keeps targets.model or non-empty resource.
    assert.throws(() =>
      decode({
        agentId: "laptop",
        action: "vertex.invoke",
        method: "aiplatform.projects.locations.publishers.models.generateContent",
        width: "anyModel",
        modelMatch: "any",
        operationMatch: "anyAction",
        targets: { project: "p1", location: "us-central1", model: "google/gemini-2.5-flash" },
        resource: "",
        limit: { minutes: 60, uses: 10 },
      }),
    )
    assert.throws(() =>
      decode({
        agentId: "laptop",
        action: "vertex.invoke",
        method: "aiplatform.projects.locations.publishers.models.generateContent",
        width: "exactAnyLocation",
        locationMatch: "any",
        operationMatch: "anyAction",
        targets: { project: "p1", model: "google/gemini-2.5-flash" },
        resource: "projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash",
        limit: { minutes: 60, uses: 10 },
      }),
    )
    // Rejects anyLocation grant targeting a regional endpoint.
    assert.throws(() =>
      decode({
        agentId: "laptop",
        action: "vertex.invoke",
        method: "aiplatform.projects.locations.endpoints.predict",
        width: "exactAnyLocation",
        locationMatch: "any",
        operationMatch: "anyAction",
        targets: { project: "p1", endpoint: "123456" },
        resource: "",
        limit: { minutes: 60, uses: 10 },
      }),
    )
    // Rejects widened grant without pinned project.
    assert.throws(() =>
      decode({
        agentId: "laptop",
        action: "vertex.invoke",
        method: "aiplatform.projects.locations.publishers.models.generateContent",
        width: "anyModelAnyLocation",
        modelMatch: "any",
        locationMatch: "any",
        operationMatch: "anyAction",
        targets: {},
        resource: "",
        limit: { minutes: 60, uses: 10 },
      }),
    )
  })

  it.effect("covers matching calls across axes, rejects endpoints, and ends broader grants on policy tightening (C4)", () =>
    Effect.gen(function* () {
      const genAction = classifyAction(geminiGenerate)
      const streamAction = classifyAction(geminiStream)
      const otherAction = classifyAction(claudeOtherLocation)
      const epAction = classifyAction(endpointPredict)
      const scope = Result.getOrThrow(
        gcpGrantScopeFor(askPolicy, { agentId: "laptop", action: genAction, width: "anyModelAnyLocation", limit: { minutes: 60, uses: 10 } }),
      )
      const grant: GcpGrant = { id: "grt_v1", scope, createdAt: 0, used: 0 }
      assert.isTrue(gcpGrantCovers(askPolicy, grant, { agentId: "laptop", action: streamAction, now: 1 }))
      assert.isTrue(gcpGrantCovers(askPolicy, grant, { agentId: "laptop", action: otherAction, now: 1 }))
      assert.isFalse(gcpGrantCovers(askPolicy, grant, { agentId: "laptop", action: epAction, now: 1 }))
      assert.isTrue(
        gcpGrantContains(
          scope,
          Result.getOrThrow(gcpGrantScopeFor(askPolicy, { agentId: "laptop", action: genAction, width: "exact", limit: { minutes: 60, uses: 10 } })),
        ),
      )

      // Tightening a policy rule on one model ends the broader grant immediately (C4).
      const intent = yield* intentOf(askPolicy, geminiGenerate)
      assert.isNull(gcpPolicyEnds(askPolicy, intent, grant, 1))
      const denyModel: GcpPolicy = {
        ...askPolicy,
        rules: [...askPolicy.rules, { action: "vertex.invoke", project: "p1", when: { model: "google/gemini-2.5-flash" }, mode: "deny" }],
      }
      assert.strictEqual(gcpPolicyEnds(denyModel, intent, grant, 1), "forbidden")
      const decision = evaluateGcp(askPolicy, { agentId: "laptop", actions: [streamAction] })
      assert.isDefined(coveringGcpGrants(askPolicy, decision, [grant], { agentId: "laptop", now: 1 }))
    }),
  )

  it.effect("drafts 4 honest (model x location) Stop-asking reaches scoped to model calls (never matching endpoints)", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(askPolicy, geminiGenerate)
      const drafts = gcpStopAskingDrafts(askPolicy, intent)
      assert.deepStrictEqual(
        drafts.map((d) => d.reach),
        ["exact", "exactAnyLocation", "anyModel", "anyModelAnyLocation"],
      )
      for (const draft of drafts) {
        const chip = gcpRuleChip(draft.rule)
        const reach = gcpRuleReach(draft.rule)
        assert.notInclude(chip.toLowerCase(), "whole project")
        assert.notInclude(chip.toLowerCase(), "whole account")
        assert.notInclude(reach.toLowerCase(), "whole project")
        assert.notInclude(reach.toLowerCase(), "whole account")
      }
      assert.strictEqual(gcpRuleChip(drafts[0]?.rule ?? { action: "vertex.invoke", mode: "allow" }), "model google/gemini-2.5-flash in us-central1")
      assert.strictEqual(gcpRuleChip(drafts[3]?.rule ?? { action: "vertex.invoke", mode: "allow" }), "any model, any location")
      assert.strictEqual(gcpRuleReach(drafts[2]?.rule ?? { action: "vertex.invoke", mode: "allow" }), "do vertex.invoke on any model in us-central1 of project p1")
      assert.strictEqual(gcpRuleReach(drafts[3]?.rule ?? { action: "vertex.invoke", mode: "allow" }), "do vertex.invoke on any model in any location of project p1")

      const anyModelDraft = drafts.find((d) => d.reach === "anyModel") ?? assert.fail("missing anyModel draft")
      const anyModelAnyLocDraft = drafts.find((d) => d.reach === "anyModelAnyLocation") ?? assert.fail("missing anyModelAnyLocation draft")
      assert.deepStrictEqual(anyModelDraft.rule.when, { model: "*" })
      assert.deepStrictEqual(anyModelAnyLocDraft.rule.when, { model: "*" })

      const claudeAction = classifyAction(claudeOtherLocation)
      const epAction = classifyAction(endpointPredict)
      // anyModelAnyLocation allows other models in other locations, but never matches deployed endpoints.
      assert.strictEqual(evaluateGcp(anyModelAnyLocDraft.policy, { agentId: "laptop", actions: [claudeAction] }).mode, "allow")
      assert.strictEqual(evaluateGcp(anyModelAnyLocDraft.policy, { agentId: "laptop", actions: [epAction] }).mode, "ask")
      assert.strictEqual(evaluateGcp(anyModelDraft.policy, { agentId: "laptop", actions: [epAction] }).mode, "ask")

      // Policy diff reports loosening for models and preserves ask on (none) (endpoint calls).
      const diff = gcpPolicyDiff(askPolicy, anyModelAnyLocDraft.policy)
      assert.isTrue(diff.modes.some((m) => m.action === "vertex.invoke" && m.where.model === "(other)" && m.before === "ask" && m.after === "allow"))
      assert.isFalse(diff.modes.some((m) => m.action === "vertex.invoke" && m.where.model === "(none)" && m.after === "allow"))
    }),
  )

  it.effect("labels endpoint-only project Stop-asking drafts honestly as any model or endpoint", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(askPolicy, endpointPredict)
      const drafts = gcpStopAskingDrafts(askPolicy, intent)
      assert.deepStrictEqual(
        drafts.map((d) => d.reach),
        ["resource", "project"],
      )
      const projectDraft = drafts.find((d) => d.reach === "project") ?? assert.fail("missing project draft")
      assert.strictEqual(gcpRuleReach(projectDraft.rule), "do vertex.invoke on any model or endpoint in any location of project p1")
      assert.strictEqual(gcpRuleChip(projectDraft.rule), "any model or endpoint, any location")
    }),
  )

  it("aligns gcpLocationAxis id with modelSentence and formats Vertex operation words without doubled nouns", () => {
    assert.strictEqual(gcpLocationAxis.id, "region")
    assert.strictEqual(gcpLocationAxis.label, "Location")
    assert.strictEqual(gcpLocationAxis.targetSlot, "location")
    assert.strictEqual(gcpLocationAxis.observable?.dimension, "location")

    assert.strictEqual(gcpOperationWords("aiplatform.projects.locations.endpoints.chat.completions"), "Chat completions")
    assert.strictEqual(gcpOperationWords("aiplatform.projects.locations.endpoints.invoke.invoke"), "Invoke endpoint")
    assert.strictEqual(gcpOperationWords("aiplatform.projects.locations.publishers.models.invoke.invoke"), "Invoke model")
    assert.strictEqual(gcpOperationWords("aiplatform.projects.locations.endpoints.deployedModels.invoke.invoke"), "Invoke deployed model")
    assert.strictEqual(gcpOperationWords("aiplatform.projects.locations.endpoints.openapi.completions"), "OpenAPI completions")
    assert.strictEqual(gcpOperationWords("aiplatform.projects.locations.endpoints.openapi.embeddings"), "OpenAPI embeddings")
    assert.strictEqual(gcpOperationWords("aiplatform.projects.locations.endpoints.openapi.responses"), "OpenAPI responses")
  })
})
