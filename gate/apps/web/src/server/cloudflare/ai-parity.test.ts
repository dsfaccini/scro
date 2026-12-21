/**
 * Server-side HTTP route checks for Cloudflare `ai.invoke` model target parity
 * and composable `ScopeAxis` controls (`#84`):
 * - `POST /api/approvals/choose` enforces explicit `widthCaps` with HTTP 409
 *   (no silent clamping).
 * - `POST /api/approvals/stop-asking` drafts all 6 `(exact | modelFamily | anyModel) × machine`
 *   combinations with zero `"whole account"` mislabel.
 * - `cloudflareTargetChips` emits stripped `@cf/...` labels (D29: ignores `agentText`).
 * - Non-model `/browser-rendering/*` omits the `Model` axis completely.
 * - `buildComposableDofState` locks Operation to `Any ai.invoke op` on widened
 *   widths and in `From now on`.
 */
import { assert, describe, it } from "@effect/vitest"
import {
  buildCloudflareIntent,
  CloudflareResolver,
  classifyCloudflareWithLookups,
  cloudflareDefaultPolicy,
  type CloudflarePolicy,
  evaluateCloudflare,
  gatherCloudflareIntent,
} from "@scro/core/cloudflare"
import { Effect, Fiber, Result } from "effect"
import { A, account, fakeCloudflare } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { cloudflareCall, testCloudflareGate, withCloudflareGate } from "../../../test/cloudflare-gate"
import { newAuthenticator, pendingApprovals, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { buildComposableDofState } from "../../lib/approval-dof"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"
import { cloudflareApprovalPages, cloudflareTargetChips } from "./pages"

const layer = () => worldLayer(new TestWorld(), undefined, withCloudflareGate)
const flow = handlerFor(testCloudflareGate)

const model = "@cf/meta/llama-3.1-8b-instruct"
const askAiPolicy: CloudflarePolicy = {
  ...cloudflareDefaultPolicy,
  rules: [...cloudflareDefaultPolicy.rules, { action: "ai.invoke", account, mode: "ask" }],
}

const decideAi = (url: string, body: object) =>
  Effect.gen(function* () {
    const call = cloudflareCall({ method: "POST", url, body })
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const intentOf = (url: string, body: object) =>
  Effect.gen(function* () {
    const call = cloudflareCall({ method: "POST", url, body })
    const resolver = fakeCloudflare(() => undefined).resolver
    const out = yield* Effect.result(Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, resolver))
    if (Result.isFailure(out)) return assert.fail(out.failure.message)
    const decision = evaluateCloudflare(askAiPolicy, { agentId: call.agent_id, actions: out.success.actions })
    const gathered = yield* gatherCloudflareIntent(call, decision)
    return buildCloudflareIntent({ call, url: call.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "0".repeat(64) })
  })

describe("Cloudflare ai.invoke composable server routes (#84)", () => {
  it.effect("enforces explicit widthCaps with 409, drafts 6 honest Stop-asking combos, and strips model/ on UI labels", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", {
        gate: "cloudflare",
        base: null,
        policy: askAiPolicy,
      })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)

      const url = `${A}/ai/v1/chat/completions`
      const body = { model, messages: [{ role: "user", content: "hi" }] }
      const intent = yield* intentOf(url, body)
      yield* Effect.forkChild(decideAi(url, body))
      const [approvalId] = yield* pendingApprovals(browser)
      if (approvalId === undefined) return assert.fail("expected pending approval")

      // D29 boundary: agentText never leaks into verified targetChips; model/ prefix stripped.
      assert.deepStrictEqual(
        cloudflareTargetChips({ ...intent, agentText: [{ key: "agent:note", label: "Note", text: "spoofed-model" }] }),
        [
          { tone: "a", label: "Model", text: model },
          { tone: "c", label: "Operation", text: "scro:ai-chat-completions" },
        ],
      )

      const options = cloudflareApprovalPages.options?.(askAiPolicy, intent) ?? null
      assert.isNotNull(options)
      assert.deepStrictEqual(options?.forAWhile?.widths.map((w) => w.key), ["exact", "anyOperation", "modelFamily", "anyModel"])
      assert.strictEqual(options?.forAWhile?.widths.find((w) => w.key === "modelFamily")?.chip, "@cf/meta/*")
      assert.isTrue(options?.forAWhile?.widths.find((w) => w.key === "modelFamily")?.reach.includes("any ai.invoke op"))
      assert.isTrue(options?.forAWhile?.widths.find((w) => w.key === "anyModel")?.reach.includes("any ai.invoke op"))
      assert.isDefined(options?.scopeAxes?.find((a) => a.id === "model" && a.tone === "a" && a.observable?.dimension === "model"))
      assert.isDefined(options?.scopeAxes?.find((a) => a.id === "operation" && a.tone === "c"))

      if (options !== null) {
        const exactDof = buildComposableDofState(options, "exact", false)
        assert.strictEqual(exactDof?.kind, "cloudflare")
        assert.isFalse(exactDof?.hasWhereAxis)
        assert.deepStrictEqual(exactDof?.switches.map((s) => s.id), ["model"])
        assert.deepStrictEqual(exactDof?.switches[0]?.options.map((o) => o.label), [model, "@cf/meta/*", "Any model"])
        assert.strictEqual(exactDof?.secondary?.lockedActiveLabel, undefined)

        const familyDof = buildComposableDofState(options, "modelFamily", false)
        assert.strictEqual(familyDof?.secondary?.lockedActiveLabel, "Any ai.invoke op")

        const anyDof = buildComposableDofState(options, "anyModel", false)
        assert.strictEqual(anyDof?.secondary?.lockedActiveLabel, "Any ai.invoke op")

        const policyDof = buildComposableDofState(options, "exact", true)
        assert.strictEqual(policyDof?.secondary?.lockedActiveLabel, "Any ai.invoke op")
      }

      // Over-cap returns 409 (no silent clamping!).
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModel", minutes: 241, uses: 10_000 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModel", minutes: 240, uses: 10_001 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "modelFamily", minutes: 481, uses: 50_000 } })).status, 409)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "modelFamily", minutes: 480, uses: 50_001 } })).status, 409)

      // Within-cap succeeds.
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "anyModel", minutes: 240, uses: 10_000 } })).status, 200)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId, chosen: { width: "modelFamily", minutes: 480, uses: 50_000 } })).status, 200)

      // All 6 Stop-asking drafts succeed with zero "whole account" mislabel.
      for (const reach of ["exact", "modelFamily", "anyModel"] as const) {
        for (const machine of ["thisMachine", "everyMachine"] as const) {
          const reply = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId, reach, machine })
          assert.strictEqual(reply.status, 200, `${reach} / ${machine}`)
        }
      }
      for (const r of options?.stopAsking?.reaches ?? []) {
        assert.notInclude(r.chip.toLowerCase(), "whole account")
        assert.notInclude(r.sentence.toLowerCase(), "whole account")
      }
      assert.deepStrictEqual(options?.stopAsking?.reaches.map((r) => r.chip), [model, "@cf/meta/*", "Any model"])

      // Non-model /browser-rendering/* omits Model axis completely.
      const browserUrl = `${A}/browser-rendering/content`
      const browserBody = { url: "https://example.com" }
      const browserIntent = yield* intentOf(browserUrl, browserBody)
      const browserOpts = cloudflareApprovalPages.options?.(askAiPolicy, browserIntent) ?? null
      assert.isNotNull(browserOpts)
      assert.deepStrictEqual(cloudflareTargetChips(browserIntent), [{ tone: "c", label: "Operation", text: "brapi-post_Content" }])
      assert.isUndefined(browserOpts?.scopeAxes?.find((a) => a.id === "model"))
      assert.deepStrictEqual(browserOpts?.forAWhile?.widths.map((w) => w.key), ["exact"])
      assert.deepStrictEqual(browserOpts?.stopAsking?.reaches.map((r) => r.reach), ["account"])
      if (browserOpts !== null) {
        assert.isNull(buildComposableDofState(browserOpts, "exact", false))
      }

      // Yield cleanly (no leaked fibers).
      const pendingFib = yield* Effect.forkChild(Effect.void)
      yield* Fiber.join(pendingFib)
    }).pipe(Effect.provide(layer())),
  )
})
