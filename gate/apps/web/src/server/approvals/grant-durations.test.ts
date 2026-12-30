// C-policy-grant-durations: the grant durations a signed policy offers, on every gate that has a policy.
import { assert, describe, it } from "@effect/vitest"
import { agentPaths, defaultPolicy, Policy } from "@scro/core/github"
import type { GateTypes } from "@scro/core"
import { hetznerDefaultPolicy } from "@scro/core/hetzner"
import { Effect, Fiber, Result, Schema } from "effect"
import { TestAgent } from "../../../test/agent"
import {
  approvalDetail,
  approve,
  begin,
  brokerCall,
  decode,
  newAuthenticator,
  pendingApprovals,
  setUp,
  signPolicy,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { GateReview, PolicyReview } from "../../lib/api"
import type { ServedGate } from "../authorize/served-gate"
import { servedGates } from "../gates"
import { reviewPolicy } from "../policy/handlers"
import { chooseRoute } from "./handlers"
import { durationsUnder } from "./gate-options"

const shaA = "a".repeat(40)

describe("durationsUnder", () => {
  it("offers the default durations under the cap and the cap when the policy sets none", () => {
    assert.deepStrictEqual(durationsUnder(1440, undefined), [240, 15, 60, 480, 1440])
    assert.deepStrictEqual(durationsUnder(60, undefined), [60, 15])
    assert.deepStrictEqual(durationsUnder(90, undefined), [60, 15, 90])
    assert.deepStrictEqual(durationsUnder(15, undefined), [15])
    assert.deepStrictEqual(durationsUnder(10, undefined), [10])
  })

  it("offers the policy's durations under the cap and always the cap, never more", () => {
    assert.deepStrictEqual(durationsUnder(1440, [30, 120, 600]), [120, 30, 600, 1440])
    assert.deepStrictEqual(durationsUnder(60, [30, 120, 600]), [60, 30])
    assert.deepStrictEqual(durationsUnder(120, [30, 120]), [120, 30])
    assert.deepStrictEqual(durationsUnder(1440, [600, 720]), [600, 720, 1440])
    assert.deepStrictEqual(durationsUnder(5, [30]), [5])
  })
})

const checkGate = <T extends GateTypes, R>(gate: ServedGate<T, R>) => {
  const { policySchema, applyEdits, lowerDesiredPolicy } = gate.policyPages
  const policyOf = (fields: object) => Schema.decodeUnknownResult(policySchema)({ ...gate.module.defaultPolicy, ...fields })
  const id = gate.module.id
  const custom = Result.getOrThrow(policyOf({ grantDurations: [30, 120] }))
  assert.deepStrictEqual(custom.grantDurations, [30, 120], id)
  assert.isTrue(Result.isFailure(policyOf({ grantDurations: [120, 30] })), `${id} takes a descending list`)
  assert.isTrue(Result.isFailure(policyOf({ grantDurations: [1441] })), `${id} takes more than 24 h`)
  // An agent's edits keep the person's durations, and a desired policy cannot change them.
  assert.deepStrictEqual(Result.getOrThrow(applyEdits(custom, [])), custom, id)
  const same = lowerDesiredPolicy(custom, custom)
  assert.notInclude(Result.isFailure(same) ? same.failure : "", "grantDurations", id)
  for (const desired of [Result.getOrThrow(policyOf({})), Result.getOrThrow(policyOf({ grantDurations: [30] }))]) {
    const lowered = lowerDesiredPolicy(custom, desired)
    assert.include(Result.isFailure(lowered) ? lowered.failure : "", "grantDurations changes cannot be proposed", id)
  }
}

describe("a policy's grant durations", () => {
  it("every gate with a policy stores them, keeps them through a proposal and refuses a proposal that changes them", () => {
    const withPolicy = servedGates.filter((gate) => gate.hasPolicy)
    assert.isAbove(withPolicy.length, 0)
    for (const gate of withPolicy) gate.use(checkGate)
  })

  it.effect("the review names the change, loosens nothing and is not empty", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
      const change = { before: [15, 60, 240, 480, 1440], after: [30, 120] }
      const review = (gate: string, policy: object) =>
        browser.post(reviewPolicy, "/api/policy/review", { gate, base: null, policy: { ...policy, grantDurations: [30, 120] } })
      const other = yield* review("hetzner", hetznerDefaultPolicy).pipe(Effect.flatMap(decode(GateReview)))
      assert.deepStrictEqual(other.grantDurations, change)
      assert.isFalse(other.loosens)
      assert.isUndefined(other.emptyReason)
      const github = yield* review("github", defaultPolicy([])).pipe(Effect.flatMap(decode(PolicyReview)))
      assert.deepStrictEqual(github.grantDurations, change)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("a policy that sets none sends the vault page none, so it offers the defaults", () => {
    const world = new TestWorld("signed")
    world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      yield* setUp(browser, newAuthenticator())
      const held = yield* Effect.forkChild(
        brokerCall({ method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body: JSON.stringify({ sha: shaA, merge_method: "squash" }) }),
      )
      const [id = ""] = yield* pendingApprovals(browser)
      const { model } = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id, client_capabilities: ["choice_cap_v1", "grant_durations_v1"] }))
      assert.isNotNull(model.grant)
      assert.notProperty(model.grant, "durations")
      yield* Fiber.interrupt(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a signed policy's durations are what the approval offers, bounded by the cap, and an agent cannot propose others", () => {
    const world = new TestWorld("signed")
    world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
    world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)
      const policy = Schema.decodeUnknownSync(Policy)({
        ...defaultPolicy(["octo"]),
        grantCaps: [{ action: "pr.merge", cap: { minutes: 180, uses: 5 } }],
        grantDurations: [30, 120, 600],
      })
      assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })).status, 200)

      const agent = new TestAgent("laptop")
      const { grantDurations: _, ...withoutDurations } = policy
      const proposed = yield* agent.post(agentPaths.proposals, { gate: "github", baseVersion: 1, policy: withoutDurations, reason: "Shorter list" })
      assert.strictEqual(proposed.status, 400, JSON.stringify(proposed.body))
      assert.include(JSON.stringify(proposed.body), "grantDurations changes cannot be proposed")

      const held = yield* Effect.forkChild(
        brokerCall({ method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body: JSON.stringify({ sha: shaA, merge_method: "squash" }) }),
      )
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(options?.forAWhile?.durations, [180, 30, 120])
      assert.deepStrictEqual(options?.forAWhile?.grantDurations, [30, 120, 600])
      const [width] = options?.forAWhile?.widths ?? []
      const choose = (minutes: number) => browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: width?.key, minutes } })
      assert.strictEqual((yield* choose(600)).status, 409)
      const chosen = yield* choose(180)
      assert.strictEqual(chosen.status, 200, JSON.stringify(chosen.body))

      // The vault page gets the same list, whole, once it says it reads it; an older page gets a model without the member.
      const grantFor = (capabilities: object) =>
        begin("approval.begin", { approval_id: id, ...capabilities }).pipe(Effect.map((begun) => Result.getOrThrow(begun).model.grant))
      const current = { supports_choice_cap: true, client_capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1"] }
      const offered = yield* grantFor(current)
      assert.deepStrictEqual(offered?.durations, [30, 120, 600])
      assert.strictEqual(offered?.chosen?.minutes, 180)
      for (const older of [{}, { supports_choice_cap: true }, { client_capabilities: ["choice_cap_v1", "teardown_v1"] }]) {
        const grant = yield* grantFor(older)
        assert.isNotNull(grant)
        assert.notProperty(grant, "durations", JSON.stringify(older))
      }
      // The list bounds nothing: a listed time over the cap is refused at the finish, and one under it is taken.
      const tapFor = (minutes: number) =>
        approve(browser, phone, id, { minutes, uses: 1, width: width?.key ?? "" }, { supportsChoiceCap: true, clientCapabilities: current.client_capabilities })
      const overCap = yield* tapFor(600)
      assert.strictEqual(overCap.status, 409, JSON.stringify(overCap.body))
      const finished = yield* tapFor(120)
      assert.strictEqual(finished.status, 200, JSON.stringify(finished.body))
      yield* Fiber.interrupt(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})
