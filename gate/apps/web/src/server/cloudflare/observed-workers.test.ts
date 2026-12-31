// The Workers scro has seen on a Cloudflare account (C-observed-values),
// through the authorize flow: one is known once the person signs for it; the
// approval page offers it on the next deploy; a grant of several covers each
// and settles the ones that wait; and no request adds one by asking.
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { A, account, form, formHeaders, metadata, module } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import { canonicalJson, challengeDigest, maxObservedValues, parseCanonicalJson } from "@scro/core"
import { cloudflareDefaultPolicy } from "@scro/core/cloudflare"
import { Effect, Fiber, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { cloudflareCall, testCloudflare, testCloudflareGate, withCloudflareGate } from "../../../test/cloudflare-gate"
import { approvalDetail, approve, begin, newAuthenticator, runOutHold, setUp, signDraft, tap, TestBrowser, TestWorld, vaultCall, worldLayer } from "../../../test/harness"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { observedOf, recordEndorsed } from "../approvals/observed-values"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft, getPolicy } from "../policy/handlers"

const flow = handlerFor(testCloudflareGate)
const layer = () => worldLayer(new TestWorld(), undefined, withCloudflareGate)

const decide = (script: string, options: { readonly agentId?: string; readonly method?: string } = {}) => {
  const call =
    options.method === "DELETE"
      ? cloudflareCall({ method: "DELETE", url: `${A}/workers/scripts/${script}` }, options)
      : cloudflareCall({ method: "PUT", url: `${A}/workers/scripts/${script}`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: formHeaders }, options)
  return Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })
}

/** Sends a deploy that asks and stops waiting; its approval stays pending. */
const ask = (script: string, options: { readonly agentId?: string; readonly method?: string } = {}) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(decide(script, options))
    yield* runOutHold()
    const answer = yield* Fiber.join(held)
    const id = answer.decision === "deny" ? /apr_[A-Za-z0-9_-]+/.exec(answer.body)?.[0] : undefined
    return id ?? assert.fail(`no approval for ${script}`)
  })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const known = Effect.map(observedOf("cloudflare"), (rows) => rows.map((r) => r.value))
const offered = (browser: TestBrowser, id: string) => Effect.map(approvalDetail(browser, id), ({ options }) => options?.selection?.values.map((v) => [v.value, v.waiting]))
const choose = (browser: TestBrowser, id: string, selected: ReadonlyArray<string>, width = "anyOperation") =>
  browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width, minutes: 15, selected } })

describe("the Workers scro has seen", () => {
  beforeEach(() => testCloudflare.reset())

  it.effect("are the ones the person signed for: asking or a deny adds none, and only the same agent's waiting ones are offered", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const api = yield* ask("api")
      yield* ask("stranger", { agentId: "desktop" })
      assert.deepStrictEqual(yield* known, [])
      assert.isUndefined(yield* offered(browser, api))
      const web = yield* ask("web")
      assert.deepStrictEqual(yield* offered(browser, api), [["worker/web", true]])
      assert.strictEqual((yield* approve(browser, phone, web)).status, 200)
      assert.deepStrictEqual(yield* known, ["worker/web"])
      assert.deepStrictEqual(yield* offered(browser, api), [["worker/web", false]])
      // A Worker that waits to be deleted is offered beside another delete only.
      const old = yield* ask("old", { method: "DELETE" })
      assert.deepStrictEqual(yield* offered(browser, old), [["worker/web", false]])
      yield* ask("older", { method: "DELETE" })
      assert.deepStrictEqual(yield* offered(browser, old), [["worker/older", true], ["worker/web", false]])
      assert.deepStrictEqual(yield* offered(browser, api), [["worker/web", false]])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("go in one delete that lets each named Worker's through, and none of them is offered after", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const old = yield* ask("old", { method: "DELETE" })
      const older = yield* ask("older", { method: "DELETE" })
      assert.strictEqual((yield* choose(browser, old, ["worker/older"])).status, 200)
      assert.strictEqual((yield* approve(browser, phone, old, { minutes: 15, uses: 5, width: "anyOperation" })).status, 200)
      assert.strictEqual((yield* approvalDetail(browser, older)).status, "settled")
      assert.strictEqual((yield* decide("older", { method: "DELETE" })).decision, "allow")
      assert.deepStrictEqual(yield* known, [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("go in one grant that covers each and lets the waiting one through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const api = yield* ask("api")
      const web = yield* ask("web")
      assert.strictEqual((yield* choose(browser, api, ["worker/web"])).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: api })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      const choice = begun.success.model.grant?.choices.find((c) => c.width === "anyOperation")
      assert.include(choice?.scope, '"resources":["worker/api","worker/web"]')
      assert.strictEqual((yield* approve(browser, phone, api, { minutes: 15, uses: 5, width: "anyOperation" })).status, 200)
      assert.strictEqual((yield* approvalDetail(browser, web)).status, "settled")
      assert.strictEqual((yield* decide("web")).decision, "allow")
      assert.strictEqual((yield* decide("api")).decision, "allow")
      yield* ask("docs")
      assert.deepStrictEqual((yield* known).toSorted(), ["worker/api", "worker/web"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("are all a pick may name: the page's store and the signature each refuse another", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const api = yield* ask("api")
      yield* ask("web")
      assert.strictEqual((yield* choose(browser, api, ["worker/planted"])).status, 409)
      assert.strictEqual((yield* choose(browser, api, ["worker/web"], "exact")).status, 409)
      assert.strictEqual((yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: api, reach: "resource", selected: ["worker/planted"] })).status, 409)
      // A scope signed with a Worker the page never offered.
      const begun = yield* begin("approval.begin", { approval_id: api })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      const choice = begun.success.model.grant?.choices.find((c) => c.width === "anyOperation")
      const scope = Schema.decodeUnknownSync(Schema.Struct({ targets: Schema.Record(Schema.String, Schema.String) }))(Result.getOrThrow(parseCanonicalJson(choice?.scope ?? "")))
      const { resource: _resource, ...targets } = scope.targets
      const { model, ceremony_id } = begun.success
      const forged = { agentId: "laptop", action: "worker.deploy", width: "anyOperation", targets, resources: ["worker/api", "worker/planted"], limit: { minutes: 15, uses: 5 } }
      const digest = yield* challengeDigest({
        intent: Result.getOrThrow(parseCanonicalJson(model.signed.change)),
        grantScope: forged,
        nonce: Result.getOrThrow(Base64Url.decode(model.signed.nonce)),
      })
      const finished = yield* vaultCall("approval.finish", { ceremony_id, grant: Result.getOrThrow(canonicalJson(forged)), assertion: yield* tap(phone, Base64Url.encode(digest)) })
      assert.notStrictEqual(finished.status, 200)
      assert.include(JSON.stringify(finished.body), "scro has not seen")
      assert.strictEqual((yield* approvalDetail(browser, api)).status, "pending")
      assert.deepStrictEqual(yield* known, [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("come from a signed policy's rules, which the policy page reads, and one it denies is not offered", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const rule = (name: string, mode: "ask" | "deny") => ({ action: "worker.deploy", account, resource: `worker/${name}`, mode })
      const policy = { ...cloudflareDefaultPolicy, rules: [...cloudflareDefaultPolicy.rules, rule("web", "ask"), rule("shop", "deny")] }
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: null, policy })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.deepStrictEqual(yield* known, ["worker/web"])
      const read = yield* browser.get(getPolicy, "/api/policy?gate=cloudflare")
      assert.include(JSON.stringify(read.body), `"observed":[{"dimension":"worker","partition":"${account}","value":"worker/web"}]`)
      assert.deepStrictEqual(yield* offered(browser, yield* ask("api")), [["worker/web", false]])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("keep to the ones endorsed last, and the oldest goes first", () =>
    Effect.gen(function* () {
      yield* signedIn
      const policy = (name: string) => ({ ...cloudflareDefaultPolicy, rules: [{ action: "worker.deploy" as const, account, resource: `worker/${name}`, mode: "allow" as const }] })
      for (let i = 0; i <= maxObservedValues; i++) {
        yield* recordEndorsed(testCloudflareGate, { at: 1000 + i, policy: { next: policy(`w${i}`), before: cloudflareDefaultPolicy } })
      }
      const values = yield* known
      assert.strictEqual(values.length, maxObservedValues)
      assert.strictEqual(values[0], `worker/w${maxObservedValues}`)
      assert.notInclude(values, "worker/w0")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("bound the grant label for long Worker names and deduplicate repeated selections", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const [a, b, c] = ["a".repeat(90), "b".repeat(90), "c".repeat(90)] as const
      const api = yield* ask(a)
      yield* ask(b)
      yield* ask(c)
      assert.strictEqual((yield* choose(browser, api, [`worker/${b}`, `worker/${b}`, `worker/${c}`])).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: api })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      const choice = begun.success.model.grant?.choices.find((item) => item.width === "anyOperation")
      assert.include(choice?.scope, `"resources":["worker/${a}","worker/${b}","worker/${c}"]`)
      assert.isAtMost(choice?.label.length ?? Infinity, 200)
    }).pipe(Effect.provide(layer())),
  )
})
