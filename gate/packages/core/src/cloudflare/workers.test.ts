/**
 * A Cloudflare grant and "from now on" of several Workers
 * (C-observed-values): the set a scope holds, what it covers, what a policy
 * version does to it, and which records name a Worker the person endorsed.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { canonicalJson } from "../intent"
import { maxSelectedValues } from "../observed"
import { renderBounds } from "../render-model"
import { checkedCloudflareGrant, CloudflareGrantScope, cloudflareGrantContains, cloudflareGrantCovers, cloudflareGrantScopeFor } from "./grant"
import { buildCloudflareIntent, gatherCloudflareIntent } from "./intent"
import { classifyCloudflareWithLookups, CloudflareResolver } from "./lookup"
import { cloudflareDefaultPolicy, type CloudflarePolicy, evaluateCloudflare } from "./policy"
import { cloudflareAskedAction, cloudflareGrantOffer, cloudflarePresenter } from "./present"
import { A, account, authorize, envelope, fakeCloudflare, form, formHeaders, metadata, module } from "./requests.fixture"
import { cloudflarePolicyEnds, cloudflareSelectable, cloudflareStopAskingFor } from "./stop-asking"
import { cloudflareSeveralWorkersActions, cloudflareWorkerDimension, withCloudflareWorkerRules } from "./workers"

const deploy = (script: string, inAccount = A) =>
  authorize({ method: "PUT", url: `${inAccount}/workers/scripts/${script}`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: formHeaders })
const remove = (script: string) => authorize({ method: "DELETE", url: `${A}/workers/scripts/${script}` })

const intentOf = (policy: CloudflarePolicy, call: ReturnType<typeof deploy>) =>
  Effect.gen(function* () {
    const { resolver } = fakeCloudflare((url) => (url.endsWith("/settings") ? envelope({ bindings: [] }) : undefined))
    const out = yield* Effect.result(Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, resolver))
    if (Result.isFailure(out)) return assert.fail(out.failure.message)
    const decision = evaluateCloudflare(policy, { agentId: "laptop", actions: out.success.actions })
    const gathered = yield* gatherCloudflareIntent(call, decision)
    return buildCloudflareIntent({ call, url: call.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
  })
const actionOf = (call: ReturnType<typeof deploy>) =>
  Effect.map(intentOf(cloudflareDefaultPolicy, call), (intent) => cloudflareAskedAction(intent) ?? assert.fail("no asked action"))

const limit = { minutes: 15, uses: 5 }
const now = 1_000_000
const scopeOf = (action: Effect.Success<ReturnType<typeof actionOf>>, selected: ReadonlyArray<string>) =>
  Result.getOrThrow(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action, width: "anyOperation", limit, selected }))
const withRules = (rules: CloudflarePolicy["rules"]): CloudflarePolicy => ({ ...cloudflareDefaultPolicy, rules: [...cloudflareDefaultPolicy.rules, ...rules] })
const decodes = (scope: unknown) => Result.isSuccess(Schema.decodeUnknownResult(CloudflareGrantScope)(scope))

describe("a Cloudflare grant of several Workers", () => {
  it.effect("holds one sorted set in place of the one resource, and stays a grant of one with nothing picked", () =>
    Effect.gen(function* () {
      const action = yield* actionOf(deploy("web"))
      const several = scopeOf(action, ["worker/docs", "worker/api", "worker/api", "worker/web"])
      assert.deepStrictEqual(several.resources, ["worker/api", "worker/docs", "worker/web"])
      assert.isUndefined(several.targets.resource)
      assert.strictEqual(several.targets.account, account)
      const one = scopeOf(action, [])
      assert.isUndefined(one.resources)
      assert.strictEqual(one.targets.resource, "worker/web")
      assert.isTrue(decodes(several))
    }),
  )

  it.effect("covers each Worker of the set and no other, nor another action, agent or account", () =>
    Effect.gen(function* () {
      const scope = scopeOf(yield* actionOf(deploy("api")), ["worker/web"])
      const covers = (action: Effect.Success<ReturnType<typeof actionOf>>, agentId = "laptop") =>
        cloudflareGrantCovers(cloudflareDefaultPolicy, { id: "g", scope, createdAt: now, used: 0 }, { agentId, action, now })
      assert.isTrue(covers(yield* actionOf(deploy("api"))))
      assert.isTrue(covers(yield* actionOf(deploy("web"))))
      assert.isFalse(covers(yield* actionOf(deploy("web")), "desktop"))
      assert.isFalse(covers(yield* actionOf(deploy("docs"))))
      assert.isFalse(covers(yield* actionOf(remove("web"))))
      assert.isFalse(covers(yield* actionOf(deploy("web", A.replace(account, "f".repeat(32))))))
    }),
  )

  it.effect("refuses a set out of form, on another width or action, or beside targets.resource", () =>
    Effect.gen(function* () {
      const scope = scopeOf(yield* actionOf(deploy("api")), ["worker/web"])
      assert.isFalse(decodes({ ...scope, resources: ["worker/web", "worker/api"] }), "unsorted")
      assert.isFalse(decodes({ ...scope, resources: ["worker/api", "worker/api"] }), "twice")
      assert.isFalse(decodes({ ...scope, resources: ["worker/api"] }), "one")
      assert.isFalse(decodes({ ...scope, resources: ["worker/*", "worker/api"] }), "a glob")
      assert.isFalse(decodes({ ...scope, resources: ["worker/api", "worker/ns/web"] }), "a dispatch namespace's")
      assert.isFalse(decodes({ ...scope, resources: ["worker/api", "worker/\u0430pi"] }), "a look-alike")
      assert.isFalse(decodes({ ...scope, resources: Array.from({ length: maxSelectedValues + 1 }, (_, i) => `worker/w${String(i).padStart(2, "0")}`) }), "too many")
      assert.isFalse(decodes({ ...scope, targets: { ...scope.targets, resource: "worker/api" } }), "both")
      assert.isFalse(decodes({ ...scope, action: "worker.delete" }), "a delete")
      assert.isFalse(decodes({ ...scope, width: "anyResource" }), "another width")
    }),
  )

  it.effect("signs only Workers the page could offer beside the request's own", () =>
    Effect.gen(function* () {
      const action = yield* actionOf(deploy("api"))
      const scope = scopeOf(action, ["worker/web"])
      const text = Result.getOrThrow(canonicalJson(scope))
      const check = (known?: ReadonlyArray<string>) => checkedCloudflareGrant(cloudflareDefaultPolicy, { agentId: "laptop", action, known }, scope, text)
      assert.isTrue(Result.isSuccess(check(["worker/web"])))
      assert.isTrue(Result.isFailure(check(["worker/docs"])))
      assert.isTrue(Result.isFailure(check()))
      // The request's own must be in the set.
      const other = yield* actionOf(deploy("docs"))
      assert.isTrue(Result.isFailure(checkedCloudflareGrant(cloudflareDefaultPolicy, { agentId: "laptop", action: other, known: ["worker/api", "worker/web"] }, scope, text)))
    }),
  )

  it.effect("contains a grant of a part of the set, never the other way round", () =>
    Effect.gen(function* () {
      const action = yield* actionOf(deploy("api"))
      const grant = (selected: ReadonlyArray<string>) => ({ id: "g", scope: scopeOf(action, selected), createdAt: now, used: 0 })
      const [one, two, three] = [grant([]), grant(["worker/web"]), grant(["worker/docs", "worker/web"])]
      assert.isTrue(cloudflareGrantContains(three.scope, two.scope))
      assert.isTrue(cloudflareGrantContains(three.scope, one.scope))
      assert.isFalse(cloudflareGrantContains(two.scope, three.scope))
      assert.isFalse(cloudflareGrantContains(one.scope, two.scope))
    }),
  )

  it.effect("offers the set at any operation only, and names each Worker on the vault page", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(cloudflareDefaultPolicy, deploy("api"))
      const offer = cloudflareGrantOffer(cloudflareDefaultPolicy, intent, ["worker/web"])
      const choices = (offer?.choices ?? []).map((c) => [c.width, c.scope.includes('"resources":["worker/api","worker/web"]')])
      assert.deepStrictEqual(choices, [["exact", false], ["anyOperation", true]])
      const scope = scopeOf(yield* actionOf(deploy("api")), ["worker/web"])
      const shown = cloudflarePresenter.grant(intent, "anyOperation", scope)
      assert.include(shown.label, "the Workers api and web")
      const text = JSON.stringify(shown)
      assert.include(text, "/resources/0")
      assert.include(text, "/resources/1")
      // Three 100-char Worker names still fit the render model's label bound.
      const [first, second, third] = ["a".repeat(100), "b".repeat(100), "c".repeat(100)] as const
      const longScope = scopeOf(yield* actionOf(deploy(first)), [`worker/${second}`, `worker/${third}`])
      assert.isAtMost(cloudflarePresenter.grant(intent, "anyOperation", longScope).label.length, renderBounds.label)
    }),
  )

  it.effect("ends when a version denies one of its Workers, and gives way only to one that allows them all", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(cloudflareDefaultPolicy, deploy("api"))
      const grant = { id: "g", scope: scopeOf(yield* actionOf(deploy("api")), ["worker/web"]), createdAt: now, used: 0 }
      const rule = (name: string, mode: "allow" | "deny") => ({ action: "worker.deploy" as const, account, resource: `worker/${name}`, mode })
      const ends = (policy: CloudflarePolicy) => cloudflarePolicyEnds(policy, intent, grant, now)
      assert.isNull(ends(cloudflareDefaultPolicy))
      assert.strictEqual(ends(withRules([rule("web", "deny")])), "forbidden")
      assert.isNull(ends(withRules([rule("api", "allow")])))
      assert.strictEqual(ends(withRules([rule("api", "allow"), rule("web", "allow")])), "policy")
    }),
  )
})

describe("the Workers a request may also name", () => {
  it.effect("are those the policy asks about, on a deploy and never on a delete", () =>
    Effect.gen(function* () {
      const policy = withRules([
        { action: "worker.deploy", account, resource: "worker/locked", mode: "deny" },
        { action: "worker.deploy", account, resource: "worker/free", mode: "allow" },
      ])
      const known = ["worker/web", "worker/api", "worker/locked", "worker/free", "worker/*", "d1/x"]
      assert.deepStrictEqual(cloudflareSelectable(policy, yield* intentOf(policy, deploy("api")), known), ["worker/web"])
      assert.deepStrictEqual(cloudflareSelectable(policy, yield* intentOf(policy, remove("api")), known), [])
    }),
  )

  it.effect("add one rule each from now on, all or none, and only at the Worker's own reach", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(cloudflareDefaultPolicy, deploy("api"))
      const next = cloudflareStopAskingFor(cloudflareDefaultPolicy, intent, "resource", undefined, ["worker/web", "worker/web", "worker/docs"])
      const added = (next?.rules ?? []).slice(cloudflareDefaultPolicy.rules.length)
      assert.deepStrictEqual(
        added.map((r) => [r.action, r.account, r.resource, r.mode]).toSorted(),
        ["api", "docs", "web"].map((name) => ["worker.deploy", account, `worker/${name}`, "allow"]),
      )
      assert.isUndefined(cloudflareStopAskingFor(cloudflareDefaultPolicy, intent, "account", undefined, ["worker/web"]))
      const denied = withRules([{ action: "worker.deploy", account, resource: "worker/web", mode: "deny" }])
      assert.isUndefined(cloudflareStopAskingFor(denied, intent, "resource", undefined, ["worker/web"]))
      const many = Array.from({ length: maxSelectedValues }, (_, i) => `worker/w${i}`)
      assert.isUndefined(cloudflareStopAskingFor(cloudflareDefaultPolicy, intent, "resource", undefined, many))
    }),
  )

  it.effect("come from an approved intent, a grant's scope and a policy's exact rules", () =>
    Effect.gen(function* () {
      const { ofIntent, ofPolicy, ofScope } = cloudflareWorkerDimension
      const at = (name: string) => ({ partition: account, value: `worker/${name}` })
      assert.deepStrictEqual(ofIntent(yield* intentOf(cloudflareDefaultPolicy, deploy("api"))), [at("api")])
      assert.deepStrictEqual(ofIntent(yield* intentOf(cloudflareDefaultPolicy, remove("api"))), [])
      assert.deepStrictEqual(ofScope(scopeOf(yield* actionOf(deploy("api")), ["worker/web"])), [at("api"), at("web")])
      assert.deepStrictEqual(
        ofPolicy({
          grantCaps: [],
          rules: [
            { action: "worker.deploy", account, resource: "worker/api", mode: "allow" },
            { action: "worker.deploy", account, resource: "worker/web-*", mode: "allow" },
            { action: "worker.deploy", account, resource: "worker/old", mode: "deny" },
            { action: "worker.deploy", resource: "worker/anywhere", mode: "allow" },
          ],
        }),
        [at("api")],
      )
    }),
  )

  it("take one rule each in the policy editor, a rule of the same scope in place", () => {
    const policy: CloudflarePolicy = { grantCaps: [], rules: [{ action: "worker.deploy", account, resource: "worker/api", mode: "ask" }] }
    assert.deepStrictEqual(withCloudflareWorkerRules(policy, { action: "worker.deploy", account, workers: ["worker/api", "worker/web"], mode: "allow" }).rules, [
      { action: "worker.deploy", account, resource: "worker/api", mode: "allow" },
      { action: "worker.deploy", account, resource: "worker/web", mode: "allow" },
    ])
    assert.notInclude([...cloudflareSeveralWorkersActions], "worker.delete")
  })
})
