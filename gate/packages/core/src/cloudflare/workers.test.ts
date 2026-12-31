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
import { A, account, api, authorize, envelope, fakeCloudflare, form, formHeaders, metadata, module, Z, zone, zoneAnswer } from "./requests.fixture"
import { cloudflarePolicyEnds, cloudflareSelectable, cloudflareStopAskingFor } from "./stop-asking"
import { cloudflareWorkerDimension, cloudflareWorkerPrefixSamples, withCloudflareWorkerRules } from "./workers"

const deploy = (script: string, inAccount = A) =>
  authorize({ method: "PUT", url: `${inAccount}/workers/scripts/${script}`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: formHeaders })
const remove = (script: string) => authorize({ method: "DELETE", url: `${A}/workers/scripts/${script}` })

const intentOf = (policy: CloudflarePolicy, call: ReturnType<typeof deploy>) =>
  Effect.gen(function* () {
    const { resolver } = fakeCloudflare((url) => (url.endsWith("/settings") ? envelope({ bindings: [] }) : url === `${api}/zones/${zone}` ? zoneAnswer : undefined))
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
      assert.isFalse(decodes({ ...scope, action: "worker.preview" }), "another action")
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
  it.effect("are those the policy asks about, on a deploy and on a delete", () =>
    Effect.gen(function* () {
      const policy = withRules([
        { action: "worker.deploy", account, resource: "worker/locked", mode: "deny" },
        { action: "worker.deploy", account, resource: "worker/free", mode: "allow" },
      ])
      const known = ["worker/web", "worker/api", "worker/locked", "worker/free", "worker/*", "d1/x"]
      assert.deepStrictEqual(cloudflareSelectable(policy, yield* intentOf(policy, deploy("api")), known), ["worker/web"])
      assert.deepStrictEqual(cloudflareSelectable(policy, yield* intentOf(policy, remove("api")), known), ["worker/free", "worker/locked", "worker/web"])
      assert.deepStrictEqual(cloudflareSelectable(withRules([{ action: "worker.delete", account, resource: "worker/web", mode: "deny" }]), yield* intentOf(policy, remove("api")), known), ["worker/free", "worker/locked"])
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
  })

  it.effect("delete together in one grant that names each, and covers no other", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(cloudflareDefaultPolicy, remove("api"))
      const scope = scopeOf(yield* actionOf(remove("api")), ["worker/web"])
      assert.deepStrictEqual(scope.resources, ["worker/api", "worker/web"])
      const covers = (action: Effect.Success<ReturnType<typeof actionOf>>) => cloudflareGrantCovers(cloudflareDefaultPolicy, { id: "g", scope, createdAt: now, used: 0 }, { agentId: "laptop", action, now })
      assert.deepStrictEqual([covers(yield* actionOf(remove("api"))), covers(yield* actionOf(remove("web"))), covers(yield* actionOf(remove("docs"))), covers(yield* actionOf(deploy("web")))], [true, true, false, false])
      const offer = cloudflareGrantOffer(cloudflareDefaultPolicy, intent, ["worker/web"])
      assert.strictEqual(offer?.choices.find((c) => c.width === "anyOperation")?.label, "Delete the Workers api and web")
      // Signed deletes leave no name behind, and a waiting delete is offered beside another delete only.
      assert.deepStrictEqual(cloudflareWorkerDimension.ofScope(scope), [])
      assert.deepStrictEqual(cloudflareWorkerDimension.ofPolicy(withRules([{ action: "worker.delete", account, resource: "worker/old", mode: "allow" }])), [])
      const [deleting, deploying] = [yield* intentOf(cloudflareDefaultPolicy, remove("web")), yield* intentOf(cloudflareDefaultPolicy, deploy("web"))]
      const { ofWaiting } = cloudflareWorkerDimension
      assert.deepStrictEqual(ofWaiting?.(deleting, intent), [{ partition: account, value: "worker/web" }])
      assert.deepStrictEqual(ofWaiting?.(deploying, intent), [])
      assert.deepStrictEqual(ofWaiting?.(deleting, deploying), [])
    }),
  )
})

describe("a Cloudflare grant of a bundle member", () => {
  const member = (action: string, targets: Record<string, string>, width = "anyOperation") => ({ agentId: "laptop", action, width, targets: { account, ...targets }, limit })
  const scopeFrom = (scope: unknown) => Schema.decodeUnknownSync(CloudflareGrantScope)(scope)
  const covers = (scope: unknown, call: ReturnType<typeof authorize>) =>
    Effect.map(actionOf(call), (action) => cloudflareGrantCovers(cloudflareDefaultPolicy, { id: "g", scope: scopeFrom(scope), createdAt: now, used: 0 }, { agentId: "laptop", action, now }))
  const createApp = (name?: string) =>
    authorize({ method: "POST", url: `${A}/access/apps`, body: { type: "self_hosted", domain: "admin.example.com", ...(name === undefined ? {} : { name }) } })
  const attach = (body: object) => authorize({ method: "PUT", url: `${A}/workers/domains`, body: { hostname: "admin.example.com", zone_id: zone, ...body } })

  it.effect("covers each Worker whose name starts with the prefix, and nothing else", () =>
    Effect.gen(function* () {
      const app = member("worker.deploy", { resource: "worker/app-*" })
      for (const name of ["app-site", "app-admin", "app-"]) assert.isTrue(yield* covers(app, deploy(name)), name)
      for (const name of ["other-site", "app", "myapp-site"]) assert.isFalse(yield* covers(app, deploy(name)), name)
      assert.isFalse(yield* covers(app, deploy("app-site", A.replace(account, "f".repeat(32)))), "another account")
      assert.isFalse(yield* covers(app, createApp("app-admin")), "another kind")
      const inNamespace = authorize({
        method: "PUT",
        url: `${A}/workers/dispatch/namespaces/app-ns/scripts/site`,
        body: form([metadata({ main_module: "index.js", bindings: [] }), module]),
        headers: formHeaders,
      })
      assert.isFalse(yield* covers(app, inNamespace), "a dispatch namespace's")
    }),
  )

  it("refuses a pattern that is not one Worker name prefix, or where a grant takes none", () => {
    assert.isTrue(decodes(member("worker.deploy", { resource: "worker/app-*" })))
    for (const resource of ["*", "work*", "worker*", "worker/*", "worker/app-*-x", "worker/*-app", "worker/a*b*", "worker/app-**", "worker/ns/app-*", "worker/App*", "access/app-*", "bucket/default/app-*"]) {
      assert.isFalse(decodes(member("worker.deploy", { resource })), resource)
    }
    assert.isFalse(decodes({ ...member("worker.deploy", { resource: "worker/app-*" }, "exact"), operationId: "worker-script-upload-worker-module" }), "exact")
    assert.isFalse(decodes(member("worker.delete", { resource: "worker/app-*" })), "a delete")
    assert.isFalse(decodes(member("access.app_write", { resource: "access/app-*" })), "an Access app")
    assert.isFalse(decodes({ ...member("worker.deploy", {}), targets: { resource: "worker/app-*" } }), "no account")
    assert.isFalse(decodes(member("worker.route_write", { resource: "worker/app", zone: "example*" })), "a zone pattern")
    // A wildcard DNS record is a name, not a pattern.
    assert.isTrue(decodes(member("dns.record_write", { resource: "record/*.example.com", zone: "example.com", recordType: "A" })))
  })

  it.effect("gives no grant to a request whose own target reads as a pattern", () =>
    Effect.gen(function* () {
      const action = yield* actionOf(deploy("app-*"))
      assert.strictEqual(action.resource, "worker/app-*")
      assert.isTrue(Result.isFailure(cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action, width: "anyOperation", limit })))
      assert.isFalse(yield* covers(member("worker.deploy", { resource: "worker/app-*" }), deploy("app-*")))
    }),
  )

  it("contains a grant of a Worker or a longer prefix it covers, never the other way round", () => {
    const of = (resource: string) => scopeFrom(member("worker.deploy", { resource }))
    const several = scopeFrom({ ...member("worker.deploy", {}), resources: ["worker/app-a", "worker/app-b"] })
    assert.isTrue(cloudflareGrantContains(of("worker/app-*"), of("worker/app-site")))
    assert.isTrue(cloudflareGrantContains(of("worker/app-*"), of("worker/app-s*")))
    assert.isTrue(cloudflareGrantContains(of("worker/app-*"), several))
    assert.isFalse(cloudflareGrantContains(of("worker/app-s*"), of("worker/app-*")))
    assert.isFalse(cloudflareGrantContains(of("worker/app-site"), of("worker/app-*")))
    assert.isFalse(cloudflareGrantContains(of("worker/app-*"), of("worker/other")))
  })

  it("samples a prefix so that each rule within it counts", () => {
    const samples = (rules: CloudflarePolicy["rules"]) => cloudflareWorkerPrefixSamples({ rules }, "worker/app-*")
    assert.deepStrictEqual(samples([{ action: "worker.deploy", resource: "worker/other", mode: "deny" }, { action: "worker.deploy", resource: "worker/a*", mode: "ask" }]), ["worker/app-_"])
    assert.deepStrictEqual(
      samples([{ action: "worker.deploy", resource: "worker/app-_*", mode: "ask" }, { action: "worker.deploy", resource: "worker/app-prod", mode: "deny" }, { action: "worker.deploy", resource: "worker/app-ns/x", mode: "deny" }]),
      ["worker/app--", "worker/app-__", "worker/app-prod"],
    )
    // A 128-character Worker prefix matches only that 128-character Worker; it must still be sampled rather than dropped.
    const maxWorker = `worker/app-${"x".repeat(124)}`
    assert.include(samples([{ action: "worker.deploy", resource: `${maxWorker}*`, mode: "deny" }]) ?? [], maxWorker)
    // Non-Worker dispatch-namespace rules cannot match a non-namespace Worker and must not exhaust sampling.
    const nsRules = [..."_-0123456789abcdefghijklmnopqrstuvwxyz"].map((c) => ({
      action: "worker.deploy" as const,
      resource: `worker/app-ns/${c}*`,
      mode: "deny" as const,
    }))
    assert.deepStrictEqual(samples(nsRules), ["worker/app-_"])
    assert.isUndefined(cloudflareWorkerPrefixSamples({ rules: [] }, "worker/*"))
  })

  it.effect("needs the zone id where a name may be that of an internal zone too", () =>
    Effect.gen(function* () {
      const write = authorize({ method: "POST", url: `${Z}/dns_records`, body: { name: "api.example.com", type: "A", content: "198.51.100.4" } })
      const targets = { resource: "record/api.example.com", zone: "example.com", recordType: "A" }
      assert.isFalse(yield* covers(member("dns.record_write", targets), write))
      assert.isTrue(yield* covers(member("dns.record_write", { ...targets, zoneId: zone }), write))
    }),
  )

  it.effect("covers the create of the Access app it names", () =>
    Effect.gen(function* () {
      const admin = member("access.app_write", { resource: "access/app-admin" })
      assert.isTrue(yield* covers(admin, createApp("app-admin")))
      for (const name of ["app-admin2", "app/admin", undefined]) assert.isFalse(yield* covers(admin, createApp(name)), name)
      // The approval of a create says it covers creates of any Access app with that name on any domain.
      const offer = cloudflareGrantOffer(cloudflareDefaultPolicy, yield* intentOf(cloudflareDefaultPolicy, createApp("app-admin")))
      const wide = offer?.choices.find((c) => c.width === "anyOperation")
      assert.strictEqual(wide?.label, "Create any Access app named app-admin on any domain")
      assert.isFalse(yield* covers(admin, authorize({ method: "PUT", url: `${A}/access/apps/a1`, body: { name: "app-admin", type: "self_hosted", domain: "admin.example.com" } })))
    }),
  )

  it.effect("covers the custom domain of the Worker and zone it names, by the zone's name alone", () =>
    Effect.gen(function* () {
      const targets = { resource: "worker/app-admin", zone: "example.com" }
      const admin = member("worker.route_write", targets)
      assert.isTrue(yield* covers(admin, attach({ service: "app-admin" })))
      assert.isTrue(yield* covers(member("worker.route_write", { ...targets, resource: "worker/app-*" }), attach({ service: "app-admin" })))
      assert.isTrue(yield* covers(member("worker.route_write", { ...targets, zoneId: zone }), attach({ service: "app-admin" })))
      for (const body of [{ service: "other" }, { service: "app/admin" }, {}]) assert.isFalse(yield* covers(admin, attach(body)), JSON.stringify(body))
      assert.isFalse(yield* covers(admin, attach({ service: "app-admin", zone_id: undefined, zone_name: "example.com" })), "a zone scro did not look up")
      assert.isFalse(yield* covers(member("worker.route_write", { ...targets, zone: "example.org" }), attach({ service: "app-admin" })), "another zone")
      assert.isFalse(yield* covers(member("worker.route_write", { ...targets, zoneId: "1".repeat(32) }), attach({ service: "app-admin" })), "another zone id")
      assert.isFalse(yield* covers(member("worker.route_write", { resource: "worker/app-admin" }), attach({ service: "app-admin" })), "a zone the grant does not name")
      assert.isTrue(yield* covers(admin, authorize({ method: "POST", url: `${Z}/workers/routes`, body: { pattern: "admin.example.com/*", script: "app-admin" } })))
    }),
  )

  it.effect("never downgrades malformed route fields or conflicting zone_id into a zone:(unknown) worker.route_write grant", () =>
    Effect.gen(function* () {
      const { resolver } = fakeCloudflare((url) =>
        url === `${api}/zones/${zone}` ? envelope({ id: zone, name: "staging.example", account: { id: account } }) : undefined,
      )
      const classify = (call: ReturnType<typeof authorize>) =>
        Effect.provideService(Effect.result(classifyCloudflareWithLookups(call)), CloudflareResolver, resolver)
      for (const bad of [
        authorize({ method: "PUT", url: `${A}/workers/domains`, body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone, zone_name: "" } }),
        authorize({ method: "PUT", url: `${A}/workers/domains`, body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone, zone_name: "invalid/zone" } }),
        authorize({ method: "PUT", url: `${A}/workers/domains`, body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone, zone_name: "prod.example" } }),
        authorize({ method: "PUT", url: `${A}/workers/domains`, body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone } }),
        authorize({
          method: "PUT",
          url: `${A}/workers/scripts/app-admin/routes`,
          body: [{ pattern: "a.staging.example/*", zone_id: zone }, { pattern: "b.prod.example/*" }],
        }),
      ]) {
        const res = yield* classify(bad)
        assert.isTrue(Result.isFailure(res), JSON.stringify(bad))
        if (Result.isFailure(res)) assert.strictEqual(res.failure.code, "bad-value")
      }

      // Vault widthLabel discloses "on any zone" for worker.route_write with zone: "(unknown)" and prefix wording for worker/<prefix>*.
      const unknownZoneIntent = yield* intentOf(
        cloudflareDefaultPolicy,
        authorize({ method: "PUT", url: `${A}/workers/domains`, body: { service: "app-admin", hostname: "login.example.com", zone_name: "example.com" } }),
      )
      const unknownOffer = cloudflareGrantOffer(cloudflareDefaultPolicy, unknownZoneIntent)
      const unknownWide = unknownOffer?.choices.find((c) => c.width === "anyOperation")
      assert.include(unknownWide?.label ?? "", "on any zone")

      const prefixPresented = cloudflarePresenter.grant(
        unknownZoneIntent,
        "anyOperation",
        scopeFrom(member("worker.route_write", { resource: "worker/app-*", zone: "(unknown)" })),
      )
      assert.include(prefixPresented.label, "any Worker starting with app-")
      assert.include(prefixPresented.label, "on any zone")
      assert.notInclude(prefixPresented.label, "the Worker app-*")
    }),
  )
})
