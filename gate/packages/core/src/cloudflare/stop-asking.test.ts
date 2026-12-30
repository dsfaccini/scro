/**
 * "From now on" on the gate `cloudflare` and what settles or ends a yes
 * (`docs/design/gate-parity.md` G2, G3): drafts on this resource and on the
 * whole account, each offered only when it allows the request; a target the
 * gate could not read left out of the rule; settling and a version's end of
 * a yes judged on the stored intent.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { type CloudflareActionName, cloudflareActions } from "./actions"
import { type CloudflareGrant, cloudflareGrantScopeFor } from "./grant"
import { buildCloudflareIntent, cloudflareActionWhere, cloudflareIntentSummary, gatherCloudflareIntent } from "./intent"
import { CloudflareResolver, classifyCloudflareWithLookups } from "./lookup"
import { cloudflareDefaultPolicy, type CloudflarePolicy, evaluateCloudflare } from "./policy"
import { cloudflareAskedAction, cloudflareGrantOffer } from "./present"
import { A, account, api, authorize, envelope, fakeCloudflare, realRequests, zone, zoneAnswer } from "./requests.fixture"
import { cloudflareLetsThrough, cloudflarePolicyEnds, cloudflareRuleReach, cloudflareStopAskingDrafts } from "./stop-asking"

const lookups = () =>
  fakeCloudflare((url) => {
    if (url.endsWith("/settings")) return envelope({ bindings: [] })
    return url === `${api}/zones/${zone}` ? zoneAnswer : undefined
  })

const intentOf = (policy: CloudflarePolicy, call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const out = yield* Effect.result(Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, lookups().resolver))
    if (Result.isFailure(out)) return assert.fail(`${call.method} ${call.url}: ${out.failure.message}`)
    const decision = evaluateCloudflare(policy, { agentId: "laptop", actions: out.success.actions })
    const gathered = yield* gatherCloudflareIntent(call, decision)
    return buildCloudflareIntent({ call, url: call.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
  })

const real = (want: CloudflareActionName): AuthorizeRequest => {
  const found = realRequests.find(([a]) => a === want)
  if (found === undefined) throw new Error(`no real request for ${want}`)
  return authorize(found[1])
}

const query = authorize({ method: "POST", url: `${A}/d1/database/xxxx-db/query`, body: { sql: "SELECT 1" } })
const withRules = (rules: CloudflarePolicy["rules"]): CloudflarePolicy => ({ rules: [...cloudflareDefaultPolicy.rules, ...rules], grantCaps: [] })

describe("from now on on Cloudflare", () => {
  it.effect("drafts the database, then the whole account, each allowing the query, in words every agent reads", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(cloudflareDefaultPolicy, query)
      const drafts = cloudflareStopAskingDrafts(cloudflareDefaultPolicy, intent)
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule, d.anyOf]),
        [
          ["resource", { action: "d1.query", account, resource: "d1/xxxx-db", mode: "allow" }, []],
          ["account", { action: "d1.query", account, mode: "allow" }, []],
        ],
      )
      assert.strictEqual(cloudflareRuleReach(drafts[0]?.rule ?? { action: "*", mode: "deny" }), `do d1.query on d1/xxxx-db in account ${account}`)
      for (const d of drafts) assert.strictEqual(evaluateCloudflare(d.policy, { agentId: "other", actions: [cloudflareAskedAction(intent) ?? assert.fail("no action")] }).mode, "allow")
    }),
  )

  it.effect("is not offered where an ask rule the person wrote ties with it, nor where a narrower one outranks it", () =>
    Effect.gen(function* () {
      // Narrower in the zone, wider in the resource: neither outranks the draft, so they tie and ask wins.
      const tie = withRules([{ action: "d1.query", account, zone: "*", resource: "d1/xxxx-*", mode: "ask" }])
      assert.deepStrictEqual(cloudflareStopAskingDrafts(tie, yield* intentOf(tie, query)).map((d) => d.reach), [])
      const narrower = withRules([{ action: "d1.query", account, zone: "*", resource: "d1/xxxx-db", mode: "ask" }])
      assert.deepStrictEqual(cloudflareStopAskingDrafts(narrower, yield* intentOf(narrower, query)).map((d) => d.reach), [])
    }),
  )

  it.effect("sets a rule of the same scope to allow in place rather than adding a tying one", () =>
    Effect.gen(function* () {
      const policy = withRules([{ action: "d1.query", account, resource: "d1/xxxx-db", mode: "ask" }])
      const intent = yield* intentOf(policy, query)
      const [draft] = cloudflareStopAskingDrafts(policy, intent)
      assert.strictEqual(draft?.policy.rules.length, policy.rules.length)
      assert.deepStrictEqual(draft?.policy.rules.at(-1), { action: "d1.query", account, resource: "d1/xxxx-db", mode: "allow" })
    }),
  )

  it.effect("names a deploy's Worker, keeps what its code can read, and drafts nothing for a locked action or one with no grant", () =>
    Effect.gen(function* () {
      const deploy = cloudflareStopAskingDrafts(cloudflareDefaultPolicy, yield* intentOf(cloudflareDefaultPolicy, real("worker.deploy")))
      assert.deepStrictEqual(deploy[0]?.rule, { action: "worker.deploy", account, resource: "worker/api", when: { secretBindings: false }, mode: "allow" })
      assert.strictEqual(cloudflareRuleReach(deploy[0]?.rule ?? { action: "*", mode: "deny" }), `do worker.deploy on worker/api in account ${account} whose code can read no secret`)
      assert.isTrue(cloudflareActions["r2.public_write"].grantCap === "none")
      assert.deepStrictEqual(cloudflareStopAskingDrafts(cloudflareDefaultPolicy, yield* intentOf(cloudflareDefaultPolicy, real("r2.public_write"))), [])
      assert.deepStrictEqual(cloudflareStopAskingDrafts(cloudflareDefaultPolicy, yield* intentOf(cloudflareDefaultPolicy, real("credential.mint"))), [])
    }),
  )

  it.effect("leaves a custom domain's zone out of the rule, and says it reaches any zone", () =>
    Effect.gen(function* () {
      const domain = authorize({ method: "PUT", url: `${A}/workers/scripts/team/domains/records`, body: { origins: [{ hostname: "team.example.com" }] } })
      const intent = yield* intentOf(cloudflareDefaultPolicy, domain)
      const drafts = cloudflareStopAskingDrafts(cloudflareDefaultPolicy, intent)
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule.zone, d.rule.resource, d.anyOf]),
        [
          ["resource", undefined, "worker/team", ["zone"]],
          ["account", undefined, undefined, ["zone"]],
        ],
      )
    }),
  )

  it.effect("#223: suppresses permanent stopAsking drafts when unverified zone_name blocks timed grants and marks unverified zones in cloudflareActionWhere", () =>
    Effect.gen(function* () {
      const unverifiedDomain = authorize({
        method: "PUT",
        url: `${A}/workers/domains`,
        body: { zone_name: "example.com", hostname: "api.example.com" },
      })
      const intent = yield* intentOf(cloudflareDefaultPolicy, unverifiedDomain)
      assert.isNull(cloudflareGrantOffer(cloudflareDefaultPolicy, intent))
      assert.deepStrictEqual(cloudflareStopAskingDrafts(cloudflareDefaultPolicy, intent), [])
      assert.strictEqual(cloudflareIntentSummary(intent), "worker.route_write on unverified zone example.com")

      // With the Worker it attaches to, it is an account-level Worker route like the ones below (C519).
      const namedDomain = authorize({ method: "PUT", url: `${A}/workers/domains`, body: { zone_name: "example.com", hostname: "api.example.com", service: "api-worker" } })
      const namedIntent = yield* intentOf(cloudflareDefaultPolicy, namedDomain)
      assert.strictEqual(cloudflareIntentSummary(namedIntent), "worker.route_write on worker/api-worker (example.com, unverified)")
      assert.deepStrictEqual(cloudflareGrantOffer(cloudflareDefaultPolicy, namedIntent)?.choices.map((c) => c.width), ["exact", "anyOperation"])
      assert.deepStrictEqual(
        cloudflareStopAskingDrafts(cloudflareDefaultPolicy, namedIntent).map((d) => [d.reach, d.rule.resource, d.anyOf]),
        [
          ["resource", "worker/api-worker", ["zone"]],
          ["account", undefined, ["zone"]],
        ],
      )

      const unverifiedScriptRoute = authorize({
        method: "PUT",
        url: `${A}/workers/scripts/api/routes`,
        body: [{ pattern: "api.example.com/*", zone_name: "example.com" }],
      })
      const scriptIntent = yield* intentOf(cloudflareDefaultPolicy, unverifiedScriptRoute)
      assert.strictEqual(cloudflareIntentSummary(scriptIntent), "worker.route_write on worker/api (example.com, unverified)")
      assert.strictEqual(
        cloudflareActionWhere({ action: "worker.route_write", zone: "example.com", unknown: [] }),
        "worker.route_write on zone example.com",
      )
      const scriptDrafts = cloudflareStopAskingDrafts(cloudflareDefaultPolicy, scriptIntent)
      assert.deepStrictEqual(
        scriptDrafts.map((d) => [d.reach, d.anyOf]),
        [
          ["resource", ["zone"]],
          ["account", ["zone"]],
        ],
      )
    }),
  )

  it.effect("#6: drafts a zone-scoped rule for zone routes and zone + recordType for DNS record writes/deletes", () =>
    Effect.gen(function* () {
      const purgeIntent = yield* intentOf(cloudflareDefaultPolicy, real("cache.purge_broad"))
      const purgeDrafts = cloudflareStopAskingDrafts(cloudflareDefaultPolicy, purgeIntent)
      assert.deepStrictEqual(
        purgeDrafts.map((d) => [d.reach, d.rule]),
        [
          ["resource", { action: "cache.purge_broad", account, zone: "example.com", mode: "allow" }],
          ["account", { action: "cache.purge_broad", account, mode: "allow" }],
        ],
      )
      const [purgeZone] = purgeDrafts
      if (purgeZone === undefined) return assert.fail("expected zone draft")
      assert.strictEqual(cloudflareRuleReach(purgeZone.rule), `do cache.purge_broad on zone example.com in account ${account}`)

      const dnsIntent = yield* intentOf(cloudflareDefaultPolicy, real("dns.record_write"))
      const dnsDrafts = cloudflareStopAskingDrafts(cloudflareDefaultPolicy, dnsIntent)
      assert.deepStrictEqual(
        dnsDrafts.map((d) => [d.reach, d.rule]),
        [
          ["resource", { action: "dns.record_write", account, zone: "example.com", when: { recordType: "A" }, mode: "allow" }],
          ["account", { action: "dns.record_write", account, when: { recordType: "A" }, mode: "allow" }],
        ],
      )
      const [dnsZone] = dnsDrafts
      if (dnsZone === undefined) return assert.fail("expected dns zone draft")
      assert.strictEqual(cloudflareRuleReach(dnsZone.rule), `do dns.record_write on zone example.com in account ${account} of type A`)
      // Covers a new A record in the same zone, while a TXT record still asks.
      const anotherA = yield* intentOf(
        cloudflareDefaultPolicy,
        authorize({ method: "POST", url: `${api}/zones/${zone}/dns_records`, body: { type: "A", name: "new-host.example.com", content: "198.51.100.9" } }),
      )
      const txtRecord = yield* intentOf(
        cloudflareDefaultPolicy,
        authorize({ method: "POST", url: `${api}/zones/${zone}/dns_records`, body: { type: "TXT", name: "new-host.example.com", content: "v=spf1 -all" } }),
      )
      assert.isTrue(cloudflareLetsThrough(dnsZone.policy, anotherA, [], 1))
      assert.isFalse(cloudflareLetsThrough(dnsZone.policy, txtRecord, [], 1))
    }),
  )
})

describe("settling and a version's end of a yes on Cloudflare", () => {
  const grantOn = (intentAction: Parameters<typeof cloudflareGrantScopeFor>[1]["action"], minutes = 60): CloudflareGrant => {
    const scope = cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: intentAction, width: "anyOperation", limit: { minutes, uses: 5 } })
    if (Result.isFailure(scope)) return assert.fail(scope.failure.message)
    return { id: "grt_1", scope: scope.success, createdAt: 0, used: 0 }
  }

  it.effect("lets a waiting query through by a grant on its database or by a version that allows it, not by a grant on another", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(cloudflareDefaultPolicy, query)
      const action = cloudflareAskedAction(intent) ?? assert.fail("no action")
      assert.isFalse(cloudflareLetsThrough(cloudflareDefaultPolicy, intent, [], 1))
      assert.isTrue(cloudflareLetsThrough(cloudflareDefaultPolicy, intent, [grantOn(action)], 1))
      const other = yield* intentOf(cloudflareDefaultPolicy, authorize({ method: "POST", url: `${A}/d1/database/yyyy-db/query`, body: { sql: "SELECT 1" } }))
      assert.isFalse(cloudflareLetsThrough(cloudflareDefaultPolicy, other, [grantOn(action)], 1))
      const [draft] = cloudflareStopAskingDrafts(cloudflareDefaultPolicy, intent)
      assert.isTrue(cloudflareLetsThrough(draft?.policy ?? cloudflareDefaultPolicy, intent, [], 1))
    }),
  )

  it.effect("ends a yes a version allows or denies, and a grant its cap no longer fits; keeps one it still asks for", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(cloudflareDefaultPolicy, query)
      const action = cloudflareAskedAction(intent) ?? assert.fail("no action")
      const grant = grantOn(action)
      assert.isNull(cloudflarePolicyEnds(cloudflareDefaultPolicy, intent, grant, 1))
      assert.isNull(cloudflarePolicyEnds(cloudflareDefaultPolicy, intent, null, 1))
      assert.strictEqual(cloudflarePolicyEnds(withRules([{ action: "d1.query", account, mode: "allow" }]), intent, null, 1), "policy")
      assert.strictEqual(cloudflarePolicyEnds(withRules([{ action: "d1.query", account, mode: "deny" }]), intent, grant, 1), "forbidden")
      const lowered: CloudflarePolicy = { ...cloudflareDefaultPolicy, grantCaps: [{ action: "d1.query", cap: { minutes: 15, uses: 5 } }] }
      assert.strictEqual(cloudflarePolicyEnds(lowered, intent, grant, 1), "forbidden")
    }),
  )
})
