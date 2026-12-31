/**
 * The zone widths (C-cloudflare-zone-widths), and the check that no width an
 * approval offers is dead on arrival.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { canonicalJson } from "../intent"
import { teardownWidth } from "../teardown"
import { cloudflareActionNames, cloudflareActions } from "./actions"
import {
  checkedCloudflareGrant,
  type CloudflareGrant,
  cloudflareGrantContains,
  cloudflareGrantCovers,
  CloudflareGrantScope,
  cloudflareGrantScopeFor,
  type CloudflareGrantWidth,
  cloudflareGrantWidthsFor,
  cloudflareWidthCapFor,
} from "./grant"
import { buildCloudflareIntent, gatherCloudflareIntent } from "./intent"
import { type CloudflareCallAction, classifyCloudflareWithLookups, CloudflareResolver } from "./lookup"
import { cloudflareDefaultPolicy, type CloudflarePolicy, evaluateCloudflare } from "./policy"
import { cloudflareAskedAction, cloudflareGrantOffer, cloudflarePreselectedWidth } from "./present"
import { A, account, api, authorize, envelope, fakeCloudflare, realRequests, type Sent, Z, zone, zoneAnswer } from "./requests.fixture"
import { cloudflareZoneWidthSamples, recordPrefixOf } from "./zone-widths"

const otherZone = "1a2b3c4d5e6f708192a3b4c5d6e7f809"
const recordId = "372e67954025e0ba6aaa6d586b9e0b59"
const askAll: CloudflarePolicy = {
  rules: cloudflareActionNames.filter((action) => !cloudflareActions[action].locked).map((action) => ({ action, mode: "ask" })),
  grantCaps: [],
}

interface Live {
  readonly name: string
  readonly type: string
}
const intentOf = (sent: Sent, live: Live = { name: "pr-12.example.com", type: "A" }) =>
  Effect.gen(function* () {
    const { resolver } = fakeCloudflare((url) => {
      if (url === `${api}/zones/${zone}`) return zoneAnswer
      if (url === `${api}/zones/${otherZone}`) return envelope({ id: otherZone, name: "example.com", account: { id: account, name: "Ops" } })
      if (url.includes("/dns_records/")) return envelope({ id: recordId, content: "198.51.100.4", proxied: true, ...live })
      if (/\/workers\/workers\/[^/]+$/.test(url)) return envelope({ id: "w1", name: "api" })
      return url.endsWith("/settings") ? envelope({ bindings: [] }) : undefined
    })
    const call = authorize(sent)
    const { actions } = yield* Effect.provideService(classifyCloudflareWithLookups(call), CloudflareResolver, resolver)
    const decision = evaluateCloudflare(askAll, { agentId: "laptop", actions })
    const gathered = yield* gatherCloudflareIntent(call, decision)
    return buildCloudflareIntent({ call, url: call.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
  })
const actionOf = (sent: Sent, live?: Live) => Effect.map(intentOf(sent, live), (intent) => cloudflareAskedAction(intent) ?? assert.fail(`no asked action for ${sent.url}`))

const create = (name: string, type = "A", at = Z) => actionOf({ method: "POST", url: `${at}/dns_records`, body: { name, type, content: "198.51.100.4" } })
const remove = (name: string, type = "A") => actionOf({ method: "DELETE", url: `${Z}/dns_records/${recordId}` }, { name, type })
const setting = (id: string, at = Z) => actionOf({ method: "PATCH", url: `${at}/settings/${id}`, body: { value: "on" } })

const limit = { minutes: 15, uses: 5 }
const now = 1_000_000
const grantOf = (action: CloudflareCallAction, width: CloudflareGrantWidth): CloudflareGrant => ({
  id: "g",
  scope: Result.getOrThrow(cloudflareGrantScopeFor(askAll, { agentId: "laptop", action, width, limit })),
  createdAt: now,
  used: 0,
})
const covers = (grant: CloudflareGrant, action: CloudflareCallAction) => cloudflareGrantCovers(askAll, grant, { agentId: "laptop", action, now })
const decodes = (scope: unknown) => Result.isSuccess(Schema.decodeUnknownResult(CloudflareGrantScope)(scope))

describe("every width an approval offers", () => {
  const more: ReadonlyArray<Sent> = [
    { method: "PATCH", url: `${Z}/dns_records/${recordId}`, body: { content: "203.0.113.9" } },
    { method: "PATCH", url: `${Z}/dns_records/${recordId}`, body: { name: "other" } },
    { method: "PATCH", url: `${Z}/dns_records/${recordId}`, body: { type: "TXT", content: "x" } },
    { method: "POST", url: `${Z}/dns_records`, body: { name: "example.com", type: "MX", content: "mail.example.com" } },
    { method: "POST", url: `${Z}/dns_records`, body: { name: "*.example.com", type: "A", content: "198.51.100.4" } },
    { method: "POST", url: `${Z}/dns_records`, body: { name: "_acme-challenge.example.com", type: "TXT", content: "x" } },
    { method: "PATCH", url: `${Z}/settings/brand_new_setting`, body: { value: "off" } },
    { method: "PUT", url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`, body: { rules: [] } },
    { method: "PATCH", url: `${Z}/rulesets/rs_1/rules/r_1`, body: { enabled: false } },
    { method: "POST", url: `${Z}/rulesets`, body: { name: "r", kind: "zone", phase: "http_request_firewall_custom", rules: [] } },
    { method: "DELETE", url: `${A}/rulesets/rs_1` },
    { method: "POST", url: `${A}/d1/database/xxxx-db/raw`, body: { sql: "SELECT 1" } },
    { method: "DELETE", url: `${A}/workers/services/api?force=false` },
  ]

  it.effect("covers the request it was offered for, at its cap", () =>
    Effect.gen(function* () {
      const seen = new Set<string>()
      for (const sent of [...realRequests.filter(([action]) => !cloudflareActions[action].locked).map(([, s]) => s), ...more]) {
        const intent = yield* intentOf(sent)
        const action = cloudflareAskedAction(intent)
        const offer = cloudflareGrantOffer(askAll, intent)
        if (action === undefined || offer === null) continue
        assert.deepStrictEqual(offer.choices.map((c) => c.width).filter((w) => w !== teardownWidth), cloudflareGrantWidthsFor(action).filter((w) => w !== teardownWidth))
        for (const width of cloudflareGrantWidthsFor(action)) {
          // A teardown grant covers no request by itself: only the delete of what its create made.
          if (width === teardownWidth) continue
          const label = `${action.action} ${width} ${sent.method} ${sent.url}`
          const cap = cloudflareWidthCapFor(askAll, action, width)
          if (cap === "none") return assert.fail(label)
          const scope = Result.getOrThrow(cloudflareGrantScopeFor(askAll, { agentId: "laptop", action, width, limit: cap }))
          assert.isTrue(decodes(scope), label)
          assert.isTrue(covers({ id: "g", scope, createdAt: now, used: 0 }, action), label)
          assert.isTrue(cloudflareGrantContains(scope, scope), label)
          assert.isTrue(cloudflareGrantContains(scope, grantOf(action, "exact").scope), label)
          const signed = checkedCloudflareGrant(askAll, { agentId: "laptop", action }, scope, Result.getOrThrow(canonicalJson(scope)))
          assert.isTrue(Result.isSuccess(signed), label)
          seen.add(width)
        }
      }
      assert.includeMembers([...seen], ["exact", "anyOperation", "recordPrefix", "anyInZone", "anyResource", "modelFamily", "anyModel"])
    }),
  )
})

describe("DNS records of one zone", () => {
  it.effect("offers the record, its prefix and the zone, and any operation only where it reaches more", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(cloudflareGrantWidthsFor(yield* remove("pr-12.example.com")), ["exact", "recordPrefix", "anyInZone"])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(yield* create("pr-12.example.com")), ["exact", "anyOperation", "recordPrefix", "anyInZone"])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(yield* remove("api.example.com")), ["exact", "anyInZone"])
      assert.isUndefined(cloudflarePreselectedWidth(yield* remove("pr-12.example.com")))
    }),
  )

  it("proposes a prefix inside the first label only", () => {
    const of = (name: string, zoneName = "example.com") => recordPrefixOf(`record/${name}`, zoneName)
    assert.strictEqual(of("pr-12.example.com"), "record/pr-*")
    assert.strictEqual(of("app-pr-12.dev.example.com"), "record/app-pr-*")
    assert.strictEqual(of("_acme-challenge.app.example.com"), "record/_acme-challenge.*")
    for (const name of ["api.example.com", "api.pr-1.example.com", "example.com", "-x.example.com", "*.pr-1.example.com", "_.example.com", "pr-1.example.org"]) assert.isUndefined(of(name), name)
    assert.isUndefined(of("my-site.com", "my-site.com"))
  })

  it.effect("a prefix covers its records of that type in that zone, never the zone's own name", () =>
    Effect.gen(function* () {
      const grant = grantOf(yield* remove("pr-12.example.com"), "recordPrefix")
      assert.deepStrictEqual(grant.scope.targets, { account, zoneId: zone, zone: "example.com", resource: "record/pr-*", recordType: "A" })
      assert.isTrue(covers(grant, yield* remove("pr-9.example.com")))
      assert.isFalse(covers(grant, yield* remove("pr-9.example.com", "TXT")), "another type")
      assert.isFalse(covers(grant, yield* remove("api.example.com")), "another name")
      assert.isFalse(covers(grant, yield* remove("pr-*.example.com")), "a wildcard record")
      assert.isFalse(covers(grant, yield* create("pr-9.example.com")), "another action")
      const write = grantOf(yield* create("pr-12.example.com"), "recordPrefix")
      assert.isFalse(covers(write, yield* create("pr-9.example.com", "A", `${api}/zones/${otherZone}`)), "another zone of the same name")
      // `ex-*` starts the zone's own name too when the zone is `ex-ample.com`.
      const apex = { ...(yield* create("pr-12.example.com")), zone: "ex-ample.com", resource: "record/ex-1.ex-ample.com" }
      const prefix = grantOf(apex, "recordPrefix")
      assert.isTrue(covers(prefix, { ...apex, resource: "record/ex-2.ex-ample.com" }))
      assert.isFalse(covers(prefix, { ...apex, resource: "record/ex-ample.com" }))
    }),
  )

  it.effect("the zone's width covers every name of that type, and no rename or type change", () =>
    Effect.gen(function* () {
      const grant = grantOf(yield* create("pr-12.example.com"), "anyInZone")
      assert.strictEqual(grant.scope.targets.resource, "record/*")
      for (const name of ["api.example.com", "example.com", "*.example.com"]) assert.isTrue(covers(grant, yield* create(name)), name)
      assert.isFalse(covers(grant, yield* create("api.example.com", "CNAME")))
      const patch = (body: object) => actionOf({ method: "PATCH", url: `${Z}/dns_records/${recordId}`, body })
      const prefix = grantOf(yield* create("pr-12.example.com"), "recordPrefix")
      for (const g of [grant, prefix]) {
        assert.isTrue(covers(g, yield* patch({ content: "203.0.113.9" })))
        for (const body of [{ name: "pr-13" }, { type: "TXT", content: "x" }]) {
          const action = yield* patch(body)
          assert.deepStrictEqual(cloudflareGrantWidthsFor(action), ["exact"])
          assert.isFalse(covers(g, action))
          assert.isFalse(cloudflareGrantContains(g.scope, grantOf(action, "exact").scope))
        }
      }
    }),
  )

  it.effect("contains the narrower widths, never the other way round", () =>
    Effect.gen(function* () {
      const action = yield* create("pr-12.example.com")
      const [exact, anyOp, prefix, all] = [grantOf(action, "exact").scope, grantOf(action, "anyOperation").scope, grantOf(action, "recordPrefix").scope, grantOf(action, "anyInZone").scope]
      const chain = [exact, anyOp, prefix, all]
      chain.forEach((outer, i) => chain.forEach((inner, j) => assert.strictEqual(cloudflareGrantContains(outer, inner), i >= j, `${outer.width} ⊇ ${inner.width}`)))
      const longer = { ...prefix, targets: { ...prefix.targets, resource: "record/pr-1*" } }
      assert.isTrue(cloudflareGrantContains(prefix, longer))
      assert.isFalse(cloudflareGrantContains(longer, prefix))
      assert.isFalse(cloudflareGrantContains({ ...all, targets: { ...all.targets, recordType: "TXT" } }, prefix))
    }),
  )
})

describe("the security settings and rulesets of one zone", () => {
  it.effect("each cover their kind in the zone, at the action's cap", () =>
    Effect.gen(function* () {
      const settings = grantOf(yield* setting("ssl"), "anyInZone")
      assert.deepStrictEqual(settings.scope.targets, { account, zoneId: zone, zone: "example.com", resource: "setting/*" })
      const phase = yield* actionOf({ method: "PUT", url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`, body: { rules: [] } })
      const rule = yield* actionOf({ method: "PATCH", url: `${Z}/rulesets/rs_1/rules/r_1`, body: { enabled: false } })
      const firewall = yield* actionOf({ method: "DELETE", url: `${Z}/firewall/access_rules/rules/r_1` })
      assert.isTrue(covers(settings, yield* setting("min_tls_version")))
      assert.isFalse(covers(settings, yield* setting("ssl", `${api}/zones/${otherZone}`)))
      assert.isFalse(covers(settings, yield* setting("brotli")), "a setting that protects nothing is another action")
      const rulesets = grantOf(phase, "anyInZone")
      assert.deepStrictEqual([covers(settings, phase), covers(rulesets, rule), covers(rulesets, yield* setting("ssl")), covers(rulesets, firewall)], [false, true, false, false])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(firewall), ["exact", "anyOperation"])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(yield* actionOf({ method: "DELETE", url: `${A}/rulesets/rs_1` })), ["exact", "anyOperation"], "an account's ruleset")
      const over = cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: phase, width: "anyInZone", limit: { minutes: 16, uses: 5 } })
      assert.isTrue(Result.isFailure(over))
    }),
  )
})

describe("a scope at a zone width", () => {
  it("pins its zone and names one wildcard of its action", () => {
    const targets = { account, zoneId: zone, zone: "example.com" }
    const scope = (action: string, width: string, more: Record<string, string>) => ({ agentId: "laptop", action, width, targets: { ...targets, ...more }, limit })
    const good = [
      scope("dns.record_delete", "recordPrefix", { resource: "record/pr-*", recordType: "A" }),
      scope("dns.record_write", "anyInZone", { resource: "record/*", recordType: "A" }),
      scope("security.write", "anyInZone", { resource: "setting/*" }),
      scope("security.write", "anyInZone", { resource: "ruleset*" }),
    ]
    for (const s of good) {
      assert.isTrue(decodes(s), JSON.stringify(s))
      for (const key of ["account", "zoneId", "zone"] as const) {
        const { [key]: _, ...rest } = s.targets
        assert.isFalse(decodes({ ...s, targets: rest }), `no ${key}`)
        assert.isFalse(decodes({ ...s, targets: { ...s.targets, [key]: "(unknown)" } }), `unknown ${key}`)
        assert.isFalse(decodes({ ...s, targets: { ...s.targets, [key]: "(none)" } }), `none ${key}`)
      }
      assert.isFalse(decodes({ ...s, targets: { ...s.targets, before: "record/x" } }))
      assert.isFalse(decodes({ ...s, operationId: "x" }))
    }
    for (const s of [
      scope("dns.record_delete", "recordPrefix", { resource: "record/pr-*" }),
      scope("dns.record_delete", "recordPrefix", { resource: "record/*", recordType: "A" }),
      scope("dns.record_delete", "recordPrefix", { resource: "record/*.pr-*", recordType: "A" }),
      scope("dns.record_delete", "anyInZone", { resource: "setting/*", recordType: "A" }),
      scope("security.write", "anyInZone", { resource: "*" }),
      scope("security.write", "anyInZone", { resource: "setting/ssl" }),
      scope("security.write", "anyInZone", { resource: "setting/*", recordType: "A" }),
      scope("security.write", "recordPrefix", { resource: "record/pr-*", recordType: "A" }),
      scope("zone.settings_write", "anyInZone", { resource: "setting/*" }),
    ]) assert.isFalse(decodes(s), JSON.stringify(s))
  })

  it("samples each rule that names a target it covers", () => {
    const targets = { account, zoneId: zone, zone: "example.com", resource: "record/pr-*", recordType: "A" }
    const samples = cloudflareZoneWidthSamples(
      { rules: ["record/pr-1.example.com", "record/pr-prod*", "record/pr-1.example.org", "record/api.example.com", "record/*"].map((resource) => ({ action: "dns.record_write", resource, mode: "deny" })) },
      { action: "dns.record_write", targets },
    ) ?? assert.fail("no samples")
    assert.include(samples, "record/pr-1.example.com")
    assert.isTrue(samples.some((s) => s.startsWith("record/pr-prod")))
    assert.isTrue(samples.every((s) => s.startsWith("record/pr-")))
    assert.notInclude(samples, "record/pr-1.example.org")

    // An exact rule outside the zone must still be avoided by the distinguishing wildcard sample,
    // without being emitted as a sample itself, and rules for unrelated actions are ignored.
    const avoided = cloudflareZoneWidthSamples(
      {
        rules: [
          { action: "dns.record_write", resource: "record/pr-*", mode: "deny" },
          { action: "dns.record_write", resource: "record/pr-~", mode: "allow" },
        ],
      },
      { action: "dns.record_write", targets },
    ) ?? assert.fail("no avoided samples")
    assert.notInclude(avoided, "record/pr-~")
    assert.isTrue(avoided.some((s) => s.startsWith("record/pr-")))

    const settingsSamples = cloudflareZoneWidthSamples(
      {
        rules: [
          { action: "zone.settings_write", resource: "setting/brotli", mode: "deny" },
          { action: "security.write", resource: "setting/ssl", mode: "deny" },
        ],
      },
      { action: "security.write", targets: { account, zoneId: zone, zone: "example.com", resource: "setting/*" } },
    ) ?? assert.fail("no settings samples")
    assert.include(settingsSamples, "setting/ssl")
    assert.notInclude(settingsSamples, "setting/brotli")
  })
})
