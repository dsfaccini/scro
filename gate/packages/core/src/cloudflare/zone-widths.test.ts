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
      const both = grantOf(yield* setting("ssl"), "anyInZone")
      assert.deepStrictEqual(both.scope.targets, { account, zoneId: zone, zone: "example.com", resource: "*" })
      // A grant of one kind, as a bundle member may still name.
      const ofKind = (resource: string): CloudflareGrant => ({ ...both, scope: { ...both.scope, targets: { ...both.scope.targets, resource } } })
      const settings = ofKind("setting/*")
      const phase = yield* actionOf({ method: "PUT", url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`, body: { rules: [] } })
      const rule = yield* actionOf({ method: "PATCH", url: `${Z}/rulesets/rs_1/rules/r_1`, body: { enabled: false } })
      const firewall = yield* actionOf({ method: "DELETE", url: `${Z}/firewall/access_rules/rules/r_1` })
      assert.isTrue(covers(settings, yield* setting("min_tls_version")))
      assert.isFalse(covers(settings, yield* setting("ssl", `${api}/zones/${otherZone}`)))
      assert.isFalse(covers(settings, yield* setting("brotli")), "a setting that protects nothing is another action")
      const rulesets = ofKind("ruleset*")
      for (const request of [phase, rule, yield* setting("ssl"), yield* setting("min_tls_version")]) assert.isTrue(covers(both, request), request.resource)
      for (const request of [
        firewall,
        yield* setting("brotli"),
        yield* setting("ssl", `${api}/zones/${otherZone}`),
        yield* actionOf({ method: "PUT", url: `${Z}/bot_management`, body: { fight_mode: false } }),
        yield* actionOf({ method: "PUT", url: `${A}/rulesets/rs_1`, body: { rules: [] } }),
        { ...phase, unknown: ["resource" as const] },
        { ...phase, unknown: ["zone" as const] },
        { ...phase, resource: undefined },
        { ...phase, zoneId: undefined },
      ]) assert.isFalse(covers(both, request), request.resource)
      const kinds = [settings.scope, rulesets.scope, both.scope]
      kinds.forEach((outer, i) => kinds.forEach((inner, j) => assert.strictEqual(cloudflareGrantContains(outer, inner), i === j || i === 2, `${outer.targets.resource} ⊇ ${inner.targets.resource}`)))
      assert.deepStrictEqual([covers(settings, phase), covers(rulesets, rule), covers(rulesets, yield* setting("ssl")), covers(rulesets, firewall)], [false, true, false, false])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(firewall), ["exact", "anyOperation"])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(yield* actionOf({ method: "DELETE", url: `${A}/rulesets/rs_1` })), ["exact", "anyOperation"], "an account's ruleset")
      const over = cloudflareGrantScopeFor(cloudflareDefaultPolicy, { agentId: "laptop", action: phase, width: "anyInZone", limit: { minutes: 16, uses: 5 } })
      assert.isTrue(Result.isFailure(over))
    }),
  )
})

describe("the other settings and the DNS settings of one zone", () => {
  it.effect("each cover their action in the zone, under their own cap", () =>
    Effect.gen(function* () {
      const dnssec = yield* actionOf({ method: "PATCH", url: `${Z}/dnssec`, body: { status: "disabled" } })
      const dnsSettings = yield* actionOf({ method: "PATCH", url: `${Z}/dns_settings`, body: { nameservers: { type: "cloudflare.standard" } } })
      const brotli = yield* setting("brotli")
      assert.deepStrictEqual(cloudflareGrantWidthsFor(dnssec), ["exact", "anyInZone"])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(brotli), ["exact", "anyOperation", "anyInZone"])
      assert.deepStrictEqual(cloudflareGrantWidthsFor(yield* actionOf({ method: "PATCH", url: `${A}/dns_settings`, body: {} })), ["exact"], "an account's DNS settings")
      const dns = grantOf(dnssec, "anyInZone")
      const other = grantOf(brotli, "anyInZone")
      assert.deepStrictEqual([dns.scope.targets.resource, other.scope.targets.resource], ["*", "setting/*"])
      assert.isTrue(covers(dns, dnsSettings))
      assert.isTrue(covers(other, yield* setting("polish")))
      assert.isTrue(cloudflareGrantContains(dns.scope, grantOf(dnsSettings, "exact").scope))
      for (const request of [
        brotli,
        yield* actionOf({ method: "PATCH", url: `${api}/zones/${otherZone}/dnssec`, body: { status: "disabled" } }),
        { ...dnsSettings, resource: undefined },
        { ...dnsSettings, unknown: ["resource" as const] },
        { ...dnsSettings, unknown: ["zone" as const] },
        { ...dnsSettings, zone: undefined },
      ]) assert.isFalse(covers(dns, request))
      for (const request of [dnssec, yield* setting("ssl"), yield* setting("polish", `${api}/zones/${otherZone}`), { ...brotli, resource: "" }]) assert.isFalse(covers(other, request))
    }),
  )

  it.effect("no policy raises a cap past the width's own", () =>
    Effect.gen(function* () {
      const capOf = (policy: Pick<CloudflarePolicy, "grantCaps">, action: CloudflareCallAction) => cloudflareWidthCapFor(policy, action, "anyInZone")
      const dnssec = yield* actionOf({ method: "PATCH", url: `${Z}/dnssec`, body: { status: "disabled" } })
      const [ssl, brotli] = [yield* setting("ssl"), yield* setting("brotli")]
      const caps = (cap: { readonly minutes: number; readonly uses: number }) => ({ grantCaps: [ssl, brotli, dnssec].map(({ action }) => ({ action, cap })) })
      const built = [{ minutes: 15, uses: 5 }, { minutes: 15, uses: 20 }, { minutes: 15, uses: 5 }]
      assert.deepStrictEqual([ssl, brotli, dnssec].map((a) => capOf({ grantCaps: [] }, a)), built)
      assert.deepStrictEqual([ssl, brotli, dnssec].map((a) => capOf(caps({ minutes: 120, uses: 100 }), a)), built)
      assert.deepStrictEqual([ssl, brotli, dnssec].map((a) => capOf(caps({ minutes: 5, uses: 2 }), a)), built.map(() => ({ minutes: 5, uses: 2 })))
    }),
  )
})

describe("a bundle member that leaves the resource out (#410)", () => {
  const member = (action: string, targets: Record<string, string>, uses = 5): CloudflareGrant => ({
    id: "g",
    scope: Schema.decodeUnknownSync(CloudflareGrantScope)({ agentId: "laptop", action, width: "anyOperation", targets, limit: { minutes: 15, uses } }),
    createdAt: now,
    used: 0,
  })
  const named = { account, zone: "example.com" }

  it.effect("covers the settings and rulesets of the zone it names, by name or by id", () =>
    Effect.gen(function* () {
      const ruleset = yield* actionOf({ method: "PUT", url: `${Z}/rulesets/rs_1`, body: { rules: [] } })
      const header = yield* setting("security_header")
      const dnssec = yield* actionOf({ method: "PATCH", url: `${Z}/dnssec`, body: { status: "disabled" } })
      for (const targets of [named, { ...named, zoneId: zone }]) {
        assert.deepStrictEqual([ruleset, header].map((a) => covers(member("security.write", targets), a)), [true, true])
        assert.isTrue(covers(member("zone.settings_write", targets), yield* setting("brotli")))
        assert.isTrue(covers(member("dns.settings_write", targets), dnssec))
      }
      const grant = member("security.write", named)
      for (const request of [
        { ...header, zone: "example.org", zoneId: otherZone },
        { ...header, account: "f".repeat(32) },
        { ...header, resource: undefined },
        { ...header, resource: "" },
        { ...header, unknown: ["resource" as const] },
        { ...header, unknown: ["zone" as const] },
        { ...header, unknown: ["account" as const] },
        { ...header, zoneId: undefined },
        { ...header, resource: "firewall-rule/r_1" },
        yield* setting("brotli"),
      ]) assert.isFalse(covers(grant, request), JSON.stringify(request))
      assert.isFalse(covers(member("security.write", { ...named, zoneId: zone }), yield* setting("ssl", `${api}/zones/${otherZone}`)), "another zone id of the same name")
    }),
  )

  it.effect("needs an account and a zone, and its action on the list", () =>
    Effect.gen(function* () {
      const header = yield* setting("security_header")
      for (const targets of [{ account }, { zone: "example.com" }, { account, zoneId: zone }, { ...named, zone: "(unknown)" }, { ...named, account: "(unknown)" }, { ...named, zoneId: "(unknown)" }, { ...named, object: "x" }]) {
        assert.isFalse(covers(member("security.write", targets), header), JSON.stringify(targets))
      }
      for (const targets of [{ ...named, zone: "*.example.com" }, { ...named, account: "*" }]) assert.throws(() => member("security.write", targets))
      // A resource it does name still needs the zone id.
      assert.isFalse(covers(member("security.write", { ...named, resource: "setting/security_header" }), header))
      const wide = new Set(["security.write", "zone.settings_write", "dns.settings_write"])
      for (const [action, sent] of realRequests) {
        if (cloudflareActions[action].locked || wide.has(action) || action === "ai.invoke") continue
        const asked = cloudflareAskedAction(yield* intentOf(sent))
        if (asked === undefined) continue
        const targets = { account: asked.account ?? account, zone: asked.zone ?? "example.com", ...(asked.zoneId === undefined ? {} : { zoneId: asked.zoneId }) }
        const scope = { agentId: "laptop", action: asked.action, width: "anyOperation", targets, limit: { minutes: 1, uses: 1 } }
        if (decodes(scope)) assert.isFalse(covers({ id: "g", scope: Schema.decodeUnknownSync(CloudflareGrantScope)(scope), createdAt: now, used: 0 }, asked), action)
      }
    }),
  )

  it.effect("takes the cap of anyInZone, and contains what that width does", () =>
    Effect.gen(function* () {
      const brotli = yield* setting("brotli")
      const ssl = yield* setting("ssl")
      const dnssec = yield* actionOf({ method: "PATCH", url: `${Z}/dnssec`, body: { status: "disabled" } })
      assert.isTrue(covers(member("zone.settings_write", named, 20), brotli))
      assert.isFalse(covers(member("zone.settings_write", named, 21), brotli))
      assert.isFalse(covers(member("security.write", named, 6), ssl))
      assert.isFalse(covers(member("dns.settings_write", named, 6), dnssec))
      // Even a policy override that raises the action's cap cannot raise an omitted-resource member past its anyInZone ceiling.
      const raised = {
        grantCaps: (["security.write", "zone.settings_write", "dns.settings_write"] as const).map((action) => ({
          action,
          cap: { minutes: 120, uses: 100 },
        })),
      }
      const overMin = (action: string, minutes: number, uses: number): CloudflareGrant => ({
        id: "g",
        scope: Schema.decodeUnknownSync(CloudflareGrantScope)({ agentId: "laptop", action, width: "anyOperation", targets: named, limit: { minutes, uses } }),
        createdAt: now,
        used: 0,
      })
      assert.isFalse(cloudflareGrantCovers(raised, overMin("zone.settings_write", 16, 20), { agentId: "laptop", action: brotli, now }))
      assert.isFalse(cloudflareGrantCovers(raised, overMin("security.write", 15, 6), { agentId: "laptop", action: ssl, now }))
      assert.isFalse(cloudflareGrantCovers(raised, overMin("dns.settings_write", 15, 6), { agentId: "laptop", action: dnssec, now }))
      const [byName, byId] = [member("security.write", named).scope, member("security.write", { ...named, zoneId: zone }).scope]
      const all = grantOf(ssl, "anyInZone").scope
      const one = grantOf(ssl, "anyOperation").scope
      // A member that covers nothing contains nothing, so its activation replaces no live grant.
      const dead = member("security.write", { ...named, object: "x" }).scope
      assert.deepStrictEqual([one, all, byName].map((inner) => cloudflareGrantContains(dead, inner)), [false, false, false])
      assert.deepStrictEqual([cloudflareGrantContains(byName, byId), cloudflareGrantContains(byId, all), cloudflareGrantContains(all, byId), cloudflareGrantContains(byName, one)], [true, true, true, true])
      assert.deepStrictEqual([cloudflareGrantContains(byId, byName), cloudflareGrantContains(one, byName), cloudflareGrantContains(one, all)], [false, false, false])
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
      scope("security.write", "anyInZone", { resource: "*" }),
      scope("zone.settings_write", "anyInZone", { resource: "setting/*" }),
      scope("dns.settings_write", "anyInZone", { resource: "*" }),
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
      scope("security.write", "anyInZone", {}),
      scope("security.write", "anyInZone", { resource: "setting/ssl" }),
      scope("security.write", "anyInZone", { resource: "setting/*", recordType: "A" }),
      scope("security.write", "recordPrefix", { resource: "record/pr-*", recordType: "A" }),
      scope("zone.settings_write", "anyInZone", { resource: "*" }),
      scope("dns.settings_write", "anyInZone", { resource: "setting/*" }),
      scope("zone.write", "anyInZone", { resource: "*" }),
      scope("security.write", "anyOperation", { resource: "*" }),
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
    const unified = { action: "security.write", targets: { account, zoneId: zone, zone: "example.com", resource: "*" } } as const
    const bothSamples = cloudflareZoneWidthSamples(
      { rules: ["setting/ssl", "ruleset/waf", "ruleset-phase/*", "firewall-rule/x", "*"].map((resource) => ({ action: "security.*", resource, mode: "deny" })) },
      unified,
    ) ?? assert.fail("no samples of both kinds")
    assert.includeMembers([...bothSamples], ["setting/ssl", "ruleset/waf"])
    assert.isTrue(bothSamples.some((s) => s.startsWith("ruleset-phase/")))
    assert.notInclude(bothSamples, "firewall-rule/x")
    assert.isTrue((cloudflareZoneWidthSamples({ rules: [] }, unified) ?? []).some((s) => s.startsWith("setting/")))
    assert.isTrue((cloudflareZoneWidthSamples({ rules: [] }, unified) ?? []).some((s) => s.startsWith("ruleset")))
    assert.notInclude(settingsSamples, "setting/brotli")
  })
})
