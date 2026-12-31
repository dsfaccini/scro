/**
 * The Cloudflare lookups (`lookup.ts`, `docs/design/cloudflare.md` §8.4):
 * what each fills, the zone cache, and every way a lookup fails closed: a
 * refusal, an answer that does not read, another credential stamp, no
 * proxy process, several candidates.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import providerFixturesRaw from "../../../../../proxy/docs/testdata/provider_responses.json"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { buildCloudflareIntent, cloudflareD1NameFactKey, cloudflareD1NameOf, cloudflareIntentSummary, gatherCloudflareIntent } from "./intent"
import { type CloudflareCallAction, cloudflareFetchPaths, CloudflareResolver, classifyCloudflareWithLookups, makeCloudflareD1NameCache, makeCloudflareZoneCache, qualifiedName, resolveCloudflareD1Name, unavailableCloudflareResolver } from "./lookup"
import { cloudflareDefaultPolicy, type CloudflarePolicy, type CloudflareRule, evaluateCloudflare } from "./policy"
import { A, account, api, authorize, envelope, errorEnvelope, fakeCloudflare, form, formHeaders, metadata, module, stamp, Z, zone, zoneAnswer } from "./requests.fixture"

const recordId = "372e67954025e0ba6aaa6d586b9e0b59"
const recordUrl = `${api}/zones/${zone}/dns_records/${recordId}`
const settingsUrl = `${api}/accounts/${account}/workers/scripts/api/settings`
const recordAnswer = envelope({ id: recordId, name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true })

/** Each answer by URL; every other lookup fails. */
const answering = (answers: Readonly<Record<string, ReturnType<typeof envelope>>>) => fakeCloudflare((url) => answers[url])

const looked = (call: AuthorizeRequest, fake: ReturnType<typeof fakeCloudflare>) =>
  Effect.provideService(Effect.result(classifyCloudflareWithLookups(call)), CloudflareResolver, fake.resolver)

const actionsOf = (call: AuthorizeRequest, fake: ReturnType<typeof fakeCloudflare>) =>
  Effect.gen(function* () {
    const out = yield* looked(call, fake)
    if (Result.isFailure(out)) return assert.fail(`${out.failure.code}: ${out.failure.message}`)
    return out.success.actions
  })

const oneOf = (actions: ReadonlyArray<CloudflareCallAction>): CloudflareCallAction => {
  const [a] = actions
  assert.strictEqual(actions.length, 1)
  if (a === undefined) throw new Error("no action")
  return a
}

/** Whether a fetch path glob, segment by segment, matches `url`'s path. */
const globbed = (url: string) => {
  const path = url.slice("https://api.cloudflare.com".length).split("/")
  return cloudflareFetchPaths.some((glob) => {
    const g = glob.split("/")
    return g.length === path.length && g.every((s, i) => s === "*" || s === path[i])
  })
}

const deploy = (meta: object) => authorize({ method: "PUT", url: `${A}/workers/scripts/api`, body: form([metadata(meta), module]), headers: formHeaders })

describe("the zone lookup", () => {
  it.effect("names the zone and its account, qualifies a relative record name, and is cached per credential and stamp", () =>
    Effect.gen(function* () {
      const fake = fakeCloudflare()
      const create = (name: string) => authorize({ method: "POST", url: `${Z}/dns_records`, body: { name, type: "A", content: "198.51.100.4" } })
      const a = oneOf(yield* actionsOf(create("api"), fake))
      assert.deepInclude(a, { zone: "example.com", account, resource: "record/api.example.com", unresolved: [], unknown: [] })
      assert.strictEqual(oneOf(yield* actionsOf(create("@"), fake)).resource, "record/example.com")
      assert.strictEqual(oneOf(yield* actionsOf(create("www.example.com"), fake)).resource, "record/www.example.com")
      assert.deepStrictEqual(fake.seen, [`${api}/zones/${zone}`])
      const resealed = oneOf(yield* actionsOf({ ...create("api"), credential_stamps: { "cloudflare-main": "d2".repeat(16) } }, fake))
      assert.strictEqual(fake.seen.length, 2, "a token sealed again reads the zone again")
      assert.include(resealed.unknown, "zone")
    }),
  )

  it("qualifies names as Cloudflare stores them", () => {
    assert.deepStrictEqual(
      ["@", "api", "api.example.com", "example.com", "api.other.com"].map((n) => qualifiedName(n, "example.com")),
      ["example.com", "api.example.com", "api.example.com", "example.com", "api.other.com.example.com"],
    )
  })

  it.effect("resolves zone_id from an account-level worker.route_write body and fails closed on account, zone_name, or hostname mismatch", () =>
    Effect.gen(function* () {
      const fake = fakeCloudflare()
      const route = authorize({
        method: "PUT",
        url: `${A}/workers/scripts/api/routes`,
        body: [{ pattern: "api.example.com/*", zone_id: zone, zone_name: "Example.COM." }],
      })
      const a = oneOf(yield* actionsOf(route, fake))
      assert.deepInclude(a, { action: "worker.route_write", zoneId: zone, zone: "example.com", account, resource: "worker/api", unresolved: [], unknown: [] })
      assert.deepStrictEqual(fake.seen, [`${api}/zones/${zone}`])
      const policy: CloudflarePolicy = {
        rules: [...cloudflareDefaultPolicy.rules, { action: "worker.route_write", account, zone: "example.com", mode: "allow" }],
        grantCaps: [],
      }
      assert.strictEqual(evaluateCloudflare(policy, { agentId: "laptop", actions: [a] }).mode, "allow")

      const wrongAccount = answering({ [`${api}/zones/${zone}`]: envelope({ id: zone, name: "example.com", account: { id: "9".repeat(32) } }) })
      const failedAction = oneOf(yield* actionsOf(route, wrongAccount))
      assert.include(failedAction.unknown, "zone")
      assert.strictEqual(failedAction.zone, undefined)
      assert.include(failedAction.lookupFailed ?? "", "another account")
      assert.strictEqual(evaluateCloudflare(policy, { agentId: "laptop", actions: [failedAction] }).mode, "ask")

      // Conflicting zone_id + zone_name fails closed with bad-value.
      const stagingZone = answering({ [`${api}/zones/${zone}`]: envelope({ id: zone, name: "staging.example", account: { id: account } }) })
      const mismatchName = yield* looked(
        authorize({
          method: "PUT",
          url: `${A}/workers/domains`,
          body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone, zone_name: "prod.example" },
        }),
        stagingZone,
      )
      assert.isTrue(Result.isFailure(mismatchName))
      if (Result.isFailure(mismatchName)) {
        assert.strictEqual(mismatchName.failure.code, "bad-value")
        assert.include(mismatchName.failure.message, "zone_name")
      }

      // Out-of-zone hostname alongside zone_id (without zone_name) fails closed with bad-value.
      const outOfZoneHost = yield* looked(
        authorize({
          method: "PUT",
          url: `${A}/workers/domains`,
          body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone },
        }),
        stagingZone,
      )
      assert.isTrue(Result.isFailure(outOfZoneHost))
      if (Result.isFailure(outOfZoneHost)) {
        assert.strictEqual(outOfZoneHost.failure.code, "bad-value")
        assert.include(outOfZoneHost.failure.message, "hostname or pattern")
      }

      // Out-of-zone pattern on script routes alongside zone_id fails closed with bad-value.
      const outOfZonePattern = yield* looked(
        authorize({
          method: "PUT",
          url: `${A}/workers/scripts/api/routes`,
          body: [{ pattern: "login.prod.example/*", zone_id: zone }],
        }),
        stagingZone,
      )
      assert.isTrue(Result.isFailure(outOfZonePattern))
      if (Result.isFailure(outOfZonePattern)) assert.strictEqual(outOfZonePattern.failure.code, "bad-value")
    }),
  )
})

describe("a DNS record by id", () => {
  it.effect("reads the record before the write, and an allow must match both names", () =>
    Effect.gen(function* () {
      const fake = answering({ [`${api}/zones/${zone}`]: zoneAnswer, [recordUrl]: recordAnswer })
      const remove = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${Z}/dns_records/${recordId}` }), fake))
      assert.deepInclude(remove, { action: "dns.record_delete", resource: "record/api.example.com", before: { id: recordId, name: "api.example.com", type: "A", content: "198.51.100.4", proxied: true } })
      const move = oneOf(yield* actionsOf(authorize({ method: "PATCH", url: `${Z}/dns_records/${recordId}`, body: { name: "www" } }), fake))
      assert.strictEqual(move.resource, "record/www.example.com")
      const withRule = (mode: CloudflareRule["mode"]): CloudflarePolicy => ({
        rules: [...cloudflareDefaultPolicy.rules, { action: "dns.record_write", resource: "record/api.example.com", mode }],
        grantCaps: [],
      })
      assert.strictEqual(evaluateCloudflare(withRule("allow"), { agentId: "laptop", actions: [move] }).mode, "ask")
      assert.strictEqual(evaluateCloudflare(withRule("deny"), { agentId: "laptop", actions: [move] }).mode, "deny")
    }),
  )
})

describe("Worker settings", () => {
  it.effect("decide secretBindings from the live bindings a deploy keeps, and a missing Worker keeps none", () =>
    Effect.gen(function* () {
      const live = envelope({ bindings: [{ type: "secret_text", name: "API_KEY" }, { type: "kv_namespace", name: "CACHE", namespace_id: "n1" }] })
      const keeps = deploy({ main_module: "index.js", bindings: [], keep_bindings: ["secret_text"] })
      const kept = oneOf(yield* actionsOf(keeps, answering({ [settingsUrl]: live })))
      assert.deepInclude(kept, { action: "worker.deploy", kept: [{ type: "secret_text", name: "API_KEY" }], unknown: [] })
      assert.strictEqual(kept.worker?.secretBindings, true)
      const plain = oneOf(yield* actionsOf(deploy({ main_module: "index.js", bindings: [], keep_bindings: ["kv_namespace"] }), answering({ [settingsUrl]: live })))
      assert.strictEqual(plain.worker?.secretBindings, false)
      const first = oneOf(yield* actionsOf(keeps, answering({ [settingsUrl]: errorEnvelope(404, [10007]) })))
      assert.deepInclude(first, { kept: [], unknown: [] })
      assert.strictEqual(first.worker?.secretBindings, false)
    }),
  )

  it.effect("read the settings 404 of a Worker with no versions as no live Worker, as Cloudflare answers for the Worker a first deploy's assets upload session creates", () =>
    Effect.gen(function* () {
      // Cloudflare's answer in the dogfood (docs/design/cloudflare.md §10), byte for byte.
      const noVersions = {
        status: 404,
        stamp,
        body: utf8(
          JSON.stringify({ result: null, success: false, errors: [{ code: 10222, message: "This Worker has no versions, which means this Worker has no content or versioned settings." }], messages: [] }),
        ),
      }
      const keeps = deploy({ main_module: "index.js", bindings: [], keep_bindings: ["secret_text"] })
      const first = oneOf(yield* actionsOf(keeps, answering({ [settingsUrl]: noVersions })))
      assert.deepInclude(first, { action: "worker.deploy", kept: [], unknown: [] })
      assert.strictEqual(first.worker?.secretBindings, false)
      const remove = authorize({ method: "DELETE", url: `${A}/workers/scripts/api` })
      assert.strictEqual(oneOf(yield* actionsOf(remove, answering({ [settingsUrl]: noVersions }))).action, "worker.delete")
    }),
  )

  it.effect("make a delete of a Worker that implements a Durable Object store.destroy", () =>
    Effect.gen(function* () {
      const remove = authorize({ method: "DELETE", url: `${A}/workers/scripts/api` })
      const withDo = envelope({ bindings: [{ type: "durable_object_namespace", name: "ROOMS", class_name: "Room" }] })
      assert.strictEqual(oneOf(yield* actionsOf(remove, answering({ [settingsUrl]: withDo }))).action, "store.destroy")
      const elsewhere = envelope({ bindings: [{ type: "durable_object_namespace", name: "ROOMS", class_name: "Room", script_name: "rooms" }] })
      assert.strictEqual(oneOf(yield* actionsOf(remove, answering({ [settingsUrl]: elsewhere }))).action, "worker.delete")
    }),
  )

  it.effect("name a Workers v2 Worker before reading its settings", () =>
    Effect.gen(function* () {
      const id = "e8f70fdbc8b1fb0b8ddb1af166186758"
      const fake = answering({ [`${api}/accounts/${account}/workers/workers/${id}`]: envelope({ id, name: "api" }), [settingsUrl]: envelope({ bindings: [] }) })
      const v = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${A}/workers/workers/${id}` }), fake))
      assert.deepInclude(v, { action: "worker.delete", resource: "worker/api", unknown: [], unresolved: [] })
      assert.deepStrictEqual(fake.seen, [`${api}/accounts/${account}/workers/workers/${id}`, settingsUrl])
    }),
  )
})

describe("a failed lookup fails closed", () => {
  const create = authorize({ method: "POST", url: `${Z}/dns_records`, body: { name: "api", type: "A", content: "198.51.100.4" } })
  const byId = authorize({ method: "DELETE", url: `${Z}/dns_records/${recordId}` })
  const keeps = deploy({ main_module: "index.js", bindings: [], keep_bindings: ["secret_text"] })
  const remove = authorize({ method: "DELETE", url: `${A}/workers/scripts/api` })
  const v2 = authorize({ method: "DELETE", url: `${A}/workers/workers/e8f70fdbc8b1fb0b8ddb1af166186758` })

  /** Each lookup's failure: what it leaves unknown, the action it ends as, and the permission the message names. */
  const cases: ReadonlyArray<readonly [string, AuthorizeRequest, ReturnType<typeof fakeCloudflare>, ReadonlyArray<string>, string, string]> = [
    ["the zone", create, answering({}), ["zone", "record"], "dns.record_write", "Zone Read"],
    ["the zone, answered 403", create, answering({ [`${api}/zones/${zone}`]: errorEnvelope(403, [10000]) }), ["zone", "record"], "dns.record_write", "Zone Read"],
    ["the zone, answered for another zone", create, answering({ [`${api}/zones/${zone}`]: envelope({ id: "f".repeat(32), name: "evil.com", account: { id: account } }) }), ["zone", "record"], "dns.record_write", "Zone Read"],
    ["the record", byId, answering({ [`${api}/zones/${zone}`]: zoneAnswer }), ["record"], "dns.record_delete", "DNS Read"],
    ["the settings of a deploy", keeps, answering({}), ["secretBindings"], "worker.deploy", "Workers Scripts Read"],
    ["the settings of a delete", remove, answering({ [settingsUrl]: errorEnvelope(500, [10013]) }), [], "store.destroy", "Workers Scripts Read"],
    ["a Workers v2 name", v2, answering({}), ["resource"], "store.destroy", "Workers Scripts Read"],
  ]

  for (const [what, call, fake, unknown, action, permission] of cases) {
    it.effect(`${what}: what it fills is doubt, the action denies or asks unreviewable, and the message names ${permission}`, () =>
      Effect.gen(function* () {
        const a = oneOf(yield* actionsOf(call, fake))
        assert.strictEqual(a.action, action)
        for (const k of unknown) assert.include(a.unknown, k)
        assert.deepStrictEqual(a.unresolved, [])
        assert.include(a.lookupFailed ?? "", `The token scro holds needs ${permission}`)
        const decision = evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "laptop", actions: [a] })
        if (decision.mode === "ask") assert.deepStrictEqual((yield* gatherCloudflareIntent(call, decision)).unreviewable, [a.lookupFailed ?? ""])
        else assert.strictEqual(decision.mode, "deny")
      }),
    )
  }

  it.effect("an answer signed with another credential stamp", () =>
    Effect.gen(function* () {
      const fake = fakeCloudflare((url) => (url === `${api}/zones/${zone}` ? { ...zoneAnswer, stamp: "d2".repeat(16) } : undefined))
      const a = oneOf(yield* actionsOf(create, fake))
      assert.include(a.unknown, "zone")
      assert.include(a.lookupFailed ?? "", "another credential stamp")
    }),
  )

  it.effect("no proxy process to read through", () =>
    Effect.gen(function* () {
      const out = yield* Effect.provideService(classifyCloudflareWithLookups(create), CloudflareResolver, unavailableCloudflareResolver)
      assert.include(oneOf(out.actions).lookupFailed ?? "", "scro reads nothing through the proxy process")
    }),
  )

  it.effect("several candidates: unclassified, and nothing read", () =>
    Effect.gen(function* () {
      const fake = fakeCloudflare()
      const out = yield* looked(authorize({ method: "GET", url: `${Z}/dns_records` }, ["cloudflare-a", "cloudflare-b"]), fake)
      assert.isTrue(Result.isFailure(out))
      if (Result.isFailure(out)) assert.strictEqual(out.failure.code, "several-credentials")
      assert.deepStrictEqual(fake.seen, [])
    }),
  )

  it.effect("a path value scro cannot send is never sent", () =>
    Effect.gen(function* () {
      const fake = fakeCloudflare()
      const a = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${A}/workers/scripts/api%7Ex` }), fake))
      assert.strictEqual(a.action, "store.destroy")
      assert.include(a.lookupFailed ?? "", "a name scro cannot send to Cloudflare")
      assert.deepStrictEqual(fake.seen, [])
    }),
  )
})

describe("the fetch paths", () => {
  it.effect("cover every URL a lookup sends, and a call needs no lookup the proxy would refuse", () =>
    Effect.gen(function* () {
      const id = "e8f70fdbc8b1fb0b8ddb1af166186758"
      const fake = fakeCloudflare((url) => (url.endsWith(`/workers/workers/${id}`) ? envelope({ id, name: "api" }) : url.endsWith("/settings") ? envelope({ bindings: [] }) : url.includes("/dns_records/") ? recordAnswer : zoneAnswer))
      for (const call of [
        authorize({ method: "DELETE", url: `${Z}/dns_records/${recordId}` }),
        authorize({ method: "DELETE", url: `${A}/workers/scripts/api` }),
        authorize({ method: "DELETE", url: `${A}/workers/workers/${id}` }),
        authorize({ method: "DELETE", url: `${A}/workers/dispatch/namespaces/tenants/scripts/t1` }),
        authorize({ method: "PUT", url: `${A}/workers/services/api/environments/staging/content`, body: form([metadata({ main_module: "index.js" }), module]), headers: formHeaders }),
      ]) {
        yield* actionsOf(call, fake)
      }
      assert.isAbove(fake.seen.length, 5)
      assert.deepStrictEqual(fake.seen.filter((url) => !globbed(url)), [])
      assert.include(fake.seen, `${api}/accounts/${account}/workers/services/api/environments/staging/settings`)
      assert.include(cloudflareFetchPaths, "/client/v4/accounts/*/d1/database/*")
      assert.isTrue(globbed(`${api}/accounts/${account}/d1/database/e2e0d1d1-0000-4000-8000-00000000d1d1`))
      assert.strictEqual(stamp.length, 32)
    }),
  )
})

describe("advisory D1 database name lookup", () => {
  const dbId = "e2e0d1d1-0000-4000-8000-00000000d1d1"
  const dbUrl = `${api}/accounts/${account}/d1/database/${dbId}`
  const queryCall = authorize({ method: "POST", url: `${A}/d1/database/${dbId}/query`, body: { sql: "SELECT 1" } })

  it.effect("populates advisory display name on ask while keeping action.resource as d1/<uuid>, and caches with TTL", () =>
    Effect.gen(function* () {
      const cache = makeCloudflareD1NameCache(10, 5 * 60_000)
      const seen: Array<string> = []
      const resolver = CloudflareResolver.of({
        zones: makeCloudflareZoneCache(),
        d1Names: cache,
        fetch: (_cred, url) => {
          seen.push(url)
          return Effect.succeed(envelope({ uuid: dbId, name: "app-db" }))
        },
      })
      const classified = yield* Effect.provideService(classifyCloudflareWithLookups(queryCall), CloudflareResolver, resolver)
      // Pre-policy classify triggers ZERO D1 name lookups.
      assert.deepStrictEqual(seen, [])
      const decision = evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "laptop", actions: classified.actions })
      assert.strictEqual(decision.mode, "ask")
      const gathered = yield* Effect.provideService(gatherCloudflareIntent(queryCall, decision), CloudflareResolver, resolver)
      assert.deepStrictEqual(gathered.unreviewable, [])
      assert.deepStrictEqual(seen, [dbUrl])
      assert.strictEqual(gathered.facts.find((f) => f.key === cloudflareD1NameFactKey)?.value, "app-db")
      const intent = buildCloudflareIntent({ call: queryCall, url: queryCall.url, decision, gathered, credential: { id: "cloudflare-main" }, bodyHmac: "1".repeat(64) })
      assert.strictEqual(intent.actions[0]?.resource, `d1/${dbId}`)
      assert.strictEqual(cloudflareD1NameOf(intent), "app-db")
      assert.strictEqual(cloudflareIntentSummary(intent), "d1.query on d1/app-db")

      // Second ask hits cache; zero extra GET.
      yield* Effect.provideService(gatherCloudflareIntent(queryCall, decision), CloudflareResolver, resolver)
      assert.deepStrictEqual(seen, [dbUrl])

      // Allowed d1.query triggers ZERO D1 name lookups.
      const allowPolicy: CloudflarePolicy = { rules: [...cloudflareDefaultPolicy.rules, { action: "d1.query", account, mode: "allow" }], grantCaps: [] }
      const allowDecision = evaluateCloudflare(allowPolicy, { agentId: "laptop", actions: classified.actions })
      assert.strictEqual(allowDecision.mode, "allow")
      const seenAllow: Array<string> = []
      const allowResolver = CloudflareResolver.of({
        zones: makeCloudflareZoneCache(),
        fetch: (_cred, url) => {
          seenAllow.push(url)
          return Effect.succeed(envelope({ uuid: dbId, name: "app-db" }))
        },
      })
      yield* Effect.provideService(gatherCloudflareIntent(queryCall, allowDecision), CloudflareResolver, allowResolver)
      assert.deepStrictEqual(seenAllow, [])

      // TTL expiry drops cached entry.
      cache.set("k", "old", 1_000)
      assert.strictEqual(cache.get("k", 1_000 + 5 * 60_000 - 1), "old")
      assert.isUndefined(cache.get("k", 1_000 + 5 * 60_000))
    }),
  )

  it.effect("soft-fails on UUID mismatch, stamp mismatch, HTTP errors, malformed JSON, control/invisible chars, and overlong names", () =>
    Effect.gen(function* () {
      const badAnswers: ReadonlyArray<readonly [string, ReturnType<typeof envelope> | undefined]> = [
        ["missing", undefined],
        ["uuid mismatch", envelope({ uuid: "00000000-0000-4000-8000-000000000000", name: "evil-db" })],
        ["stamp mismatch", { ...envelope({ uuid: dbId, name: "app-db" }), stamp: "d2".repeat(16) }],
        ["403", errorEnvelope(403, [10000])],
        ["404", errorEnvelope(404, [7404])],
        ["500", errorEnvelope(500, [10013])],
        ["malformed json", { status: 200, stamp, body: utf8("{bad") }],
        ["control char", envelope({ uuid: dbId, name: "app\u0007db" })],
        ["bidi format char", envelope({ uuid: dbId, name: "app\u202edb" })],
        ["overlong", envelope({ uuid: dbId, name: "a".repeat(129) })],
      ]
      for (const [label, answer] of badAnswers) {
        const fake = fakeCloudflare((url) => (url === dbUrl ? answer : undefined))
        const name = yield* Effect.provideService(resolveCloudflareD1Name(queryCall, account, dbId), CloudflareResolver, fake.resolver)
        assert.isUndefined(name, label)
        const classified = yield* Effect.provideService(classifyCloudflareWithLookups(queryCall), CloudflareResolver, fake.resolver)
        const decision = evaluateCloudflare(cloudflareDefaultPolicy, { agentId: "laptop", actions: classified.actions })
        const gathered = yield* Effect.provideService(gatherCloudflareIntent(queryCall, decision), CloudflareResolver, fake.resolver)
        assert.deepStrictEqual(gathered.unreviewable, [], label)
        assert.isUndefined(gathered.facts.find((f) => f.key === cloudflareD1NameFactKey), label)
        assert.strictEqual(classified.actions[0]?.resource, `d1/${dbId}`, label)
        assert.isUndefined(classified.actions[0]?.lookupFailed, label)
        assert.deepStrictEqual(classified.actions[0]?.unknown, [], label)
      }
    }),
  )
})

const FixtureResponse = Schema.Struct({
  status: Schema.Int,
  content_type: Schema.String,
  body: Schema.String,
})

const FixtureScenario = Schema.Struct({
  provider: Schema.String,
  token: Schema.String,
  responses: Schema.Record(Schema.String, FixtureResponse),
})

const ProviderResponseFixtures = Schema.Struct({
  recorded_at: Schema.String,
  source: Schema.String,
  scenarios: Schema.Record(Schema.String, FixtureScenario),
})

const providerFixtures = Schema.decodeUnknownSync(ProviderResponseFixtures)(providerFixturesRaw)

const scenarioFake = (name: string) => {
  const sc = providerFixtures.scenarios[name]
  if (sc === undefined) throw new Error(`missing scenario ${name}`)
  return fakeCloudflare((url) => {
    const rec = sc.responses[`GET ${url}`]
    return rec === undefined ? undefined : { status: rec.status, stamp, body: utf8(rec.body) }
  })
}

describe("scrubbed provider response fixtures", () => {
  const workerV2Id = "e8f70fdbc8b1fb0b8ddb1af166186758"

  it.effect("cf_heavy_account: resolves Worker v2 name and bindings, and fails closed when Zone Read is missing", () =>
    Effect.gen(function* () {
      const fake = scenarioFake("cf_heavy_account")
      const removeV2 = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${A}/workers/workers/${workerV2Id}` }), fake))
      assert.deepInclude(removeV2, { action: "store.destroy", resource: "worker/example-worker-001", unknown: [], unresolved: [] })

      const keepSecret = authorize({
        method: "PUT",
        url: `${A}/workers/scripts/example-worker-001`,
        body: form([metadata({ main_module: "index.js", bindings: [], keep_bindings: ["secret_text"] }), module]),
        headers: formHeaders,
      })
      const deployed = oneOf(yield* actionsOf(keepSecret, fake))
      assert.strictEqual(deployed.action, "worker.deploy")
      assert.strictEqual(deployed.worker?.secretBindings, true)
      assert.deepStrictEqual(deployed.kept, [{ type: "secret_text", name: "API_KEY" }])

      const dnsCreate = authorize({ method: "POST", url: `${Z}/dns_records`, body: { name: "api", type: "A", content: "198.51.100.4" } })
      const refused = oneOf(yield* actionsOf(dnsCreate, fake))
      assert.include(refused.unknown, "zone")
      assert.include(refused.lookupFailed ?? "", "403 (code 10000)")
      assert.include(refused.lookupFailed ?? "", "Zone Read")
    }),
  )

  it.effect("cf_all_groups: resolves zone, DNS record, Worker settings, and 404 code 10222 first deploy", () =>
    Effect.gen(function* () {
      const fake = scenarioFake("cf_all_groups")
      const delRecord = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${Z}/dns_records/${recordId}` }), fake))
      assert.deepInclude(delRecord, {
        action: "dns.record_delete",
        zone: "example.com",
        account,
        resource: "record/api.example.com",
        unknown: [],
        unresolved: [],
      })

      const firstDeploy = authorize({
        method: "PUT",
        url: `${A}/workers/scripts/example-first-deploy`,
        body: form([metadata({ main_module: "index.js", bindings: [], keep_bindings: ["secret_text"] }), module]),
        headers: formHeaders,
      })
      const first = oneOf(yield* actionsOf(firstDeploy, fake))
      assert.deepInclude(first, { action: "worker.deploy", kept: [], unknown: [] })
      assert.strictEqual(first.worker?.secretBindings, false)

      const delWorker = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${A}/workers/scripts/example-api` }), fake))
      assert.strictEqual(delWorker.action, "store.destroy")
    }),
  )

  for (const name of ["cf_user_scoped", "cf_zone_only"]) {
    it.effect(`${name}: resolves zone and DNS lookups, and fails closed on Worker settings with Workers Scripts Read`, () =>
      Effect.gen(function* () {
        const fake = scenarioFake(name)
        const delRecord = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${Z}/dns_records/${recordId}` }), fake))
        assert.deepInclude(delRecord, {
          action: "dns.record_delete",
          zone: "example.com",
          account,
          resource: "record/api.example.com",
          unknown: [],
          unresolved: [],
        })

        const delWorker = oneOf(yield* actionsOf(authorize({ method: "DELETE", url: `${A}/workers/scripts/example-api` }), fake))
        assert.strictEqual(delWorker.action, "store.destroy")
        assert.include(delWorker.lookupFailed ?? "", "403 (code 10000)")
        assert.include(delWorker.lookupFailed ?? "", "Workers Scripts Read")
      }),
    )
  }
})
