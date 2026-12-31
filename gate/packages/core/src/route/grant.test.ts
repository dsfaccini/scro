/**
 * Grants of the generic gate (C-route-grants): what each width offers, that an
 * offered grant covers its own request, and that nothing but the path may
 * change, within the ask rule that held the request.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import type { GrantOffer } from "../render-model"
import { decodeRenderModel, renderBounds } from "../render-model"
import { unshownKey } from "../unshown"
import { canonicalJson } from "../intent"
import { evaluateWith } from "../policy"
import {
  buildRouteIntent,
  checkedRouteGrant,
  classifyRoute,
  coveringRouteGrants,
  gatherRouteIntent,
  routeActionMeta,
  routeApprovalContext,
  routeAskedAction,
  routeDefaultPolicy,
  type RouteGrant,
  routeGrantContains,
  routeGrantCovers,
  routeGrantOffer,
  RouteGrantScope,
  type RouteGrantWidth,
  type RouteIntent,
  routeLetsThrough,
  routeNoGrantReason,
  routeOfferedScope,
  routePattern,
  routePolicyEnds,
  routePolicyRules,
  routePresenter,
  RouteResolver,
} from "./index"

const now = 1_800_000_000_000
const emptyBody = "e".repeat(64)
const oneBody = "1".repeat(64)
const otherBody = "2".repeat(64)
const rule = "DELETE api.example.com/v2/instances/*"
const instance = "https://api.example.com/v2/instances/i-1"

interface Sent {
  readonly method?: string
  readonly url?: string
  readonly rule?: string | null
  readonly credential?: string
  readonly headers?: AuthorizeRequest["headers"]
  readonly body?: string
  readonly bodyHmac?: string
  readonly bodyStreamed?: boolean
  readonly agentId?: string
  readonly instanceId?: string
}

const callOf = (sent: Sent): AuthorizeRequest => {
  const credential = sent.credential ?? "example-key"
  const streamed = sent.bodyStreamed === true
  return {
    request_id: "req_1",
    gate: "route",
    agent_id: sent.agentId ?? "laptop",
    ...(sent.instanceId === undefined ? {} : { instance_id: sent.instanceId }),
    agent_addr: "198.51.100.7",
    credential_ids: [credential],
    credential_stamps: { [credential]: "a".repeat(32) },
    method: sent.method ?? "DELETE",
    url: sent.url ?? instance,
    headers: sent.headers ?? {},
    body_b64: streamed ? "" : Base64Url.encode(sent.body ?? ""),
    body_truncated: streamed,
    body_sha256: streamed ? "" : "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ...(streamed ? { body_streamed: true } : {}),
    signing: null,
    ...(sent.rule === null ? {} : { ask_rule: sent.rule ?? rule }),
  }
}

const hmacOf = (sent: Sent): string => sent.bodyHmac ?? (sent.body === undefined ? emptyBody : oneBody)

const intentOf = (sent: Sent): RouteIntent =>
  Effect.runSync(
    Effect.gen(function* () {
      const call = callOf(sent)
      const classified = yield* classifyRoute(call)
      const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      const resolver = RouteResolver.of({ fetch: () => Effect.succeed({ status: 200, body: new Uint8Array() }), selfAddresses: Effect.succeed([]) })
      const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
      return buildRouteIntent({ call, url: classified.url, decision, gathered, credential: { id: call.credential_ids[0] ?? "" }, bodyHmac: hmacOf(sent) })
    }),
  )

const grantOf = (sent: Sent, width: RouteGrantWidth): RouteGrant => {
  const scope = routeOfferedScope(routeDefaultPolicy, intentOf(sent), width)
  if (scope === undefined) return assert.fail(`no ${width} grant for ${JSON.stringify(sent)}`)
  return { id: "g1", scope, createdAt: now, used: 0 }
}

/** Whether the authorize flow would spend `grant` on the request, and whether the pages say the same of its stored intent. */
const covers = (grant: RouteGrant, sent: Sent, at = now): boolean => {
  const call = callOf(sent)
  const classified = Effect.runSync(Effect.result(classifyRoute(call)))
  if (Result.isFailure(classified)) return false
  const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.success.actions })
  const covered =
    coveringRouteGrants(routeDefaultPolicy, decision, [grant], { agentId: call.agent_id, instanceId: call.instance_id, now: at, bodyHmac: hmacOf(sent) }) !== undefined
  assert.strictEqual(routeLetsThrough(routeDefaultPolicy, intentOf(sent), [grant], at), covered, "the flow and the pages disagree")
  return covered
}

const widthsOf = (offer: GrantOffer | null): ReadonlyArray<string> => offer?.choices.map((c) => c.width) ?? []

const offered = (sent: Sent) => routeGrantOffer(routeDefaultPolicy, intentOf(sent))

describe("the generic gate's grant offer", () => {
  it("covers its own request with every width it offers, and signs as the scope it shows", () => {
    const requests: ReadonlyArray<Sent> = [
      {},
      { url: `${instance}?force=true` },
      { url: `${instance}/` },
      { url: "https://api.example.com/v2/instances/a%20b" },
      { url: "https://api.example.com:8443/v2/instances/i-1", rule: "DELETE api.example.com:8443/v2/instances/*" },
      { rule: "* api.example.com/**" },
      { rule: "DELETE,POST api.example.com/v2/**" },
      { url: "https://api.example.com/v2/apps/app-7", rule: "DELETE api.example.com/v2/apps/app-*" },
      { method: "HEAD", rule: "GET api.example.com/v2/instances/*" },
      { method: "POST", url: "https://api.example.com/v2/instances/i-1/halt", rule: "POST api.example.com/v2/instances/*/halt", body: "{}" },
      { method: "POST", url: "https://api.example.com/", rule: "POST api.example.com/", body: "{}", headers: { "content-type": "application/json" } },
      { instanceId: `fw:${"a".repeat(11)}:g_group1/m_one` },
    ]
    for (const sent of requests) {
      const intent = intentOf(sent)
      const offer = routeGrantOffer(routeDefaultPolicy, intent)
      const action = routeAskedAction(intent)
      if (offer === null || action === undefined) return assert.fail(`no offer for ${JSON.stringify(sent)}`)
      assert.deepStrictEqual(offer.cap, { minutes: 60, uses: 10 })
      for (const choice of offer.choices) {
        const limit = { minutes: 60, uses: 10 }
        const signed = { ...Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(JSON.parse(choice.scope)), limit }
        const scope = Schema.decodeUnknownSync(RouteGrantScope)(signed)
        const text = Result.getOrThrow(canonicalJson(scope))
        const checked = checkedRouteGrant(routeDefaultPolicy, { agentId: intent.agentId, instanceId: sent.instanceId, action, bodyHmac: hmacOf(sent) }, scope, text)
        assert.isTrue(Result.isSuccess(checked), `${choice.width} of ${JSON.stringify(sent)}`)
        assert.isTrue(covers({ id: "g1", scope, createdAt: now, used: 0 }, sent), `${choice.width} of ${JSON.stringify(sent)}`)
        assert.isTrue(routeGrantContains(scope, scope))
      }
      const model = decodeRenderModel({
        v: 1,
        gate: "route",
        ceremony: "approval",
        request_id: `req_${"a".repeat(22)}`,
        signed: { change: Result.getOrThrow(canonicalJson(intent)), nonce: "A".repeat(43) },
        view: routePresenter.approval(intent),
        context: routeApprovalContext(intent),
        grant: offer,
      })
      assert.isTrue(Result.isSuccess(model), Result.isFailure(model) ? model.failure : "")
    }
  })

  it("names the method, the host and pattern, and the credential", () => {
    const choices = offered({})?.choices ?? []
    assert.deepStrictEqual(
      choices.map((c) => c.label),
      ["Send DELETE api.example.com/v2/instances/i-1", "Send DELETE api.example.com/v2/instances/*"],
    )
    for (const choice of choices) assert.includeMembers(choice.view.map((i) => i.ref), ["/method", "/host", "/path", "/credential", "/rule", "/agentId"])
  })

  it("derives the pattern from the ask rule and never past it", () => {
    const patternOf = (path: string, askRule: string, method = "DELETE", host = "api.example.com") => routePattern({ method, host, path, rule: askRule })
    assert.strictEqual(patternOf("/v2/instances/i-1", rule), "/v2/instances/*")
    assert.strictEqual(patternOf("/v2/instances/i-1", "* api.example.com/v2/**"), "/v2/instances/*")
    assert.strictEqual(patternOf("/v2/instances/i-1/disks/d", "DELETE api.example.com/v2/*/**"), "/v2/*/i-1/disks/*")
    assert.strictEqual(patternOf("/v2/apps/app-1", "DELETE api.example.com/v2/apps/app-*"), "/v2/apps/app-*")
    assert.strictEqual(patternOf("/v2/a", "DELETE api.example.com:443/v2/*"), "/v2/*")
    for (const [path, askRule] of [
      // One path, so nothing to widen to.
      ["/v2/instances/i-1", "DELETE api.example.com/v2/instances/i-1"],
      ["/v2", "DELETE api.example.com/v2/**"],
      // Held only because an ask rule matches more loosely than a grant.
      ["/v2/instances.json/i-1", rule],
      ["/V2/instances/i-1", rule],
      ["/v2/instances/a%2Fb", rule],
      ["/v2/instances/*", rule],
      ["/v2/*/i-1", "DELETE api.example.com/v2/**"],
      // Not this request's rule, or none scro reads.
      ["/v2/instances/i-1", "POST api.example.com/v2/instances/*"],
      ["/v2/instances/i-1", "DELETE other.example.com/v2/instances/*"],
      ["/v2/instances/i-1", "DELETE api.example.com:8443/v2/instances/*"],
      ["/v2/snapshots/i-1", rule],
      ["/v2/instances/i-1", "/v2/instances/*"],
      ["/v2/instances/i-1", ""],
      // Malformed ask rules rejected to mirror allowlist.Validate.
      ["/v2/instances/i-1", "DELETE api.example.com/v2/**/i-1"],
      ["/v2/instances/i-1", "DELETE api.example.com/v2/inst**ces/i-1"],
      ["/v2/instances/i-1", "DELETE api.example.com/v2//instances/*"],
      ["/v2/instances/i-1", "DELETE api.example.com/v2/../instances/*"],
      ["/v2/instances/i-1", "DELETE api.example.com/v2/\x01/*"],
    ] as const) {
      assert.isUndefined(patternOf(path, askRule), `${path} under ${askRule}`)
    }
    assert.isUndefined(patternOf("/v2/instances/i-1", "WEBSOCKET api.example.com/v2/instances/*", "WEBSOCKET"))
  })

  it("offers only the exact request where the pattern does not hold, and nothing where scro cannot pin the request", () => {
    assert.deepStrictEqual(widthsOf(offered({})), ["exact", "rulePattern"])
    assert.deepStrictEqual(widthsOf(offered({ rule: "DELETE api.example.com/v2/instances/i-1" })), ["exact"])
    assert.deepStrictEqual(widthsOf(offered({ url: "https://api.example.com/v2/instances/a%2Fb" })), ["exact"])
    for (const sent of [
      { rule: null },
      { url: "https://api.example.com/v2/instances/*" },
      { headers: { "x-title": "x".repeat(2000) } },
      { url: `${instance}?q=${"x".repeat(5000)}` },
    ] satisfies ReadonlyArray<Sent>) {
      const intent = intentOf(sent)
      assert.isNull(routeGrantOffer(routeDefaultPolicy, intent))
      assert.isDefined(routeNoGrantReason(routeDefaultPolicy, intent))
    }
    assert.isUndefined(routeNoGrantReason(routeDefaultPolicy, intentOf({})))
  })

  it("offers none for a route whose target the gate reads or that hands out access, even under a wide rule", () => {
    for (const [method, url] of [
      ["DELETE", "https://api.tailscale.com/api/v2/device/n1"],
      ["POST", "https://api.tailscale.com/api/v2/device/n1/expire"],
      ["DELETE", "https://api.hetzner.cloud/v1/servers/42"],
      ["POST", "https://registry.npmjs.org/-/package/left-pad/trust"],
      ["DELETE", "https://registry.npmjs.org/-/package/left-pad/trust/t1"],
      ["POST", "https://api.polar.sh/v1/orders/00000000-0000-4000-8000-000000000001/finalize"],
      ["POST", "https://api.polar.sh/v1/refunds"],
      ["PUT", "https://registry.npmjs.org/left-pad"],
      ["DELETE", "https://registry.npmjs.org/left-pad/-rev/1-a"],
      ["POST", "https://upload.pypi.org/legacy/"],
      ["DELETE", "https://crates.io/api/v1/crates/left-pad/1.0.0/yank"],
      // Non-443 ports on ask-each-time hosts still require per-request approval.
      ["POST", "https://api.polar.sh:8443/v1/refunds"],
      ["PUT", "https://registry.npmjs.org:8443/left-pad"],
      ["POST", "https://upload.pypi.org:8443/legacy/"],
      ["DELETE", "https://crates.io:8443/api/v1/crates/left-pad/1.0.0/yank"],
    ] as const) {
      const sent = { method, url, rule: `* ${url.split("/")[2] ?? ""}/**` }
      assert.isNull(offered(sent), url)
      assert.strictEqual(routeNoGrantReason(routeDefaultPolicy, intentOf(sent)), "Each request to this route needs its own approval", url)
    }
  })

  it("never records secret-bearing headers or header newlines in intents and offers no grant for them", () => {
    for (const [name, secret] of [
      ["npm-otp", "654321"],
      ["NPM-OTP", "654321"],
      ["cf-preview-upload-config-token", "eyJ.secret.preview"],
      ["mcp-session-id", "sess-secret-value"],
      ["authorization", "Bearer secret-tok"],
      ["cookie", "sid=secret-cookie"],
      ["x-title", "line1\nopenai-project: forged"],
    ] as const) {
      const sent: Sent = { headers: { [name]: secret, "content-type": "application/json" } }
      const intent = intentOf(sent)
      assert.notInclude(Result.getOrThrow(canonicalJson(intent)), secret, name)
      assert.isNull(routeGrantOffer(routeDefaultPolicy, intent), name)
      assert.isDefined(routeNoGrantReason(routeDefaultPolicy, intent), name)
    }
  })

  it("pins if-none-match so create-only preconditions cannot be dropped under a grant", () => {
    const createOnly: Sent = {
      method: "PUT",
      url: instance,
      rule: "PUT api.example.com/v2/instances/*",
      body: "{}",
      headers: { "content-type": "application/json", "if-none-match": "*" },
    }
    for (const width of ["exact", "rulePattern"] as const) {
      const grant = grantOf(createOnly, width)
      assert.isTrue(covers(grant, createOnly), width)
      assert.isFalse(covers(grant, { ...createOnly, headers: { "content-type": "application/json" } }), `${width}: dropped if-none-match`)
      assert.isFalse(covers(grant, { ...createOnly, headers: { "content-type": "application/json", "if-none-match": '"v1"' } }), `${width}: changed if-none-match`)
    }
  })

  it("offers no grant for streamed requests whose body digest is absent, and never lets one ride a grant", () => {
    const streamed: Sent = { method: "POST", url: instance, rule: "POST api.example.com/v2/instances/*", bodyStreamed: true, bodyHmac: oneBody }
    const intent = intentOf(streamed)
    assert.isTrue(intent.facts.some((f) => f.key === unshownKey && f.value === "the body"))
    assert.isNull(routeGrantOffer(routeDefaultPolicy, intent))
    assert.isDefined(routeNoGrantReason(routeDefaultPolicy, intent))
    const buffered = grantOf({ method: "POST", url: instance, rule: "POST api.example.com/v2/instances/*", body: "{}", bodyHmac: oneBody }, "rulePattern")
    assert.isFalse(covers(buffered, streamed))
  })

  it("keeps offered group scopes within renderBounds.grantScope and accepted by checkedRouteGrant near the size limit", () => {
    const instanceId = `jwt:trust1:${"k".repeat(120)}`
    const groupId = instanceId
    // Probe queries around the 4 KiB grantScope boundary: every offered grant must pass checkedRouteGrant with and without groupId.
    let sawOfferedNearBoundary = false
    let sawUnofferedOverBoundary = false
    for (const qLen of [3500, 3600, 3650, 3700, 3750, 3800, 3850]) {
      const sent: Sent = { url: `${instance}?q=${"x".repeat(qLen)}`, instanceId }
      const intent = intentOf(sent)
      const offer = routeGrantOffer(routeDefaultPolicy, intent)
      const action = routeAskedAction(intent)
      if (action === undefined) return assert.fail("no action")
      if (offer === null) {
        sawUnofferedOverBoundary = true
        continue
      }
      if (qLen >= 3700) sawOfferedNearBoundary = true
      for (const choice of offer.choices) {
        const base = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(JSON.parse(choice.scope))
        for (const withGroup of [false, true]) {
          const scope = Schema.decodeUnknownSync(RouteGrantScope)({
            ...base,
            ...(withGroup ? { groupId } : {}),
            limit: { minutes: 60, uses: 10 },
          })
          const text = Result.getOrThrow(canonicalJson(scope))
          assert.isAtMost(utf8(text).length, renderBounds.grantScope, `qLen=${qLen} withGroup=${withGroup}`)
          const checked = checkedRouteGrant(
            routeDefaultPolicy,
            { agentId: intent.agentId, instanceId, action, bodyHmac: hmacOf(sent) },
            scope,
            text,
          )
          assert.isTrue(Result.isSuccess(checked), `qLen=${qLen} withGroup=${withGroup}: ${Result.isFailure(checked) ? checked.failure.message : ""}`)
        }
      }
    }
    assert.isTrue(sawOfferedNearBoundary, "expected at least one offered grant near the 4 KiB boundary")
    assert.isTrue(sawUnofferedOverBoundary, "expected oversized query to be omitted from offer")
  })

  it("offers none for an intent from before the targets a grant pins", () => {
    const intent = intentOf({})
    const [action] = intent.actions
    if (action === undefined) return assert.fail("no action")
    const { host, method, path } = action.targets
    const old: RouteIntent = { ...intent, actions: [{ ...action, targets: { ...(host === undefined ? {} : { host }), ...(method === undefined ? {} : { method }), ...(path === undefined ? {} : { path }) } }] }
    assert.isNull(routeGrantOffer(routeDefaultPolicy, old))
    assert.isFalse(routeLetsThrough(routeDefaultPolicy, old, [grantOf({}, "exact"), grantOf({}, "rulePattern")], now))
  })
})

describe("what a generic gate grant covers", () => {
  const sibling = "https://api.example.com/v2/instances/i-2"

  it("covers a sibling under rulePattern and only the one path under exact", () => {
    assert.isTrue(covers(grantOf({}, "rulePattern"), { url: sibling }))
    assert.isFalse(covers(grantOf({}, "exact"), { url: sibling }))
    assert.isTrue(covers(grantOf({}, "exact"), {}))
  })

  it("covers no request that differs in anything but the path", () => {
    const changed: Readonly<Record<string, Sent>> = {
      method: { method: "POST" },
      "rule, another method of it": { method: "GET", rule: "* api.example.com/v2/instances/*" },
      host: { url: "https://api2.example.com/v2/instances/i-1" },
      port: { url: "https://api.example.com:8443/v2/instances/i-1" },
      credential: { credential: "other-key" },
      agent: { agentId: "desktop" },
      rule: { rule: "DELETE api.example.com/v2/**" },
      "no rule": { rule: null },
      query: { url: `${instance}?force=true` },
      "empty query": { url: `${instance}?` },
      body: { body: "{}" },
      header: { headers: { "openai-project": "proj_other" } },
    }
    for (const width of ["exact", "rulePattern"] as const) {
      const grant = grantOf({}, width)
      for (const [name, sent] of Object.entries(changed)) assert.isFalse(covers(grant, sent), `${width}: ${name}`)
    }
  })

  it("pins the query, the headers and the body of a request that has them", () => {
    const sent: Sent = { method: "POST", url: `${instance}?mode=soft`, rule: "POST api.example.com/v2/instances/*", body: "{}", headers: { "content-type": "application/json", "if-match": "v1" } }
    for (const width of ["exact", "rulePattern"] as const) {
      const grant = grantOf(sent, width)
      assert.isTrue(covers(grant, sent))
      assert.isTrue(covers(grant, { ...sent, headers: { ...sent.headers, "user-agent": "curl/9", accept: "*/*" } }))
      assert.isFalse(covers(grant, { ...sent, bodyHmac: otherBody }), "another body")
      assert.isFalse(covers(grant, { method: "POST", url: `${instance}?mode=soft`, rule: "POST api.example.com/v2/instances/*", headers: { "content-type": "application/json", "if-match": "v1" } }), "no body")
      assert.isFalse(covers(grant, { ...sent, url: instance }), "no query")
      assert.isFalse(covers(grant, { ...sent, url: `${instance}?mode=hard` }), "another query")
      assert.isFalse(covers(grant, { ...sent, url: `${instance}?mode=soft&all=1` }), "a longer query")
      assert.isFalse(covers(grant, { ...sent, url: `${instance}?mode=soft#x` }), "a fragment")
      assert.isFalse(covers(grant, { ...sent, headers: { "content-type": "application/json" } }), "a header left out")
      assert.isFalse(covers(grant, { ...sent, headers: { "content-type": "text/plain", "if-match": "v1" } }), "another header value")
      const action = routeAskedAction(intentOf(sent))
      if (action === undefined) return assert.fail("no action")
      assert.isFalse(routeGrantCovers(routeDefaultPolicy, grant, { agentId: "laptop", action, now }), "a body HMAC the flow could not compute")
    }
  })

  it("takes no path that steps around the pattern", () => {
    const grant = grantOf({}, "rulePattern")
    for (const path of [
      "/v2/instances",
      "/v2/instances/",
      "/v2/instances/i-2/halt",
      "/v2/instances/i-2%2Fhalt",
      "/v2/instances/..%2Fdatabases",
      "/v2/instances/../databases",
      "/v2/instances/%2e%2e",
      "/v2/instances/*",
      "/v2/instances/%2A",
      "/v2/instances.json/i-2",
      "/V2/instances/i-2",
      "/v2//instances/i-2",
      "/v2/instances/i-2#x",
      "/v2/snapshots/i-2",
    ]) {
      assert.isFalse(covers(grant, { url: `https://api.example.com${path}` }), path)
    }
    const within = grantOf({ url: "https://api.example.com/v2/apps/app-7-eu", rule: "DELETE api.example.com/v2/apps/app-*-eu" }, "rulePattern")
    const app = (name: string) => covers(within, { url: `https://api.example.com/v2/apps/${name}`, rule: "DELETE api.example.com/v2/apps/app-*-eu" })
    assert.isTrue(app("app-8-eu"))
    for (const name of ["app-eu", "web-8-eu", "app-8-us", "xapp-8-eu"]) assert.isFalse(app(name), name)
    // `%C3%AB` decodes to `ë`, so it does not end in the pattern's `AB`.
    const suffix = "DELETE api.example.com/v2/apps/*AB"
    const ends = grantOf({ url: "https://api.example.com/v2/apps/xAB", rule: suffix }, "rulePattern")
    assert.isFalse(covers(ends, { url: "https://api.example.com/v2/apps/x%C3%AB", rule: suffix }))
  })

  it("covers no looked-up route a wide rule also matches", () => {
    const wide = "DELETE api.hetzner.cloud/v1/**"
    const grant = grantOf({ url: "https://api.hetzner.cloud/v1/volumes/7", rule: wide }, "rulePattern")
    assert.isTrue(covers(grant, { url: "https://api.hetzner.cloud/v1/volumes/8", rule: wide }))
    const servers: RouteGrant = { ...grant, scope: { ...grant.scope, path: "/v1/servers/*" } }
    assert.isFalse(covers(servers, { url: "https://api.hetzner.cloud/v1/servers/42", rule: wide }))
  })

  it("ends at its minutes or uses, and past the cap covers nothing", () => {
    const grant = grantOf({}, "exact")
    assert.isTrue(covers(grant, {}, now + 60 * 60_000 - 1))
    assert.isFalse(covers(grant, {}, now + 60 * 60_000))
    assert.isTrue(covers({ ...grant, used: 9 }, {}))
    assert.isFalse(covers({ ...grant, used: 10 }, {}))
    assert.isFalse(covers({ ...grant, scope: { ...grant.scope, limit: { minutes: 61, uses: 10 } } }, {}))
    assert.isFalse(covers({ ...grant, scope: { ...grant.scope, limit: { minutes: 60, uses: 11 } } }, {}))
    assert.isTrue(routeActionMeta.fixedCap)
  })

  it("keeps a group grant to its group", () => {
    const one = `fw:${"a".repeat(11)}:g_group1/m_one`
    const grant = grantOf({ instanceId: one }, "exact")
    const group: RouteGrant = { ...grant, scope: { ...grant.scope, groupId: `fw:${"a".repeat(11)}:g_group1` } }
    assert.isTrue(covers(group, { instanceId: `fw:${"a".repeat(11)}:g_group1/m_two` }))
    assert.isFalse(covers(group, { instanceId: `fw:${"a".repeat(11)}:g_group2/m_one` }))
    assert.isFalse(covers(group, {}))
    assert.isTrue(routeGrantContains(grant.scope, group.scope))
    assert.isFalse(routeGrantContains(group.scope, grant.scope))
  })
})

describe("signing and replacing a generic gate grant", () => {
  const signedAs = (sent: Sent, scope: RouteGrantScope) => {
    const intent = intentOf(sent)
    const action = routeAskedAction(intent)
    if (action === undefined) return assert.fail("no action")
    return Result.isSuccess(checkedRouteGrant(routeDefaultPolicy, { agentId: intent.agentId, instanceId: sent.instanceId, action, bodyHmac: hmacOf(sent) }, scope, Result.getOrThrow(canonicalJson(scope))))
  }

  it("refuses a scope other than the one offered", () => {
    const { scope } = grantOf({}, "rulePattern")
    assert.isTrue(signedAs({}, scope))
    const { rule: _rule, ...others } = scope
    const forged: ReadonlyArray<RouteGrantScope> = [
      { ...scope, path: "/v2/*/*" },
      { ...scope, path: "/v2/**" },
      { ...scope, path: "/v2/snapshots/*" },
      { ...scope, method: "POST" },
      { ...scope, host: "other.example.com" },
      { ...scope, credential: "other-key" },
      { ...others, rule: "DELETE api.example.com/**" },
      { ...scope, agentId: "desktop" },
      { ...scope, groupId: "fw:other" },
      { ...scope, query: "force=true" },
      { ...scope, bodyHmac: oneBody },
      { ...scope, width: "exact" },
      { ...scope, limit: { minutes: 61, uses: 1 } },
      { ...scope, limit: { minutes: 1, uses: 11 } },
    ]
    for (const wrong of forged) assert.isFalse(signedAs({}, wrong), JSON.stringify(wrong))
  })

  it("contains only what it covers", () => {
    const exact = grantOf({}, "exact").scope
    const pattern = grantOf({}, "rulePattern").scope
    assert.isTrue(routeGrantContains(pattern, exact))
    assert.isFalse(routeGrantContains(exact, pattern))
    assert.isFalse(routeGrantContains(pattern, { ...exact, path: "/v2/snapshots/s-1" }))
    assert.isFalse(routeGrantContains(pattern, { ...exact, bodyHmac: oneBody }))
    assert.isFalse(routeGrantContains(pattern, { ...exact, query: "force=true" }))
    assert.isFalse(routeGrantContains(pattern, { ...exact, credential: "other-key" }))
    assert.isFalse(routeGrantContains(pattern, { ...exact, rule: "DELETE api.example.com/**" }))
  })

  it("stays while the policy asks", () => {
    assert.isNull(routePolicyEnds(routeDefaultPolicy, intentOf({}), grantOf({}, "exact"), now))
    assert.isNull(routePolicyEnds(routeDefaultPolicy, intentOf({}), null, now))
    assert.strictEqual(routePolicyEnds({ rules: [], grantCaps: [{ action: "route.call", cap: "none" }] }, intentOf({}), grantOf({}, "exact"), now), "forbidden")
  })
})
