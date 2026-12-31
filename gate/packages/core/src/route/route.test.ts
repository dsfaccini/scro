/**
 * Tests for the generic `"route"` gate (`docs/design/credential-prompts.md`
 * §6): Tailscale device delete/expire,
 * Hetzner Cloud server delete, self-address danger check, unreviewable on
 * lookup failure, and custom ask-rule requests.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { Base64Url } from "effect/encoding"
import { utf8 } from "../digest"
import { canonicalJson } from "../intent"
import { evaluateWith } from "../policy"
import { decodeRenderModel } from "../render-model"
import { unshownKey } from "../unshown"
import {
  buildRouteIntent,
  classifyRoute,
  gatherRouteIntent,
  routeApprovalContext,
  routeDefaultPolicy,
  routeIntentSummary,
  RouteLookupFailed,
  routePolicyRules,
  routePresenter,
  RouteResolver,
  routeStandingDenyKey,
} from "./index"

const callOf = (method: string, url: string, askRule?: string): AuthorizeRequest => ({
  request_id: "req_1",
  gate: "route",
  agent_id: "zeppelin-claude",
  agent_addr: "198.51.100.7",
  credential_ids: ["tailscale-p4m7c2xd"],
  credential_stamps: { "tailscale-p4m7c2xd": "a".repeat(32) },
  method,
  url,
  headers: {},
  body_b64: "",
  body_truncated: false,
  body_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  signing: null,
  ...(askRule === undefined ? {} : { ask_rule: askRule }),
})

describe("generic route gate", () => {
  it.effect("looks up a Tailscale device on DELETE and flags the scro VM's node as danger", () =>
    Effect.gen(function* () {
      const call = callOf("DELETE", "https://api.tailscale.com/api/v2/device/nX7kq2CNTRL", "DELETE api.tailscale.com/api/v2/device/*")
      const classified = yield* classifyRoute(call)
      const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      assert.strictEqual(decision.mode, "ask")

      const resolver = RouteResolver.of({
        fetch: (_cred, url) => {
          assert.strictEqual(url, "https://api.tailscale.com/api/v2/device/nX7kq2CNTRL")
          return Effect.succeed({
            status: 200,
            body: utf8(
              JSON.stringify({
                id: "123",
                nodeId: "nX7kq2CNTRL",
                name: "bltest.tailnet.example",
                hostname: "bltest",
                addresses: ["100.88.12.7", "fd7a:115c:a1e0::5a01:c07"],
                lastSeen: "2026-11-27T14:02:15Z",
              }),
            ),
          })
        },
        selfAddresses: Effect.succeed(["100.88.12.7"]),
      })

      const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
      assert.deepStrictEqual(gathered.unreviewable, [])
      const intent = buildRouteIntent({
        call,
        url: classified.url,
        decision,
        gathered,
        credential: { id: "tailscale-p4m7c2xd" },
        bodyHmac: "1".repeat(64),
      })
      assert.strictEqual(routeIntentSummary(intent), "delete Tailscale device bltest")
      const sections = routePresenter.approval(intent)
      assert.strictEqual(sections[0]?.title, "Delete a Tailscale device")
      assert.strictEqual(sections[0]?.items.find((i) => i.label === "The scro VM's node")?.ref, "/facts/6/value")
      const ctx = routeApprovalContext(intent)
      assert.strictEqual(ctx.length, 1)
      assert.strictEqual(ctx[0]?.tone, "danger")
    }),
  )

  it.effect("marks Tailscale device delete unreviewable when the lookup fails", () =>
    Effect.gen(function* () {
      const call = callOf("DELETE", "https://api.tailscale.com/api/v2/device/nX7kq2CNTRL")
      const classified = yield* classifyRoute(call)
      const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      const resolver = RouteResolver.of({
        fetch: () => Effect.fail(new RouteLookupFailed({ detail: "upstream timeout" })),
        selfAddresses: Effect.succeed([]),
      })
      const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
      assert.strictEqual(gathered.unreviewable.length, 1)
      assert.include(gathered.unreviewable[0] ?? "", "cannot look up Tailscale device")
    }),
  )

  it.effect("looks up a Hetzner Cloud server on DELETE and shows server details", () =>
    Effect.gen(function* () {
      const call = callOf("DELETE", "https://api.hetzner.cloud/v1/servers/42", "DELETE api.hetzner.cloud/v1/servers/*")
      const classified = yield* classifyRoute(call)
      const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      const resolver = RouteResolver.of({
        fetch: (_cred, url) => {
          assert.strictEqual(url, "https://api.hetzner.cloud/v1/servers/42")
          return Effect.succeed({
            status: 200,
            body: utf8(
              JSON.stringify({
                server: {
                  id: 42,
                  name: "bltest-vm",
                  status: "running",
                  server_type: { name: "cx23" },
                  location: { name: "fsn1" },
                  public_net: { ipv4: { ip: "198.51.100.42" }, ipv6: null },
                },
              }),
            ),
          })
        },
        selfAddresses: Effect.succeed(["203.0.113.1"]),
      })
      const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
      assert.deepStrictEqual(gathered.unreviewable, [])
      const intent = buildRouteIntent({
        call,
        url: classified.url,
        decision,
        gathered,
        credential: { id: "hetzner-cloud-k3n9x2ab" },
        bodyHmac: "1".repeat(64),
      })
      assert.strictEqual(routeIntentSummary(intent), "delete Hetzner server bltest-vm")
      const sections = routePresenter.approval(intent)
      assert.strictEqual(sections[0]?.title, "Delete a Hetzner server")
      assert.deepStrictEqual(routeApprovalContext(intent), [])
    }),
  )

  it.effect("handles custom ask rules without a lookup", () =>
    Effect.gen(function* () {
      const call = callOf("DELETE", "https://api.example.com/v1/items/9", "DELETE api.example.com/v1/items/*")
      const classified = yield* classifyRoute(call)
      const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      const resolver = RouteResolver.of({
        fetch: () => Effect.die("custom ask rule must not fetch"),
        selfAddresses: Effect.succeed([]),
      })
      const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
      assert.deepStrictEqual(gathered.unreviewable, [])
      const intent = buildRouteIntent({
        call,
        url: classified.url,
        decision,
        gathered,
        credential: { id: "example-key" },
        bodyHmac: "1".repeat(64),
      })
      assert.strictEqual(routeIntentSummary(intent), "DELETE api.example.com/v1/items/9")
      const sections = routePresenter.approval(intent)
      assert.strictEqual(sections[0]?.title, "DELETE request")
      assert.strictEqual(sections[0]?.items.find((i) => i.label === "Host")?.style, "code")
      assert.strictEqual(sections[0]?.items.find((i) => i.label === "Path")?.style, "code")
      const stored = { ...intent, facts: intent.facts.map((fact) => fact.key === "route:title" ? { ...fact, value: routeIntentSummary(intent) } : fact) }
      assert.strictEqual(routePresenter.approval(stored)[0]?.title, "DELETE request")
      assert.strictEqual(
        routePresenter.approval({ ...intent, request: { ...intent.request, method: "get" } })[0]?.title,
        "GET request",
      )
      assert.strictEqual(
        routePresenter.approval({ ...intent, request: { ...intent.request, method: "BAD METHOD\n" } })[0]?.title,
        "API request",
      )
    }),
  )

  /** The intent of `call`, a request to a route the gate looks nothing up for. */
  const intentOf = (call: AuthorizeRequest) =>
    Effect.gen(function* () {
      const classified = yield* classifyRoute(call)
      const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      const resolver = RouteResolver.of({ fetch: () => Effect.die("no lookup"), selfAddresses: Effect.succeed([]) })
      const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
      return buildRouteIntent({ call, url: classified.url, decision, gathered, credential: { id: "example-key" }, bodyHmac: "1".repeat(64) })
    })

  const posts = (body: Uint8Array | string, truncated = false): AuthorizeRequest => ({
    ...callOf("POST", "https://api.example.com/v1/items?notify=all"),
    body_b64: Base64Url.encode(body),
    body_truncated: truncated,
  })

  it.effect("names the body as not shown, keeps none of it, and shows the address with its query", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(posts('{"role":"owner","password":12345678}'))
      assert.deepStrictEqual(intent.agentText, [])
      const text = Result.getOrThrow(canonicalJson(intent))
      assert.notInclude(text, "owner")
      assert.notInclude(text, "12345678")
      const named = intent.facts.findIndex((f) => f.key === unshownKey)
      assert.deepStrictEqual(intent.facts[named], { key: unshownKey, label: "Not shown here", value: "the body", code: false })
      const [hero, request, ...rest] = routePresenter.approval(intent)
      // The vault page shows the first section before the tap.
      assert.deepInclude(hero?.items ?? [], { label: "Not shown here", ref: `/facts/${named}/value`, style: "plain" })
      assert.isEmpty(rest)
      // The title leaves the query out, so the address as sent sits in the first section.
      assert.deepInclude(hero?.items ?? [], { label: "URL as sent", ref: "/request/sentUrl", style: "code" })
      assert.isFalse(request?.items.some((i) => i.ref === "/request/sentUrl"))
      assert.strictEqual(intent.request.sentUrl, "https://api.example.com/v1/items?notify=all")
      assert.deepStrictEqual(
        routeApprovalContext(intent).map((c) => `${c.tone}: ${c.label}: ${c.text}`),
        ["warning: Not shown here: Approving sends the body unseen."],
      )
    }),
  )

  it.effect("names no body for a request without one", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(posts(""))
      assert.isFalse(intent.facts.some((f) => f.key === unshownKey))
      assert.deepStrictEqual(routeApprovalContext(intent), [])
    }),
  )

  it.effect("names a body that is not text, arrived cut, or that the gate does not get", () =>
    Effect.gen(function* () {
      for (const call of [posts(Uint8Array.of(0x1f, 0x8b, 0x08, 0xff)), posts("short", true), posts("", true)]) {
        const intent = yield* intentOf(call)
        assert.deepStrictEqual(
          intent.facts.filter((f) => f.key === unshownKey).map((f) => f.value),
          ["the body"],
        )
        assert.deepStrictEqual(intent.agentText, [])
      }
    }),
  )

  it.effect("keeps its view within the render model's bounds", () =>
    Effect.gen(function* () {
      const path = "/v1/items".repeat(20)
      for (const call of [posts("a".repeat(65_536)), posts("\u0001\n\"".repeat(20_000)), callOf("POST", `https://api.example.com${path}`)]) {
        const intent = yield* intentOf(call)
        const model = decodeRenderModel({
          v: 1,
          gate: "route",
          ceremony: "approval",
          request_id: `req_${"a".repeat(22)}`,
          signed: { change: Result.getOrThrow(canonicalJson(intent)), nonce: "A".repeat(43) },
          view: routePresenter.approval(intent),
          context: routeApprovalContext(intent),
          grant: null,
        })
        assert.isTrue(Result.isSuccess(model), Result.isFailure(model) ? model.failure : "")
      }
    }),
  )

  describe("the request path", () => {
    const resolver = RouteResolver.of({
      fetch: (_cred, url) =>
        url === "https://api.tailscale.com/api/v2/device/n1"
          ? Effect.succeed({ status: 200, body: utf8(JSON.stringify({ nodeId: "n1", hostname: "scro", addresses: ["100.88.12.7"] })) })
          : url === "https://api.hetzner.cloud/v1/servers/42"
            ? Effect.succeed({ status: 200, body: utf8(JSON.stringify({ server: { id: 42, name: "scro", public_net: { ipv4: { ip: "100.88.12.7" }, ipv6: null } } })) })
            : Effect.fail(new RouteLookupFailed({ detail: `unexpected ${url}` })),
      selfAddresses: Effect.succeed(["100.88.12.7"]),
    })

    /** What the gate makes of a call: the refusal, or the scro VM fact (the failed lookup) and the standing deny's key. */
    const outcomeOf = (method: string, url: string) =>
      Effect.gen(function* () {
        const call = callOf(method, url)
        const classified = yield* Effect.result(classifyRoute(call))
        if (Result.isFailure(classified)) return { refused: classified.failure.message }
        const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.success.actions })
        assert.strictEqual(decision.mode, "ask", url)
        const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
        return {
          self: gathered.facts.find((f) => f.key.endsWith(":self"))?.value,
          unreviewable: gathered.unreviewable,
          key: routeStandingDenyKey(call.agent_id, classified.success.actions),
          path: classified.success.actions[0]?.targets.path,
        }
      })

    for (const [method, host, path] of [
      ["DELETE", "api.tailscale.com", "/api/v2/device/n1"],
      ["POST", "api.tailscale.com", "/api/v2/device/n1/expire"],
      ["DELETE", "api.hetzner.cloud", "/v1/servers/42"],
    ] as const) {
      it.effect(`looks up the target of ${method} ${host}${path} in every spelling it takes, under one standing deny`, () =>
        Effect.gen(function* () {
          const plain = yield* outcomeOf(method, `https://${host}${path}`)
          assert.deepInclude(plain, { self: "yes", unreviewable: [], path })
          const spelled = [`${path}/`, path.replace("/device", "/Device"), path.replace("/servers", "/SERVERS")]
          for (let i = 0; i < path.length; i++) {
            const c = path[i] ?? ""
            if (c !== "/") spelled.push(`${path.slice(0, i)}%${c.charCodeAt(0).toString(16)}${path.slice(i + 1)}`)
          }
          for (const p of spelled) assert.deepStrictEqual(yield* outcomeOf(method, `https://${host}${p}`), plain, p)
        }),
      )

      it.effect(`refuses ${method} ${host}${path} where its path or its target does not read`, () =>
        Effect.gen(function* () {
          for (const p of [path.replace("/", "//"), `${path}//`, path.replace(/\/(?=[^/]*$)/, "//"), `${path}%FF`]) {
            const outcome = yield* outcomeOf(method, `https://${host}${p}`)
            assert.include(outcome.refused ?? "", "Send the request again with single slashes in its path", p)
          }
        }),
      )
    }

    it.effect("denies a delete whose device id it cannot look up", () =>
      Effect.gen(function* () {
        for (const id of ["n1%20", "n1.json", "n1%3Fx", "n1%2Fx"]) {
          const outcome = yield* outcomeOf("DELETE", `https://api.tailscale.com/api/v2/device/${id}`)
          assert.strictEqual(outcome.unreviewable?.length, 1, id)
        }
        // An ask rule's literal also holds its suffixed form, so the gate looks the device up there too.
        assert.strictEqual((yield* outcomeOf("POST", "https://api.tailscale.com/api/v2/device/n1/expire.json")).self, "yes")
      }),
    )

    it.effect("shows any other path in one spelling", () =>
      Effect.gen(function* () {
        const pathOf = (path: string) => Effect.map(outcomeOf("DELETE", `https://api.example.com:8443${path}`), (o) => o.path)
        assert.strictEqual(yield* pathOf("/v1/%69tems/a%3Ab%40c/"), "/v1/items/a:b@c")
        assert.strictEqual(yield* pathOf("/v1/a%20b/%3Fx%23/d%2Fe/%C3%A9"), "/v1/a%20b/%3Fx%23/d%2Fe/%C3%A9")
        assert.strictEqual(yield* pathOf("/"), "/")
      }),
    )
  })
})

describe("Polar lookups", () => {
  const gather = (method: string, path: string, answers: Readonly<Record<string, unknown>>) =>
    Effect.gen(function* () {
      const call: AuthorizeRequest = { ...callOf(method, `https://api.polar.sh${path}`), credential_ids: ["polar-k3n9x2ab"] }
      const classified = yield* classifyRoute(call)
      const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
      const read: Array<string> = []
      const resolver = RouteResolver.of({
        fetch: (_cred, url) => {
          const asked = url.replace("https://api.polar.sh", "")
          read.push(asked)
          const answer = answers[asked]
          return Effect.succeed({ status: answer === undefined ? 404 : 200, body: utf8(JSON.stringify(answer ?? {})) })
        },
        selfAddresses: Effect.succeed([]),
      })
      const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, resolver))
      const intent = buildRouteIntent({ call, url: classified.url, decision, gathered, credential: { id: "polar-k3n9x2ab" }, bodyHmac: "1".repeat(64) })
      const facts = Object.fromEntries(gathered.facts.map((f) => [f.label, f.value]))
      return { gathered, intent, facts, read }
    })

  const ada = { name: "Ada", email: "ada@example.com" }

  it.effect("shows the order a finalize charges", () =>
    Effect.gen(function* () {
      const { intent, facts, gathered } = yield* gather("POST", "/v1/orders/ord_1/finalize", {
        "/v1/orders/ord_1": { total_amount: 1250, due_amount: 1250, currency: "usd", status: "draft", description: "Pro\nplan", customer: ada },
      })
      assert.deepStrictEqual(gathered.unreviewable, [])
      assert.strictEqual(routeIntentSummary(intent), "charge Polar order of 12.50 USD for Ada")
      assert.strictEqual(facts["Description"], "Pro plan")
      assert.notProperty(facts, "Amount due")
      const sections = routePresenter.approval(intent)
      assert.strictEqual(sections[0]?.title, "Charge a Polar order")
      assert.isDefined(sections[0]?.items.find((i) => i.label === "Customer from Polar"))
    }),
  )

  it.effect("formats a currency without decimals, and reads a subscription and a dispute", () =>
    Effect.gen(function* () {
      const revoke = yield* gather("DELETE", "/v1/subscriptions/sub_1", {
        "/v1/subscriptions/sub_1": { amount: 900, currency: "jpy", recurring_interval: "month", customer: ada, product: { name: "Pro" } },
      })
      assert.strictEqual(revoke.facts["Price"], "900 JPY every month")
      assert.strictEqual(revoke.facts["Product"], "Pro")
      const accept = yield* gather("POST", "/v1/disputes/dp_1/accept", {
        "/v1/disputes/dp_1": { amount: 500, tax_amount: 100, currency: "huf", reason: "fraudulent", evidence_due_by: null, customer: ada },
      })
      assert.strictEqual(routeIntentSummary(accept.intent), "accept Polar dispute of 6.00 HUF from Ada")
      assert.strictEqual(accept.facts["Tax included"], "1.00 HUF")
    }),
  )

  it.effect("reads a deleted customer's subscriptions too, by external id", () =>
    Effect.gen(function* () {
      const { facts, read } = yield* gather("DELETE", "/v1/customers/external/u-9", {
        "/v1/customers/external/u-9": ada,
        "/v1/customers/external/u-9/state": { active_subscriptions: [{ amount: 1000, currency: "usd", recurring_interval: "year" }] },
      })
      assert.deepStrictEqual(read, ["/v1/customers/external/u-9", "/v1/customers/external/u-9/state"])
      assert.strictEqual(facts["Active subscriptions"], "10.00 USD")
    }),
  )

  it.effect("names a product, benefit, discount, meter and checkout link", () =>
    Effect.gen(function* () {
      const cases = [
        ["PATCH", "/v1/products/p1", { name: "Pro", prices: [{ amount_type: "fixed", price_amount: 2000, price_currency: "usd" }] }, "change Polar product Pro"],
        ["POST", "/v1/products/p1/benefits", { name: "Pro" }, "replace the benefits of Polar product Pro"],
        ["DELETE", "/v1/benefits/b1", { description: "Discord access", type: "discord" }, "delete Polar benefit Discord access"],
        ["PATCH", "/v1/discounts/d1", { name: "Launch", basis_points: 2500 }, "change Polar discount Launch"],
        ["PATCH", "/v1/meters/m1", { name: "Tokens" }, "change Polar meter Tokens"],
        ["DELETE", "/v1/checkout-links/l1", { label: null, products: [{ name: "Pro" }] }, "delete Polar checkout link Pro"],
      ] as const
      for (const [method, path, answer, summary] of cases) {
        const { intent } = yield* gather(method, path, { [path.replace(/\/benefits$/, "")]: answer })
        assert.strictEqual(routeIntentSummary(intent), summary)
      }
    }),
  )

  it.effect("denies an ask whose item it cannot read", () =>
    Effect.gen(function* () {
      const { gathered } = yield* gather("POST", "/v1/orders/ord_2/finalize", {})
      assert.deepStrictEqual(gathered.unreviewable, ["cannot look up Polar order ord_2: Polar answered 404"])
    }),
  )

  it.effect("shows the path alone for an ask with no item", () =>
    Effect.gen(function* () {
      const create = yield* gather("POST", "/v1/discounts/", {})
      assert.deepStrictEqual(create.read, [])
      assert.strictEqual(routeIntentSummary(create.intent), "POST api.polar.sh/v1/discounts")
    }),
  )
})

describe("npm trusted publisher routes", () => {
  const noFetchResolver = RouteResolver.of({
    fetch: () => Effect.die("npm trusted publisher route must not fetch"),
    selfAddresses: Effect.succeed([]),
  })

  it.effect("warns with danger context on POST /-/package/*/trust for unscoped, encoded scoped, split scoped and suffixed paths", () =>
    Effect.gen(function* () {
      for (const [path, wantPkg] of [
        ["/-/package/left-pad/trust", "left-pad"],
        ["/-/package/@acme%2fweb/trust", "@acme/web"],
        ["/-/package/@acme/web/trust", "@acme/web"],
        ["/-/package/@acme%2fweb/trust.json", "@acme/web"],
      ] as const) {
        const call: AuthorizeRequest = {
          ...callOf("POST", `https://registry.npmjs.org${path}`, "POST registry.npmjs.org/-/package/*/trust"),
          credential_ids: ["npm-k3n9x2ab"],
          body_b64: Base64Url.encode(utf8('{"type":"github"}')),
        }
        const classified = yield* classifyRoute(call)
        const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
        const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, noFetchResolver))
        assert.deepStrictEqual(gathered.unreviewable, [])
        const intent = buildRouteIntent({
          call,
          url: classified.url,
          decision,
          gathered,
          credential: { id: "npm-k3n9x2ab" },
          bodyHmac: "1".repeat(64),
        })
        assert.strictEqual(routeIntentSummary(intent), `add an npm trusted publisher for ${wantPkg}`)
        const sections = routePresenter.approval(intent)
        assert.strictEqual(sections[0]?.title, "Add an npm trusted publisher")
        const ctx = routeApprovalContext(intent)
        assert.isTrue(
          ctx.some((c) => c.tone === "danger" && c.label === "Trusted publisher bypasses scro" && c.text.includes("OIDC token")),
          path,
        )
        const model = decodeRenderModel({
          v: 1,
          gate: "route",
          ceremony: "approval",
          request_id: `req_${"b".repeat(22)}`,
          signed: { change: Result.getOrThrow(canonicalJson(intent)), nonce: "A".repeat(43) },
          view: sections,
          context: ctx,
          grant: null,
        })
        assert.isTrue(Result.isSuccess(model), Result.isFailure(model) ? model.failure : "")
      }
    }),
  )

  it.effect("names package and publisher id on DELETE /-/package/*/trust/*", () =>
    Effect.gen(function* () {
      for (const [path, wantPkg, wantId] of [
        ["/-/package/@acme%2fweb/trust/t1", "@acme/web", "t1"],
        ["/-/package/@acme/web/trust/t2", "@acme/web", "t2"],
      ] as const) {
        const call: AuthorizeRequest = {
          ...callOf("DELETE", `https://registry.npmjs.org${path}`, "DELETE registry.npmjs.org/-/package/*/trust/*"),
          credential_ids: ["npm-k3n9x2ab"],
        }
        const classified = yield* classifyRoute(call)
        const decision = evaluateWith(routePolicyRules, routeDefaultPolicy, { agentId: call.agent_id, actions: classified.actions })
        const gathered = yield* gatherRouteIntent(call, decision).pipe(Effect.provideService(RouteResolver, noFetchResolver))
        const intent = buildRouteIntent({
          call,
          url: classified.url,
          decision,
          gathered,
          credential: { id: "npm-k3n9x2ab" },
          bodyHmac: "1".repeat(64),
        })
        assert.strictEqual(routeIntentSummary(intent), `remove an npm trusted publisher for ${wantPkg}`)
        assert.strictEqual(routePresenter.approval(intent)[0]?.title, "Remove an npm trusted publisher")
        assert.strictEqual(gathered.facts.find((f) => f.key === "npm:trust_id")?.value, wantId)
        assert.deepStrictEqual(routeApprovalContext(intent), [])
      }
    }),
  )
})
