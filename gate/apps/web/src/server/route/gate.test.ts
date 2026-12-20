// The generic "route" gate through the authorize flow (docs/design/credential-prompts.md
// §6): Tailscale device delete holds 90 s,
// opens a "This request only" approval (no grant, no Stop asking), lets the
// approved request through once; failed lookups deny as unreviewable without
// opening an approval; Hetzner server delete flags the scro VM's own IP as
// danger; GET /api/policy?gate=route returns 404.
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema, renderBounds } from "@scro/core"
import { routeGateId, type RouteGateTypes, RouteLookupFailed, RouteResolver } from "@scro/core/route"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Schema } from "effect"
import { utf8 } from "../../../../../packages/core/src/digest"
import { approvalDetail, approve, begin, callFor, decode, newAuthenticator, ntfyUrl, pendingApprovals, queue, runOutHold, setUp, TestBrowser, TestWorld, vaultCall, worldLayer } from "../../../test/harness"
import type { ServedGate } from "../authorize/served-gate"
import { handlerFor } from "../authorize/flow"
import { anyGate, Gates, type GateServices } from "../gate-registry"
import { servedGates } from "../gates"
import { getPolicy } from "../policy/handlers"
import { routeGate } from "./gate"

const stamp = "aa".repeat(16)

const routeCall = (method: string, url: string, credentialId: string, askRule?: string, body = ""): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({ method, url, candidates: [credentialId], agentId: "zeppelin-claude", body }),
    gate: routeGateId,
    credential_stamps: { [credentialId]: stamp },
    ...(askRule === undefined ? {} : { ask_rule: askRule }),
  })

const makeTestRouteGate = (resolver: typeof RouteResolver.Service): ServedGate<RouteGateTypes, GateServices> => ({
  ...routeGate,
  withLookups: (effect) => Effect.provideService(effect, RouteResolver, resolver),
})

const layerWith = (testGate: ServedGate<RouteGateTypes, GateServices>, world = new TestWorld()) =>
  worldLayer(
    world,
    undefined,
    Layer.succeed(
      Gates,
      servedGates.map((g) => (g.id === routeGate.module.id ? anyGate(testGate) : g)),
    ),
  )

const decide = (testGate: ServedGate<RouteGateTypes, GateServices>, call: AuthorizeRequest, signal = new AbortController().signal) =>
  Effect.gen(function* () {
    const flow = handlerFor(testGate)
    const { outcome } = yield* flow.decide(call, signal)
    return yield* flow.answer(call, outcome)
  })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

describe("the generic route gate", () => {
  it.effect("holds a Tailscale device delete, offers no grant or stop-asking, and allows the approved request once", () => {
    const testGate = makeTestRouteGate(
      RouteResolver.of({
        fetch: (_cred, url) =>
          url === "https://api.tailscale.com/api/v2/device/nX7kq2CNTRL"
            ? Effect.succeed({
                status: 200,
                body: utf8(JSON.stringify({ id: "123", nodeId: "nX7kq2CNTRL", name: "bltest.tailnet.example", hostname: "bltest", addresses: ["100.88.12.7"], lastSeen: "2026-11-27T14:02:15Z" })),
              })
            : Effect.fail(new RouteLookupFailed({ detail: `unexpected ${url}` })),
        selfAddresses: Effect.succeed(["100.88.12.9"]),
      }),
    )
    const call = routeCall("DELETE", "https://api.tailscale.com/api/v2/device/nX7kq2CNTRL", "tailscale-p4m7c2xd", "DELETE api.tailscale.com/api/v2/device/*")
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(decide(testGate, call))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.isNotEmpty(id)
      yield* runOutHold()
      const refusal = yield* Fiber.join(held)
      assert.strictEqual(refusal.decision, "deny")
      if (refusal.decision === "deny") {
        assert.isTrue(refusal.pending_approval)
        assert.include(refusal.body, id)
      }

      const detail = yield* approvalDetail(browser, id)
      assert.isNull(detail.options)
      assert.strictEqual(detail.view[0]?.title, "Delete a Tailscale device")

      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.isNull(begun.success.model.grant)

      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const retry = yield* decide(testGate, call)
      assert.strictEqual(retry.decision, "allow")
      if (retry.decision === "allow") assert.strictEqual(retry.credential_id, "tailscale-p4m7c2xd")

      // A second delete is NOT covered by a grant: it opens a fresh approval.
      const aborted = new AbortController()
      aborted.abort()
      const second = yield* decide(testGate, call, aborted.signal)
      assert.strictEqual(second.decision, "deny")
      if (second.decision === "deny") assert.isTrue(second.pending_approval)
    }).pipe(Effect.provide(layerWith(testGate)))
  })

  it.effect("uses a system heading and quotes a printable route longer than the heading limit", () => {
    const world = new TestWorld()
    const testGate = makeTestRouteGate(RouteResolver.of({ fetch: () => Effect.die("no lookup"), selfAddresses: Effect.succeed([]) }))
    const path = `/v1/fixtures/${"x".repeat(renderBounds.title)}`
    const summary = `POST api.example.com${path}`
    const call = routeCall("POST", `https://api.example.com${path}`, "example-key")
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const aborted = new AbortController()
      aborted.abort()
      yield* decide(testGate, call, aborted.signal)
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.summary, summary)
      assert.strictEqual(detail.view[0]?.title, "API request")
      assert.isTrue(detail.view[0]?.items.some((item) => item.label === "Path" && item.style === "agent"))
      const reply = yield* vaultCall("approval.begin", { approval_id: id })
      assert.strictEqual(reply.status, 200)
      const { model } = yield* decode(Schema.Struct({ model: Schema.Struct({ view: Schema.Array(Schema.Struct({ title: Schema.String })) }) }))(reply)
      assert.strictEqual(model.view[0]?.title, "API request")
      assert.deepStrictEqual(world.sent.filter((request) => request.url === ntfyUrl).map((request) => request.body), [
        `API request: "${summary}"`,
      ])
    }).pipe(Effect.provide(layerWith(testGate, world)))
  })

  it.effect("keeps no body text, names the body before the tap, and a yes lets no other body through", () => {
    const testGate = makeTestRouteGate(RouteResolver.of({ fetch: () => Effect.die("no lookup"), selfAddresses: Effect.succeed([]) }))
    const post = (body: string) => routeCall("POST", "https://api.example.com/v1/members", "example-key", "POST api.example.com/v1/members", body)
    const ask = (body: string) =>
      Effect.gen(function* () {
        const aborted = new AbortController()
        aborted.abort()
        return yield* decide(testGate, post(body), aborted.signal)
      })
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* ask('{"role":"reader"}')
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.notInclude(detail.intent, "reader")
      assert.isTrue(detail.view[0]?.items.some((item) => item.label === "Not shown here"))
      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.notInclude(begun.success.model.signed.change, "reader")
      assert.include(begun.success.model.signed.change, '"value":"the body"')

      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* ask('{"role":"owner"}')).decision, "deny")
      assert.strictEqual((yield* decide(testGate, post('{"role":"reader"}'))).decision, "allow")
    }).pipe(Effect.provide(layerWith(testGate)))
  })

  it.effect("denies immediately without opening an approval when the resource lookup fails", () => {
    const testGate = makeTestRouteGate(
      RouteResolver.of({
        fetch: () => Effect.fail(new RouteLookupFailed({ detail: "proxy returned 502" })),
        selfAddresses: Effect.succeed([]),
      }),
    )
    const call = routeCall("DELETE", "https://api.tailscale.com/api/v2/device/nX7kq2CNTRL", "tailscale-p4m7c2xd", "DELETE api.tailscale.com/api/v2/device/*")
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const answer = yield* decide(testGate, call)
      assert.strictEqual(answer.decision, "deny")
      if (answer.decision === "deny") {
        assert.isFalse(answer.pending_approval)
        assert.include(answer.body, "cannot look up Tailscale device")
      }
      const q = yield* queue(browser)
      assert.deepStrictEqual(q.agents, [])
    }).pipe(Effect.provide(layerWith(testGate)))
  })

  it.effect("flags a Hetzner server whose IP matches the scro VM as danger and refuses GET /api/policy?gate=route", () => {
    const testGate = makeTestRouteGate(
      RouteResolver.of({
        fetch: () =>
          Effect.succeed({
            status: 200,
            body: utf8(
              JSON.stringify({
                server: {
                  id: 42,
                  name: "scro-host",
                  status: "running",
                  server_type: { name: "cx23" },
                  location: { name: "fsn1" },
                  public_net: { ipv4: { ip: "198.51.100.42" }, ipv6: null },
                },
              }),
            ),
          }),
        selfAddresses: Effect.succeed(["198.51.100.42"]),
      }),
    )
    const call = routeCall("DELETE", "https://api.hetzner.cloud/v1/servers/42", "hetzner-cloud-k3n9x2ab", "DELETE api.hetzner.cloud/v1/servers/*")
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const aborted = new AbortController()
      aborted.abort()
      const answer = yield* decide(testGate, call, aborted.signal)
      assert.strictEqual(answer.decision, "deny")
      if (answer.decision === "deny") assert.isTrue(answer.pending_approval, answer.body)
      const [id = ""] = yield* pendingApprovals(browser)
      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      const selfCtx = begun.success.model.context.find((c) => c.label === "The scro VM's server")
      assert.strictEqual(selfCtx?.tone, "danger")

      const policyReply = yield* browser.get(getPolicy, "/api/policy?gate=route")
      assert.strictEqual(policyReply.status, 404)
    }).pipe(Effect.provide(layerWith(testGate)))
  })
})
