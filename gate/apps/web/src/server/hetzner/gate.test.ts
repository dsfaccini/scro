// The Hetzner Cloud gate through the authorize flow:
// - DELETE /v1/servers/{id} looks up the server name, holds 90 s, offers a
//   grant "deletes of <name>" and "stop asking for <name>";
// - approving with the grant allows a later DELETE of a DIFFERENT server id
//   that has the same server name (re-created test server), while another
//   server name still asks;
// - PUT /v1/servers/{id} that changes the name asks with no grant or
//   stop-asking (preventing renaming a kept server to a granted test name),
//   while a label-only PUT is allowed;
// - a failed lookup denies as unreviewable without opening an approval or
//   grant;
// - self-address match flags a danger context line, and GET /api/policy?gate=hetzner works.
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema, intentBodyHmac, unshownLimit } from "@scro/core"
import { hetznerGateId, type HetznerGateTypes, HetznerLookupFailed, HetznerResolver } from "@scro/core/hetzner"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Fiber, Layer, Schema } from "effect"
import { utf8 } from "../../../../../packages/core/src/digest"
import {
  approvalDetail,
  approve,
  begin,
  callFor,
  newAuthenticator,
  pendingApprovals,
  queue,
  runOutHold,
  setUp,
  signDraft,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { stopAskingRoute } from "../approvals/handlers"
import type { ServedGate } from "../authorize/served-gate"
import { handlerFor } from "../authorize/flow"
import { anyGate, Gates, type GateServices } from "../gate-registry"
import { servedGates } from "../gates"
import { getPolicy } from "../policy/handlers"
import { hetznerGate } from "./gate"

const stamp = "bb".repeat(16)
const credId = "hetzner-cloud-k3n9x2ab"

const hetznerCall = (method: string, url: string, body = ""): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({ method, url, body, candidates: [credId], agentId: "zeppelin-claude" }),
    gate: hetznerGateId,
    credential_stamps: { [credId]: stamp },
  })

const serverJson = (id: number, name: string, ip = "198.51.100.42") =>
  utf8(
    JSON.stringify({
      server: {
        id,
        name,
        status: "running",
        server_type: { name: "cx23" },
        location: { name: "fsn1" },
        public_net: { ipv4: { ip }, ipv6: null },
      },
    }),
  )

const makeTestHetznerGate = (resolver: typeof HetznerResolver.Service): ServedGate<HetznerGateTypes, GateServices> => ({
  ...hetznerGate,
  withLookups: (effect) => Effect.provideService(effect, HetznerResolver, resolver),
})

const layerWith = (testGate: ServedGate<HetznerGateTypes, GateServices>) =>
  worldLayer(
    new TestWorld(),
    undefined,
    Layer.succeed(
      Gates,
      servedGates.map((g) => (g.id === hetznerGate.module.id ? anyGate(testGate) : g)),
    ),
  )

const decide = (testGate: ServedGate<HetznerGateTypes, GateServices>, call: AuthorizeRequest, signal = new AbortController().signal) =>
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

describe("the Hetzner Cloud gate", () => {
  it.effect("offers grant by server name and covers a re-created server id with the same name while another server still asks", () => {
    const testGate = makeTestHetznerGate(
      HetznerResolver.of({
        fetch: (_cred, url) => {
          if (url === "https://api.hetzner.cloud/v1/servers/42") return Effect.succeed({ status: 200, body: serverJson(42, "bltest-vm") })
          if (url === "https://api.hetzner.cloud/v1/servers/99") return Effect.succeed({ status: 200, body: serverJson(99, "bltest-vm") })
          if (url === "https://api.hetzner.cloud/v1/servers/77") return Effect.succeed({ status: 200, body: serverJson(77, "prod-vm") })
          return Effect.fail(new HetznerLookupFailed({ detail: `unexpected ${url}` }))
        },
        selfAddresses: Effect.succeed(["203.0.113.1"]),
      }),
    )
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      // Non-delete API calls pass immediately.
      const list = yield* decide(testGate, hetznerCall("GET", "https://api.hetzner.cloud/v1/servers"))
      assert.strictEqual(list.decision, "allow")

      // First delete holds and opens approval offering grant + stop asking.
      const del1 = hetznerCall("DELETE", "https://api.hetzner.cloud/v1/servers/42")
      const held = yield* Effect.forkChild(decide(testGate, del1))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const refusal = yield* Fiber.join(held)
      assert.strictEqual(refusal.decision, "deny")
      if (refusal.decision === "deny") {
        assert.isTrue(refusal.pending_approval)
        assert.include(refusal.body, "scro_approval_pending")
      }

      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.view[0]?.title, "Delete a Hetzner server")
      assert.isNotNull(detail.options?.forAWhile)
      assert.strictEqual(detail.options?.stopAsking?.reaches.length, 1)
      assert.strictEqual(detail.options?.stopAsking?.reaches[0]?.chip, "bltest-vm")

      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.deepStrictEqual(begun.success.model.grant?.choices.map((c) => c.width), ["server"])

      // Approve with a grant for deletes of bltest-vm.
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 60, uses: 10, width: "server" })).status, 200)

      // Deleting a re-created server (new id 99, same name bltest-vm) goes through under the grant!
      const del2 = yield* decide(testGate, hetznerCall("DELETE", "https://api.hetzner.cloud/v1/servers/99"))
      assert.strictEqual(del2.decision, "allow")

      // Deleting a different server (id 77, prod-vm) is NOT covered by the grant and asks.
      const aborted = new AbortController()
      aborted.abort()
      const delProd = yield* decide(testGate, hetznerCall("DELETE", "https://api.hetzner.cloud/v1/servers/77"), aborted.signal)
      assert.strictEqual(delProd.decision, "deny")
      if (delProd.decision === "deny") assert.isTrue(delProd.pending_approval)
    }).pipe(Effect.provide(layerWith(testGate)))
  })

  it.effect("stop-asking signs a rule for server.delete on <name> and allows future deletes of that name", () => {
    const testGate = makeTestHetznerGate(
      HetznerResolver.of({
        fetch: (_cred, url) => {
          if (url === "https://api.hetzner.cloud/v1/servers/42") return Effect.succeed({ status: 200, body: serverJson(42, "bltest-vm") })
          if (url === "https://api.hetzner.cloud/v1/servers/100") return Effect.succeed({ status: 200, body: serverJson(100, "bltest-vm") })
          return Effect.fail(new HetznerLookupFailed({ detail: `unexpected ${url}` }))
        },
        selfAddresses: Effect.succeed([]),
      }),
    )
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const aborted = new AbortController()
      aborted.abort()
      const first = yield* decide(testGate, hetznerCall("DELETE", "https://api.hetzner.cloud/v1/servers/42"), aborted.signal)
      assert.strictEqual(first.decision, "deny")
      if (first.decision === "deny") assert.isTrue(first.pending_approval, first.body)
      const [id = ""] = yield* pendingApprovals(browser)

      const stop = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "resource" })
      assert.strictEqual(stop.status, 200)
      const signed = yield* signDraft(phone, stop, true)
      assert.strictEqual(signed.status, 200)

      // Policy now allows deleting any future server named bltest-vm directly.
      const delNext = yield* decide(testGate, hetznerCall("DELETE", "https://api.hetzner.cloud/v1/servers/100"))
      assert.strictEqual(delNext.decision, "allow")

      // Policy API serves gate=hetzner.
      const policyReply = yield* browser.get(getPolicy, "/api/policy?gate=hetzner")
      assert.strictEqual(policyReply.status, 200)
    }).pipe(Effect.provide(layerWith(testGate)))
  })

  it.effect("asks on PUT rename with no grant/stop-asking and flags self-address danger, allows label-only PUT, and denies failed lookup unreviewable", () => {
    const testGate = makeTestHetznerGate(
      HetznerResolver.of({
        fetch: (_cred, url) => {
          if (url === "https://api.hetzner.cloud/v1/servers/77") return Effect.succeed({ status: 200, body: serverJson(77, "prod-vm", "198.51.100.77") })
          return Effect.fail(new HetznerLookupFailed({ detail: "proxy returned 502" }))
        },
        selfAddresses: Effect.succeed(["198.51.100.77"]),
      }),
    )
    return Effect.gen(function* () {
      const { browser } = yield* signedIn

      // Label-only PUT is allowed directly.
      const labelPut = yield* decide(testGate, hetznerCall("PUT", "https://api.hetzner.cloud/v1/servers/77", JSON.stringify({ labels: { env: "prod" } })))
      assert.strictEqual(labelPut.decision, "allow")

      // Failed lookup on DELETE denies immediately as unreviewable with no approval.
      const badDel = yield* decide(testGate, hetznerCall("DELETE", "https://api.hetzner.cloud/v1/servers/999"))
      assert.strictEqual(badDel.decision, "deny")
      if (badDel.decision === "deny") {
        assert.isFalse(badDel.pending_approval)
        assert.include(badDel.body, "cannot look up Hetzner server 999")
      }
      assert.deepStrictEqual((yield* queue(browser)).agents, [])

      // Rename PUT asks with no grant, no stop-asking, and danger self-address context.
      const aborted = new AbortController()
      aborted.abort()
      const rename = yield* decide(
        testGate,
        hetznerCall("PUT", "https://api.hetzner.cloud/v1/servers/77", JSON.stringify({ name: "bltest-vm" })),
        aborted.signal,
      )
      assert.strictEqual(rename.decision, "deny")
      if (rename.decision === "deny") assert.isTrue(rename.pending_approval)
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.view[0]?.title, "Rename a Hetzner server")
      assert.isNull(detail.options)

      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.isNull(begun.success.model.grant)
      assert.strictEqual(begun.success.model.context.find((c) => c.label === "The scro VM's server")?.tone, "danger")
    }).pipe(Effect.provide(layerWith(testGate)))
  })

  it.effect("denies a create with more fields than its approval can name, and opens no approval", () => {
    const testGate = makeTestHetznerGate(
      HetznerResolver.of({
        fetch: () => Effect.fail(new HetznerLookupFailed({ detail: "POST /v1/servers must not fetch" })),
        selfAddresses: Effect.succeed([]),
      }),
    )
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const fields = Object.fromEntries(Array.from({ length: unshownLimit + 1 }, (_, i) => [`field_${String(i).padStart(2, "0")}`, i]))
      const aborted = new AbortController()
      aborted.abort()
      const answer = yield* decide(testGate, hetznerCall("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ name: "bltest-vm", ...fields })), aborted.signal)
      assert.strictEqual(answer.decision, "deny")
      if (answer.decision === "deny") {
        assert.isFalse(answer.pending_approval)
        assert.include(
          answer.body,
          "scro: denied create Hetzner server bltest-vm: the vault page cannot show its approval (it sends 17 fields the approval does not show, more than the 16 the page names)\\nSend it with fewer fields.",
        )
      }
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
    }).pipe(Effect.provide(layerWith(testGate)))
  })

  it.effect("grants only repeats of the approved create body and offers stop-asking for any body with the server name", () => {
    const testGate = makeTestHetznerGate(
      HetznerResolver.of({
        fetch: () => Effect.fail(new HetznerLookupFailed({ detail: "POST /v1/servers must not fetch" })),
        selfAddresses: Effect.succeed([]),
      }),
    )
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const fields = {
        name: "bltest-vm",
        server_type: "cx23",
        image: "ubuntu-24.04",
        location: "fsn1",
        ssh_keys: ["david-mac"],
        user_data: "setup A",
      }
      const create = (body = fields) => hetznerCall("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify(body))

      // First create holds and opens approval offering grant + stop asking.
      const held = yield* Effect.forkChild(decide(testGate, create()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const refusal = yield* Fiber.join(held)
      assert.strictEqual(refusal.decision, "deny")
      if (refusal.decision === "deny") {
        assert.isTrue(refusal.pending_approval)
        assert.include(refusal.body, "scro_approval_pending")
      }

      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.view[0]?.title, "Create a Hetzner server")
      assert.strictEqual(detail.options?.forAWhile?.label, "This exact create")
      assert.strictEqual(detail.options?.forAWhile?.widths[0]?.chip, "This exact create of bltest-vm")
      assert.strictEqual(detail.options?.stopAsking?.reaches.length, 1)
      assert.strictEqual(detail.options?.stopAsking?.reaches[0]?.chip, "bltest-vm")
      assert.include(detail.options?.stopAsking?.reaches[0]?.sentence ?? "", "create Hetzner server bltest-vm with any request body")

      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.deepStrictEqual(begun.success.model.grant?.choices.map((c) => c.width), ["server"])
      const bodyHmac = intentBodyHmac(begun.success.model.signed.change)
      assert.isDefined(bodyHmac)
      assert.include(begun.success.model.grant?.choices[0]?.scope ?? "", `"bodyHmac":"${bodyHmac}"`)

      const now = yield* Clock.currentTimeMillis
      const grants = yield* testGate.grants
      yield* grants.create({
        approvalId: id,
        scope: { agentId: create().agent_id, action: "server.create", width: "server", server: fields.name, limit: { minutes: 60, uses: 20 } },
        now,
      })
      assert.deepStrictEqual(yield* grants.live(now), [])

      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 60, uses: 1, width: "server" })).status, 200)

      // Consume the late approval first, leaving the grant's single use.
      assert.strictEqual((yield* decide(testGate, create())).decision, "allow")

      const aborted = new AbortController()
      aborted.abort()
      for (const changed of [{ ...fields, user_data: "setup B" }, { ...fields, server_type: "cx33" }]) {
        const result = yield* decide(testGate, create(changed), aborted.signal)
        assert.strictEqual(result.decision, "deny")
        if (result.decision === "deny") assert.isTrue(result.pending_approval)
      }

      assert.strictEqual((yield* decide(testGate, create())).decision, "allow")
      const spent = yield* decide(testGate, create(), aborted.signal)
      assert.strictEqual(spent.decision, "deny")
      if (spent.decision === "deny") assert.isTrue(spent.pending_approval)

      const [pendingId = ""] = yield* pendingApprovals(browser)
      const stop = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: pendingId, reach: "resource" })
      assert.strictEqual(stop.status, 200)
      const signed = yield* signDraft(phone, stop, true)
      assert.strictEqual(signed.status, 200)

      assert.strictEqual((yield* decide(testGate, create({ ...fields, user_data: "setup C" }))).decision, "allow")
    }).pipe(Effect.provide(layerWith(testGate)))
  })
})
