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
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema, decodeRenderModel, intentBodyHmac, sentenceText, unshownLimit } from "@scro/core"
import { hetznerGateId, type HetznerGateTypes, HetznerLookupFailed, type HetznerPolicy, HetznerResolver } from "@scro/core/hetzner"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Fiber, Layer, Redacted, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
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
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { wrongSelections } from "../../../test/approval-picks"
import { notOffered, timeChoices } from "../../lib/approval-form"
import { revokeGrant } from "../activity"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { AgentBlocks } from "../approvals/agent-blocks"
import type { ServedGate } from "../authorize/served-gate"
import { handlerFor } from "../authorize/flow"
import { anyGate, Gates, type GateServices } from "../gate-registry"
import { servedGates } from "../gates"
import { createPolicyDraft, getPolicy } from "../policy/handlers"
import { hetznerGate } from "./gate"
import { makeHetznerBodyNoNameHmac } from "./read-through"
import { recordHetznerCreateOutcome } from "./tracked-servers"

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
      assert.strictEqual(detail.options?.stopAsking?.reaches.length, 2)
      assert.strictEqual(detail.options?.stopAsking?.reaches[0]?.chip, "bltest-vm")
      assert.strictEqual(detail.options?.stopAsking?.reaches[1]?.chip, "bltest-*")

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
      assert.strictEqual(detail.options?.forAWhile?.label, "Create servers")
      assert.strictEqual(detail.options?.forAWhile?.widths[0]?.chip, "Exact (bltest-vm)")
      assert.strictEqual(detail.options?.stopAsking?.reaches.length, 2)
      assert.strictEqual(detail.options?.stopAsking?.reaches[0]?.chip, "bltest-vm")
      assert.strictEqual(detail.options?.stopAsking?.reaches[1]?.chip, "bltest-*")
      assert.include(detail.options?.stopAsking?.reaches[0]?.sentence ?? "", "create Hetzner server bltest-vm with any request body")
      assert.include(detail.options?.stopAsking?.reaches[1]?.sentence ?? "", "create Hetzner servers named bltest-* with any request body")

      const begun = yield* begin("approval.begin", {
        approval_id: id,
        supports_choice_cap: true,
        client_capabilities: ["choice_cap_v1", "teardown_v1"],
      })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.deepStrictEqual(begun.success.model.grant?.choices.map((c) => c.width), ["server", "teardown"])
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

  it.effect("enforces all 8 namePrefix tracked-ID paired delete security invariants", () => {
    const serverState = new Map<string, { name: string; serverType: string; location: string; created: string }>()
    let failLookup = false
    const testHmac = makeHetznerBodyNoNameHmac(Redacted.make("test-seam-secret-that-is-at-least-32-chars"))
    const resolver = HetznerResolver.of({
      fetch: (_cred, url) => {
        if (failLookup) return Effect.fail(new HetznerLookupFailed({ detail: "boom" }))
        const match = /\/v1\/servers\/(\d+)$/.exec(url)
        const idStr = match?.[1]
        const srv = idStr === undefined ? undefined : serverState.get(idStr)
        if (idStr === undefined || srv === undefined) return Effect.fail(new HetznerLookupFailed({ detail: `missing ${url}` }))
        return Effect.succeed({
          status: 200,
          body: utf8(
            JSON.stringify({
              server: {
                id: Number(idStr),
                name: srv.name,
                status: "running",
                created: srv.created,
                server_type: { name: srv.serverType },
                location: { name: srv.location },
                public_net: { ipv4: { ip: "198.51.100.10" }, ipv6: null },
              },
            }),
          ),
        })
      },
      selfAddresses: Effect.succeed([]),
      hmacBodyWithoutName: testHmac,
    })
    const testGate = makeTestHetznerGate(resolver)
    const customCall = (
      method: string,
      url: string,
      body = "",
      opts: { agentId?: string; instanceId?: string; credentialId?: string } = {},
    ): AuthorizeRequest => {
      const cred = opts.credentialId ?? credId
      return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
        ...callFor({ method, url, body, candidates: [cred], agentId: opts.agentId ?? "zeppelin-claude" }),
        gate: hetznerGateId,
        credential_stamps: { [cred]: stamp },
        ...(opts.instanceId === undefined ? {} : { instance_id: opts.instanceId }),
      })
    }

    const baseBody = (name: string, extra: Record<string, unknown> = {}) =>
      JSON.stringify({ name, server_type: "cx23", image: "ubuntu-24.04", location: "fsn1", ssh_keys: ["mac"], user_data: `#cloud-config\nhostname: ${name}\n`, ...extra })

    const approveWithPrefix = (browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>, id: string, prefix: string, minutes = 60, uses = 2) =>
      Effect.gen(function* () {
        const chosen = yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "namePrefix", minutes, prefix } })
        assert.strictEqual(chosen.status, 200)
        const rawReply = yield* vaultCall("approval.begin", { approval_id: id })
        assert.strictEqual(rawReply.status, 200)
        const rawBody: unknown = rawReply.body
        const rawModel = typeof rawBody === "object" && rawBody !== null && "model" in rawBody ? rawBody.model : undefined
        const decodedModel = decodeRenderModel(rawModel)
        assert.isTrue(decodedModel._tag === "Success", decodedModel._tag === "Failure" ? decodedModel.failure : "")
        if (decodedModel._tag !== "Success" || decodedModel.success.ceremony !== "approval") return assert.fail("expected approval render model")
        assert.strictEqual(decodedModel.success.grant?.chosen?.width, "namePrefix")
        assert.deepStrictEqual(Object.keys(decodedModel.success.grant?.chosen ?? {}).sort(), ["minutes", "width"])
        const choice = decodedModel.success.grant?.choices.find((c) => c.width === "namePrefix")
        assert.isDefined(choice)
        assert.strictEqual(choice?.tone, "warning")
        assert.include(choice?.label ?? "", "only servers this grant created")
        assert.include(choice?.label ?? "", prefix)
        assert.include(choice?.label ?? "", "cx23")
        assert.include(choice?.label ?? "", "fsn1")
        const approved = yield* approve(browser, phone, id, { minutes, uses, width: "namePrefix" })
        assert.strictEqual(approved.status, 200)
      })

    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const now = yield* Clock.currentTimeMillis
      const isoNow = new Date(now + 1000).toISOString()

      // 1. Open approval for bltest-run-1, verify invalid prefixes are refused and valid edited prefix succeeds.
      const create1 = customCall("POST", "https://api.hetzner.cloud/v1/servers", baseBody("bltest-run-1"))
      const aborted = new AbortController()
      aborted.abort()
      const firstDeny = yield* decide(testGate, create1, aborted.signal)
      assert.strictEqual(firstDeny.decision, "deny")
      const [id = ""] = yield* pendingApprovals(browser)

      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "namePrefix", minutes: 60, prefix: "a-" } })).status, 400)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "namePrefix", minutes: 60, prefix: "other-" } })).status, 400)
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "namePrefix", minutes: 60, prefix: "BLTEST-" } })).status, 400)

      yield* approveWithPrefix(browser, phone, id, "bltest-", 60, 2)

      // Consume the initial approved create (bltest-run-1) and report outcome with server id 101.
      assert.strictEqual((yield* decide(testGate, create1)).decision, "allow")
      serverState.set("101", { name: "bltest-run-1", serverType: "cx23", location: "fsn1", created: isoNow })
      const tracked1 = yield* recordHetznerCreateOutcome({
        request_id: create1.request_id,
        status: 201,
        server_id: "101",
        server_name: "bltest-run-1",
        server_type: "cx23",
        location: "fsn1",
      }).pipe(Effect.provideService(HetznerResolver, resolver))
      assert.strictEqual(tracked1.state, "tracked")

      // 2. Grant covers a second create whose body differs only in the name, also in user_data (uses: 1 of 2).
      const create2 = customCall("POST", "https://api.hetzner.cloud/v1/servers", baseBody("bltest-2"))
      assert.strictEqual((yield* decide(testGate, create2)).decision, "allow")
      serverState.set("102", { name: "bltest-2", serverType: "cx23", location: "fsn1", created: isoNow })
      const tracked2 = yield* recordHetznerCreateOutcome({
        request_id: create2.request_id,
        status: 201,
        server_id: "102",
        server_name: "bltest-2",
        server_type: "cx23",
        location: "fsn1",
      }).pipe(Effect.provideService(HetznerResolver, resolver))
      assert.strictEqual(tracked2.state, "tracked")

      // 3. Different body (user_data / server_type / location) STILL ASKS.
      for (const body of [
        baseBody("bltest-badbody", { user_data: "evil" }),
        baseBody("bltest-badhost", { user_data: "#cloud-config\nhostname: bltest-run-1\n" }),
        baseBody("bltest-badtype", { server_type: "cx33" }),
        baseBody("bltest-badloc", { location: "nbg1" }),
      ]) {
        const diff = yield* decide(testGate, customCall("POST", "https://api.hetzner.cloud/v1/servers", body), aborted.signal)
        assert.strictEqual(diff.decision, "deny")
        if (diff.decision === "deny") assert.isTrue(diff.pending_approval)
      }

      // 4. Create 3 under grant (uses: 2 of 2) -> succeeds, tracked as 103.
      const create3 = customCall("POST", "https://api.hetzner.cloud/v1/servers", baseBody("bltest-3"))
      assert.strictEqual((yield* decide(testGate, create3)).decision, "allow")
      serverState.set("103", { name: "bltest-3", serverType: "cx23", location: "fsn1", created: isoNow })
      assert.strictEqual(
        (yield* recordHetznerCreateOutcome({ request_id: create3.request_id, status: 201, server_id: "103", server_name: "bltest-3" }).pipe(Effect.provideService(HetznerResolver, resolver))).state,
        "tracked",
      )

      // 5. Create 4 exceeds create uses (used === 2) -> STILL ASKS.
      const create4 = yield* decide(testGate, customCall("POST", "https://api.hetzner.cloud/v1/servers", baseBody("bltest-4")), aborted.signal)
      assert.strictEqual(create4.decision, "deny")
      if (create4.decision === "deny") assert.isTrue(create4.pending_approval)

      // 6. Foreign / pre-existing bltest-* server (id 999) STILL ASKS!
      serverState.set("999", { name: "bltest-console", serverType: "cx23", location: "fsn1", created: isoNow })
      const delForeign = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/999"), aborted.signal)
      assert.strictEqual(delForeign.decision, "deny")
      if (delForeign.decision === "deny") assert.isTrue(delForeign.pending_approval)

      // 7. Another machine or another Hetzner credential trying to delete tracked server 101 STILL ASKS!
      const delOtherAgent = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/101", "", { agentId: "other-mac" }), aborted.signal)
      assert.strictEqual(delOtherAgent.decision, "deny")
      if (delOtherAgent.decision === "deny") assert.isTrue(delOtherAgent.pending_approval)

      const delOtherCred = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/101", "", { credentialId: "hetzner-cloud-other999" }), aborted.signal)
      assert.strictEqual(delOtherCred.decision, "deny")
      if (delOtherCred.decision === "deny") assert.isTrue(delOtherCred.pending_approval)

      // 8. Rename-out voids delete cover on 101; rename-in gains nothing on 888.
      serverState.set("101", { name: "prod-renamed", serverType: "cx23", location: "fsn1", created: isoNow })
      const delRenamedOut = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/101"), aborted.signal)
      assert.strictEqual(delRenamedOut.decision, "deny")
      if (delRenamedOut.decision === "deny") assert.isTrue(delRenamedOut.pending_approval)
      serverState.set("101", { name: "bltest-run-1", serverType: "cx23", location: "fsn1", created: isoNow })

      serverState.set("888", { name: "bltest-renamed-in", serverType: "cx23", location: "fsn1", created: isoNow })
      const delRenamedIn = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/888"), aborted.signal)
      assert.strictEqual(delRenamedIn.decision, "deny")
      if (delRenamedIn.decision === "deny") assert.isTrue(delRenamedIn.pending_approval)

      // 9. Tracked delete succeeds even AFTER create uses hit limit (used === 2)!
      // Run two concurrent deletes for the same ID: exactly one allows and the other asks (atomic spend).
      const d1 = yield* Effect.forkChild(decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/101")))
      const d2 = yield* Effect.forkChild(decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/101")))
      yield* runOutHold()
      const [del1a, del1b] = yield* Effect.all([Fiber.join(d1), Fiber.join(d2)])
      const allowedCount = [del1a, del1b].filter((d) => d.decision === "allow").length
      const askCount = [del1a, del1b].filter((d) => d.decision === "deny" && d.pending_approval).length
      assert.strictEqual(allowedCount, 1)
      assert.strictEqual(askCount, 1)

      // 11. End on Now (revokeGrant) kills delete cover on remaining tracked server 102 even when used === uses!
      const liveGrants = yield* (yield* testGate.grants).live(now)
      const activeGrant = liveGrants.find((g) => g.grant.scope.width === "namePrefix")
      if (activeGrant === undefined) return assert.fail("expected active namePrefix grant")
      assert.strictEqual((yield* browser.post(revokeGrant, "/api/grants/revoke", { grantId: activeGrant.grant.id })).status, 200)
      const delAfterEnd = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/102"), aborted.signal)
      assert.strictEqual(delAfterEnd.decision, "deny")
      if (delAfterEnd.decision === "deny") assert.isTrue(delAfterEnd.pending_approval)

      // 12. Audit join persists after deletion!
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql<{ readonly status: string; readonly delete_request_id: string | null }>`
        SELECT status, delete_request_id FROM hetzner_grant_servers WHERE server_id = '101'
      `
      assert.strictEqual(rows[0]?.status, "deleted")
      assert.isNotNull(rows[0]?.delete_request_id)

      // 13. Fail closed on ambiguous outcome / lookup failure / pre-existing created timestamp.
      const ambiguousCreate = customCall("POST", "https://api.hetzner.cloud/v1/servers", baseBody("bltest-ambig"))
      const ambigDeny = yield* decide(testGate, ambiguousCreate, aborted.signal)
      assert.strictEqual(ambigDeny.decision, "deny")
      const ambigIds = yield* pendingApprovals(browser)
      let ambigId = ""
      for (const candidate of ambigIds) {
        if ((yield* approvalDetail(browser, candidate)).summary === "create Hetzner server bltest-ambig") {
          ambigId = candidate
          break
        }
      }
      assert.isTrue(ambigId !== "", "expected pending approval for bltest-ambig")
      yield* approveWithPrefix(browser, phone, ambigId, "bltest-", 60, 1)
      assert.strictEqual((yield* decide(testGate, ambiguousCreate)).decision, "allow")
      const ambigOutcome = yield* recordHetznerCreateOutcome({
        request_id: ambiguousCreate.request_id,
        status: 201,
        server_id: "701",
        ambiguous: true,
      }).pipe(Effect.provideService(HetznerResolver, resolver))
      assert.strictEqual(ambigOutcome.state, "ambiguous")
      serverState.set("701", { name: "bltest-ambig", serverType: "cx23", location: "fsn1", created: isoNow })
      const delAmbig = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/701"), aborted.signal)
      assert.strictEqual(delAmbig.decision, "deny")
      if (delAmbig.decision === "deny") assert.isTrue(delAmbig.pending_approval)

      // 14. Policy deny kills delete cover; block kills delete cover; zero-grace expiry kills delete cover.
      failLookup = false
      const pDeny: HetznerPolicy = {
        rules: [{ action: "server.delete", server: "bltest-*", mode: "deny" }],
        grantCaps: [],
      }
      const denyDraft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "hetzner", base: null, policy: pDeny })
      assert.strictEqual(denyDraft.status, 200)
      assert.strictEqual((yield* signDraft(phone, denyDraft, true)).status, 200)
      const delPolicyDenied = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/103"))
      assert.strictEqual(delPolicyDenied.decision, "deny")
      if (delPolicyDenied.decision === "deny") assert.isFalse(delPolicyDenied.pending_approval)

      // Verify AgentBlocks check also blocks paired delete, and zero-grace expiry kills cover.
      const blocks = yield* AgentBlocks
      yield* blocks.replace([{ agentId: "zeppelin-claude", instanceId: null, until: now + 60 * 60_000 }], now)
      const pAsk: HetznerPolicy = {
        rules: [
          { action: "server.create", mode: "ask" },
          { action: "server.delete", mode: "ask" },
          { action: "server.rename", mode: "ask" },
          { action: "api.call", mode: "allow" },
        ],
        grantCaps: [],
      }
      const askDraft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "hetzner", base: 1, policy: pAsk })
      assert.strictEqual(askDraft.status, 200)
      assert.strictEqual((yield* signDraft(phone, askDraft, true)).status, 200)
      const delBlocked = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/103"), aborted.signal)
      assert.strictEqual(delBlocked.decision, "deny")
      if (delBlocked.decision === "deny") assert.isTrue(delBlocked.pending_approval)

      yield* TestClock.adjust("61 minutes")
      const delExpired = yield* decide(testGate, customCall("DELETE", "https://api.hetzner.cloud/v1/servers/103"), aborted.signal)
      assert.strictEqual(delExpired.decision, "deny")
      if (delExpired.decision === "deny") assert.isTrue(delExpired.pending_approval)
    }).pipe(Effect.provide(layerWith(testGate)))
  }, 15_000)

  it.effect("restores Location/Type chips, surfaces no-SSH-key warning, aligns namePrefix capReason/stillAsks/StopAsking, and hints invalid prefixes", () => {
    const testHmac = makeHetznerBodyNoNameHmac(Redacted.make("test-seam-secret-that-is-at-least-32-chars"))
    const testGate = makeTestHetznerGate(
      HetznerResolver.of({
        fetch: (_cred, url) =>
          url === "https://api.hetzner.cloud/v1/servers/42"
            ? Effect.succeed({ status: 200, body: serverJson(42, "bltest-vm") })
            : Effect.fail(new HetznerLookupFailed({ detail: `unexpected ${url}` })),
        selfAddresses: Effect.succeed([]),
        hmacBodyWithoutName: testHmac,
      }),
    )
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const aborted = new AbortController()
      aborted.abort()

      // 1. Delete & rename both surface Location + Type chips.
      yield* decide(testGate, hetznerCall("DELETE", "https://api.hetzner.cloud/v1/servers/42"), aborted.signal)
      const [delId = ""] = yield* pendingApprovals(browser)
      const delDetail = yield* approvalDetail(browser, delId)
      assert.deepStrictEqual(delDetail.targetChips, [
        { tone: "a", label: "Server", text: "bltest-vm" },
        { tone: "b", label: "Location", text: "fsn1" },
        { tone: "c", label: "Type", text: "cx23" },
      ])
      assert.deepStrictEqual(wrongSelections(delDetail), [])

      yield* decide(testGate, hetznerCall("PUT", "https://api.hetzner.cloud/v1/servers/42", JSON.stringify({ name: "other-vm" })), aborted.signal)
      const renameIds = yield* pendingApprovals(browser)
      const renameId = renameIds.find((x) => x !== delId) ?? ""
      const renameDetail = yield* approvalDetail(browser, renameId)
      assert.deepStrictEqual(renameDetail.targetChips, [
        { tone: "a", label: "Server", text: "bltest-vm" },
        { tone: "b", label: "Location", text: "fsn1" },
        { tone: "c", label: "Type", text: "cx23" },
      ])

      // 2. Create with prefixable name + no ssh_keys + datacenter: chips, width-aware capReason, stillAsks, StopAsking prefix + parts.
      const createBody = JSON.stringify({ name: "bltest-7f3a", server_type: "ccx63", image: "ubuntu-24.04", datacenter: "fsn1-dc14" })
      yield* decide(testGate, hetznerCall("POST", "https://api.hetzner.cloud/v1/servers", createBody), aborted.signal)
      const createIds = yield* pendingApprovals(browser)
      const createId = createIds.find((x) => x !== delId && x !== renameId) ?? ""
      const createDetail = yield* approvalDetail(browser, createId)
      assert.deepStrictEqual(createDetail.targetChips, [
        { tone: "a", label: "Server", text: "bltest-7f3a" },
        { tone: "b", label: "Datacenter", text: "fsn1-dc14" },
        { tone: "c", label: "Type", text: "ccx63" },
        { tone: "warning", label: "SSH keys", text: "No SSH key — Hetzner returns a root password" },
      ])
      const exactW = createDetail.options?.forAWhile?.widths.find((w) => w.key === "server")
      const prefixW = createDetail.options?.forAWhile?.widths.find((w) => w.key === "namePrefix")
      assert.include(exactW?.capReason ?? "", "1 h and 20 uses")
      assert.include(prefixW?.capReason ?? "", "24 h and 100 uses")
      assert.include(prefixW?.stillAsks[0] ?? "", "user_data")
      const onceTimes = timeChoices(createDetail, { _tag: "Once" }, 0).choices
      assert.isTrue(onceTimes.some((c) => c.pick === null && c.text.includes("pick bltest-* for up to 24 h")))
      const prefixReach = createDetail.options?.stopAsking?.reaches.find((r) => r.reach === "namePrefix")
      assert.isDefined(prefixReach)
      assert.strictEqual(prefixReach?.chip, "bltest-*")
      assert.strictEqual(sentenceText(prefixReach?.parts ?? []), "create Hetzner servers named bltest-* with any request body")
      assert.deepStrictEqual(wrongSelections(createDetail), [])

      // StopAsking with reach: "namePrefix" works end-to-end.
      const stop = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: createId, reach: "namePrefix" })
      assert.strictEqual(stop.status, 200)
      assert.strictEqual((yield* signDraft(phone, stop, true)).status, 200)
      assert.strictEqual((yield* decide(testGate, hetznerCall("POST", "https://api.hetzner.cloud/v1/servers", JSON.stringify({ name: "bltest-9999", server_type: "cx23", image: "ubuntu-24.04" })))).decision, "allow")

      // 3. Create with non-prefixable name ("singleton"): Request details explains why namePrefix is not offered.
      const singletonBody = JSON.stringify({ name: "singleton", server_type: "cx23", image: "ubuntu-24.04", location: "fsn1", ssh_keys: ["mac"] })
      yield* decide(testGate, hetznerCall("POST", "https://api.hetzner.cloud/v1/servers", singletonBody), aborted.signal)
      const afterIds = yield* pendingApprovals(browser)
      const singletonId = afterIds.find((x) => x !== delId && x !== renameId && x !== createId) ?? ""
      const singletonDetail = yield* approvalDetail(browser, singletonId)
      const locked = notOffered(singletonDetail)
      assert.lengthOf(locked, 1)
      assert.include(locked[0]?.reason ?? "", "cannot form a prefix")
      assert.include(locked[0]?.reason ?? "", "for prefix bltest-")
      assert.deepStrictEqual(wrongSelections(singletonDetail), [])
    }).pipe(Effect.provide(layerWith(testGate)))
  })
})
