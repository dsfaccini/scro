// Teardown grants through the authorize flow, on every gate that offers one
// (C-tracked-create-teardown): the approval of a create that also allows the
// delete of what it makes, the proxy process's report of the created id, and
// what the grant then lets through, which is that one delete and nothing else.
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema, type AuthorizeResponse, canonicalJson, challengeDigest, parseCanonicalJson, sentenceText } from "@scro/core"
import type { GateTypes } from "@scro/core"
import { cloudflareDefaultPolicy } from "@scro/core/cloudflare"
import { flyDefaultPolicy } from "@scro/core/fly"
import { hetznerDefaultPolicy, hetznerGateId, HetznerLookupFailed, HetznerResolver } from "@scro/core/hetzner"
import { railwayDefaultPolicy } from "@scro/core/railway"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Fiber, Layer, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { utf8 } from "../../../../../packages/core/src/digest"
import { A } from "../../../../../packages/core/src/cloudflare/requests.fixture"
import type { JsonObject } from "../../../../../packages/core/src/github/classify/json"
import { M } from "../../../../../packages/core/src/fly/requests.fixture"
import { shop } from "../../../../../packages/core/src/railway/lookup.fixture"
import { ids } from "../../../../../packages/core/src/railway/requests.fixture"
import { cloudflareCall, testCloudflare, testCloudflareGate } from "../../../test/cloudflare-gate"
import { flyCall, testFly, testFlyGate } from "../../../test/fly-gate"
import {
  approvalDetail,
  approve,
  begin,
  brokerSecret,
  callFor,
  newAuthenticator,
  origin,
  pendingApprovals,
  runOutHold,
  setUp,
  signDraft,
  tap,
  TestBrowser,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { railwayCall, testRailway, testRailwayGate } from "../../../test/railway-gate"
import { timeChoices } from "../../lib/approval-form"
import { revokeGrant } from "../activity"
import { AgentBlocks } from "../approvals/agent-blocks"
import type { ApprovalSignals } from "../approvals/signals"
import { handlerFor } from "../authorize/flow"
import type { ServedGate } from "../authorize/served-gate"
import { anyGate, Gates, type GateServices } from "../gate-registry"
import { servedGates } from "../gates"
import { hetznerGate } from "../hetzner/gate"
import { createPolicyDraft } from "../policy/handlers"
import { createOutcome } from "./outcome"

interface Sent {
  readonly method: string
  readonly url: string
  readonly body?: JsonObject
}

const hetznerServers = new Map<string, { readonly name: string; readonly created: string }>()

const testHetznerGate = {
  ...hetznerGate,
  withLookups: <Out, E, R>(effect: Effect.Effect<Out, E, R | HetznerResolver>) =>
    Effect.provideService(
      effect,
      HetznerResolver,
      HetznerResolver.of({
        fetch: (_credential, url) => {
          const id = /\/v1\/servers\/(\d+)$/.exec(url)?.[1] ?? ""
          const server = hetznerServers.get(id)
          return server === undefined
            ? Effect.fail(new HetznerLookupFailed({ detail: `${url}: the fake Hetzner has no answer` }))
            : Effect.succeed({
                status: 200,
                body: utf8(
                  JSON.stringify({
                    server: {
                      id: Number(id),
                      status: "running",
                      server_type: { name: "cx23" },
                      location: { name: "fsn1" },
                      public_net: { ipv4: { ip: "198.51.100.10" }, ipv6: null },
                      ...server,
                    },
                  }),
                ),
              })
        },
        selfAddresses: Effect.succeed([]),
      }),
    ),
}

const servedHere = Layer.succeed(
  Gates,
  servedGates.map((gate) => {
    switch (gate.id) {
      case hetznerGate.module.id:
        return anyGate(testHetznerGate)
      case testFlyGate.module.id:
        return anyGate(testFlyGate)
      case testCloudflareGate.module.id:
        return anyGate(testCloudflareGate)
      case testRailwayGate.module.id:
        return anyGate(testRailwayGate)
      default:
        return gate
    }
  }),
)

const decideOn =
  <T extends GateTypes>(gate: ServedGate<T, GateServices>) =>
  (call: AuthorizeRequest, signal: AbortSignal) => {
    const flow = handlerFor(gate)
    return flow.decide(call, signal).pipe(Effect.flatMap(({ outcome }) => flow.answer(call, outcome)))
  }

interface Case {
  readonly name: string
  readonly decide: (call: AuthorizeRequest, signal: AbortSignal) => Effect.Effect<AuthorizeResponse, never, GateServices | ApprovalSignals>
  readonly call: (request: Sent, options?: { readonly agentId?: string; readonly candidates?: ReadonlyArray<string> }) => AuthorizeRequest
  readonly create: Sent
  readonly remove: (id: string) => Sent
  /** The delete of the same id in another app, account or project; Hetzner has one place per credential. */
  readonly removeElsewhere?: (id: string) => Sent
  readonly path: ReadonlyArray<string>
  /** The gate's create and delete actions, which ask by default; the same one on Fly. */
  readonly actions: readonly [create: string, remove: string]
  readonly defaults: { readonly rules: ReadonlyArray<object>; readonly grantCaps: ReadonlyArray<object> }
  readonly made: string
  readonly before: string
  readonly minutes: number
  readonly says: string
}

const railwayMutation = (field: string, id: string): Sent => ({
  method: "POST",
  url: "https://backboard.railway.com/graphql/v2",
  body: { query: `mutation($id: String!) { ${field}(id: $id) }`, variables: { id } },
})
const railwayCreate = (query: string, input: JsonObject): Sent => ({ method: "POST", url: "https://backboard.railway.com/graphql/v2", body: { query, variables: { input } } })
const createService = "mutation($input: ServiceCreateInput!) { serviceCreate(input: $input) { id name } }"
const createEnvironment = "mutation($input: EnvironmentCreateInput!) { environmentCreate(input: $input) { id name } }"

const madeService = "0b1c2d3e-0000-4000-8000-00000000d777"
const madeEnvironment = "0b1c2d3e-0000-4000-8000-00000000c777"

/** Railway now says the new service and environment are in another project, as for an id of that project. */
const moveToOtherProject = () => {
  testRailway.reset()
  const { world } = testRailway
  testRailway.world = (query, id) => {
    if (query === "project" && id === ids.otherProject) return { ...shop, id }
    if (query === "stores" && id === ids.otherProject) return { ...world(query, ids.project), id }
    if (query === "service" && id === madeService) return { id, projectId: ids.otherProject }
    if (query === "environment" && id === madeEnvironment) return { id, projectId: ids.otherProject, sourceEnvironment: null }
    return world(query, id)
  }
}

const cases: ReadonlyArray<Case> = [
  {
    name: "Hetzner server",
    decide: decideOn(testHetznerGate),
    call: (r, options = {}) => {
      const candidates = options.candidates ?? ["hetzner-main"]
      return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
        ...callFor({ method: r.method, url: r.url, body: r.body === undefined ? "" : JSON.stringify(r.body), candidates, agentId: options.agentId ?? "laptop" }),
        gate: hetznerGateId,
        credential_stamps: Object.fromEntries(candidates.map((c) => [c, "bb".repeat(16)])),
      })
    },
    create: { method: "POST", url: "https://api.hetzner.cloud/v1/servers", body: { name: "build", server_type: "cx23", image: "ubuntu-24.04", location: "fsn1", ssh_keys: ["mac"] } },
    remove: (id) => ({ method: "DELETE", url: `https://api.hetzner.cloud/v1/servers/${id}` }),
    path: ["server", "id"],
    actions: ["server.create", "server.delete"],
    defaults: hetznerDefaultPolicy,
    made: "777",
    before: "42",
    minutes: 60,
    says: "then delete only that server",
  },
  {
    name: "Fly Machine",
    decide: decideOn(testFlyGate),
    call: flyCall,
    create: { method: "POST", url: `${M}/apps/you-proxy/machines`, body: { config: { image: "registry.fly.io/you-proxy:deployment-01" } } },
    remove: (id) => ({ method: "DELETE", url: `${M}/apps/you-proxy/machines/${id}?force=true` }),
    removeElsewhere: (id) => ({ method: "DELETE", url: `${M}/apps/shop/machines/${id}?force=true` }),
    path: ["id"],
    actions: ["machine.write", "machine.write"],
    defaults: flyDefaultPolicy,
    made: "148e000000000",
    before: "e784079b449483",
    minutes: 15,
    says: "then delete only that Machine",
  },
  {
    name: "Cloudflare D1 database",
    decide: decideOn(testCloudflareGate),
    call: cloudflareCall,
    create: { method: "POST", url: `${A}/d1/database`, body: { name: "app-db" } },
    remove: (id) => ({ method: "DELETE", url: `${A}/d1/database/${id}` }),
    removeElsewhere: (id) => ({ method: "DELETE", url: `https://api.cloudflare.com/client/v4/accounts/${"9".repeat(32)}/d1/database/${id}` }),
    path: ["result", "uuid"],
    actions: ["d1.write", "d1.delete"],
    defaults: cloudflareDefaultPolicy,
    made: "7a7a7a7a-0000-4000-8000-000000000001",
    before: "7a7a7a7a-0000-4000-8000-000000000002",
    minutes: 60,
    says: "then delete only that database",
  },
  {
    name: "Railway service",
    decide: decideOn(testRailwayGate),
    call: railwayCall,
    create: railwayCreate(createService, { projectId: ids.project, name: "worker" }),
    remove: (id) => railwayMutation("serviceDelete", id),
    path: ["data", "serviceCreate", "id"],
    actions: ["service.create", "service.delete"],
    defaults: railwayDefaultPolicy,
    removeElsewhere: (id) => {
      moveToOtherProject()
      return railwayMutation("serviceDelete", id)
    },
    made: madeService,
    before: ids.service,
    minutes: 60,
    says: "then delete only that service",
  },
  {
    name: "Railway environment",
    decide: decideOn(testRailwayGate),
    call: railwayCall,
    create: railwayCreate(createEnvironment, { projectId: ids.project, name: "pr-1" }),
    remove: (id) => railwayMutation("environmentDelete", id),
    path: ["data", "environmentCreate", "id"],
    actions: ["environment.write", "environment.delete"],
    defaults: railwayDefaultPolicy,
    removeElsewhere: (id) => {
      moveToOtherProject()
      return railwayMutation("environmentDelete", id)
    },
    made: madeEnvironment,
    before: ids.environment,
    minutes: 60,
    says: "then delete only that environment",
  },
]

const resetFakes = Effect.gen(function* () {
  testFly.reset()
  testCloudflare.reset()
  testRailway.reset()
  const { world } = testRailway
  testRailway.world = (query, id) =>
    query === "service" && id === madeService
      ? { id, projectId: ids.project }
      : query === "environment" && id === madeEnvironment
        ? { id, projectId: ids.project, sourceEnvironment: null }
        : world(query, id)
  const now = yield* Clock.currentTimeMillis
  hetznerServers.clear()
  hetznerServers.set("777", { name: "build", created: new Date(now + 1000).toISOString() })
  hetznerServers.set("42", { name: "build", created: new Date(now - 86_400_000).toISOString() })
})

const signedIn = Effect.gen(function* () {
  yield* resetFakes
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const now = (c: Case, call: AuthorizeRequest) => c.decide(call, new AbortController().signal)

/** The call is held past its hold, so it waits for the person: no grant let it through. */
const asks = (c: Case, call: AuthorizeRequest, why: string) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(now(c, call))
    yield* runOutHold()
    const answer = yield* Fiber.join(held)
    if (answer.decision !== "deny") return assert.fail(`${c.name}: ${why} went through`)
    assert.isTrue(answer.pending_approval, `${c.name}: ${why}: ${answer.body}`)
  })

const report = (outcome: object, secret = brokerSecret) =>
  createOutcome(
    new Request(`${origin}/v1/create-outcome`, { method: "POST", headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" }, body: JSON.stringify(outcome) }),
  ).pipe(Effect.flatMap((r) => Effect.promise(async () => ({ status: r.status, body: await r.text() }))))

/** Sends the create, and approves it with a teardown grant, or with none. */
const approvedCreate = (c: Case, browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>, teardown = true) =>
  Effect.gen(function* () {
    const call = c.call(c.create)
    const held = yield* Effect.forkChild(c.decide(call, new AbortController().signal))
    const [id = ""] = yield* pendingApprovals(browser)
    const approved = yield* approve(browser, phone, id, teardown ? { minutes: c.minutes, uses: 1, width: "teardown" } : undefined, {
      supportsChoiceCap: true,
      clientCapabilities: ["choice_cap_v1", "teardown_v1"],
    })
    assert.strictEqual(approved.status, 200, JSON.stringify(approved.body))
    const answer = yield* Fiber.join(held)
    if (answer.decision !== "allow") return assert.fail(answer.body)
    return { call, id, answer }
  })

const tracked = (c: Case, browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>) =>
  Effect.gen(function* () {
    const made = yield* approvedCreate(c, browser, phone)
    assert.deepStrictEqual(yield* report({ request_id: made.call.request_id, status: 201, resource_id: c.made }), { status: 200, body: `{"state":"tracked"}` })
    return made
  })

/** Signs a new policy: the gate's default with `rules` and `grantCaps` added. */
const signPolicyOf = (c: Case, browser: TestBrowser, phone: ReturnType<typeof newAuthenticator>, base: number | null, added: { readonly rules?: ReadonlyArray<object>; readonly grantCaps?: ReadonlyArray<object> }) =>
  Effect.gen(function* () {
    const policy = { ...c.defaults, rules: [...c.defaults.rules, ...(added.rules ?? [])], grantCaps: [...c.defaults.grantCaps, ...(added.grantCaps ?? [])] }
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: c.call(c.create).gate, base, policy })
    assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
    assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
  })

const liveGrants = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  return (yield* sql`SELECT id FROM grants WHERE revoked_at IS NULL`.pipe(Effect.orDie)).length
})

const layer = (world = new TestWorld()) => worldLayer(world, undefined, servedHere)

describe.each(cases)("a teardown grant: $name", (c) => {
  it.effect("deletes what its create made, once, and nothing that existed before", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const { answer } = yield* tracked(c, browser, phone)
      assert.deepStrictEqual(answer.created_id_path, c.path)
      yield* asks(c, c.call(c.remove(c.before)), "a delete of an older resource")
      assert.strictEqual((yield* now(c, c.call(c.remove(c.made)))).decision, "allow")
      yield* asks(c, c.call(c.remove(c.made)), "a second delete")
      yield* asks(c, c.call(c.create), "a second create")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("is off until the person picks it: the page never opens on it, and a plain yes tracks nothing", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* asks(c, c.call(c.create), "the create")
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.notStrictEqual(detail.options?.forAWhile?.preselected?.key, "teardown")
      const { choices } = timeChoices(detail, { _tag: "Once" }, 0)
      const offered = choices.filter((x) => x.text.startsWith("just once, and delete it within"))
      assert.strictEqual(offered.length, 1)
      assert.isTrue(choices[0]?.selected)
      const pick = offered[0]?.pick
      if (pick?._tag !== "ForAWhile") return assert.fail("a pick of the teardown width")
      assert.deepStrictEqual([pick.key, pick.minutes], ["teardown", c.minutes])
      const width = detail.options?.forAWhile?.widths.find((w) => w.key === "teardown")
      assert.include(sentenceText(width?.parts ?? []), c.says)
      const begun = yield* begin("approval.begin", {
        approval_id: id,
        supports_choice_cap: true,
        client_capabilities: ["choice_cap_v1", "teardown_v1"],
      })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      const choice = begun.success.model.grant?.choices.find((x) => x.width === "teardown")
      assert.include(choice?.label ?? "", c.says)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const sent = c.call(c.create)
      const answer = yield* now(c, sent)
      if (answer.decision !== "allow") return assert.fail(answer.body)
      assert.isUndefined(answer.created_id_path)
      assert.deepStrictEqual(yield* report({ request_id: sent.request_id, status: 201, resource_id: c.made }), { status: 200, body: `{"state":"unknown"}` })
      yield* asks(c, c.call(c.remove(c.made)), "the delete after a plain yes")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("deletes nothing when the create failed, named no clear id, or was never reported", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const outcomes = [
        undefined,
        { status: 0, ambiguous: true },
        { status: 409, resource_id: c.made },
        { status: 202, resource_id: c.made },
        { status: 201 },
        { status: 201, resource_id: "" },
        { status: 201, resource_id: `${c.made}/x` },
        { status: 201, resource_id: c.made, ambiguous: true },
      ]
      for (const outcome of outcomes) {
        const { call, id } = yield* approvedCreate(c, browser, phone)
        if (outcome !== undefined) {
          assert.deepStrictEqual(yield* report({ request_id: call.request_id, ...outcome }), { status: 200, body: `{"state":"untracked"}` })
          // The first report stands: a later, better one tracks nothing.
          assert.deepStrictEqual(yield* report({ request_id: call.request_id, status: 201, resource_id: c.made }), { status: 200, body: `{"state":"unknown"}` })
        }
        const gone = c.call(c.remove(c.made), { agentId: "laptop" })
        yield* asks(c, gone, JSON.stringify(outcome))
        const sql = yield* SqlClient.SqlClient
        yield* sql`UPDATE approvals SET status = 'denied' WHERE status = 'pending' AND id <> ${id}`.pipe(Effect.orDie)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("lets no other machine, credential or place delete the same id", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      yield* asks(c, c.call(c.remove(c.made), { agentId: "phone-agent" }), "another machine's delete")
      yield* asks(c, c.call(c.remove(c.made), { candidates: ["other-account"] }), "another credential's delete")
      const replaced = c.call(c.remove(c.made))
      const [credential = ""] = replaced.credential_ids
      if (c.removeElsewhere !== undefined) yield* asks(c, c.call(c.removeElsewhere(c.made)), "a delete elsewhere")
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE teardown_resources SET credential_stamp = ${"0".repeat(32)} WHERE credential_id = ${credential}`.pipe(Effect.orDie)
      yield* asks(c, replaced, "a delete with a replaced credential")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("lets one of two deletes sent at once through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      const first = yield* Effect.forkChild(now(c, c.call(c.remove(c.made))))
      const second = yield* Effect.forkChild(now(c, c.call(c.remove(c.made))))
      yield* runOutHold()
      const answers = [yield* Fiber.join(first), yield* Fiber.join(second)]
      assert.deepStrictEqual(answers.map((a) => a.decision).sort(), ["allow", "deny"])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("deletes only for the session that sent the create, and not while that session or its machine is blocked", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      const sql = yield* SqlClient.SqlClient
      const from = (instance: string) => ({ ...c.call(c.remove(c.made)), instance_id: instance })
      yield* asks(c, from("session-1"), "a delete from a session, of a create sent outside one")
      yield* sql`UPDATE teardown_resources SET instance_id = 'session-1'`.pipe(Effect.orDie)
      yield* asks(c, from("session-2"), "another session's delete")
      yield* asks(c, c.call(c.remove(c.made)), "a delete outside the session")
      const blocks = yield* AgentBlocks
      const at = yield* Clock.currentTimeMillis
      const until = at + 60 * 60_000
      yield* blocks.replace([{ agentId: "laptop", instanceId: "session-1", until }], at)
      yield* asks(c, from("session-1"), "a blocked session's delete")
      yield* blocks.replace([{ agentId: "laptop", instanceId: null, until }], at)
      yield* asks(c, from("session-1"), "a blocked machine's delete")
      yield* blocks.replace([], at)
      assert.strictEqual((yield* now(c, from("session-1"))).decision, "allow")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("ends when a new policy caps the delete lower", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const [, remove] = c.actions
      yield* tracked(c, browser, phone)
      yield* signPolicyOf(c, browser, phone, null, { grantCaps: [{ action: remove, cap: { minutes: 5, uses: 1 } }] })
      assert.strictEqual(yield* liveGrants, 0)
      yield* asks(c, c.call(c.remove(c.made)), "a delete over the new cap")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("is not offered, and ends, when the policy denies the delete", () =>
    Effect.gen(function* () {
      const [create, remove] = c.actions
      // On Fly the delete is the create's action, so no rule denies it alone.
      if (create === remove) return
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      yield* signPolicyOf(c, browser, phone, null, { rules: [{ action: remove, mode: "deny" }] })
      assert.strictEqual(yield* liveGrants, 0)
      const answer = yield* now(c, c.call(c.remove(c.made)))
      assert.strictEqual(answer.decision, "deny")
      yield* asks(c, c.call(c.create), "the next create")
      const [id = ""] = yield* pendingApprovals(browser)
      const { options } = yield* approvalDetail(browser, id)
      assert.notInclude(options?.forAWhile?.widths.map((w) => w.key) ?? [], "teardown")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("is left out for a vault page that does not advertise teardown_v1", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      yield* asks(c, c.call(c.create), "the create")
      const [id = ""] = yield* pendingApprovals(browser)
      const widths = (supports: object) =>
        begin("approval.begin", { approval_id: id, ...supports }).pipe(
          Effect.map((begun) => Result.getOrThrow(begun).model.grant?.choices.map((choice) => choice.width) ?? []),
        )
      assert.include(yield* widths({ supports_choice_cap: true, client_capabilities: ["choice_cap_v1", "teardown_v1"] }), "teardown")
      assert.notInclude(yield* widths({ supports_choice_cap: true }), "teardown")
      assert.notInclude(yield* widths({}), "teardown")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("offers each width no longer than its own cap", () =>
    Effect.gen(function* () {
      const [create, remove] = c.actions
      if (create === remove) return
      const { browser, phone } = yield* signedIn
      yield* signPolicyOf(c, browser, phone, null, { grantCaps: [{ action: create, cap: { minutes: 15, uses: 5 } }] })
      yield* asks(c, c.call(c.create), "the create")
      const [id = ""] = yield* pendingApprovals(browser)
      const widths = (yield* approvalDetail(browser, id)).options?.forAWhile?.widths ?? []
      const [own] = widths
      assert.deepStrictEqual(own?.cap, { minutes: 15, uses: 5 })
      assert.deepStrictEqual(widths.find((w) => w.key === "teardown")?.cap, { minutes: c.minutes, uses: 1 })
    }).pipe(Effect.provide(layer())),
  )

  it.effect("ends when the person ends it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      const sql = yield* SqlClient.SqlClient
      const [grant] = yield* sql<{ id: string }>`SELECT id FROM grants`.pipe(Effect.orDie)
      assert.strictEqual((yield* browser.post(revokeGrant, "/api/grants/revoke", { grantId: grant?.id ?? "" })).status, 200)
      yield* asks(c, c.call(c.remove(c.made)), "a delete after the grant was ended")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("lets nothing through once its time ran out", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      yield* TestClock.adjust(`${c.minutes + 1} minutes`)
      yield* asks(c, c.call(c.remove(c.made)), "a delete after the time")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("tracks nothing when the grant ended before the service answered", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const { call } = yield* approvedCreate(c, browser, phone)
      yield* TestClock.adjust(`${c.minutes + 1} minutes`)
      assert.deepStrictEqual(yield* report({ request_id: call.request_id, status: 201, resource_id: c.made }), { status: 200, body: `{"state":"untracked"}` })
    }).pipe(Effect.provide(layer())),
  )

  it.effect("refuses to track an id scro already saw created, both while live and after deletion", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      const second = yield* approvedCreate(c, browser, phone)
      assert.deepStrictEqual(yield* report({ request_id: second.call.request_id, status: 201, resource_id: c.made }), { status: 200, body: `{"state":"untracked"}` })
      // First grant still deletes once; afterwards a third create returning the same id is still refused.
      assert.strictEqual((yield* now(c, c.call(c.remove(c.made)))).decision, "allow")
      const third = yield* approvedCreate(c, browser, phone)
      assert.deepStrictEqual(yield* report({ request_id: third.call.request_id, status: 201, resource_id: c.made }), { status: 200, body: `{"state":"untracked"}` })
      yield* asks(c, c.call(c.remove(c.made)), "a delete after a reused id was reported")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("stays in force when a new policy allows the create, and ends when it denies the create", () =>
    Effect.gen(function* () {
      const [create, remove] = c.actions
      if (create === remove) return
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      yield* signPolicyOf(c, browser, phone, null, { rules: [{ action: create, mode: "allow" }] })
      assert.strictEqual(yield* liveGrants, 1)
      yield* signPolicyOf(c, browser, phone, 1, { rules: [{ action: create, mode: "deny" }] })
      assert.strictEqual(yield* liveGrants, 0)
      yield* asks(c, c.call(c.remove(c.made)), "a delete after the create was denied")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("refuses to finish a teardown grant when the live policy denies the delete or caps the create to none", () =>
    Effect.gen(function* () {
      const [create, remove] = c.actions
      if (create === remove) return
      const { browser, phone } = yield* signedIn
      const beginTeardown = Effect.gen(function* () {
        yield* asks(c, c.call(c.create), "the create")
        const [id = ""] = yield* pendingApprovals(browser)
        const begun = yield* begin("approval.begin", {
          approval_id: id,
          supports_choice_cap: true,
          client_capabilities: ["choice_cap_v1", "teardown_v1"],
        })
        if (begun._tag !== "Success") return assert.fail("approval.begin refused")
        const choice = begun.success.model.grant?.choices.find((x) => x.width === "teardown")
        if (choice === undefined) return assert.fail("expected teardown choice")
        const scope = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))(Result.getOrThrow(parseCanonicalJson(choice.scope)))
        const grantText = Result.getOrThrow(canonicalJson({ ...scope, limit: { minutes: c.minutes, uses: 1 } }))
        return { id, ceremonyId: begun.success.ceremony_id, model: begun.success.model, grantText }
      })
      const finishTeardown = (b: { readonly ceremonyId: string; readonly model: { readonly signed: { readonly change: string; readonly nonce: string } }; readonly grantText: string }) =>
        Effect.gen(function* () {
          const digest = yield* challengeDigest({
            intent: Result.getOrThrow(parseCanonicalJson(b.model.signed.change)),
            grantScope: Result.getOrThrow(parseCanonicalJson(b.grantText)),
            nonce: Result.getOrThrow(Base64Url.decode(b.model.signed.nonce)),
          })
          const assertion = yield* tap(phone, Base64Url.encode(digest))
          return yield* vaultCall("approval.finish", { ceremony_id: b.ceremonyId, grant: b.grantText, assertion })
        })

      // Delete becomes denied between begin and finish: finish must reject the teardown grant.
      const first = yield* beginTeardown
      yield* signPolicyOf(c, browser, phone, null, { rules: [{ action: remove, mode: "deny" }] })
      const deniedFinish = yield* finishTeardown(first)
      assert.strictEqual(deniedFinish.status, 409)
      assert.strictEqual(yield* liveGrants, 0)

      // Restore delete to ask, then cap the create action itself to "none" between begin and finish.
      yield* signPolicyOf(c, browser, phone, 1, {})
      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE approvals SET status = 'denied' WHERE id = ${first.id}`.pipe(Effect.orDie)
      const second = yield* beginTeardown
      yield* signPolicyOf(c, browser, phone, 2, { grantCaps: [{ action: create, cap: "none" }] })
      const uncappedFinish = yield* finishTeardown(second)
      assert.strictEqual(uncappedFinish.status, 409)
      assert.strictEqual(yield* liveGrants, 0)
    }).pipe(Effect.provide(layer())),
  )
})

describe("Hetzner teardown narrows by live name and creation time", () => {
  const [hetzner] = cases
  it.effect("asks when the tracked server was renamed or predates the create", () => {
    if (hetzner === undefined) return assert.fail("a case")
    const c = hetzner
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* tracked(c, browser, phone)
      const at = yield* Clock.currentTimeMillis
      // Renamed away from the create's name: must ask.
      hetznerServers.set(c.made, { name: "renamed-prod", created: new Date(at + 1000).toISOString() })
      yield* asks(c, c.call(c.remove(c.made)), "a delete of a renamed server")
      // Created well before the create was authorized (beyond 60 s skew): must ask.
      hetznerServers.set(c.made, { name: "build", created: new Date(at - 120_000).toISOString() })
      yield* asks(c, c.call(c.remove(c.made)), "a delete of a pre-existing server")
      // Restore matching name and fresh creation time: delete goes through once.
      hetznerServers.set(c.made, { name: "build", created: new Date(at + 1000).toISOString() })
      assert.strictEqual((yield* now(c, c.call(c.remove(c.made)))).decision, "allow")
    }).pipe(Effect.provide(layer()))
  })
})

describe("a teardown grant across a restart", () => {
  const [hetzner] = cases
  it.effect("keeps what was tracked and what was spent", () => {
    if (hetzner === undefined) return assert.fail("a case")
    const c = hetzner
    const dir = mkdtempSync(join(tmpdir(), "scro-teardown-"))
    const world = new TestWorld()
    world.databasePath = join(dir, "gate.db")
    const process = <Out, E>(effect: Effect.Effect<Out, E, Layer.Success<ReturnType<typeof layer>>>) => effect.pipe(Effect.provide(Layer.fresh(layer(world))))
    return Effect.gen(function* () {
      const pending = yield* process(
        Effect.gen(function* () {
          const { browser, phone } = yield* signedIn
          return (yield* approvedCreate(c, browser, phone)).call.request_id
        }),
      )
      yield* process(Effect.asVoid(asks(c, c.call(c.remove(c.made)), "a delete before the report")))
      assert.strictEqual((yield* process(report({ request_id: pending, status: 201, resource_id: c.made }))).body, `{"state":"tracked"}`)
      assert.strictEqual((yield* process(now(c, c.call(c.remove(c.made))))).decision, "allow")
      yield* process(Effect.asVoid(asks(c, c.call(c.remove(c.made)), "a second delete")))
    }).pipe(Effect.ensuring(Effect.sync(() => rmSync(dir, { recursive: true, force: true }))))
  })
})

describe("the create outcome route", () => {
  it.effect("refuses a wrong seam secret and a report it cannot read, and knows no other request", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* report({ request_id: "req_1", status: 201, resource_id: "1" }, "wrong")).status, 401)
      assert.strictEqual((yield* report({ request_id: "req_1" })).status, 400)
      assert.strictEqual((yield* report({ request_id: "req_1", status: 201, resource_id: "x".repeat(5000) })).status, 400)
      assert.deepStrictEqual(yield* report({ request_id: "req_1", status: 201, resource_id: "1" }), { status: 200, body: `{"state":"unknown"}` })
    }).pipe(Effect.provide(layer())),
  )
})
