import { createHash, createHmac } from "node:crypto"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import {
  ActionsReply,
  AgentApproval,
  AgentApprovals,
  AgentBlocksReply,
  AgentError,
  AgentGrants,
  AgentProposals,
  actionNames,
  actions,
  agentPaths,
  CanAnswer,
  type CanQuery,
  defaultPolicy,
  type Policy,
  PolicyReply,
  ProposalCreated,
  type ProposalChange,
  utf8,
  Whoami,
} from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Fiber, Layer, Option, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { TestClock } from "effect/testing"
import { brokerHeaders, brokerRequest, type SignedCall, send, TestAgent } from "../../../test/agent"
import { fakeBroker } from "../../../test/fake-broker"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  brokerCall,
  brokerSecret,
  callFor,
  holding,
  nowRead,
  origin,
  pendingApprovals,
  queue,
  runOutHold,
  setUpPhone,
  signDraft,
  signPolicy,
  settle,
  TestWorld,
  testLayer,
  vaultCall,
  worldLayer,
} from "../../../test/harness"
import { ActivityReply, AuditReply } from "../../lib/activity-api"
import { getActivity, listAudit } from "../activity"
import { AgentBlocks } from "../approvals/agent-blocks"
import { GrantStore } from "../approvals/grant-store"
import { denyApprovalRoute } from "../approvals/handlers"
import { appLayer } from "../app-layer"
import { WebConfig } from "../config"
import { Gates } from "../gate-registry"
import { FrozenBranches } from "../github/frozen-branches"
import { mcpStores } from "../mcp/pages"
import { routeStores } from "../route/gate"
import { createPolicyDraft } from "../policy/handlers"
import { listProposals as listProposalsRoute, maxOpenProposalsPerAgent, rejectProposal } from "../policy/proposals"
import { agentCallsPerMinute } from "./rate-limit"
import { agentSignature, replayMemory } from "./signature"

const decode =
  <T>(schema: Schema.Decoder<T>) =>
  (reply: { readonly body: unknown }) =>
    Schema.decodeUnknownEffect(schema)(reply.body).pipe(Effect.orDie)

/** The agent id `callFor` gives authorize calls. */
const laptop = new TestAgent("laptop")

/** Version 1 lists `acme`. */
const listAcme = Effect.gen(function* () {
  const { browser, phone } = yield* setUpPhone
  const reply = yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["acme"]), confirmLoosening: true })
  assert.deepStrictEqual(reply.body, { version: 1 })
})

const whoamiCall = { method: "GET", path: agentPaths.whoami }

const withoutSecret = appLayer(
  Layer.effect(WebConfig, WebConfig.make({ origin, databasePath: ":memory:" })),
)

const ask = (agent: TestAgent, query: CanQuery) =>
  agent.post(agentPaths.can, query).pipe(Effect.flatMap(decode(CanAnswer)))

const requestQuery = (request: AgentRequest): CanQuery => {
  const body = typeof request.body === "string" || request.body === undefined ? utf8(request.body ?? "") : request.body
  return {
    _tag: "Request",
    method: request.method,
    url: request.url,
    // The headers the proxy process forwards for this request: the fingerprint covers them (D122).
    headers: callFor(request).headers,
    bodyBase64: Base64Url.encode(body),
    bodyTruncated: false,
    bodySha256: createHash("sha256").update(body).digest("hex"),
  }
}

const raw = (agent: TestAgent, request: AgentRequest) => ask(agent, requestQuery(request))

describe("agent signature", () => {
  it("matches the proxy process's v3 vectors, which sign agent addr and gated credentials", () => {
    // proxy/docs/formats.md "Agent signature", internal/proxy TestAgentSignatureVector
    for (const [agentAddr, agentCredentials, expected] of [
      ["203.0.113.7", "github:github-a1b2c3d4", "b6ab04aec6e645a0e52d33ea7ff3fc7bd05f4fb838a0c2faded94fa84c82f366"],
      ["2001:db8::7", "", "8eabbcb78fd16fdf45ce15a806b5a9b931aa7c48bd9e3e25de6c087ea6b7c418"],
    ] as const) {
      const signature = agentSignature("s3cret-s3cret-s3cret-s3cret-s3cret", {
        agentId: "laptop",
        agentAddr,
        agentCredentials,
        timestamp: "1700000000",
        method: "POST",
        pathAndQuery: "/v1/agent/x?y=1",
        body: utf8("{}"),
      })
      assert.strictEqual(signature, expected)
    }
  })

  it("matches the proxy process's instance vector, which signs the instance id under scro/v1/agent-instance", () => {
    // proxy/docs/formats.md "Agent signature", internal/proxy AgentSignature
    const signature = agentSignature("s3cret-s3cret-s3cret-s3cret-s3cret", {
      agentId: "laptop",
      instanceId: "jwt:ci:repo:acme/web:pull_request",
      agentAddr: "203.0.113.7",
      agentCredentials: "github:github-a1b2c3d4",
      timestamp: "1700000000",
      method: "POST",
      pathAndQuery: "/v1/agent/x?y=1",
      body: utf8("{}"),
    })
    assert.strictEqual(signature, "c1770d5ca396cf63adeaaea87d6c8675f16b01b0bb344b7bf018cdfe4008e535")
  })

  it.effect("a call verifies with its instance id, and a changed, dropped, added or malformed instance id is 401", () =>
    Effect.gen(function* () {
      const instance = { ...whoamiCall, instanceId: "jwt:ci:repo:acme/web:pull_request" }
      assert.strictEqual((yield* send(yield* brokerRequest("ci", instance))).status, 200)
      const resent = (signed: Request, edit: (headers: Headers) => void) => {
        const headers = new Headers(signed.headers)
        edit(headers)
        return send(new Request(signed.url, { method: signed.method, headers }))
      }
      const at = (n: string, call: SignedCall) => brokerRequest("ci", { ...call, path: `${whoamiCall.path}?n=${n}` })
      const changed = yield* resent(yield* at("changed", instance), (h) => h.set("x-scro-instance-id", "jwt:ci:repo:acme/api:pull_request"))
      assert.strictEqual(changed.status, 401)
      const dropped = yield* resent(yield* at("dropped", instance), (h) => h.delete("x-scro-instance-id"))
      assert.strictEqual(dropped.status, 401)
      const added = yield* resent(yield* at("added", whoamiCall), (h) => h.set("x-scro-instance-id", "jwt:ci:repo:acme/web:pull_request"))
      assert.strictEqual(added.status, 401)
      for (const [n, malformed] of ["", "jwt:ci:a b", `jwt:${"x".repeat(253)}`].entries()) {
        assert.strictEqual((yield* send(yield* at(`malformed${n}`, { ...whoamiCall, instanceId: malformed }))).status, 401)
      }
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a call verifies with its agent addr and credentials, and tampered or missing headers are 401", () =>
    Effect.gen(function* () {
      const signed = yield* brokerRequest("laptop", { ...whoamiCall, agentAddr: "203.0.113.7", agentCredentials: "github:github-a1b2c3d4" })
      assert.strictEqual((yield* send(signed)).status, 200)
      for (const agentAddr of ["203.0.113.8", "not an address"]) {
        const request = yield* brokerRequest("laptop", { ...whoamiCall, path: `${whoamiCall.path}?n=${agentAddr.length}`, agentAddr: "203.0.113.7" })
        const headers = new Headers(request.headers)
        headers.set("x-scro-agent-addr", agentAddr)
        assert.strictEqual((yield* send(new Request(request.url, { method: request.method, headers }))).status, 401)
      }
      const dropped = yield* brokerRequest("laptop", { ...whoamiCall, path: `${whoamiCall.path}?n=dropped`, agentAddr: "203.0.113.7" })
      const headers = new Headers(dropped.headers)
      headers.delete("x-scro-agent-addr")
      assert.strictEqual((yield* send(new Request(dropped.url, { method: dropped.method, headers }))).status, 401)
      const droppedCreds = yield* brokerRequest("laptop", { ...whoamiCall, path: `${whoamiCall.path}?n=nocreds`, agentCredentials: "github:github-a1b2c3d4" })
      const noCredHeaders = new Headers(droppedCreds.headers)
      noCredHeaders.delete("x-scro-agent-credentials")
      assert.strictEqual((yield* send(new Request(droppedCreds.url, { method: droppedCreds.method, headers: noCredHeaders }))).status, 401)
      const tamperedCreds = yield* brokerRequest("laptop", { ...whoamiCall, path: `${whoamiCall.path}?n=tamper`, agentCredentials: "github:github-a1b2c3d4" })
      const badCredHeaders = new Headers(tamperedCreds.headers)
      badCredHeaders.set("x-scro-agent-credentials", "github:github-other")
      assert.strictEqual((yield* send(new Request(tamperedCreds.url, { method: tamperedCreds.method, headers: badCredHeaders }))).status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("the retired v1 and v2 signatures are 401", () =>
    Effect.gen(function* () {
      const timestamp = String(Math.floor((yield* Clock.currentTimeMillis) / 1000))
      const key = createHmac("sha256", brokerSecret).update("egress-broker/v1/agent-key").digest()
      const bodyHash = createHash("sha256").update("").digest("hex")
      const v1 = createHmac("sha256", key)
        .update(`egress-broker/v1/agent\nlaptop\n${timestamp}\nGET\n${whoamiCall.path}\n${bodyHash}`)
        .digest("hex")
      const headers = { "x-scro-agent-id": "laptop", "x-scro-timestamp": timestamp, "x-scro-signature": v1 }
      assert.strictEqual((yield* send(new Request(`${origin}${whoamiCall.path}`, { headers }))).status, 401)
      const withAddr = { ...headers, "x-scro-agent-addr": "203.0.113.7" }
      assert.strictEqual((yield* send(new Request(`${origin}${whoamiCall.path}`, { headers: withAddr }))).status, 401)
      const v2 = createHmac("sha256", key)
        .update(`egress-broker/v2/agent\nlaptop\n203.0.113.7\n${timestamp}\nGET\n${whoamiCall.path}\n${bodyHash}`)
        .digest("hex")
      const v2Headers = {
        "x-scro-agent-id": "laptop",
        "x-scro-agent-addr": "203.0.113.7",
        "x-scro-agent-credentials": "",
        "x-scro-timestamp": timestamp,
        "x-scro-signature": v2,
      }
      assert.strictEqual((yield* send(new Request(`${origin}${whoamiCall.path}`, { headers: v2Headers }))).status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a forwarded call names the agent the proxy process signed", () =>
    Effect.gen(function* () {
      const reply = yield* laptop.get(agentPaths.whoami)
      assert.strictEqual(reply.status, 200)
      const me = yield* decode(Whoami)(reply)
      const policyGates = (yield* Gates).filter((g) => g.hasPolicy).map((g) => g.id)
      assert.deepStrictEqual(me, {
        agentId: "laptop",
        policyVersion: null,
        policyVersions: Object.fromEntries(policyGates.map((id) => [id, null])),
        origin,
        github: {
          lookups: { from: "config", credential: "github-main", held: null },
          credentials: [],
          tokenCredentials: ["github-main"],
        },
        agentNoteMaxChars: 500,
        defaultReplyTimeoutSeconds: 45,
        orgMaxReplyTimeoutSeconds: 300,
      })
      assert.strictEqual(reply.headers.get("cache-control"), "no-store")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a call without the proxy process's headers is 401", () =>
    Effect.gen(function* () {
      const reply = yield* send(new Request(`${origin}${agentPaths.whoami}`))
      assert.strictEqual(reply.status, 401)
      const spoofed = yield* send(
        new Request(`${origin}${agentPaths.whoami}`, {
          headers: { "x-scro-agent-id": "laptop", "x-scro-timestamp": "0", "x-scro-signature": "0".repeat(64) },
        }),
      )
      assert.strictEqual(spoofed.status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a signature under another secret is 401", () =>
    Effect.gen(function* () {
      const headers = brokerHeaders("laptop", "0", whoamiCall, "another-secret-0123456789abcdef0123")
      const reply = yield* send(new Request(`${origin}${agentPaths.whoami}`, { headers }))
      assert.strictEqual(reply.status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("changing the method, path, query, body or machine name breaks the signature", () =>
    Effect.gen(function* () {
      const call = { method: "POST", path: `${agentPaths.can}?a=1`, body: "{}" }
      const headers = brokerHeaders("laptop", "0", call)
      const variants = [
        new Request(`${origin}${call.path}`, { method: "PUT", headers, body: call.body }),
        new Request(`${origin}${agentPaths.proposals}?a=1`, { method: "POST", headers, body: call.body }),
        new Request(`${origin}${agentPaths.can}?a=2`, { method: "POST", headers, body: call.body }),
        new Request(`${origin}${call.path}`, { method: "POST", headers, body: "[]" }),
        new Request(`${origin}${call.path}`, {
          method: "POST",
          headers: { ...headers, "x-scro-agent-id": "other-agent" },
          body: call.body,
        }),
      ]
      for (const request of variants) assert.strictEqual((yield* send(request)).status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a timestamp more than 60 s from scro's clock is 401", () =>
    Effect.gen(function* () {
      yield* TestClock.adjust(1_000_000)
      const at = (seconds: number) =>
        send(new Request(`${origin}${agentPaths.whoami}`, { headers: brokerHeaders("laptop", String(seconds), whoamiCall) }))
      const stale = yield* brokerRequest("laptop", whoamiCall)
      yield* TestClock.adjust(61_000)
      assert.strictEqual((yield* send(stale)).status, 401)
      assert.strictEqual((yield* at(1061 + 61)).status, 401)
      assert.strictEqual((yield* at(1061 + 59)).status, 200)
      assert.strictEqual((yield* at(1061 - 59)).status, 200)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a replayed call is 401", () =>
    Effect.gen(function* () {
      const first = yield* brokerRequest("laptop", whoamiCall)
      const replay = () => new Request(first.url, { headers: first.headers })
      assert.strictEqual((yield* send(first)).status, 200)
      assert.strictEqual((yield* send(replay())).status, 401)
      yield* TestClock.adjust(59_000)
      assert.strictEqual((yield* send(replay())).status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a call signed before the process started is 503, which the CLI sends again", () =>
    Effect.gen(function* () {
      yield* TestClock.adjust(100_000)
      yield* Effect.gen(function* () {
        const before = new Request(`${origin}${agentPaths.whoami}`, { headers: brokerHeaders("laptop", "99", whoamiCall) })
        assert.strictEqual((yield* send(before)).status, 503)
        assert.strictEqual((yield* laptop.get(agentPaths.whoami)).status, 200)
      }).pipe(Effect.provide(testLayer))
    }),
  )

  it.effect("without a seam secret every call is 503", () =>
    Effect.gen(function* () {
      const reply = yield* send(yield* brokerRequest("laptop", whoamiCall))
      assert.strictEqual(reply.status, 503)
    }).pipe(Effect.provide(withoutSecret)),
  )

  it.effect("an unknown path is 404 and a wrong method 405, after the signature check", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* laptop.get("/v1/agent/nothing")).status, 404)
      assert.strictEqual((yield* laptop.call({ method: "DELETE", path: agentPaths.proposals })).status, 405)
      assert.strictEqual((yield* send(new Request(`${origin}/v1/agent/nothing`))).status, 401)
    }).pipe(Effect.provide(testLayer)),
  )

  it("spar-06 §4a: the replay memory costs the same per call however many signatures it holds", () => {
    const remember = replayMemory(0)
    const signatures = Array.from({ length: 200_000 }, (_, i) => `s${i}`)
    const start = performance.now()
    const fresh = signatures.filter((signature, i) => remember(signature, i) === "new").length
    assert.isBelow(performance.now() - start, 2_000)
    assert.strictEqual(fresh, signatures.length)
    // A signature is remembered for at least 120 s, longer than any timestamp stays acceptable.
    assert.strictEqual(remember("s0", 239_999), "seen")
    assert.strictEqual(remember("s199999", 319_999), "seen")
    // A clock that steps back forgets nothing.
    assert.strictEqual(remember("late", 330_000), "new")
    assert.strictEqual(remember("late", 100_000), "seen")
  })

  it.effect("spar-06 §4b: a body without Content-Length stops being read at the cap", () =>
    Effect.gen(function* () {
      let sent = 0
      const body = new ReadableStream<Uint8Array>({
        pull: (controller) => {
          if (sent === 10) return controller.close()
          sent++
          controller.enqueue(new Uint8Array(64 * 1024))
        },
      })
      const call = { method: "POST", path: agentPaths.proposals }
      const init: RequestInit & { readonly duplex: "half" } = {
        method: "POST",
        headers: brokerHeaders("laptop", "0", call),
        body,
        duplex: "half",
      }
      const reply = yield* send(new Request(`${origin}${agentPaths.proposals}`, init))
      assert.strictEqual(reply.status, 413)
      assert.isBelow(sent, 10)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("spar-06 §4a: an agent past its rate limit gets 429, until the minute refills it", () =>
    Effect.gen(function* () {
      for (let i = 0; i < agentCallsPerMinute.call; i++) {
        assert.strictEqual((yield* laptop.get(agentPaths.whoami)).status, 200)
      }
      const limited = yield* laptop.get(agentPaths.whoami)
      assert.strictEqual(limited.status, 429)
      assert.include((yield* decode(AgentError)(limited)).error, "Try again in 1 s")
      assert.strictEqual((yield* new TestAgent("ci-bot").get(agentPaths.whoami)).status, 200)
      yield* TestClock.adjust(1_000)
      assert.strictEqual((yield* laptop.get(agentPaths.whoami)).status, 200)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("spar-06 §5a: can has a tighter rate limit of its own", () =>
    Effect.gen(function* () {
      const query = { _tag: "Action", action: "read", targets: { repo: "acme/web" } }
      for (let i = 0; i < agentCallsPerMinute.can; i++) {
        assert.strictEqual((yield* laptop.post(agentPaths.can, query)).status, 200)
      }
      assert.strictEqual((yield* laptop.post(agentPaths.can, query)).status, 429)
      assert.strictEqual((yield* laptop.get(agentPaths.whoami)).status, 200)
    }).pipe(Effect.provide(testLayer)),
  )

  it("every /v1/agent route goes through the one signature-checking entry point", () => {
    const routes = join(import.meta.dirname, "../../routes")
    const files = readdirSync(routes, { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx?$/.test(f))
    const agentRoutes = files.filter((file) =>
      /createFileRoute\(\s*["']\/v1\/agent/.test(readFileSync(join(routes, file), "utf8")),
    )
    assert.deepStrictEqual(agentRoutes, [join("v1", "agent", "$.ts")])
    assert.include(readFileSync(join(routes, "v1/agent/$.ts"), "utf8"), "ANY: route(agentApi)")
  })
})

describe("agent endpoints", () => {
  it.effect("whoami and policy report the policy version in force", () =>
    Effect.gen(function* () {
      const before = yield* laptop.get(agentPaths.policy).pipe(Effect.flatMap(decode(PolicyReply)))
      assert.strictEqual(before.version, null)
      assert.deepStrictEqual(before.policy.owners, [])
      // The defaults allow pushes and reruns of pull request runs: each rule carries its action's loophole warning, as the policy page shows it.
      assert.deepStrictEqual(
        before.loopholes.map((l) => [before.policy.rules[l.rule], l.action, l.loophole]),
        [
          [{ action: "git.push", repo: "*", mode: "allow" }, "git.push", actions["git.push"].loophole],
          [{ action: "workflow.rerun", repo: "*", when: { event: "pull_request" }, mode: "allow" }, "workflow.rerun", actions["workflow.rerun"].loophole],
        ],
      )
      yield* listAcme
      const after = yield* laptop.get(agentPaths.policy).pipe(Effect.flatMap(decode(PolicyReply)))
      assert.strictEqual(after.version, 1)
      assert.deepStrictEqual(after.policy.owners, ["acme"])
      const me = yield* laptop.get(agentPaths.whoami).pipe(Effect.flatMap(decode(Whoami)))
      assert.strictEqual(me.policyVersion, 1)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("actions lists every action with its mode under the policy in force", () =>
    Effect.gen(function* () {
      yield* listAcme
      const reply = yield* laptop.get(agentPaths.actions).pipe(Effect.flatMap(decode(ActionsReply)))
      assert.deepStrictEqual(
        reply.actions.map((a) => a.name),
        [...actionNames],
      )
      const find = (name: string) => reply.actions.find((a) => a.name === name)
      assert.deepStrictEqual(find("credential.write")?.modes, { _tag: "Locked" })
      assert.deepStrictEqual(find("pr.create")?.modes, {
        _tag: "ByOwner",
        listed: [{ owner: "acme", mode: "allow" }],
        other: "ask",
      })
      assert.deepStrictEqual(find("pr.merge")?.grantCap, { minutes: 1440, uses: 100 })
      assert.deepStrictEqual(find("pr.merge")?.builtInGrantCap, { minutes: 1440, uses: 100 })
      // What an agent needs to write a proposal on the first try.
      assert.deepStrictEqual(
        reply.edits.map((e) => e.example._tag),
        reply.edits.map((e) => e.kind),
      )
      assert.include(
        reply.edits.map((e) => e.kind),
        "SetGrantCap",
      )
      assert.deepStrictEqual(
        reply.conditionTokens.map((t) => t.token),
        ["~DEFAULT_BRANCH", "~GATE_LABEL", "~BOT", "~SELF"],
      )
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("can answers for an action on targets under the policy in force", () =>
    Effect.gen(function* () {
      yield* listAcme
      const create = yield* ask(laptop, { _tag: "Action", action: "pr.create", targets: { repo: "acme/web", base: "main" } })
      assert.strictEqual(create.mode, "allow")
      const elsewhere = yield* ask(laptop, {
        _tag: "Action",
        action: "pr.create",
        targets: { repo: "octo/web", base: "main" },
      })
      assert.strictEqual(elsewhere.mode, "ask")
      assert.include(elsewhere.actions[0]?.reason ?? "", "ownerListed=false")
      const merge = yield* ask(laptop, { _tag: "Action", action: "pr.merge", targets: { repo: "acme/web", pr: 12 } })
      assert.strictEqual(merge.mode, "ask")
      assert.include(merge.message, "scro approval wait")
      const key = yield* ask(laptop, { _tag: "Action", action: "credential.write", targets: {} })
      assert.deepStrictEqual([key.mode, key.decidedBy], ["deny", "policy"])
      assert.include(key.message, "locked")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("D188: can chooses among the token's real signed credentials and denies what no token covers", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const policy = {
        ...defaultPolicy(["acme", "alice"]),
        credentials: [
          { credential: "github-acme", owner: "acme" },
          { credential: "github-alice", owner: "alice" },
        ],
      }
      yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })
      const both = new TestAgent("laptop", "github:github-acme,github:github-alice")
      const covered = yield* ask(both, { _tag: "Action", action: "pr.create", targets: { repo: "acme/web", base: "main" } })
      assert.strictEqual(covered.mode, "allow")
      const uncovered = yield* ask(both, { _tag: "Action", action: "pr.create", targets: { repo: "bob/web", base: "main" } })
      assert.deepStrictEqual([uncovered.mode, uncovered.decidedBy], ["deny", "credential"])
      assert.include(uncovered.message, "no GitHub token is mapped to owner bob")
      // persona-03 §6: the action's own line says it is denied, not the rules' ask.
      assert.strictEqual(uncovered.actions[0]?.mode, "deny")
      assert.match(uncovered.actions[0]?.reason ?? "", /^no GitHub token for the request; the policy alone gives ask \(rule /)
      // A token holding only github-acme is denied on alice/web even though alice is mapped in policy.
      const onlyAcme = new TestAgent("laptop", "github:github-acme")
      const missingOffer = yield* ask(onlyAcme, { _tag: "Action", action: "pr.create", targets: { repo: "alice/web", base: "main" } })
      assert.deepStrictEqual([missingOffer.mode, missingOffer.decidedBy], ["deny", "credential"])
      assert.include(missingOffer.message, "github-alice, is not one the proxy process offered (github-acme)")
      // A token with no GitHub credentials at all is refused clearly.
      const none = new TestAgent("laptop", "aws:aws-prod")
      const noCred = yield* ask(none, { _tag: "Action", action: "pr.create", targets: { repo: "acme/web", base: "main" } })
      assert.deepStrictEqual([noCred.mode, noCred.decidedBy], ["deny", "credential"])
      assert.include(noCred.message, "holds no GitHub credential")
      const across = yield* raw(both, {
        method: "POST",
        url: "https://api.github.com/graphql",
        body: JSON.stringify({ query: `{ a: repository(owner: "acme", name: "x") { id } b: repository(owner: "alice", name: "y") { id } }` }),
      })
      assert.deepStrictEqual([across.mode, across.decidedBy], ["deny", "credential"])
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("can denies a push to the default branch when it cannot look the branch up", () =>
    Effect.gen(function* () {
      yield* listAcme
      const unknown = yield* ask(laptop, {
        _tag: "Action",
        action: "git.push",
        targets: { repo: "acme/web", branch: "main" },
      })
      assert.strictEqual(unknown.mode, "deny")
      // persona-03 §7: what failed, and what to do next.
      assert.include(
        unknown.message,
        "needs the repo's default branch, which scro could not look up: GitHub has no repo acme/web that the vaulted token can read. Check the repo name.",
      )
      assert.include(unknown.actions[0]?.reason ?? "", "GitHub has no repo acme/web")
    }).pipe(Effect.provide(testLayer)),
  )

  const withMain = () => {
    const world = new TestWorld("signed")
    world.github.defaultBranches.push({ repo: "acme/web", branch: "main" })
    return world
  }

  it.effect("can looks up the default branch a rule needs", () =>
    Effect.gen(function* () {
      yield* listAcme
      const push = (branch: string) =>
        ask(laptop, { _tag: "Action", action: "git.push", targets: { repo: "acme/web", branch } })
      assert.strictEqual((yield* push("main")).mode, "ask")
      assert.strictEqual((yield* push("feature/x")).mode, "allow")
    }).pipe(Effect.provide(worldLayer(withMain()))),
  )

  it.effect("spar-06 §5a: can looks GitHub up only for repos of listed owners, by name", () =>
    Effect.gen(function* () {
      yield* listAcme
      const merge = (repo: string) =>
        ask(laptop, { _tag: "Action", action: "pr.merge", targets: { repo, pr: 12 } })
      const listed = yield* merge("acme/web")
      assert.strictEqual(listed.actions[0]?.targets.base, "main")
      assert.notInclude(listed.message, "skipped")
      // Unlisted: no lookup, so the answer echoes nothing about the repo.
      const other = yield* merge("octo/secret")
      assert.isUndefined(other.actions[0]?.targets.base)
      assert.include(other.message, "only for repos of listed owners and with your token's GitHub credentials, so it skipped")
      // The reason a rule's default branch is missing reads the skipped lookup again, which counts once.
      const push = yield* ask(laptop, { _tag: "Action", action: "git.push", targets: { repo: "octo/secret", branch: "feature" } })
      assert.include(push.message, "which scro could not look up")
      assert.include(push.message, "so it skipped a lookup;")
      // A node id names no repo up front: the dry run does not look it up.
      const node = yield* raw(laptop, {
        method: "POST",
        url: "https://api.github.com/graphql",
        body: JSON.stringify({ query: 'mutation { addComment(input: {subjectId: "PR_x", body: "hi"}) { clientMutationId } }' }),
      })
      assert.include(node.message, "only for repos of listed owners and with your token's GitHub credentials, so it skipped")
    }).pipe(
      Effect.provide(
        worldLayer(
          (() => {
            const world = new TestWorld("signed")
            for (const repo of ["acme/web", "octo/secret"] as const) {
              world.setPullRequest({ repo, number: 12, base: "main", headSha: "a".repeat(40), title: "Fix", labels: [] })
            }
            return world
          })(),
        ),
      ),
    ),
  )

  it.effect("can reads GitHub only with a credential the token holds", () => {
    const world = new TestWorld("signed")
    for (const repo of ["acme/web", "alice/web"] as const) {
      world.setPullRequest({ repo, number: 12, base: "main", headSha: "a".repeat(40), title: "Fix", labels: [] })
      world.github.defaultBranches.push({ repo, branch: "main" })
    }
    const { github } = world
    let reads = 0
    Object.defineProperty(world, "github", {
      get: () => {
        reads++
        return github
      },
    })
    const merge = (agent: TestAgent, repo: string) => ask(agent, { _tag: "Action", action: "pr.merge", targets: { repo, pr: 12 } })
    const push = (agent: TestAgent, repo: string) => ask(agent, { _tag: "Action", action: "git.push", targets: { repo, branch: "main" } })
    const dispatch = (agent: TestAgent, repo: string) =>
      raw(agent, { method: "POST", url: `https://api.github.com/repos/${repo}/actions/workflows/ci.yml/dispatches`, body: '{"ref":"main"}' })
    const none = new TestAgent("laptop", "aws:aws-prod")
    const onlyAcme = new TestAgent("laptop", "github:github-acme")
    return Effect.gen(function* () {
      assert.include((yield* merge(none, "alice/web")).message, "scro is not set up yet")
      const { browser, phone } = yield* setUpPhone
      const policy = {
        ...defaultPolicy(["acme", "alice"]),
        credentials: [
          { credential: "github-acme", owner: "acme" },
          { credential: "github-alice", owner: "alice" },
        ],
      }
      yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })
      reads = 0

      // No GitHub credential: one answer, whatever the repo holds.
      for (const query of [merge, push, dispatch]) {
        const answer = yield* query(none, "alice/web")
        assert.deepStrictEqual([answer.mode, answer.decidedBy, answer.actions, answer.lookups], ["deny", "credential", [], undefined])
        assert.include(answer.message, "Ask the person to attach a GitHub credential to your token on the vault page")
        assert.deepStrictEqual(yield* query(none, "alice/missing"), answer)
      }
      assert.strictEqual(reads, 0)

      // Another owner's credential: refused for the credential, with only the targets the agent named.
      for (const query of [merge, push, dispatch]) {
        const answer = yield* query(onlyAcme, "alice/web")
        assert.deepStrictEqual([answer.mode, answer.decidedBy], ["deny", "credential"])
        assert.include(answer.message, "github-alice, is not one the proxy process offered (github-acme)")
        const { base, headSha, defaultBranch } = answer.actions[0]?.targets ?? {}
        assert.deepStrictEqual([base, headSha, defaultBranch], [undefined, undefined, undefined])
      }
      assert.strictEqual(reads, 0)

      assert.strictEqual((yield* merge(onlyAcme, "acme/web")).actions[0]?.targets.base, "main")
      assert.isAbove(reads, 0)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("can checks and reads with the same fallback credential", () =>
    Effect.gen(function* () {
      const world = new TestWorld(defaultPolicy(["acme"]))
      world.configuredCredential = undefined
      let credentialReads = 0
      Object.defineProperty(world, "proxyCredentials", {
        get: () => Option.some([{ id: credentialReads++ === 0 ? "github-acme" : "github-alice", gate: "github", group: "", label: "" }]),
      })
      const { broker, url } = yield* fakeBroker(
        (_call, credential) => ({ json: { full_name: "acme/web", default_branch: credential } }),
        ["github-acme", "github-alice"],
      )
      const agent = new TestAgent("laptop", "github:github-acme")
      const push = () => ask(agent, { _tag: "Action", action: "git.push", targets: { repo: "acme/web", branch: "feature" } })
      yield* Effect.gen(function* () {
        const allowed = yield* push()
        assert.strictEqual(allowed.actions[0]?.targets.defaultBranch, "github-acme")
        assert.strictEqual(credentialReads, 1)
        const skipped = yield* push()
        assert.isUndefined(skipped.actions[0]?.targets.defaultBranch)
        assert.include(skipped.message, "skipped a lookup")
        assert.deepStrictEqual(broker.readWith, ["github-acme"])
      }).pipe(Effect.provide(worldLayer(world, url)))
    }),
  )

  it.effect("can answers a refused credential before a frozen branch", () => {
    const world = new TestWorld({
      ...defaultPolicy(["acme", "alice"]),
      rules: [
        { action: "git.push", repo: "alice/web", mode: "allow" },
        { action: "branch.delete", repo: "alice/web", mode: "allow" },
      ],
      credentials: [
        { credential: "github-acme", owner: "acme" },
        { credential: "github-alice", owner: "alice" },
      ],
    })
    const push = (agent: TestAgent) => ask(agent, { _tag: "Action", action: "git.push", targets: { repo: "alice/web", branch: "feature" } })
    const remove = (agent: TestAgent) => raw(agent, { method: "DELETE", url: "https://api.github.com/repos/alice/web/git/refs/heads/feature" })
    return Effect.gen(function* () {
      const frozen = yield* FrozenBranches
      yield* frozen.freeze([{ prRepo: "alice/web", pr: 12, repo: "alice/web", branch: "feature", headSha: "a".repeat(40) }], "laptop", 0)
      for (const query of [push, remove]) {
        const assigned = yield* query(new TestAgent("laptop", "github:github-alice"))
        assert.deepStrictEqual([assigned.mode, assigned.decidedBy], ["deny", "freeze"])
        const refused = yield* query(new TestAgent("laptop", "github:github-acme"))
        assert.deepStrictEqual([refused.mode, refused.decidedBy], ["deny", "credential"])
        assert.notInclude(refused.message, "#12")
      }
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("can shows freeze details only after confirmed GitHub reads", () =>
    Effect.gen(function* () {
      const repo = "acme/web"
      const branch = "feature"
      const prRepo = "alice/upstream"
      const pr = 42
      const headSha = "a".repeat(40)
      const world = new TestWorld({
        ...defaultPolicy(["acme", "alice"]),
        rules: [
          { action: "git.push", repo, mode: "allow" },
          { action: "branch.delete", repo, mode: "allow" },
        ],
        credentials: [
          { credential: "github-acme", owner: "acme" },
          { credential: "github-alice", owner: "alice" },
        ],
      })
      const prRead = `GET /repos/${prRepo}/pulls/${pr}`
      let github: "readable" | "pr-unavailable" | "queue-unavailable" = "readable"
      const { broker, url } = yield* fakeBroker((call) => {
        if (call.operation === `GET /repos/${repo}`) return { json: { full_name: repo, default_branch: "main" } }
        if (call.operation === prRead && github !== "pr-unavailable") {
          return {
            json: {
              number: pr,
              state: "open",
              merged: false,
              head: { ref: branch, repo: { full_name: repo } },
              base: { repo: { full_name: prRepo } },
              auto_merge: github === "readable" ? { merge_method: "squash" } : null,
              labels: [],
            },
          }
        }
        return { json: { message: "Not Found" }, status: 404 }
      }, ["github-acme", "github-alice"])
      const freezeReads = () => broker.forwarded.flatMap(({ operation }, index) =>
        operation === prRead || operation === "ScroPullRequestInMergeQueue"
          ? [{ operation, credential: broker.readWith[index] }]
          : [],
      )
      const headOnly = new TestAgent("laptop", "github:github-acme")
      const both = new TestAgent("laptop", "github:github-acme,github:github-alice")
      const queries: ReadonlyArray<CanQuery> = [
        { _tag: "Action", action: "git.push", targets: { repo, branch } },
        requestQuery({ method: "DELETE", url: `https://api.github.com/repos/${repo}/git/refs/heads/${branch}` }),
      ]
      yield* Effect.gen(function* () {
        const frozen = yield* FrozenBranches
        yield* frozen.freeze([{ prRepo, pr, repo, branch, headSha }], "laptop", 0)
        for (const query of queries) {
          const priorReads = freezeReads().length
          const skipped = yield* headOnly.post(agentPaths.can, query)
          assert.strictEqual(skipped.status, 200)
          assert.strictEqual(freezeReads().length, priorReads)
          const answer = yield* decode(CanAnswer)(skipped)
          assert.deepStrictEqual([answer.mode, answer.decidedBy], ["deny", "freeze"])
          const generic = JSON.stringify(skipped.body)
          assert.include(generic, "blocked by a branch freeze")
          for (const detail of [prRepo, `#${pr}`, headSha, "auto-merge", "pullRequestAutoMerge", "pullRequestInMergeQueue"]) {
            assert.notInclude(generic, detail)
          }
          assert.isUndefined(answer.lookups)

          github = "pr-unavailable"
          const failed = yield* both.post(agentPaths.can, query)
          assert.strictEqual(failed.status, 200)
          assert.strictEqual(JSON.stringify(failed.body), generic)

          github = "queue-unavailable"
          const queueFailed = yield* both.post(agentPaths.can, query)
          assert.strictEqual(queueFailed.status, 200)
          assert.strictEqual(JSON.stringify(queueFailed.body), generic)

          github = "readable"
          const readable = yield* both.post(agentPaths.can, query)
          assert.strictEqual(readable.status, 200)
          const detailed = yield* decode(CanAnswer)(readable)
          assert.deepStrictEqual([detailed.mode, detailed.decidedBy], ["deny", "freeze"])
          for (const detail of [`${prRepo}#${pr}`, headSha, "auto-merge"]) assert.include(detailed.message, detail)
          assert.deepStrictEqual(freezeReads().slice(priorReads), [
            { operation: prRead, credential: "github-alice" },
            { operation: prRead, credential: "github-alice" },
            { operation: "ScroPullRequestInMergeQueue", credential: "github-alice" },
            { operation: prRead, credential: "github-alice" },
          ])
        }
      }).pipe(Effect.provide(worldLayer(world, url)))
    }),
  )

  it.effect("can classifies a raw request the way the authorizer would", () =>
    Effect.gen(function* () {
      yield* listAcme
      const read = yield* raw(laptop, { method: "GET", url: "https://api.github.com/repos/acme/web/pulls" })
      assert.deepStrictEqual([read.mode, read.actions[0]?.action], ["allow", "read"])
      const label = yield* raw(laptop, {
        method: "POST",
        url: "https://api.github.com/repos/acme/web/issues/3/labels",
        body: '{"labels":["lgtm"]}',
      })
      assert.deepStrictEqual([label.mode, label.actions[0]?.action], ["ask", "label.add"])
      const unpinned = yield* raw(laptop, {
        method: "PUT",
        url: "https://api.github.com/repos/acme/web/pulls/12/merge",
        body: "{}",
      })
      assert.strictEqual(unpinned.mode, "deny")
      assert.include(unpinned.message, "--match-head-commit")
      const elsewhere = yield* raw(laptop, { method: "GET", url: "https://example.com/" })
      assert.deepStrictEqual([elsewhere.mode, elsewhere.decidedBy], ["deny", "classifier"])
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("can allows anonymous public GitHub release asset redirect and direct CDN host while keeping other routes denied or gated", () =>
    Effect.gen(function* () {
      yield* listAcme
      const download = yield* raw(laptop, {
        method: "GET",
        url: "https://github.com/acme/tool/releases/download/v1.2.3/tool_linux_amd64.tar.gz",
      })
      assert.deepStrictEqual([download.mode, download.actions], ["allow", []])
      assert.include(download.message, "anonymously")
      assert.include(download.message, "release-assets.githubusercontent.com")

      // Works even for an agent whose token holds no GitHub credential.
      const noGh = new TestAgent("no-gh", "aws:aws-prod")
      const downloadNoGh = yield* raw(noGh, {
        method: "GET",
        url: "https://github.com/acme/tool/releases/download/v1.2.3/tool.tar.gz",
      })
      assert.strictEqual(downloadNoGh.mode, "allow")

      const cdnRoot = yield* raw(laptop, {
        method: "GET",
        url: "https://release-assets.githubusercontent.com/",
      })
      assert.deepStrictEqual([cdnRoot.mode, cdnRoot.actions], ["allow", []])
      assert.include(cdnRoot.message, "NO_PROXY")

      const cdnSigned = yield* raw(noGh, {
        method: "GET",
        url: "https://release-assets.githubusercontent.com/github-production-release-asset-1/2?sp=r&sig=abc",
      })
      assert.strictEqual(cdnSigned.mode, "allow")

      // Non-matching methods, queries, bodies, routes, and hosts stay denied by classifier.
      for (const req of [
        { method: "POST", url: "https://github.com/acme/tool/releases/download/v1.2.3/tool.tar.gz" },
        { method: "HEAD", url: "https://github.com/acme/tool/releases/download/v1.2.3/tool.tar.gz" },
        { method: "GET", url: "https://github.com/acme/tool/releases/download/v1.2.3/tool.tar.gz?foo=1" },
        { method: "GET", url: "https://github.com/acme/tool/releases/download/v1.2.3/tool.tar.gz", body: "x" },
        { method: "GET", url: "https://github.com/acme/tool/releases/latest/download/tool.tar.gz" },
        { method: "GET", url: "https://github.com/acme/tool/archive/refs/tags/v1.2.3.tar.gz" },
        { method: "POST", url: "https://release-assets.githubusercontent.com/" },
        { method: "GET", url: "https://sub.release-assets.githubusercontent.com/a/b" },
        { method: "GET", url: "https://objects.githubusercontent.com/a/b" },
      ]) {
        const res = yield* raw(laptop, req)
        assert.deepStrictEqual([res.mode, res.decidedBy], ["deny", "classifier"], `${req.method} ${req.url}`)
      }

      // Authenticated release API calls keep their normal REST classifier & policy path.
      const apiAsset = yield* raw(laptop, {
        method: "GET",
        url: "https://api.github.com/repos/acme/web/releases/assets/123",
      })
      assert.deepStrictEqual([apiAsset.mode, apiAsset.actions[0]?.action], ["allow", "read"])

      // A blocked agent is denied even on public release downloads.
      yield* (yield* AgentBlocks).replace([{ agentId: "laptop", instanceId: null, until: 3_600_000 }], 0)
      const blocked = yield* raw(laptop, {
        method: "GET",
        url: "https://github.com/acme/tool/releases/download/v1.2.3/tool.tar.gz",
      })
      assert.deepStrictEqual([blocked.mode, blocked.decidedBy], ["deny", "block"])
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("can rejects a malformed query with 400", () =>
    Effect.gen(function* () {
      const other = yield* laptop.post(agentPaths.can, { _tag: "Action", action: "write.other", targets: {} })
      assert.strictEqual(other.status, 400)
      const bad = yield* laptop.post(agentPaths.can, { _tag: "Action", action: "pr.nope", targets: {} })
      assert.strictEqual(bad.status, 400)
      assert.include((yield* decode(AgentError)(bad)).error, "Invalid request body")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("can answers deny while the person blocks the agent", () =>
    Effect.gen(function* () {
      yield* (yield* AgentBlocks).replace([{ agentId: "laptop", instanceId: null, until: 3_600_000 }], 0)
      const answer = yield* ask(laptop, { _tag: "Action", action: "read", targets: { repo: "acme/web" } })
      assert.deepStrictEqual([answer.mode, answer.decidedBy], ["deny", "block"])
      const other = yield* ask(new TestAgent("ci-bot"), { _tag: "Action", action: "read", targets: { repo: "acme/web" } })
      assert.strictEqual(other.mode, "allow")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("can answers deny and whoami reports the block for a blocked instance alone", () =>
    Effect.gen(function* () {
      const blocked = new TestAgent("ci", undefined, "jwt:ci:repo:acme/web:pull_request")
      const sibling = new TestAgent("ci", undefined, "jwt:ci:repo:acme/api:pull_request")
      yield* (yield* AgentBlocks).replace([{ agentId: "ci", instanceId: "jwt:ci:repo:acme/web:pull_request", until: 3_600_000 }], 0)
      const read: CanQuery = { _tag: "Action", action: "read", targets: { repo: "acme/web" } }
      const answer = yield* ask(blocked, read)
      assert.deepStrictEqual([answer.mode, answer.decidedBy], ["deny", "block"])
      assert.include(answer.message, "this instance until 01:00 UTC (in 60 min)")
      for (const agent of [sibling, new TestAgent("ci")]) assert.strictEqual((yield* ask(agent, read)).mode, "allow")

      const me = yield* blocked.get(agentPaths.whoami).pipe(Effect.flatMap(decode(Whoami)))
      assert.isUndefined(me.block)
      assert.deepStrictEqual(me.instanceBlock, {
        until: 3_600_000,
        message: `the person blocked every request from instance jwt:ci:repo:acme/web:pull_request until 01:00 UTC (in 60 min); only they can lift it early, at ${origin}/approvals`,
      })
      const them = yield* sibling.get(agentPaths.whoami).pipe(Effect.flatMap(decode(Whoami)))
      assert.isUndefined(them.instanceBlock)
    }).pipe(Effect.provide(testLayer)),
  )

  const labelsWeb: ProposalChange = [{ _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } }]

  it.effect("an agent proposes a policy change and sees only its own proposals", () =>
    Effect.gen(function* () {
      const reply = yield* laptop.post(agentPaths.proposals, { edits: labelsWeb, reason: "Manage labels on acme/web without asking" })
      assert.strictEqual(reply.status, 201)
      const created = yield* decode(ProposalCreated)(reply)
      assert.strictEqual(created.url, `${origin}/proposals/${created.id}`)
      assert.strictEqual(reply.headers.get("location"), created.url)
      const mine = yield* laptop.get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.deepStrictEqual(
        mine.proposals.map((p) => [p.id, p.reason, p.state._tag, p.stale]),
        [[created.id, "Manage labels on acme/web without asking", "Open", false]],
      )
      const other = yield* new TestAgent("ci-bot").get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.deepStrictEqual(other.proposals, [])
      yield* listAcme
      const stale = yield* laptop.get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.strictEqual(stale.proposals[0]?.stale, true)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("spar-06 §4c: a reason over 2000 characters is 400", () =>
    Effect.gen(function* () {
      const long = yield* laptop.post(agentPaths.proposals, { edits: labelsWeb, reason: "x".repeat(2001) })
      assert.strictEqual(long.status, 400)
      const fits = yield* laptop.post(agentPaths.proposals, { edits: labelsWeb, reason: "x".repeat(2000) })
      assert.strictEqual(fits.status, 201)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("persona-01 §5: the reply names an edit that changes nothing", () =>
    Effect.gen(function* () {
      yield* listAcme
      const reply = yield* laptop.post(agentPaths.proposals, {
        edits: [{ _tag: "AddRule", rule: { action: "*", repo: "acme/*", mode: "allow" } }, ...labelsWeb],
        reason: "Stop asking on acme",
      })
      assert.strictEqual(reply.status, 201)
      assert.deepStrictEqual((yield* decode(ProposalCreated)(reply)).noEffect, [
        "edit 1 (AddRule allow * on repo acme/*) changes nothing: the policy decides every request the same without it",
      ])
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("an agent reads the reason the person gave when rejecting its proposal", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const created = yield* laptop
        .post(agentPaths.proposals, { edits: labelsWeb, reason: "Manage labels on acme/web without asking" })
        .pipe(Effect.flatMap(decode(ProposalCreated)))
      const reason = "Too wide: ask for merges into develop only.\u200b"
      assert.strictEqual(
        (yield* browser.post(rejectProposal, "/api/proposals/reject", { proposalId: created.id, reason })).status,
        200,
      )
      const mine = yield* laptop.get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.deepStrictEqual(mine.proposals[0]?.state, {
        _tag: "Rejected",
        createdAt: 0,
        rejectedAt: 0,
        reason: "Too wide: ask for merges into develop only.",
      })
      const tooLong = yield* browser.post(rejectProposal, "/api/proposals/reject", {
        proposalId: created.id,
        reason: "x".repeat(501),
      })
      assert.strictEqual(tooLong.status, 400)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("every high-impact edit opens alone (201), while bundling one with another edit is 400", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const merge = yield* laptop.post(agentPaths.proposals, {
        edits: [{ _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } }],
        reason: "Saves you twenty taps a day; every merge is still pinned to its head",
      })
      assert.strictEqual(merge.status, 201)
      const { id: mergeId } = yield* decode(ProposalCreated)(merge)

      const gateLabel = yield* laptop.post(agentPaths.proposals, {
        edits: [{ _tag: "RemoveGateLabel", label: "safe-to-test" }],
        reason: "remove gate label",
      })
      assert.strictEqual(gateLabel.status, 201)
      const { id: gateLabelId } = yield* decode(ProposalCreated)(gateLabel)

      const chatops = yield* laptop.post(agentPaths.proposals, {
        edits: [{ _tag: "RemoveChatopsCommand", chatops: { command: "bors r+", action: "pr.merge" } }],
        reason: "bors is gone",
      })
      assert.strictEqual(chatops.status, 201)
      const { id: chatopsId } = yield* decode(ProposalCreated)(chatops)

      const wordSingle = yield* laptop.post(agentPaths.proposals, {
        edits: [{ _tag: "SetChatopsMatch", command: "/lgtm", match: "word" }],
        reason: "links to /lgtm-docs ask for nothing",
      })
      assert.strictEqual(wordSingle.status, 201)
      const { id: wordId } = yield* decode(ProposalCreated)(wordSingle)

      // Bundling any high-impact edit with another edit is refused with 400.
      const bundledMerge = yield* laptop.post(agentPaths.proposals, {
        edits: [
          { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } },
          { _tag: "AddRule", rule: { action: "pr.merge", repo: "acme/web", mode: "allow" } },
        ],
        reason: "hide merge inside label change",
      })
      assert.strictEqual(bundledMerge.status, 400)
      assert.include((yield* decode(AgentError)(bundledMerge)).error, "A proposal with a high-impact change may carry only that one edit")

      const bundledGateLabel = yield* laptop.post(agentPaths.proposals, {
        edits: [
          { _tag: "AddOwner", owner: "acme" },
          { _tag: "AddRule", rule: { action: "label.add", repo: "acme/web", when: { label: "safe-to-test" }, mode: "allow" } },
        ],
        reason: "allow gate label alongside owner",
      })
      assert.strictEqual(bundledGateLabel.status, 400)
      assert.include((yield* decode(AgentError)(bundledGateLabel)).error, "label.add on acme/web (label safe-to-test) would become allow")
      assert.include((yield* decode(AgentError)(bundledGateLabel)).error, "may carry only that one edit")

      const lgtm = { command: "/lgtm", action: "review.approve" }
      const bundledWord = yield* laptop.post(agentPaths.proposals, {
        edits: [
          { _tag: "RemoveChatopsCommand", chatops: lgtm },
          { _tag: "AddChatopsCommand", chatops: { ...lgtm, match: "word" } },
        ],
        reason: "links to /lgtm-docs ask for nothing",
      })
      assert.strictEqual(bundledWord.status, 400)
      assert.include((yield* decode(AgentError)(bundledWord)).error, 'the chatops command "/lgtm" would match only as a whole word')
      assert.include((yield* decode(AgentError)(bundledWord)).error, "may carry only that one edit")

      const expectedIds = [mergeId, gateLabelId, chatopsId, wordId].toSorted()
      assert.deepStrictEqual(
        (yield* laptop.get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))).proposals.map((p) => p.id).toSorted(),
        expectedIds,
      )
      const listed = yield* browser.get(listProposalsRoute, "/api/proposals").pipe(
        Effect.flatMap(decode(Schema.Struct({ proposals: Schema.Array(Schema.Struct({ id: Schema.String })) }))),
      )
      assert.deepStrictEqual(listed.proposals.map((p) => p.id).toSorted(), expectedIds)
      const actionsReply = yield* laptop.get(agentPaths.actions).pipe(Effect.flatMap(decode(ActionsReply)))
      const marked = actionsReply.actions.filter((a) => a.highImpact).map((a) => a.name)
      assert.includeMembers(marked, ["pr.merge", "git.push", "workflow.dispatch", "credential.write"])
      assert.notInclude(marked, "label.manage")
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("a proposal that does not apply is 400 and one past the limit 429", () =>
    Effect.gen(function* () {
      const invalid = yield* laptop.post(agentPaths.proposals, { edits: [], reason: "nothing" })
      assert.strictEqual(invalid.status, 400)
      const conflict = yield* laptop.post(agentPaths.proposals, {
        edits: [{ _tag: "RemoveOwner", owner: "acme" }],
        reason: "drop acme",
      })
      assert.strictEqual(conflict.status, 400)
      assert.include((yield* decode(AgentError)(conflict)).error, "owner acme")
      for (let i = 0; i < maxOpenProposalsPerAgent; i++) {
        assert.strictEqual((yield* laptop.post(agentPaths.proposals, { edits: labelsWeb, reason: `try ${i}` })).status, 201)
      }
      const limited = yield* laptop.post(agentPaths.proposals, { edits: labelsWeb, reason: "one more" })
      assert.strictEqual(limited.status, 429)
    }).pipe(Effect.provide(testLayer)),
  )
})

describe("agent approvals", () => {
  const shaA = "a".repeat(40)

  const merge = (pr: number): AgentRequest => ({
    method: "PUT",
    url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`,
    body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
  })

  const worldWithPrs = () => {
    const world = new TestWorld()
    for (const number of [12, 13]) {
      world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
    }
    return world
  }

  const approvalPath = (id: string, wait?: number) =>
    `${agentPaths.approvals}/${id}${wait === undefined ? "" : `?wait=${wait}`}`

  const read = (agent: TestAgent, id: string, wait?: number) =>
    agent.get(approvalPath(id, wait)).pipe(Effect.flatMap(decode(AgentApproval)))

  /** A merge that waited out the hold: its approval is pending and no call is holding. */
  const pendingMerge = (pr = 12) =>
    Effect.gen(function* () {
      const phone = yield* setUpPhone
      const held = yield* Effect.forkChild(brokerCall(merge(pr)))
      const [id] = yield* pendingApprovals(phone.browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      if (id === undefined) return yield* Effect.die("no approval")
      return { ...phone, id }
    })

  it.effect("an agent lists and reads only its own approvals", () =>
    Effect.gen(function* () {
      const { id } = yield* pendingMerge()
      const list = yield* laptop
        .get(`${agentPaths.approvals}?status=pending`)
        .pipe(Effect.flatMap(decode(AgentApprovals)))
      assert.deepStrictEqual(
        list.approvals.map((a) => [a.id, a.status, a.summary, a.url]),
        [[id, "pending", "pr.merge octo/hello#12 base main", `${origin}/approvals/${id}`]],
      )
      assert.include(list.approvals[0]?.message ?? "", `scro approval wait ${id}`)
      const none = yield* laptop.get(`${agentPaths.approvals}?status=denied`).pipe(Effect.flatMap(decode(AgentApprovals)))
      assert.deepStrictEqual(none.approvals, [])
      assert.strictEqual((yield* laptop.get(`${agentPaths.approvals}?status=nope`)).status, 400)

      const other = new TestAgent("ci-bot")
      const theirs = yield* other.get(agentPaths.approvals).pipe(Effect.flatMap(decode(AgentApprovals)))
      assert.deepStrictEqual(theirs.approvals, [])
      assert.strictEqual((yield* other.get(approvalPath(id))).status, 404)
      assert.strictEqual((yield* laptop.get(approvalPath("apr_missing"))).status, 404)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  const instA = "jwt:ci:repo:octo/hello:pull_request"
  const instB = "jwt:ci:repo:octo/hello:push"
  const instanceA = new TestAgent("ci", undefined, instA)
  const instanceB = new TestAgent("ci", undefined, instB)
  const mergeAs = (instanceId: string): AgentRequest => ({ ...merge(12), agentId: "ci", instanceId })
  const listedIds = (agent: TestAgent) =>
    agent.get(agentPaths.approvals).pipe(
      Effect.flatMap(decode(AgentApprovals)),
      Effect.map((list) => list.approvals.map((a) => a.id)),
    )

  it.effect("an instance lists, reads and withdraws only its own approvals; a call without an instance sees none of them", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const held = yield* Effect.forkChild(brokerCall(mergeAs(instA)))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)
      assert.deepStrictEqual(yield* listedIds(instanceA), [id])
      for (const agent of [instanceB, new TestAgent("ci")]) {
        assert.deepStrictEqual(yield* listedIds(agent), [])
        assert.strictEqual((yield* agent.get(approvalPath(id))).status, 404)
        assert.strictEqual((yield* agent.post(`${agentPaths.approvals}/${id}/withdraw`, {})).status, 404)
      }
      assert.strictEqual((yield* read(instanceA, id)).status, "pending")
      assert.strictEqual((yield* decode(AgentApproval)(yield* instanceA.post(`${agentPaths.approvals}/${id}/withdraw`, {}))).status, "withdrawn")
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("an instance neither joins nor spends a sibling's approval, and can finds the approvals /v1/authorize does", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const heldA = yield* Effect.forkChild(brokerCall(mergeAs(instA)))
      const [idA = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(heldA)
      // can's fingerprint is /v1/authorize's for the same instance: A's dry run finds A's approval, no one else's does.
      assert.include((yield* raw(instanceA, merge(12))).message, `approval ${idA} for`)
      for (const agent of [instanceB, new TestAgent("ci")]) assert.notInclude((yield* raw(agent, merge(12))).message, idA)

      const heldB = yield* Effect.forkChild(brokerCall(mergeAs(instB)))
      yield* holding(1)
      const idB = (yield* queue(browser)).agents.flatMap((a) => a.approvals.map((x) => x.id)).find((x) => x !== idA)
      if (idB === undefined) return assert.fail("instance B joined instance A's approval")
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(heldB)).decision, "deny")
      assert.deepStrictEqual(yield* listedIds(instanceB), [idB])

      assert.strictEqual((yield* approve(browser, phone, idA)).status, 200)
      const allowA = yield* raw(instanceA, merge(12))
      assert.deepStrictEqual([allowA.mode, allowA.decidedBy], ["allow", "approval"])
      assert.include(allowA.message, `approval ${idA} lets`)
      const askB = yield* raw(instanceB, merge(12))
      assert.deepStrictEqual([askB.mode, askB.decidedBy], ["ask", "policy"])
      assert.include(askB.message, `approval ${idB} for`)
      const retryB = yield* Effect.forkChild(brokerCall(mergeAs(instB)))
      yield* runOutHold()
      assert.strictEqual((yield* Fiber.join(retryB)).decision, "deny")
      assert.strictEqual((yield* read(instanceA, idA)).status, "approved")
      assert.strictEqual((yield* brokerCall(mergeAs(instA))).decision, "allow")
      assert.strictEqual((yield* read(instanceA, idA)).status, "consumed")
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("wait returns as soon as the person approves", () =>
    Effect.gen(function* () {
      const { browser, phone, id } = yield* pendingMerge()
      const waiting = yield* Effect.forkChild(read(laptop, id, 60))
      yield* holding(1)
      const approved = yield* approve(browser, phone, id)
      assert.strictEqual(approved.status, 200)
      const after = yield* Fiber.join(waiting)
      assert.strictEqual(after.status, "approved")
      assert.include(after.message, "send the same request again")
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("wait gives up after its seconds and caps them at 60", () =>
    Effect.gen(function* () {
      const { id } = yield* pendingMerge()
      const waiting = yield* Effect.forkChild(read(laptop, id, 5))
      yield* holding(1)
      yield* settle
      yield* TestClock.adjust(5_000)
      assert.strictEqual((yield* Fiber.join(waiting)).status, "pending")
      assert.strictEqual((yield* laptop.get(approvalPath(id, 61))).status, 400)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("can never opens an approval", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const answer = yield* raw(laptop, merge(12))
      assert.deepStrictEqual([answer.mode, answer.decidedBy], ["ask", "policy"])
      assert.deepStrictEqual((yield* queue(browser)).agents, [])
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("can points at a pending approval of the same request", () =>
    Effect.gen(function* () {
      const { id } = yield* pendingMerge()
      const answer = yield* raw(laptop, merge(12))
      assert.strictEqual(answer.mode, "ask")
      assert.include(answer.message, `approval ${id}`)
      assert.include(answer.message, `scro approval wait ${id}`)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  const pktLine = (line: string) => `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`

  it.effect("persona-01 §2: tag.push refuses timed grants (grantCap none) and can reports policy ask", () => {
    const world = worldWithPrs()
    world.github = { ...world.github, commits: [{ repo: "octo/hello", sha: shaA }] }
    const tagPush: AgentRequest = {
      method: "POST",
      url: "https://github.com/octo/hello.git/git-receive-pack",
      headers: { "content-type": "application/x-git-receive-pack-request" },
      body: `${pktLine(`${"0".repeat(40)} ${shaA} refs/tags/v1.4.0\0 report-status\n`)}0000PACK`,
    }
    return Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const held = yield* Effect.forkChild(brokerCall(tagPush))
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 20 })).status, 409)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      const tag = (sha?: string) =>
        ask(laptop, {
          _tag: "Action",
          action: "tag.push",
          targets: { repo: "octo/hello", tag: "v1.4.0", ...(sha === undefined ? {} : { sha }) },
        })
      for (const query of [yield* tag(shaA), yield* tag(), yield* tag("b".repeat(40))]) {
        assert.deepStrictEqual([query.mode, query.decidedBy], ["ask", "policy"])
      }
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a denied approval says until when the deny stands, and can reports it", () =>
    Effect.gen(function* () {
      const { browser, id } = yield* pendingMerge()
      const deny = { approvalId: id, reason: "merge #13 first", standing: true }
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", deny)).status, 200)
      const denied = yield* read(laptop, id)
      assert.strictEqual(denied.status, "denied")
      assert.strictEqual(denied.denyReason, "merge #13 first")
      assert.include(denied.message, "The person said: “merge #13 first”.")
      assert.include(denied.message, "scro denies the same request, however it is worded, without asking until 01:02 UTC (in 60 min)")
      const answer = yield* raw(laptop, merge(12))
      assert.deepStrictEqual([answer.mode, answer.decidedBy], ["deny", "denial"])
      assert.include(answer.message, `approval ${id}`)
      assert.include(answer.message, "The person said: “merge #13 first”")
      assert.strictEqual((yield* raw(laptop, merge(13))).mode, "ask")
      yield* TestClock.adjust(60 * 60_000)
      assert.include((yield* read(laptop, id)).message, "Do not send it again; ask the person")
      assert.strictEqual((yield* raw(laptop, merge(12))).mode, "ask")
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("can reports a deny that stands over a version that allows its request (C273)", () => {
    const world = new TestWorld("signed")
    world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
    world.setPullRequest({ repo: "octo/hello", number: 13, base: "develop", headSha: shaA, title: "Fix typo", labels: [] })
    return Effect.gen(function* () {
      const { browser, phone, id } = yield* pendingMerge(13)
      assert.strictEqual((yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id, standing: true })).status, 200)
      const defaults = defaultPolicy(["octo"])
      const intoMain: Policy = { ...defaults, rules: [...defaults.rules, { action: "pr.merge", repo: "octo/hello", when: { base: "main" }, mode: "allow" }] }
      assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: intoMain, confirmLoosening: true })).status, 200)
      world.setPullRequest({ repo: "octo/hello", number: 13, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
      const denied = yield* raw(laptop, merge(13))
      assert.deepStrictEqual([denied.mode, denied.decidedBy], ["deny", "denial"])
      assert.include(denied.message, `approval ${id}`)
      const allowed = yield* raw(laptop, merge(12))
      assert.deepStrictEqual([allowed.mode, allowed.decidedBy], ["allow", "policy"], allowed.message)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("can sees an approved request and a grant without spending either", () =>
    Effect.gen(function* () {
      const { browser, phone, id } = yield* pendingMerge(12)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const byApproval = yield* raw(laptop, merge(12))
      assert.deepStrictEqual([byApproval.mode, byApproval.decidedBy], ["allow", "approval"])
      assert.strictEqual((yield* read(laptop, id)).status, "approved")
      assert.strictEqual((yield* brokerCall(merge(12))).decision, "allow")
      assert.strictEqual((yield* read(laptop, id)).status, "consumed")

      const held = yield* Effect.forkChild(brokerCall(merge(13)))
      yield* holding(1)
      const pending = yield* pendingApprovals(browser)
      const grantApproval = pending.find((p) => p !== id)
      if (grantApproval === undefined) return assert.fail("no approval for PR 13")
      assert.strictEqual((yield* approve(browser, phone, grantApproval, { minutes: 60, uses: 3 })).status, 200)
      assert.strictEqual((yield* Fiber.join(held)).decision, "allow")
      const byGrant = yield* raw(laptop, merge(13))
      assert.deepStrictEqual([byGrant.mode, byGrant.decidedBy], ["allow", "grant"])
      // persona-02 §4: the action form, which names no head, answers for the PR's head now, as the grant would.
      const byAction = yield* ask(laptop, { _tag: "Action", action: "pr.merge", targets: { repo: "octo/hello", pr: 13 } })
      assert.deepStrictEqual([byAction.mode, byAction.decidedBy], ["allow", "grant"])
      assert.strictEqual(byAction.actions[0]?.targets.headSha, shaA)
      const otherHead = yield* ask(laptop, {
        _tag: "Action",
        action: "pr.merge",
        targets: { repo: "octo/hello", pr: 13, headSha: "b".repeat(40) },
      })
      assert.deepStrictEqual([otherHead.mode, otherHead.decidedBy], ["ask", "policy"])
      const twice = yield* raw(laptop, merge(13))
      assert.strictEqual(twice.decidedBy, "grant")
      const listed = yield* laptop.get(agentPaths.approvals).pipe(Effect.flatMap(decode(AgentApprovals)))
      const withGrant = listed.approvals.find((a) => a.id === grantApproval)
      assert.deepStrictEqual(Option.fromNullishOr(withGrant?.grant?.limit), Option.some({ minutes: 60, uses: 3 }))
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("agent withdraws its own pending or approved approval, waking held calls and updating Now, History, Audit and Vault", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      // 1. Withdraw a held pending approval: wakes the held call, drops from queue, refuses vault begin, records History and Audit.
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      yield* holding(1)
      const [id = ""] = yield* pendingApprovals(browser)
      // Another agent gets 404.
      const other = new TestAgent("other-agent")
      assert.strictEqual((yield* other.post(`${agentPaths.approvals}/${id}/withdraw`, {})).status, 404)

      const withdrawnReply = yield* laptop.post(`${agentPaths.approvals}/${id}/withdraw`, {})
      assert.strictEqual(withdrawnReply.status, 200)
      const withdrawn = yield* decode(AgentApproval)(withdrawnReply)
      assert.strictEqual(withdrawn.status, "withdrawn")
      assert.include(withdrawn.message, "withdrew")

      const authorizeOut = yield* Fiber.join(held)
      assert.strictEqual(authorizeOut.decision, "deny")
      if (authorizeOut.decision === "deny") assert.include(authorizeOut.body, "withdrawn by the agent")

      assert.deepStrictEqual((yield* queue(browser)).agents, [])
      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.status, "withdrawn")
      const hist = yield* browser.get(getActivity, "/api/activity").pipe(Effect.flatMap(decode(ActivityReply)))
      assert.strictEqual(hist.history.find((h) => h.id === id)?.outcome, "withdrawn")
      const log = yield* browser.get(listAudit, "/api/audit").pipe(Effect.flatMap(decode(AuditReply)))
      assert.isTrue(
        log.entries.some((e) => e.kind === "approval.withdraw" && e.approvalId === id && e.text === "the agent withdrew its approval request"),
      )

      const beginRes = yield* vaultCall("approval.begin", { approval_id: id })
      assert.strictEqual(beginRes.status, 409)
      assert.include(JSON.stringify(beginRes.body), "The agent withdrew this request. Nothing to approve.")

      // Withdrawing again returns 409.
      assert.strictEqual((yield* laptop.post(`${agentPaths.approvals}/${id}/withdraw`, {})).status, 409)

      // 2. Withdraw an approved-but-not-yet-sent approval: drops from Now's Allowed for now and stops a retry.
      const held13 = yield* Effect.forkChild(brokerCall(merge(13)))
      yield* holding(1)
      const [approvedId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held13)
      assert.strictEqual((yield* approve(browser, phone, approvedId)).status, 200)
      const beforeNow = yield* nowRead(browser)
      assert.isTrue(beforeNow.allowed.some((y) => y.kind === "once" && y.id === approvedId))

      const withdrewApproved = yield* laptop.post(`${agentPaths.approvals}/${approvedId}/withdraw`, {})
      assert.strictEqual(withdrewApproved.status, 200)
      assert.strictEqual((yield* decode(AgentApproval)(withdrewApproved)).status, "withdrawn")
      const afterNow = yield* nowRead(browser)
      assert.isFalse(afterNow.allowed.some((y) => y.kind === "once" && y.id === approvedId))
      const log2 = yield* browser.get(listAudit, "/api/audit").pipe(Effect.flatMap(decode(AuditReply)))
      assert.isTrue(
        log2.entries.some(
          (e) => e.kind === "approval.withdraw" && e.approvalId === approvedId && e.text === "the agent withdrew it before sending the request",
        ),
      )
      // A retry no longer rides the withdrawn approval; it opens a fresh ask.
      const retryHeld = yield* Effect.forkChild(brokerCall(merge(13)))
      yield* holding(1)
      const [newId = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(newId, approvedId)
      yield* laptop.post(`${agentPaths.approvals}/${newId}/withdraw`, {})
      yield* Fiber.join(retryHeld)
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("repo.create approval shows the repo name and visibility in summary, facts and vault model", () => {
    const world = worldWithPrs()
    world.github = { ...world.github, viewer: "octo" }
    return Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const createReq: AgentRequest = {
        method: "POST",
        url: "https://api.github.com/graphql",
        body: JSON.stringify({
          query: "mutation RepositoryCreate($input: CreateRepositoryInput!) { createRepository(input: $input) { repository { id } } }",
          variables: { input: { name: "fresh-repo", visibility: "PUBLIC", description: "Test repo" } },
        }),
      }
      const held = yield* Effect.forkChild(brokerCall(createReq))
      yield* holding(1)
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.summary, "repo.create octo/fresh-repo (public)")
      assert.include(detail.intent, "octo/fresh-repo")
      assert.include(detail.intent, '"key":"repo-create:visibility","label":"Visibility","value":"public"')
      const beginRes = yield* vaultCall("approval.begin", { approval_id: id })
      assert.strictEqual(beginRes.status, 200)
      const beginText = JSON.stringify(beginRes.body)
      assert.include(beginText, '"label":"Repository"')
      assert.include(beginText, '"label":"Visibility"')
      yield* laptop.post(`${agentPaths.approvals}/${id}/withdraw`, {})
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("whoami returns per-gate policyVersions across signed gates alongside GitHub policyVersion", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["acme"]), confirmLoosening: true })
      const hetznerPolicyReply = yield* laptop.get(`${agentPaths.policy}?gate=hetzner`)
      const hetznerBody = Schema.decodeUnknownSync(Schema.Struct({ policy: Schema.Unknown }))(hetznerPolicyReply.body)
      const hetznerDraft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", {
        gate: "hetzner",
        base: null,
        policy: hetznerBody.policy,
      })
      assert.strictEqual(hetznerDraft.status, 200)
      assert.strictEqual((yield* signDraft(phone, hetznerDraft, true)).status, 200)

      const me = yield* laptop.get(agentPaths.whoami).pipe(Effect.flatMap(decode(Whoami)))
      assert.strictEqual(me.policyVersion, 1)
      assert.strictEqual(me.policyVersions?.github, 1)
      assert.strictEqual(me.policyVersions?.hetzner, 1)
      assert.strictEqual(me.policyVersions?.aws, null)
      assert.isUndefined(me.policyVersions?.route)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("proposals supports ?gate= filtering and refuses unknown or policy-less gates", () =>
    Effect.gen(function* () {
      const ghCreated = yield* laptop.post(agentPaths.proposals, {
        edits: [{ _tag: "AddRule", rule: { action: "label.manage", repo: "acme/web", mode: "allow" } }],
        reason: "GitHub labels",
      })
      assert.strictEqual(ghCreated.status, 201)
      const hzCreated = yield* laptop.post(agentPaths.proposals, {
        gate: "hetzner",
        edits: [{ _tag: "AddRule", rule: { action: "server.delete", server: "ci-*", mode: "allow" } }],
        reason: "Hetzner CI servers",
      })
      assert.strictEqual(hzCreated.status, 201)

      const all = yield* laptop.get(agentPaths.proposals).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.strictEqual(all.proposals.length, 2)
      assert.isUndefined(all.gate)

      const onlyHetzner = yield* laptop.get(`${agentPaths.proposals}?gate=hetzner`).pipe(Effect.flatMap(decode(AgentProposals)))
      assert.strictEqual(onlyHetzner.gate, "hetzner")
      assert.strictEqual(onlyHetzner.policyVersion, null)
      assert.deepStrictEqual(onlyHetzner.proposals.map((p) => p.gate), ["hetzner"])

      const badGate = yield* laptop.get(`${agentPaths.proposals}?gate=route`)
      assert.strictEqual(badGate.status, 404)
    }).pipe(Effect.provide(testLayer)),
  )

  it.effect("grants returns only active timed grants covering the caller and respects gate and session-group scoping", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const held = yield* Effect.forkChild(brokerCall(merge(12)))
      yield* holding(1)
      const [approvalId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(held)

      const now = yield* Clock.currentTimeMillis
      const grants = yield* GrantStore
      // Machine-wide grant for laptop
      const machineGrant = yield* grants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          action: "git.push",
          repo: "acme/web",
          wholeRepo: false,
          targets: { branch: "feature/*" },
          limit: { minutes: 30, uses: 5 },
        },
        now,
      })
      // Group-scoped grant for fw:tok12345678:g_alpha on laptop
      const alphaGroup = "fw:tok12345678:g_alpha"
      const alphaGrant = yield* grants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          groupId: alphaGroup,
          action: "pr.merge",
          repo: "acme/web",
          wholeRepo: true,
          targets: {},
          limit: { minutes: 15, uses: 2 },
        },
        now,
      })
      // Group-scoped grant for another group on laptop
      yield* grants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          groupId: "fw:tok12345678:g_beta",
          action: "pr.merge",
          repo: "acme/secret",
          wholeRepo: true,
          targets: {},
          limit: { minutes: 15, uses: 2 },
        },
        now,
      })
      // Grant for another machine
      yield* grants.create({
        approvalId,
        scope: {
          agentId: "desktop",
          action: "git.push",
          repo: "acme/other",
          wholeRepo: false,
          targets: { branch: "main" },
          limit: { minutes: 30, uses: 5 },
        },
        now,
      })
      // Revoked grant for laptop (must not appear)
      const revoked = yield* grants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          action: "label.manage",
          repo: "acme/web",
          wholeRepo: true,
          targets: {},
          limit: { minutes: 10, uses: 1 },
        },
        now,
      })
      yield* grants.revoke(revoked.id, now, "person")

      // Direct machine caller sees only machine-wide grant (not alpha or beta group grants, not desktop's, not revoked).
      const direct = yield* laptop.get(agentPaths.grants).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(direct.grants.map((g) => g.id), [machineGrant.id])
      assert.strictEqual(direct.grants[0]?.gate, "github")
      assert.strictEqual(direct.grants[0]?.action, "git.push")
      assert.strictEqual(direct.grants[0]?.used, 0)
      assert.strictEqual(direct.grants[0]?.uses, 5)

      // Group alpha caller sees alpha group grant + machine-wide grant, soonest-expiring first, never beta's.
      const alphaReply = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.grants}?n=alpha`, instanceId: `${alphaGroup}/m_1` }),
      ).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(alphaReply.grants.map((g) => g.id), [alphaGrant.id, machineGrant.id])
      assert.strictEqual(alphaReply.grants[0]?.groupId, alphaGroup)

      // Gate filter works and unknown gate returns 400.
      const awsOnly = yield* laptop.get(`${agentPaths.grants}?gate=aws`).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(awsOnly.grants, [])
      const unknownGate = yield* laptop.get(`${agentPaths.grants}?gate=nope`)
      assert.strictEqual(unknownGate.status, 400)

      // Held-credential filtering: a caller without a GitHub credential receives no GitHub grants (neither unfiltered nor with ?gate=github).
      const noCreds = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.grants}?n=nocreds`, agentCredentials: "" }),
      ).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(noCreds.grants, [])
      const awsCredOnly = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.grants}?gate=github&n=awsonly`, agentCredentials: "aws:aws-main" }),
      ).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(awsCredOnly.grants, [])

      // Cross-credential MCP isolation: a caller holding mcp:mcp-a sees only mcp-a grants, never mcp-b grants; a GitHub-only caller sees none.
      const mcpGrants = yield* mcpStores.grants
      const mcpGrantA = yield* mcpGrants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          action: "mcp.tool_call",
          width: "tool",
          credential: "mcp-a",
          target: "search",
          limit: { minutes: 20, uses: 3 },
        },
        now,
      })
      yield* mcpGrants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          action: "mcp.tool_call",
          width: "tool",
          credential: "mcp-b",
          target: "delete_all",
          limit: { minutes: 20, uses: 3 },
        },
        now,
      })
      const mcpCallerA = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.grants}?n=mcpa`, agentCredentials: "mcp:mcp-a" }),
      ).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(mcpCallerA.grants.map((g) => g.id), [mcpGrantA.id])
      assert.strictEqual(mcpCallerA.grants[0]?.gate, "mcp")
      assert.notInclude(JSON.stringify(mcpCallerA), "mcp-b")
      assert.notInclude(JSON.stringify(mcpCallerA), "delete_all")

      // GitHub-only caller does not see any MCP grants.
      const ghOnlyAfterMcp = yield* laptop.get(agentPaths.grants).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(ghOnlyAfterMcp.grants.map((g) => g.id), [machineGrant.id])

      // Cross-credential generic route gate isolation: a caller holding route:route-a sees only route-a grants,
      // never route-b grants; a GitHub-only caller sees none.
      const routeGrants = yield* routeStores.grants
      const routeGrantA = yield* routeGrants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          action: "route.call",
          width: "rulePattern",
          credential: "route-a",
          rule: "DELETE api.example.com/v2/instances/*",
          method: "DELETE",
          host: "api.example.com",
          path: "/v2/instances/*",
          limit: { minutes: 30, uses: 5 },
        },
        now,
      })
      yield* routeGrants.create({
        approvalId,
        scope: {
          agentId: "laptop",
          action: "route.call",
          width: "rulePattern",
          credential: "route-b",
          rule: "DELETE api.other.com/v2/secrets/*",
          method: "DELETE",
          host: "api.other.com",
          path: "/v2/secrets/*",
          limit: { minutes: 30, uses: 5 },
        },
        now,
      })
      const routeCallerA = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.grants}?n=routea`, agentCredentials: "route:route-a" }),
      ).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(routeCallerA.grants.map((g) => g.id), [routeGrantA.id])
      assert.strictEqual(routeCallerA.grants[0]?.gate, "route")
      assert.notInclude(JSON.stringify(routeCallerA), "route-b")
      assert.notInclude(JSON.stringify(routeCallerA), "api.other.com")

      const routeFilteredA = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.grants}?gate=route&n=routeaf`, agentCredentials: "route:route-a" }),
      ).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(routeFilteredA.grants.map((g) => g.id), [routeGrantA.id])

      // GitHub-only caller does not see any route grants.
      const ghOnlyAfterRoute = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.grants}?n=ghafterroute`, agentCredentials: "github:github-main" }),
      ).pipe(Effect.flatMap(decode(AgentGrants)))
      assert.deepStrictEqual(ghOnlyAfterRoute.grants.map((g) => g.id), [machineGrant.id])
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )

  it.effect("blocks returns caller-scoped blocks, standing denies, and own frozen branches without cross-machine leaks", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const now = yield* Clock.currentTimeMillis
      // 1. Open and deny (with standing=true) an approval for laptop, and another for desktop.
      const heldLaptop = yield* Effect.forkChild(brokerCall(merge(12)))
      yield* holding(1)
      const [laptopApprovalId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(heldLaptop)
      assert.strictEqual(
        (yield* browser.post(denyApprovalRoute, "/api/approvals/deny", {
          approvalId: laptopApprovalId,
          standing: true,
          reason: "Wait for QA",
        })).status,
        200,
      )

      const heldDesktop = yield* Effect.forkChild(brokerCall({ ...merge(13), agentId: "desktop" }))
      yield* holding(1)
      const [desktopApprovalId = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      yield* Fiber.join(heldDesktop)
      assert.strictEqual(
        (yield* browser.post(denyApprovalRoute, "/api/approvals/deny", {
          approvalId: desktopApprovalId,
          standing: true,
          reason: "Secret desktop deny",
        })).status,
        200,
      )

      // 2. Blocks on laptop and desktop.
      yield* (yield* AgentBlocks).replace(
        [
          { agentId: "laptop", instanceId: null, until: now + 3_600_000 },
          { agentId: "desktop", instanceId: null, until: now + 7_200_000 },
        ],
        now,
      )

      // 3. Frozen branches triggered by laptop vs desktop; desktop asked to unfreeze laptop's branch.
      const frozen = yield* FrozenBranches
      yield* frozen.freeze(
        [{ prRepo: "octo/hello", pr: 12, repo: "octo/hello", branch: "feat-laptop", headSha: "a".repeat(40) }],
        "laptop",
        now,
      )
      yield* frozen.askUnfreeze("octo/hello", 12, now, "desktop", now + 1000)
      yield* frozen.freeze(
        [{ prRepo: "octo/secret", pr: 99, repo: "octo/secret", branch: "feat-desktop", headSha: "b".repeat(40) }],
        "desktop",
        now,
      )

      // Laptop sees its own block, its own standing deny, and its own frozen branch (without revealing desktop's name).
      const laptopBlocks = yield* laptop.get(agentPaths.blocks).pipe(Effect.flatMap(decode(AgentBlocksReply)))
      assert.strictEqual(laptopBlocks.block?.until, now + 3_600_000)
      assert.isNull(laptopBlocks.instanceBlock)
      assert.deepStrictEqual(
        laptopBlocks.standingDenies.map((d) => ({ id: d.approvalId, reason: d.denyReason })),
        [{ id: laptopApprovalId, reason: "Wait for QA" }],
      )
      assert.deepStrictEqual(laptopBlocks.frozenBranches, [
        {
          repo: "octo/hello",
          branch: "feat-laptop",
          prRepo: "octo/hello",
          pr: 12,
          headSha: "a".repeat(40),
          frozenAt: now,
          unfreezeAsked: true,
        },
      ])
      assert.notInclude(JSON.stringify(laptopBlocks), "desktop")
      assert.notInclude(JSON.stringify(laptopBlocks), "octo/secret")

      // A caller with no GitHub credential sees no frozen branches.
      const noGithub = yield* send(
        yield* brokerRequest("laptop", { method: "GET", path: `${agentPaths.blocks}?n=nogh`, agentCredentials: "" }),
      ).pipe(Effect.flatMap(decode(AgentBlocksReply)))
      assert.deepStrictEqual(noGithub.frozenBranches, [])

      // A JWT cloud-job instance does not see machine-level frozen branches or direct-token standing denies.
      const jwtReply = yield* send(
        yield* brokerRequest("laptop", {
          method: "GET",
          path: `${agentPaths.blocks}?n=jwt`,
          instanceId: "jwt:ci:repo:octo/other:push",
        }),
      ).pipe(Effect.flatMap(decode(AgentBlocksReply)))
      assert.deepStrictEqual(jwtReply.standingDenies, [])
      assert.deepStrictEqual(jwtReply.frozenBranches, [])

      // Any non-fw: ephemeral instance prefix also fails closed for frozen branches.
      const otherEphemeral = yield* send(
        yield* brokerRequest("laptop", {
          method: "GET",
          path: `${agentPaths.blocks}?n=ephem`,
          instanceId: "run:ephemeral:123",
        }),
      ).pipe(Effect.flatMap(decode(AgentBlocksReply)))
      assert.deepStrictEqual(otherEphemeral.frozenBranches, [])
    }).pipe(Effect.provide(worldLayer(worldWithPrs()))),
  )
})
