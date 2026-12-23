// The Railway gate through the authorize flow (docs/design/railway.md §7,
// §8): each row's default from a real request, an allow naming the one
// candidate; a held `railway up` answered past the hold in the upload's
// shape, approved on the vault page with the exact grant its approval page
// picks, which then lets the reruns through and nothing else; each lock
// denied under a signed policy that allows `*`; a failed lookup denied as
// unreviewable; a mismatch, an unclassified call and several candidates
// denied in GraphQL's error envelope.
import type { AuthorizeRequest, AuthorizeResponse } from "@scro/core"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { railwayActions } from "@scro/core/railway"
import { Effect, Fiber, Schema } from "effect"
import { op, realRequests } from "../../../../../packages/core/src/railway/real-requests.fixture"
import { ids, up } from "../../../../../packages/core/src/railway/requests.fixture"
import { approvalDetail, approve, begin, newAuthenticator, pendingApprovals, queue, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { railwayCall, testRailway, testRailwayGate, withRailwayGate } from "../../../test/railway-gate"
import { agentApprovalView } from "../agent/approvals"
import { findApprovalOn } from "../approvals/approvals"
import { chooseRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"
import { railwayUpRoute } from "./answers"

const flow = handlerFor(testRailwayGate)
const layer = () => worldLayer(new TestWorld(), undefined, withRailwayGate)

const decide = (call: AuthorizeRequest, signal: AbortSignal = new AbortController().signal) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, signal)
    return yield* flow.answer(call, outcome)
  })

const Envelope = Schema.fromJsonString(
  Schema.Struct({
    data: Schema.Null,
    errors: Schema.Array(Schema.Struct({ message: Schema.String, extensions: Schema.Struct({ code: Schema.String, approval: Schema.optionalKey(Schema.String) }) })),
  }),
)
const UpBody = Schema.fromJsonString(Schema.Struct({ message: Schema.String }))

const denied = (call: AuthorizeRequest, answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail(`a deny, not ${answer.decision}`)
  assert.strictEqual(answer.content_type, "application/json")
  if (railwayUpRoute(call.method, call.url)) {
    const body = Schema.decodeUnknownSync(UpBody)(answer.body)
    assert.match(body.message, /^scro: /)
    return { status: answer.status, pending: answer.pending_approval, code: undefined, message: body.message, approval: /\(approval (apr_[A-Za-z0-9_-]{16})\)/.exec(body.message)?.[1] }
  }
  const [error] = Schema.decodeUnknownSync(Envelope)(answer.body).errors
  if (error === undefined) return assert.fail("no error")
  assert.match(error.message, /^scro: /)
  return { status: answer.status, pending: answer.pending_approval, code: error.extensions.code, message: error.message, approval: error.extensions.approval }
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const deploy = () => railwayCall(up(ids.service))

describe("the Railway gate", () => {
  beforeEach(() => testRailway.reset())

  it.effect("decides each row's default from a real request: allow names the candidate, an ask opens an approval, a deny or lock answers SCRO_DENIED", () =>
    Effect.gen(function* () {
      for (const [i, [action, sent]] of realRequests.entries()) {
        const { defaultMode, locked } = railwayActions[action]
        const aborted = new AbortController()
        if (locked || defaultMode !== "allow") aborted.abort()
        const call = railwayCall(sent, { agentId: `agent-${i}` })
        const answer = yield* decide(call, aborted.signal)
        if (!locked && defaultMode === "allow") {
          assert.deepStrictEqual(answer.decision === "allow" ? answer.credential_id : answer, "railway-main", action)
          continue
        }
        const d = denied(call, answer)
        if (locked || defaultMode === "deny") {
          assert.deepStrictEqual([d.status, d.pending, d.code], [403, false, "SCRO_DENIED"], action)
          assert.include(d.message, locked ? "the action is locked and no policy can allow it" : "the policy denies it", action)
        } else if (railwayUpRoute(call.method, call.url)) {
          assert.deepStrictEqual([d.status, d.pending], [400, true], `${action}: ${d.message}`)
          assert.isDefined(d.approval, action)
        } else {
          assert.deepStrictEqual([d.status, d.pending, d.code], [403, true, "SCRO_APPROVAL_PENDING"], `${action}: ${d.message}`)
          assert.isDefined(d.approval, action)
        }
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds railway up's ask, answers in the upload's shape past it, and the exact grant its approval page picks lets the reruns through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(decide(deploy()))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const refusal = denied(deploy(), yield* Fiber.join(held))
      assert.deepStrictEqual([refusal.status, refusal.pending, refusal.approval], [400, true, id])
      assert.strictEqual(refusal.message, `scro: service.deploy on "api" ("staging") in "shop" is waiting for approval (approval ${id}); run scro approval wait ${id}, then run railway up again`)
      const view = yield* findApprovalOn(id, (gate, record) => Effect.succeed(agentApprovalView(gate, "https://scro.test", record, 0)))
      if (view._tag !== "Some") return assert.fail("no approval for the agent")
      assert.deepStrictEqual(
        view.value.actions.map((a) => [a.action, a.mode, a.targets["project"], a.targets["environment"], a.targets["service"]]),
        [["service.deploy", "ask", ids.project, ids.environment, ids.service]],
      )
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(options?.forAWhile?.preselected, { key: "exact", minutes: 15, why: "This covers any more uploads to this service, whatever their files." })
      assert.deepStrictEqual(
        options?.stopAsking?.reaches.map((r) => r.reach),
        ["service", "environment", "project"],
      )
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "exact", minutes: 15 } })).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.deepStrictEqual(begun.success.model.grant?.chosen, { width: "exact", minutes: 15 })
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 5, width: "exact" })).status, 200)
      // The rerun's tarball may differ: it rides the grant, here and on the next run.
      const tarball = { ...deploy(), body_sha256: "f".repeat(64) }
      for (const rerun of [deploy(), tarball]) {
        const answer = yield* decide(rerun)
        assert.strictEqual(answer.decision, "allow", answer.decision === "deny" ? answer.body : "")
      }
      const redeploy = railwayCall(op("mutation($e: String!, $s: String!) { serviceInstanceRedeploy(environmentId: $e, serviceId: $s) }", { e: ids.environment, s: ids.service }))
      const other = yield* Effect.forkChild(decide(redeploy))
      yield* runOutHold()
      assert.strictEqual(denied(redeploy, yield* Fiber.join(other)).code, "SCRO_APPROVAL_PENDING")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies each locked action with SCRO_DENIED under a signed policy that allows *", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "railway", base: null, policy: { rules: [{ action: "*", mode: "allow" }], grantCaps: [] } })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(deploy())).decision, "allow")
      for (const [action, sent] of realRequests) {
        if (!railwayActions[action].locked) continue
        const call = railwayCall(sent)
        const d = denied(call, yield* decide(call))
        assert.deepStrictEqual([d.status, d.code], [403, "SCRO_DENIED"], action)
        assert.include(d.message, "the action is locked and no policy can allow it", action)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies an ask whose lookup failed as unreviewable, opening no approval, and still lets a read through", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      testRailway.world = () => undefined
      const d = denied(deploy(), yield* decide(deploy()))
      assert.deepStrictEqual([d.status, d.pending], [400, false])
      assert.include(d.message, "scro could not read the environment's project on Railway")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
      const read = realRequests.find(([a]) => a === "read")
      if (read === undefined) return assert.fail("no read")
      assert.strictEqual((yield* decide(railwayCall(read[1]))).decision, "allow")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies a request whose project is not its environment's, an unclassified call and several candidates", () =>
    Effect.gen(function* () {
      const moved = railwayCall({ ...up(ids.service), url: (up(ids.service).url ?? "").replace(ids.project, ids.otherProject) })
      const mismatch = denied(moved, yield* decide(moved))
      assert.strictEqual(mismatch.status, 400)
      assert.include(mismatch.message, `but Railway places environment ${ids.environment} in project ${ids.project}`)
      const internal = railwayCall({ url: "https://backboard.railway.com/graphql/internal", body: { query: "{ me { id } }" } })
      const unknown = denied(internal, yield* decide(internal))
      assert.deepStrictEqual([unknown.status, unknown.code], [403, "SCRO_DENIED"])
      assert.match(unknown.message, /^scro: denied POST backboard\.railway\.com\/graphql\/internal: /)
      const several = railwayCall(up(ids.service), { candidates: ["railway-a", "railway-b"] })
      assert.include(denied(several, yield* decide(several)).message, "several Railway credentials (railway-a, railway-b)")
    }).pipe(Effect.provide(layer())),
  )
})
