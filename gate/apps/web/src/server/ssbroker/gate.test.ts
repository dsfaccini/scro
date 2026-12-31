// The broker gate through the authorize flow: the default modes, the answers
// session-syncer's admin client reads, a held enroll approved with a grant,
// and a "from now on" rule for one machine.
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema, type AuthorizeResponse, sentenceText } from "@scro/core"
import { ssbrokerDefaultPolicy, type SsbrokerRule } from "@scro/core/ssbroker"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Schema } from "effect"
import { broker, directoryBody, enrollBody, ssbrokerCredentialId } from "../../../../../packages/core/src/ssbroker/requests.fixture"
import { approvalDetail, approve, callFor, newAuthenticator, pendingApprovals, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { evaluateScopeMode } from "../bundles/floor"
import { getPolicy } from "../policy/handlers"
import { ssbrokerGate } from "./gate"

const flow = handlerFor(ssbrokerGate)
const layer = () => worldLayer(new TestWorld())

const adminCall = (method: string, path: string, body?: object | string): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({
      method,
      url: `https://${broker}/v1/admin/${path}`,
      body: body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body),
      candidates: [ssbrokerCredentialId],
      agentId: "zeppelin-claude",
      headers: { "content-type": "application/json" },
    }),
    gate: "ssbroker",
  })

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const BrokerError = Schema.fromJsonString(Schema.Struct({ error: Schema.Literals(["scro_denied", "scro_approval_pending"]), message: Schema.String }))

const refusal = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail("the call was allowed")
  assert.strictEqual(answer.content_type, "application/json")
  const { error, message } = Schema.decodeUnknownSync(BrokerError)(answer.body)
  assert.strictEqual(error === "scro_approval_pending", answer.pending_approval)
  return { status: answer.status, error, message }
}

const denied = (call: AuthorizeRequest) => Effect.map(decide(call), refusal)

/** The refusal of a `call` that asks, held to its end. */
const refused = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(decide(call))
    yield* runOutHold()
    return refusal(yield* Fiber.join(held))
  })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const enroll = (overrides: Readonly<Record<string, unknown>> = {}) => adminCall("POST", "enroll", enrollBody(overrides))

describe("the broker gate", () => {
  it.effect("lets reads through, and answers a refusal in the broker's error shape", () =>
    Effect.gen(function* () {
      for (const path of ["machines", "audit?limit=5", "pending-devices"]) assert.strictEqual((yield* decide(adminCall("GET", path))).decision, "allow", path)
      assert.deepStrictEqual(yield* denied(adminCall("POST", "revoke", '{"host_id":"a","host_id":"b"}')), {
        status: 403,
        error: "scro_denied",
        message: "scro: the revoke body holds a key twice or nests too deep. Send each key once",
      })
      assert.strictEqual((yield* denied(adminCall("PUT", "machines/buildbox"))).error, "scro_denied")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds an ephemeral enroll, and a grant covers the same machine but no other tier", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const answer = yield* refused(enroll())
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual(answer.error, "scro_approval_pending")
      assert.include(answer.message, `(approval ${id})`)
      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(detail.view[0]?.title, "Enroll ci-runner-01 as ephemeral")
      assert.strictEqual(sentenceText(detail.parts ?? []), "enroll ci-runner-01 as ephemeral")
      assert.isNull(detail.options?.forAWhile?.preselected)
      assert.deepStrictEqual(detail.options?.forAWhile?.widths.map((w) => [w.key, w.chip]), [["host", "ci-runner-01"]])
      const chosen = { width: "host", minutes: 60, uses: 10 }
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen })).status, 200)
      assert.strictEqual((yield* approve(browser, phone, id, chosen)).status, 200)
      assert.strictEqual((yield* decide(enroll())).decision, "allow")
      assert.strictEqual((yield* decide(enroll({ token_sha384: "f".repeat(96) }))).decision, "allow")
      for (const other of [enroll({ host_id: "ci-runner-02" }), enroll({ tier: "controller" }), enroll({ allowed_projects: null })]) {
        assert.strictEqual((yield* refused(other)).error, "scro_approval_pending")
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("signs a rule from now on for one machine's revoke", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const revoke = (host: string) => adminCall("POST", "revoke", { host_id: host })
      yield* refused(revoke("ci-runner-01"))
      const [id = ""] = yield* pendingApprovals(browser)
      const draft = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "resource", machine: "everyMachine" })
      assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(revoke("ci-runner-01"))).decision, "allow")
      assert.strictEqual((yield* refused(revoke("buildbox"))).error, "scro_approval_pending")
      assert.strictEqual((yield* browser.get(getPolicy, "/api/policy?gate=ssbroker")).status, 200)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("offers only this request for a controller, a directory and a pending device, each with its warnings", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const cases = [
        [enroll({ tier: "controller", expires_at_ms: null }), "enroll ci-runner-01 as controller", ["Finding: Controller", "Finding: If already enrolled"]],
        [adminCall("POST", "directory", directoryBody()), "replace the machine directory of broker-admin.example.com", ["Finding: Replaces the whole directory"]],
        [adminCall("DELETE", "pending-devices/dev-0a1b2c3d"), "delete pending device dev-0a1b2c3d", []],
      ] as const
      for (const [call, sentence, findings] of cases) {
        yield* refused(call)
        const ids = yield* pendingApprovals(browser)
        const detail = yield* approvalDetail(browser, ids.at(-1) ?? "")
        assert.strictEqual(sentenceText(detail.parts ?? []), sentence)
        assert.isNull(detail.options)
        const found = detail.view.find((section) => section.title === "What scro found in the request")
        assert.deepStrictEqual(found?.items.map((item) => item.label) ?? [], [...findings])
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("still opens a valid approval with no timed grant when an ephemeral enroll names too many projects for a grant", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const manyProjects = Array.from({ length: 60 }, (_, i) => `acme/project-${String(i).padStart(2, "0")}`)
      const hugeProjects = Array.from({ length: 25 }, (_, i) => `acme/${String(i).padStart(2, "0")}-${"p".repeat(180)}`)
      for (const projects of [manyProjects, hugeProjects]) {
        const answer = yield* refused(enroll({ allowed_projects: projects }))
        assert.strictEqual(answer.error, "scro_approval_pending")
        const ids = yield* pendingApprovals(browser)
        const detail = yield* approvalDetail(browser, ids.at(-1) ?? "")
        assert.isNull(detail.options?.forAWhile ?? null)
      }
    }).pipe(Effect.provide(layer())),
  )

  it("lets a grant bundle hold a revoke, which the policy asks about", () => {
    const revoke = { broker: "broker-admin.example.com", action: "broker.machine.revoke", width: "host", host: "buildbox" }
    const mode = (rules: ReadonlyArray<SsbrokerRule>) =>
      evaluateScopeMode("ssbroker", { ...ssbrokerDefaultPolicy, rules: [...ssbrokerDefaultPolicy.rules, ...rules] }, "laptop-claude", revoke)
    assert.strictEqual(mode([]), "ask")
    assert.strictEqual(mode([{ action: "broker.machine.revoke", host: "buildbox", mode: "deny" }]), "deny")
  })
})
