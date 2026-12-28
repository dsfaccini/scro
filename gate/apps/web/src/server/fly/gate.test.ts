// The Fly gate through the authorize flow (docs/design/fly.md §5, §6): each
// row's default from a real request, an allow naming the one candidate; a held
// Machine change answered in flaps' shape past the hold, approved with the
// whole-app grant its approval page picks, which then lets the deploy's other
// Machines through; a streamed blob upload allowed with `-` for its body in the
// request hash, and a streamed call off a stream route denied; a failed lookup
// denied as unreviewable; GraphQL denies at 200.
import { type AuthorizeRequest, type AuthorizeResponse, requestHash } from "@scro/core"
import { flyActions, type FlyActionName } from "@scro/core/fly"
import { utf8 } from "../../../../../packages/core/src/digest"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Fiber, Schema } from "effect"
import { app, gql, M, machine, R, realRequests, type Sent } from "../../../../../packages/core/src/fly/requests.fixture"
import { answerEverything, flyCall, testFly, testFlyGate, withFlyGate } from "../../../test/fly-gate"
import { approvalDetail, approve, begin, newAuthenticator, pendingApprovals, queue, runOutHold, setUp, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { chooseRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"

const flow = handlerFor(testFlyGate)
const layer = () => worldLayer(new TestWorld(), undefined, withFlyGate)

const decide = (call: AuthorizeRequest, signal: AbortSignal = new AbortController().signal) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, signal)
    return yield* flow.answer(call, outcome)
  })

const Rest = Schema.fromJsonString(Schema.Struct({ error: Schema.String, status: Schema.String, approval: Schema.optionalKey(Schema.String) }))
const Graphql = Schema.fromJsonString(
  Schema.Struct({ data: Schema.Null, errors: Schema.Tuple([Schema.Struct({ message: Schema.String, extensions: Schema.Struct({ code: Schema.String, approval: Schema.optionalKey(Schema.String) }) })]) }),
)
const Registry = Schema.fromJsonString(Schema.Struct({ errors: Schema.Tuple([Schema.Struct({ code: Schema.Literal("DENIED"), message: Schema.String, detail: Schema.optionalKey(Schema.Struct({ approval: Schema.String })) })]) }))

/** A deny in its route's shape: the status, whether it names a pending approval, the message and the approval. */
const denied = (url: string, answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail(`a deny, not ${answer.decision}`)
  assert.strictEqual(answer.content_type, "application/json")
  const host = URL.parse(url)?.hostname
  const read =
    host === "registry.fly.io"
      ? (() => {
          const [e] = Schema.decodeUnknownSync(Registry)(answer.body).errors
          return { message: e.message, approval: e.detail?.approval }
        })()
      : url.endsWith("/graphql")
        ? (() => {
            const [e] = Schema.decodeUnknownSync(Graphql)(answer.body).errors
            return { message: e.message, approval: e.extensions.approval }
          })()
        : (() => {
            const b = Schema.decodeUnknownSync(Rest)(answer.body)
            return { message: b.error, approval: b.approval }
          })()
  assert.match(read.message, /^scro: /)
  return { status: answer.status, pending: answer.pending_approval, ...read }
}

const update = (id: string): Sent => ({ method: "POST", url: `${M}/apps/${app}/machines/${id}`, body: { config: { image: `registry.fly.io/${app}:deployment-01` } } })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

describe("the Fly gate", () => {
  beforeEach(() => testFly.reset())

  it.effect("decides each row's default from a real request: allow names the candidate, an ask opens an approval, a deny or lock answers in the route's shape", () =>
    Effect.gen(function* () {
      for (const [i, [name, sent]] of Object.entries(realRequests).entries()) {
        const action = Object.keys(flyActions).find((a): a is FlyActionName => a === name)
        if (action === undefined) return assert.fail(name)
        const { defaultMode, locked } = flyActions[action]
        const aborted = new AbortController()
        if (locked || defaultMode !== "allow") aborted.abort()
        const answer = yield* decide(flyCall(sent, { agentId: `agent-${i}` }), aborted.signal)
        const what = `${action}: ${sent.method} ${sent.url}`
        if (!locked && defaultMode === "allow") {
          assert.deepStrictEqual(answer.decision === "allow" ? answer.credential_id : answer, "fly-main", what)
          continue
        }
        const d = denied(sent.url, answer)
        assert.strictEqual(d.status, sent.url.endsWith("/graphql") ? 200 : 403, what)
        if (locked || defaultMode === "deny") {
          assert.isFalse(d.pending, what)
          assert.isUndefined(d.approval, what)
        } else {
          assert.isTrue(d.pending, `${what}: ${d.message}`)
          assert.isDefined(d.approval, what)
        }
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds a Machine change, answers flaps' shape past the hold, and the whole-app grant lets the deploy's other Machines through", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(decide(flyCall(update(machine))))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const refusal = denied(update(machine).url, yield* Fiber.join(held))
      assert.deepStrictEqual([refusal.status, refusal.pending, refusal.approval], [403, true, id])
      assert.include(refusal.message, `(approval ${id}); run scro approval wait ${id}, then send the request again`)
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(options?.forAWhile?.preselected, { key: "wholeApp", minutes: 15, why: "A deploy sends several requests like this, so this covers those." })
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width: "wholeApp", minutes: 15 } })).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.deepStrictEqual(begun.success.model.grant?.choices.map((c) => c.width), ["exact", "anyOperation", "wholeApp"])
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 50, width: "wholeApp" })).status, 200)
      for (const sent of [update("148e"), { method: "POST", url: `${M}/apps/${app}/machines/148e/stop`, body: {} }]) {
        // A stop is machine.write too: the grant covers the action on the app, whatever the operation.
        const answer = yield* decide(flyCall(sent))
        assert.strictEqual(answer.decision, "allow", answer.decision === "deny" ? answer.body : sent.url)
      }
      const other = yield* Effect.forkChild(decide(flyCall({ method: "POST", url: `${M}/apps/shop/machines/148e`, body: {} })))
      yield* runOutHold()
      assert.isTrue(denied(`${M}/apps/shop/machines/148e`, yield* Fiber.join(other)).pending)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("allows a streamed blob upload with - for its body in the request hash, and denies a streamed call off a stream route", () =>
    Effect.gen(function* () {
      const upload = flyCall(realRequests["image.upload"])
      assert.isTrue(upload.body_streamed)
      const answer = yield* decide(upload)
      if (answer.decision !== "allow") return assert.fail(answer.body)
      assert.strictEqual(
        answer.request_hash,
        yield* requestHash({ method: upload.method, url: upload.url, headers: upload.headers, bodySha256: "-", credentialId: "fly-main" }),
      )
      const manifest = flyCall({ method: "PUT", url: `${R}/v2/${app}/manifests/deployment-01`, streamed: true })
      const d = denied(manifest.url, yield* decide(manifest))
      assert.deepStrictEqual([d.status, d.pending], [403, false])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies an ask whose app lookup failed as unreviewable, opening no approval, while a read still goes through", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      testFly.answer = () => undefined
      const d = denied(update(machine).url, yield* decide(flyCall(update(machine))))
      assert.deepStrictEqual([d.status, d.pending], [403, false])
      assert.include(d.message, "scro could not read the app's org on Fly.io")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
      assert.strictEqual((yield* decide(flyCall(realRequests.read))).decision, "allow")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("locks the delete of an app that holds a volume, naming the volumes to delete first and the dashboard, or whose volumes it cannot read", () =>
    Effect.gen(function* () {
      const deletes = [realRequests["app.delete"], gql("mutation($a: ID!) { deleteApp(appId: $a) { organization { id } } }", { a: app })]
      for (const [volumes, says] of [
        ['[{"id":"vol_1","state":"created"}]', ["the app still holds a volume", "Delete the app's volumes first", `https://fly.io/apps/${app}/settings`]],
        [undefined, ["scro could not read the app and its volumes", "scro could not read whether the app holds a volume on Fly.io"]],
      ] satisfies ReadonlyArray<readonly [string | undefined, ReadonlyArray<string>]>) {
        testFly.answer = (url) => (url.endsWith("/volumes") ? (volumes === undefined ? undefined : { status: 200, body: utf8(volumes) }) : answerEverything(url))
        for (const sent of deletes) {
          const d = denied(sent.url, yield* decide(flyCall(sent)))
          assert.isFalse(d.pending)
          assert.include(d.message, "scro: denied store.destroy (")
          for (const text of says) assert.include(d.message, text)
        }
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("tells the agent how to build without a remote builder and how to reach a Machine without WireGuard", () =>
    Effect.gen(function* () {
      const build = denied(realRequests["build.remote"].url, yield* decide(flyCall(realRequests["build.remote"])))
      assert.include(build.message, "--local-only")
      const peer = denied(realRequests["wireguard.connect"].url, yield* decide(flyCall(realRequests["wireguard.connect"])))
      assert.strictEqual(peer.status, 200)
      assert.include(peer.message, "fly machine exec")
    }).pipe(Effect.provide(layer())),
  )
})
