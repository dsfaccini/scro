// `scro wait` through a restart of scro: a failed connection, a 502 or a 503
// from the proxy process is waited out, said once, and tried again every 5 s
// until the timeout; any other failure ends the wait at once.
import { type AgentApproval, Whoami } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Schema } from "effect"
import { TestClock } from "effect/testing"
import { ClientError, ScroClient } from "./client"
import { outagePollMillis, waitForApproval, waitForScro } from "./operations"

const locked = new ClientError({
  message: "scro: vault locked: scro restarted, which locks the vault, and the person was told; run scro wait, which returns once it is unlocked, then send the same request again",
  status: 503,
})
const refused = new ClientError({ message: "Could not reach scro at https://scro.agent: ECONNREFUSED", unanswered: true })
const gateDown = new ClientError({ message: "scro: the gate process did not answer; try again later", status: 502 })
const revoked = new ClientError({ message: "scro: machine token expired or revoked", status: 403 })

const ended: AgentApproval = {
  id: "apr_x1y2z3",
  gate: "github",
  status: "expired",
  summary: "pr.merge octo/hello#12",
  actions: [],
  createdAt: 0,
  deadline: null,
  grant: null,
  url: "https://scro.test/approvals/apr_x1y2z3",
  message: "expired: scro restarted before the person decided, so this approval ended. Send the same request again: it asks the person again.",
  expiredBy: "restart",
}

const stillPending: AgentApproval = {
  id: ended.id,
  gate: "github",
  status: "pending",
  summary: ended.summary,
  actions: [],
  createdAt: 0,
  deadline: 3_600_000,
  grant: null,
  url: ended.url,
  message: "pending: the person has not decided.",
}

const me = Schema.decodeUnknownSync(Whoami)({ agentId: "laptop", policyVersion: 1, origin: "https://scro.test" })

/** A client whose calls answer `script` in turn, the last one for good, and that counts its calls. */
const scripted = (script: ReadonlyArray<ClientError | AgentApproval | Whoami>) => {
  const calls = { count: 0 }
  const layer = Layer.succeed(
    ScroClient,
    ScroClient.of({
      url: "https://scro.agent",
      call: <A>(_method: "GET" | "POST", _path: string, schema: Schema.Decoder<A>) =>
        Effect.suspend(() => {
          const next = script[Math.min(calls.count++, script.length - 1)]
          return next instanceof ClientError ? Effect.fail(next) : Schema.decodeUnknownEffect(schema)(next).pipe(Effect.orDie)
        }),
    }),
  )
  return { calls, layer }
}

/** Moves the clock one outage poll at a time until `fiber` is done. */
const pollUntilDone = <A, E>(fiber: Fiber.Fiber<A, E>) =>
  Effect.gen(function* () {
    for (let i = 0; i < 100 && fiber.pollUnsafe() === undefined; i++) yield* TestClock.adjust(outagePollMillis)
    return yield* Fiber.await(fiber)
  })

describe("scro wait through a restart", () => {
  it.effect("waits out a locked vault, a proxy that does not answer and a gate that does not, says so once, then reads the approval", () => {
    // A read the gate answers pending when it stops, then the outage goes on.
    const { calls, layer } = scripted([locked, refused, stillPending, gateDown, locked, ended])
    const said: Array<string> = []
    return Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(waitForApproval(ended.id, 5 * 60_000, (line) => Effect.sync(() => said.push(line))))
      const exit = yield* pollUntilDone(fiber)
      assert.strictEqual(exit._tag, "Success")
      if (exit._tag === "Success") assert.strictEqual(exit.value.expiredBy, "restart")
      assert.strictEqual(calls.count, 6)
      assert.strictEqual(said.length, 1)
      assert.include(said[0] ?? "", "scro vault wait waits for it")
      assert.include(said[0] ?? "", "scro restarted")
    }).pipe(Effect.provide(layer))
  })

  it.effect("reads a pending approval again only after a pause when the read came back early, as while the gate process stops", () => {
    const { calls, layer } = scripted([stillPending, stillPending, ended])
    return Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(waitForApproval(ended.id, 5 * 60_000))
      yield* Effect.yieldNow
      assert.strictEqual(calls.count, 1)
      yield* TestClock.adjust(outagePollMillis - 1)
      assert.strictEqual(calls.count, 1)
      yield* TestClock.adjust(1)
      assert.strictEqual(calls.count, 2)
      const exit = yield* pollUntilDone(fiber)
      assert.strictEqual(exit._tag, "Success")
      assert.strictEqual(calls.count, 3)
    }).pipe(Effect.provide(layer))
  })

  it.effect("ends at once on any other failure", () => {
    const { calls, layer } = scripted([revoked])
    return Effect.gen(function* () {
      const exit = yield* Effect.exit(waitForApproval(ended.id, 5 * 60_000))
      assert.strictEqual(exit._tag, "Failure")
      assert.strictEqual(calls.count, 1)
    }).pipe(Effect.provide(layer))
  })

  it.effect("fails with the last answer once the timeout passes while scro does not answer", () => {
    const { calls, layer } = scripted([locked])
    return Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(waitForApproval(ended.id, 12_000))
      const exit = yield* pollUntilDone(fiber)
      assert.strictEqual(exit._tag, "Failure")
      // At 0, 5 and 10 s, then at the 12 s deadline.
      assert.strictEqual(calls.count, 4)
    }).pipe(Effect.provide(layer))
  })

  it.effect("without an approval id, returns once scro answers again", () => {
    const { calls, layer } = scripted([refused, locked, me])
    return Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(waitForScro(10 * 60_000))
      const exit = yield* pollUntilDone(fiber)
      assert.strictEqual(exit._tag, "Success")
      assert.strictEqual(calls.count, 3)
    }).pipe(Effect.provide(layer))
  })
})
