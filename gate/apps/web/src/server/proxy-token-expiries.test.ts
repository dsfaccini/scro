import { createServer } from "node:http"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { WebConfig } from "./config"
import { ProxyTokenExpiries, TokenExpiry } from "./proxy-token-expiries"

const seamSecret = "seam-secret-0123456789abcdef0123456789"
const seamExample = `{"tokens":[{"id":"AAECAwQFBgc","agent_id":"buildbox","label":"Mac / zeppelin-claude","expires_at":"2026-11-27T12:25:00Z","alerts_s":[86400,14400]}]}`

/** A fetch listener on 127.0.0.1 that answers every request with `reply`, and records each request's method, path and bearer. */
const fakeListener = (reply: { status: number; body: string }) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{ readonly url: string; readonly requests: Array<string>; readonly close: () => void }>((resolve) => {
          const requests: Array<string> = []
          const server = createServer((request, response) => {
            requests.push(`${request.method} ${request.url} ${request.headers.authorization ?? ""}`)
            response.writeHead(reply.status, { "content-type": "application/json" }).end(reply.body)
          })
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            const port = address !== null && typeof address === "object" ? address.port : 0
            resolve({
              url: `http://127.0.0.1:${port}`,
              requests,
              close: () => {
                server.closeAllConnections()
                server.close()
              },
            })
          })
        }),
    ),
    ({ close }) => Effect.sync(close),
  )

const read = (brokerFetchUrl: string | null) =>
  Effect.gen(function* () {
    return yield* (yield* ProxyTokenExpiries).read
  }).pipe(
    Effect.provide(
      ProxyTokenExpiries.layer.pipe(
        Layer.provide(
          Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: "https://scro.example.com",
              databasePath: ":memory:",
              seamSecret: Redacted.make(seamSecret),
              ...(brokerFetchUrl === null ? {} : { brokerFetchUrl }),
            }),
          ),
        ),
      ),
    ),
  )

describe("the token expiry read", () => {
  it.live("sends the seam secret to GET /v1/token-expiries and decodes the answer", () =>
    Effect.gen(function* () {
      const listener = yield* fakeListener({ status: 200, body: seamExample })
      assert.deepStrictEqual(yield* read(listener.url), [
        { id: "AAECAwQFBgc", agent_id: "buildbox", label: "Mac / zeppelin-claude", expires_at: "2026-11-27T12:25:00Z", alerts_s: [86400, 14400] },
      ])
      assert.deepStrictEqual(listener.requests, [`GET /v1/token-expiries Bearer ${seamSecret}`])
    }).pipe(Effect.scoped),
  )

  it.live("fails on any status but 200, a locked vault's 503 among them, a body it cannot decode, or no fetch listener", () =>
    Effect.gen(function* () {
      for (const reply of [
        { status: 401, body: `{"error":"unauthorized"}` },
        { status: 503, body: `{"error":"vault locked"}` },
        { status: 200, body: `{"tokens":[{"id":"AAECAwQFBgc"}]}` },
        { status: 200, body: "not json" },
      ]) {
        const listener = yield* fakeListener(reply)
        const failure = yield* Effect.flip(read(listener.url))
        assert.strictEqual(failure._tag, "TokenExpiriesUnavailable", JSON.stringify(reply))
      }
      assert.strictEqual((yield* Effect.flip(read(null)))._tag, "TokenExpiriesUnavailable")
    }).pipe(Effect.scoped),
  )
})

describe("the token expiry read's body", () => {
  const decode = Schema.decodeUnknownOption(TokenExpiry, { onExcessProperty: "error" })
  const ok = { id: "AAECAwQFBgc", agent_id: "buildbox", label: "", expires_at: "2026-11-27T12:25:00Z", alerts_s: [86400] }

  it("refuses a token without an alert, more than 4, one under 5 minutes, other ids, machine names, time forms and members", () => {
    assert.isTrue(Option.isSome(decode(ok)))
    for (const bad of [
      { ...ok, alerts_s: [] },
      { ...ok, alerts_s: [5, 4, 3, 2, 1].map((n) => n * 3600) },
      { ...ok, alerts_s: [299] },
      { ...ok, alerts_s: [86400.5] },
      { ...ok, id: "short" },
      { ...ok, agent_id: "-buildbox" },
      { ...ok, expires_at: "2026-11-27T12:25:00.5Z" },
      { ...ok, label: "x".repeat(201) },
      { ...ok, credentials: ["github-main"] },
    ]) {
      assert.isTrue(Option.isNone(decode(bad)), JSON.stringify(bad))
    }
  })
})
