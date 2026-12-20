import { createServer } from "node:http"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { WebConfig } from "./config"
import { ProxyNotice, ProxyNotices } from "./proxy-notices"

const seamSecret = "seam-secret-0123456789abcdef0123456789"
// The proxy process's own example (proxy/internal/fetch/notices_test.go).
const offer = {
  kind: "credential_offer",
  id: "AQEBAQEBAQEBAQEBAQEBAQ",
  preset: "typesafe",
  title: "TypeSafe",
  agent_id: "zeppelin-claude",
  token_label: "Mac",
  code: "4821 9930",
  expires_at: "2026-11-26T12:14:00Z",
} as const
const request = {
  kind: "credential_request",
  id: "AgICAgICAgICAgICAgICAg",
  preset: "typesafe",
  title: "TypeSafe",
  agent_id: "buildbox",
  token_label: "",
  expires_at: "2026-11-26T13:14:00Z",
} as const
const passkeyOffer = { kind: "passkey_offer", id: "BAQEBAQEBAQEBAQEBAQEBA", code: "0584 9215", expires_at: "2026-11-26T12:14:00Z" } as const

/** A fetch listener on 127.0.0.1 that answers every request with `reply`, and records each request's method, path and bearer. */
const fakeListener = (reply: { status: number; body: string }) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{ readonly url: string; readonly requests: Array<string>; readonly close: () => void }>((resolve) => {
          const requests: Array<string> = []
          const server = createServer((req, response) => {
            requests.push(`${req.method} ${req.url} ${req.headers.authorization ?? ""}`)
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
    return yield* (yield* ProxyNotices).read
  }).pipe(
    Effect.provide(
      ProxyNotices.layer.pipe(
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
    Effect.catchTag("InvalidWebConfig", Effect.die),
  )

describe("the notice read", () => {
  it.live("sends the seam secret to GET /v1/notices and decodes the passkey offer, the offers and the requests", () =>
    Effect.gen(function* () {
      const listener = yield* fakeListener({ status: 200, body: JSON.stringify({ notices: [passkeyOffer, offer, request] }) })
      assert.deepStrictEqual(yield* read(listener.url), [passkeyOffer, offer, request])
      assert.deepStrictEqual(listener.requests, [`GET /v1/notices Bearer ${seamSecret}`])
    }).pipe(Effect.scoped),
  )

  it.live("fails on any status but 200, a body it cannot decode, or no fetch listener; a locked vault's 503 says it is locked", () =>
    Effect.gen(function* () {
      for (const [reply, locked] of [
        [{ status: 401, body: `{"error":"unauthorized"}` }, false],
        [{ status: 503, body: `{"error":"vault locked"}` }, true],
        [{ status: 200, body: `{"notices":[{"kind":"credential_offer"}]}` }, false],
        [{ status: 200, body: "not json" }, false],
      ] as const) {
        const listener = yield* fakeListener(reply)
        const failure = yield* Effect.flip(read(listener.url))
        assert.strictEqual(failure._tag, "NoticesUnavailable", JSON.stringify(reply))
        assert.strictEqual(failure.locked, locked, JSON.stringify(reply))
      }
      const none = yield* Effect.flip(read(null))
      assert.isFalse(none.locked)
    }).pipe(Effect.scoped),
  )
})

describe("the notice read's body", () => {
  const decode = Schema.decodeUnknownOption(ProxyNotice, { onExcessProperty: "error" })

  it("refuses an offer without its code, a request with one, other kinds, ids, codes, times and members, any sealed byte, and a passkey offer's name", () => {
    assert.isTrue(Option.isSome(decode(offer)))
    assert.isTrue(Option.isSome(decode(request)))
    assert.isTrue(Option.isSome(decode(passkeyOffer)))
    for (const bad of [
      { ...passkeyOffer, name: "canary-runner" },
      { ...passkeyOffer, code: undefined },
      { ...passkeyOffer, agent_id: "buildbox" },
      { ...offer, code: undefined },
      { ...offer, code: "48219930" },
      { ...request, code: "4821 9930" },
      { ...offer, kind: "credential_put" },
      { ...offer, id: "short" },
      { ...offer, agent_id: "-mac" },
      { ...offer, title: "" },
      { ...offer, token_label: "x".repeat(201) },
      { ...offer, expires_at: "2026-11-26T12:14:00.5Z" },
      { ...offer, ciphertext: "AAAA" },
    ]) {
      assert.isTrue(Option.isNone(decode(JSON.parse(JSON.stringify(bad)))), JSON.stringify(bad))
    }
  })
})
