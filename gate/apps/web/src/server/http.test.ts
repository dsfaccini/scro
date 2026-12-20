import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { WebConfig } from "./config"
import { readJson, respond } from "./http"

const origin = "https://scro.example.com"
const config = Layer.effect(WebConfig, WebConfig.make({ origin, databasePath: ":memory:" }))

/** A chunked body of `chunks` pieces of `size` bytes, which counts the pieces read. */
const chunked = (chunks: number, size: number, fill = 0x20) => {
  const counter = { sent: 0 }
  const body = new ReadableStream<Uint8Array>({
    pull: (controller) => {
      if (counter.sent === chunks) return controller.close()
      counter.sent++
      controller.enqueue(new Uint8Array(size).fill(fill))
    },
  })
  return { body, counter }
}

const post = (body: ReadableStream<Uint8Array>) => {
  const init: RequestInit & { readonly duplex: "half" } = {
    method: "POST",
    headers: { origin, "content-type": "application/json" },
    body,
    duplex: "half",
  }
  return new Request(`${origin}/api/x`, init)
}

const answer = (request: Request) =>
  respond(Effect.map(readJson(Schema.Unknown, request), (body) => Response.json({ body }))).pipe(Effect.provide(config))

describe("readJson (C296)", () => {
  it.effect("a chunked body, with no Content-Length, gets 413 past 64 KiB and is read no further", () =>
    Effect.gen(function* () {
      const { body, counter } = chunked(64, 16 * 1024)
      const request = post(body)
      assert.isNull(request.headers.get("content-length"))
      const reply = yield* answer(request)
      assert.strictEqual(reply.status, 413)
      assert.deepStrictEqual(yield* Effect.promise(() => reply.json()), { error: "Request body too large" })
      assert.isBelow(counter.sent, 64)
    }),
  )

  it.effect("a chunked body within 64 KiB reads whole and decodes", () =>
    Effect.gen(function* () {
      const json = new TextEncoder().encode(JSON.stringify({ name: "é".repeat(100) }))
      const body = new ReadableStream<Uint8Array>({
        start: (controller) => {
          controller.enqueue(json.slice(0, 7))
          controller.enqueue(json.slice(7))
          controller.close()
        },
      })
      const reply = yield* answer(post(body))
      assert.strictEqual(reply.status, 200)
      assert.deepStrictEqual(yield* Effect.promise(() => reply.json()), { body: { name: "é".repeat(100) } })
    }),
  )

  it.effect("counts bytes, not characters: fewer than 64 Ki characters of two bytes each is over the cap", () =>
    Effect.gen(function* () {
      const bytes = new TextEncoder().encode(`"${"é".repeat(33 * 1024)}"`)
      const body = new ReadableStream<Uint8Array>({
        start: (controller) => {
          controller.enqueue(bytes)
          controller.close()
        },
      })
      assert.isBelow(33 * 1024 + 2, 64 * 1024)
      assert.strictEqual((yield* answer(post(body))).status, 413)
    }),
  )
})
