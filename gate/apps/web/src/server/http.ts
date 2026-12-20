import { Effect, Schema } from "effect"
import { WebConfig } from "./config"

/** A failure the client caused, answered with `status` and `{ error: message }`. */
export class ApiError extends Schema.TaggedError<ApiError>()("ApiError", {
  status: Schema.Number,
  message: Schema.String,
}) {}

const maxBodyBytes = 64 * 1024

/**
 * A request body's bytes, read with a running count, or `undefined` once more
 * than `limit` arrived: it stops reading there. A chunked body carries no
 * `Content-Length` for a check to refuse, so every request body the gate
 * process reads goes through this (C296).
 */
export const readAtMost = async (body: ReadableStream<Uint8Array> | null, limit: number): Promise<Uint8Array | undefined> => {
  if (body === null) return new Uint8Array()
  const reader = body.getReader()
  const chunks: Array<Uint8Array> = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > limit) {
      await reader.cancel()
      return undefined
    }
    chunks.push(value)
  }
  const bytes = new Uint8Array(size)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  return bytes
}

/** A request body as UTF-8 text, as `Request.text()` decodes it, or `undefined` past `limit` bytes. */
export const readTextAtMost = async (request: Request, limit: number): Promise<string | undefined> => {
  const bytes = await readAtMost(request.body, limit)
  return bytes === undefined ? undefined : new TextDecoder().decode(bytes)
}

/**
 * Reads a same-origin JSON POST body and decodes it with `schema`. Rejects a
 * missing or foreign `Origin` header, so another site cannot drive the API
 * from a person's browser.
 */
export const readJson = <T>(schema: Schema.Decoder<T>, request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (request.headers.get("origin") !== config.origin) {
      return yield* new ApiError({ status: 403, message: "Cross-origin request refused" })
    }
    if (!request.headers.get("content-type")?.startsWith("application/json")) {
      return yield* new ApiError({ status: 415, message: "Send application/json" })
    }
    if (Number(request.headers.get("content-length") ?? 0) > maxBodyBytes) {
      return yield* new ApiError({ status: 413, message: "Request body too large" })
    }
    const text = yield* Effect.tryPromise({
      try: () => readTextAtMost(request, maxBodyBytes),
      catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
    })
    if (text === undefined) {
      return yield* new ApiError({ status: 413, message: "Request body too large" })
    }
    const body = yield* Effect.try({
      try: (): unknown => JSON.parse(text),
      catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
    })
    return yield* Schema.decodeUnknownEffect(schema)(body).pipe(
      Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
    )
  })

/**
 * Turns a handler's failures into JSON error responses. An `ApiError` keeps its
 * status; anything else is logged and answered with 500.
 */
export const respond = <R>(handler: Effect.Effect<Response, ApiError, R>): Effect.Effect<Response, never, R> =>
  handler.pipe(
    Effect.catchTag("ApiError", (error) =>
      Effect.succeed(Response.json({ error: error.message }, { status: error.status })),
    ),
    Effect.catchCause((cause) =>
      Effect.logError("request failed", cause).pipe(
        Effect.as(Response.json({ error: "Internal error" }, { status: 500 })),
      ),
    ),
  )
