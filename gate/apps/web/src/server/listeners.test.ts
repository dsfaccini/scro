import { chmodSync, mkdtempSync, rmSync } from "node:fs"
import { request as httpRequest } from "node:http"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { WebConfig } from "./config"
import { readJson, respond } from "./http"
import { startSeamUnixListener, startUiListener } from "./listeners"

const makeTempSocketDir = (prefix: string): string => {
  const dir = mkdtempSync(join("/tmp", prefix))
  chmodSync(dir, 0o700)
  return dir
}

const makeJsonHandler = (origin: string) => {
  const configLayer = Layer.effect(
    WebConfig,
    WebConfig.make({ origin, databasePath: ":memory:" }),
  )
  const payloadSchema = Schema.Struct({ data: Schema.String })
  return async (request: Request): Promise<Response> =>
    Effect.runPromise(
      respond(
        readJson(payloadSchema, request).pipe(
          Effect.map((body) => Response.json({ ok: true, length: body.data.length })),
        ),
      ).pipe(Effect.provide(configLayer)),
    )
}

describe("listener body cancellation flush-before-close", () => {
  it("delivers HTTP 413 JSON for oversized multi-chunk uploads without resetting the socket on UI listener", async () => {
    const origin = "http://localhost"
    const ui = await startUiListener(
      { hostname: "127.0.0.1", port: 0, uiOnly: true },
      makeJsonHandler(origin),
    )
    try {
      const result = await new Promise<{
        readonly status: number
        readonly connection: string | undefined
        readonly body: string
      }>((resolve, reject) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: ui.port,
            path: "/api/test",
            method: "POST",
            headers: {
              origin,
              "content-type": "application/json",
              "transfer-encoding": "chunked",
            },
          },
          (res) => {
            const chunks: Array<Buffer> = []
            res.on("data", (chunk: Buffer) => chunks.push(chunk))
            res.on("end", () => {
              resolve({
                status: res.statusCode ?? 0,
                connection: res.headers.connection,
                body: Buffer.concat(chunks).toString("utf8"),
              })
            })
            res.on("error", reject)
          },
        )
        req.on("error", reject)
        req.write('{"data":"')
        for (let i = 0; i < 6; i++) {
          req.write("a".repeat(16 * 1024))
        }
        req.write('"}')
        req.end()
      })
      assert.strictEqual(result.status, 413)
      assert.strictEqual(result.connection, "close")
      assert.deepStrictEqual(JSON.parse(result.body), { error: "Request body too large" })
    } finally {
      await ui.close()
    }
  })

  it("delivers HTTP 413 JSON for a continuous unended oversized chunked stream on both UI and UDS seam listeners", async () => {
    const dir = makeTempSocketDir("scro-413-uds-")
    const socketPath = join(dir, "seam.sock")
    const origin = "http://localhost"
    const handler = makeJsonHandler(origin)
    const ui = await startUiListener({ hostname: "127.0.0.1", port: 0, uiOnly: true }, handler)
    const seam = await startSeamUnixListener(socketPath, handler)
    try {
      const targets = [
        { name: "ui-tcp", target: { host: "127.0.0.1", port: ui.port, path: "/api/test" } },
        { name: "seam-uds", target: { socketPath, host: "localhost", path: "/v1/test" } },
      ] as const

      for (const { name, target } of targets) {
        const result = await new Promise<{
          readonly status: number
          readonly connection: string | undefined
          readonly body: string
        }>((resolve, reject) => {
          let settled = false
          const chunk = Buffer.alloc(16 * 1024, "x")
          const req = httpRequest(
            {
              ...target,
              method: "POST",
              headers: {
                origin,
                "content-type": "application/json",
                "transfer-encoding": "chunked",
              },
            },
            (res) => {
              const chunks: Array<Buffer> = []
              res.on("data", (c: Buffer) => chunks.push(c))
              res.on("end", () => {
                settled = true
                req.destroy()
                resolve({
                  status: res.statusCode ?? 0,
                  connection: res.headers.connection,
                  body: Buffer.concat(chunks).toString("utf8"),
                })
              })
              res.on("error", (err) => {
                if (!settled) reject(err)
              })
            },
          )
          req.on("error", (err) => {
            if (!settled) reject(err)
          })
          // Intentionally keep the request body open (no req.end()) after exceeding 64 KiB.
          req.write('{"data":"')
          for (let i = 0; i < 6; i++) {
            req.write(chunk)
          }
        })
        assert.strictEqual(result.status, 413, name)
        assert.strictEqual(result.connection, "close", name)
        assert.deepStrictEqual(JSON.parse(result.body), { error: "Request body too large" }, name)
      }
    } finally {
      await seam.close()
      await ui.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("omits content-length and body for 204 No Content on an unread-body POST", async () => {
    const ui = await startUiListener(
      { hostname: "127.0.0.1", port: 0, uiOnly: true },
      async () => new Response(null, { status: 204, statusText: "No Content" }),
    )
    try {
      const result = await new Promise<{
        readonly status: number
        readonly connection: string | undefined
        readonly contentLength: string | undefined
        readonly body: string
      }>((resolve, reject) => {
        let settled = false
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: ui.port,
            path: "/api/nocontent",
            method: "POST",
            headers: {
              "content-type": "application/json",
              "transfer-encoding": "chunked",
            },
          },
          (res) => {
            const chunks: Array<Buffer> = []
            res.on("data", (chunk: Buffer) => chunks.push(chunk))
            res.on("end", () => {
              settled = true
              req.destroy()
              resolve({
                status: res.statusCode ?? 0,
                connection: res.headers.connection,
                contentLength: res.headers["content-length"],
                body: Buffer.concat(chunks).toString("utf8"),
              })
            })
            res.on("error", (err) => {
              if (!settled) reject(err)
            })
          },
        )
        req.on("error", (err) => {
          if (!settled) reject(err)
        })
        req.write('{"unread":true}')
      })
      assert.strictEqual(result.status, 204)
      assert.strictEqual(result.connection, "close")
      assert.isUndefined(result.contentLength)
      assert.strictEqual(result.body, "")
    } finally {
      await ui.close()
    }
  })

  it("streams >64 KiB responses with backpressure on closeConnection without truncating", async () => {
    const payload = Buffer.alloc(96 * 1024, "z").toString("utf8")
    const ui = await startUiListener(
      { hostname: "127.0.0.1", port: 0, uiOnly: true },
      async () => new Response(payload, { status: 413, headers: { "content-type": "text/plain" } }),
    )
    try {
      const result = await new Promise<{
        readonly status: number
        readonly connection: string | undefined
        readonly body: string
      }>((resolve, reject) => {
        let settled = false
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: ui.port,
            path: "/api/large-response",
            method: "POST",
            headers: {
              "content-type": "application/json",
              "transfer-encoding": "chunked",
            },
          },
          (res) => {
            const chunks: Array<Buffer> = []
            res.on("data", (chunk: Buffer) => chunks.push(chunk))
            res.on("end", () => {
              settled = true
              req.destroy()
              resolve({
                status: res.statusCode ?? 0,
                connection: res.headers.connection,
                body: Buffer.concat(chunks).toString("utf8"),
              })
            })
            res.on("error", (err) => {
              if (!settled) reject(err)
            })
          },
        )
        req.on("error", (err) => {
          if (!settled) reject(err)
        })
        req.write('{"unread":true}')
      })
      assert.strictEqual(result.status, 413)
      assert.strictEqual(result.connection, "close")
      assert.strictEqual(result.body.length, payload.length)
      assert.strictEqual(result.body, payload)
    } finally {
      await ui.close()
    }
  })
})
