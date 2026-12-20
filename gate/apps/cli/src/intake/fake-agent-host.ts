/**
 * Test helper: the intake routes of the agent host, as `proxy/docs/intake.md`
 * §3 specifies them, on 127.0.0.1 over plain HTTP. It plays the vault page
 * too: it holds the intake's private key, opens the upload and seals what
 * the test's `seal` picks.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import type { AddressInfo } from "node:net"
import { Effect } from "effect"
import { aes256Gcm, intakeInfo } from "./hpke"
import { deriveKeyPair, hex, importKeyPair, openBase } from "./hpke-test-keys"
import type { PlainEntry, SealedEntry } from "./wire"

export type FakeState = "open" | "uploaded" | "sealed" | "closed"

export interface FakeIntakeOptions {
  readonly code: string
  /** Picks the entries to seal from the opened plaintext, with the setup lines; `undefined` closes the intake instead, like a cancel. */
  readonly seal: (
    entries: ReadonlyArray<PlainEntry>,
  ) => { readonly entries: ReadonlyArray<SealedEntry>; readonly setup: ReadonlyArray<string> } | undefined
  /** Sealed reads answered `503`, as if lost, before one goes through. */
  readonly lostSealedReads?: number
  /** Result reads that answer `uploaded` before the seal lands. */
  readonly readsBeforeSeal?: number
  /** Starts as if another process had uploaded already. */
  readonly uploaded?: boolean
  /** A refusal of the proxy listener, such as `503 vault_locked`, that answers every request from the `from`-th on, counting from 0. */
  readonly refuse?: { readonly from: number; readonly status: number; readonly error: string; readonly message: string }
}

export interface FakeWorld {
  state: FakeState
  wrongCodes: number
  /** The upload as the vault page would open it. */
  plaintext: ReadonlyArray<PlainEntry> | undefined
  sealed: ReadonlyArray<SealedEntry>
  setup: ReadonlyArray<string>
  reads: number
  lost: number
  /** Every request's path and query, which must never carry the code. */
  urls: Array<string>
  bodies: Array<string>
}

const intakeId = "AAECAwQFBgcICQoLDA0ODw"

const send = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { "content-type": "application/json" })
  res.end(JSON.stringify(body))
}

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    const chunks: Array<Buffer> = []
    req.on("data", (c: Buffer) => chunks.push(c))
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
  })

const field = (body: unknown, key: string): string | undefined => {
  if (typeof body !== "object" || body === null || !(key in body)) return undefined
  const value: unknown = Reflect.get(body, key)
  return typeof value === "string" ? value : undefined
}

const isPlainEntries = (value: unknown): value is { readonly entries: ReadonlyArray<PlainEntry> } =>
  typeof value === "object" && value !== null && "entries" in value && Array.isArray(value.entries)

/** Serves the fake intake until the scope closes. */
export const serveFakeIntake = (options: FakeIntakeOptions) =>
  Effect.gen(function* () {
    const recipient = yield* Effect.promise(async () =>
      importKeyPair(await deriveKeyPair(hex("668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550"))),
    )
    const publicKey = yield* Effect.promise(async () =>
      Buffer.from(await crypto.subtle.exportKey("raw", recipient.publicKey)).toString("base64url"),
    )
    const world: FakeWorld = {
      state: options.uploaded === true ? "uploaded" : "open",
      wrongCodes: 0,
      plaintext: undefined,
      sealed: [],
      setup: [],
      reads: 0,
      lost: 0,
      urls: [],
      bodies: [],
    }
    const handle = async (req: IncomingMessage, res: ServerResponse) => {
      world.urls.push(req.url ?? "")
      const text = await readBody(req)
      world.bodies.push(text)
      const refuse = options.refuse
      if (refuse !== undefined && world.urls.length > refuse.from) {
        return send(res, refuse.status, { error: refuse.error, message: refuse.message })
      }
      const path = new URL(req.url ?? "/", "http://x").pathname
      const body: unknown = JSON.parse(text)
      if (req.method !== "POST" || req.headers["content-type"] !== "application/json") {
        return send(res, 400, { error: "bad_request", message: "scro: POST JSON" })
      }
      if (new URL(req.url ?? "/", "http://x").search !== "") {
        return send(res, 400, { error: "bad_request", message: "scro: no query string" })
      }
      if (world.state === "closed" || field(body, "code") !== options.code) {
        if (++world.wrongCodes >= 5) world.state = "closed"
        return send(res, 404, { error: "not_found", message: "scro: no intake with that code" })
      }
      if (path === "/v1/intake/key") return send(res, 200, { intake_id: intakeId, public_key: publicKey })
      if (path === "/v1/intake/upload") {
        if (world.state !== "open") return send(res, 409, { error: "already_uploaded", message: "scro: the intake has its upload" })
        const enc = field(body, "enc")
        const ciphertext = field(body, "ciphertext")
        if (enc === undefined || ciphertext === undefined) return send(res, 400, { error: "bad_request", message: "scro: enc, ciphertext" })
        const opened = await openBase({
          aead: aes256Gcm,
          recipient,
          enc: new Uint8Array(Buffer.from(enc, "base64url")),
          info: intakeInfo(intakeId),
          aad: new Uint8Array(0),
          ciphertext: new Uint8Array(Buffer.from(ciphertext, "base64url")),
        })
        const parsed: unknown = JSON.parse(new TextDecoder().decode(opened))
        if (!isPlainEntries(parsed)) return send(res, 400, { error: "bad_request", message: "scro: plaintext" })
        world.plaintext = parsed.entries
        world.state = "uploaded"
        return send(res, 202, {})
      }
      if (path === "/v1/intake/result") {
        if (world.state === "uploaded" && world.plaintext !== undefined && world.reads++ >= (options.readsBeforeSeal ?? 0)) {
          const sealed = options.seal(world.plaintext)
          if (sealed === undefined) {
            world.state = "closed"
            world.wrongCodes++
            return send(res, 404, { error: "not_found", message: "scro: no intake with that code" })
          }
          world.sealed = sealed.entries
          world.setup = sealed.setup
          world.state = "sealed"
        }
        if (world.state === "sealed" && world.lost < (options.lostSealedReads ?? 0)) {
          world.lost++
          return send(res, 503, { error: "unavailable", message: "scro: lost" })
        }
        const sealed = world.state === "sealed"
        return send(res, 200, {
          state: world.state,
          entries: sealed ? world.sealed : [],
          setup: sealed ? world.setup : [],
        })
      }
      return send(res, 404, { error: "not_found", message: "scro: no such route" })
    }
    const server = createServer((req, res) => {
      handle(req, res).catch(() => send(res, 500, { error: "internal", message: "scro: fake failed" }))
    })
    yield* Effect.acquireRelease(
      Effect.callback<void>((resume) => {
        server.listen(0, "127.0.0.1", () => resume(Effect.void))
      }),
      () =>
        Effect.callback<void>((resume) => {
          server.closeAllConnections()
          server.close(() => resume(Effect.void))
        }),
    )
    const address: AddressInfo | string | null = server.address()
    if (address === null || typeof address === "string") return yield* Effect.die("fake agent host has no port")
    return { url: `http://127.0.0.1:${address.port}`, world }
  })
