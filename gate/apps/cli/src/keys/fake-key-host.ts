/**
 * Test helper: the key routes of the agent host, as
 * `proxy/internal/proxy/keys.go` serves them, on 127.0.0.1 over plain HTTP.
 * It plays the vault page too: it holds the seal key's private half and
 * opens each offer, so a test sees what the person would store.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import type { AddressInfo } from "node:net"
import { Effect } from "effect"
import { aes256Gcm, mlkem768X25519EncLength } from "../intake/hpke"
import { deriveKeyPair, generateMlkem768X25519Recipient, importKeyPair, openBase, openBaseMlkem768X25519 } from "../intake/hpke-test-keys"
import { batchSealedSha256, batchValueUse, offerCode, offerInfo, sealedSha256 } from "./seal"

/** One answer of a route: a status and its JSON. */
export interface Answer {
  readonly status: number
  readonly body: unknown
}

export const locked: Answer = {
  status: 503,
  body: { error: "vault_locked", message: "scro: vault locked; ask the person to open an unlock window on the vault page" },
}

export interface FakeKeyHostOptions {
  /** `GET /v1/setup-lines`'s lines, or its answer. */
  readonly setupLines?: ReadonlyArray<string> | Answer
  /** `GET /v1/agents`'s agent ids, or its answer; `["buildbox", "laptop", "provision"]` by default. */
  readonly agents?: ReadonlyArray<string> | Answer
  /** `GET /v1/agents`'s optional `vault_origin` when serving an agent list. */
  readonly vaultOrigin?: string
  /** The answer of the `n`-th call, from 0, to `GET /v1/seal-key` and `POST /v1/credential-offers` together; `undefined` serves them. */
  readonly send?: (n: number) => Answer | undefined
  /** `POST /v1/credential-offers/check`'s answer; `200 {}` by default. */
  readonly check?: Answer
  /** `POST /v1/credential-offers/batch/check`'s answer; `200 {}` by default. */
  readonly batchCheck?: Answer
  /** The offer's `answers` member. */
  readonly answers?: { readonly request_id: string; readonly agent_id: string; readonly asked_at: string }
  /** Answers the offer with this code, not the seal's. */
  readonly code?: string
  /** The answer of the `n`-th read of the offer's result, from 0. */
  readonly offerResult?: (n: number) => Answer
  /** `POST /v1/credential-requests`'s answer. */
  readonly request?: Answer
  /** The answer of the `n`-th read of the request's result, from 0. */
  readonly requestResult?: (n: number) => Answer
  /** `POST /v1/credential-releases`'s answer. */
  readonly release?: Answer
  /** `GET /v1/token`'s answer. */
  readonly token?: Answer
  /** Serves only the P-256 `seal_key`, as an older proxy process does. */
  readonly legacySealKey?: boolean
}

export interface FakeKeyWorld {
  /** Each request's method and path. */
  readonly calls: Array<string>
  /** The offer's body as sent. */
  offer: Record<string, unknown> | undefined
  /** The batch's body as sent, and each of its keys as the vault page opens it. */
  batch: Record<string, unknown> | undefined
  openedValues: ReadonlyArray<string>
  /** The custom offer check's body as sent. */
  check: Record<string, unknown> | undefined
  /** The credential request's body as sent. */
  request: Record<string, unknown> | undefined
  /** The credential release's body as sent. */
  release: Record<string, unknown> | undefined
  /** The key as the vault page opens it. */
  opened: string | undefined
  /** Headers received on the last `GET /v1/setup-lines` call. */
  setupLinesHeaders: Record<string, string | ReadonlyArray<string> | undefined> | undefined
}

export const expiresAt = "2026-11-26T12:14:00Z"

const send = (res: ServerResponse, answer: Answer) => {
  res.writeHead(answer.status, { "content-type": "application/json" })
  res.end(JSON.stringify(answer.body))
}

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    const chunks: Array<Buffer> = []
    req.on("data", (c: Buffer) => chunks.push(c))
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
  })

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

const text = (body: Record<string, unknown>, key: string) => {
  const value = body[key]
  return typeof value === "string" ? value : ""
}

const bytes = (b64u: string) => new Uint8Array(Buffer.from(b64u, "base64url"))

/** The seal key: DeriveKeyPair of the `ikm` in `proxy/docs/testdata/seal_key.json`. */
const sealIkm = "i3a9e9HXvxra09J8YCF8eyzJ-YxNdVwnv53KcnyNS3E"

/** Serves the fake key routes until the scope closes. */
export const serveFakeKeyHost = (options: FakeKeyHostOptions = {}) =>
  Effect.gen(function* () {
    const pair = yield* Effect.promise(() => deriveKeyPair(bytes(sealIkm)))
    const recipient = yield* Effect.promise(() => importKeyPair(pair))
    const pqRecipient = yield* Effect.promise(() => generateMlkem768X25519Recipient())
    const world: FakeKeyWorld = { calls: [], offer: undefined, batch: undefined, openedValues: [], check: undefined, request: undefined, release: undefined, opened: undefined, setupLinesHeaders: undefined }
    const openSealed = async (sealed: { readonly enc: Uint8Array<ArrayBuffer>; readonly ciphertext: Uint8Array<ArrayBuffer> }, info: Uint8Array<ArrayBuffer>) => {
      const options = { aead: aes256Gcm, enc: sealed.enc, info, aad: new Uint8Array(0), ciphertext: sealed.ciphertext }
      const opened =
        sealed.enc.length === mlkem768X25519EncLength
          ? await openBaseMlkem768X25519({ ...options, recipient: pqRecipient })
          : await openBase({ ...options, recipient })
      return new TextDecoder().decode(opened)
    }
    let sends = 0
    let offerReads = 0
    let requestReads = 0
    const handle = async (req: IncomingMessage, res: ServerResponse) => {
      const path = req.url ?? ""
      world.calls.push(`${req.method ?? ""} ${path}`)
      const raw = await readBody(req)
      if (path === "/v1/seal-key" || path === "/v1/credential-offers") {
        const refused = options.send?.(sends++)
        if (refused !== undefined) return send(res, refused)
      }
      if (path === "/v1/seal-key") {
        const body = options.legacySealKey
          ? { seal_key: Buffer.from(pair.pk).toString("base64url") }
          : {
              seal_key: Buffer.from(pair.pk).toString("base64url"),
              seal_key_mlkem768_x25519: Buffer.from(pqRecipient.pk).toString("base64url"),
            }
        return send(res, { status: 200, body })
      }
      if (path === "/v1/setup-lines") {
        world.setupLinesHeaders = { ...req.headers }
        const lines = options.setupLines ?? []
        return send(res, "status" in lines ? lines : { status: 200, body: { lines } })
      }
      if (path === "/v1/agents") {
        const agents = options.agents ?? ["buildbox", "laptop", "provision"]
        return send(
          res,
          "status" in agents
            ? agents
            : { status: 200, body: { agents, ...(options.vaultOrigin === undefined ? {} : { vault_origin: options.vaultOrigin }) } },
        )
      }
      if (path === "/v1/token") {
        return send(res, options.token ?? { status: 404, body: { error: "not_found", message: "scro: no token" } })
      }
      const body: unknown = JSON.parse(raw)
      if (!isRecord(body)) return send(res, { status: 400, body: { error: "bad_request", message: "scro: JSON object" } })
      if (path === "/v1/credential-offers") {
        world.offer = body
        const offerId = text(body, "offer_id")
        const sealed = { enc: bytes(text(body, "enc")), ciphertext: bytes(text(body, "ciphertext")) }
        world.opened = await openSealed(sealed, offerInfo(offerId, text(body, "preset")))
        const code = options.code ?? (await offerCode(bytes(offerId), await sealedSha256(sealed)))
        return send(res, {
          status: 201,
          body: { offer_id: offerId, code, for: body["for"] ?? [], expires_at: expiresAt, answers: options.answers ?? null },
        })
      }
      if (path === "/v1/credential-offers/batch/check") {
        world.check = body
        return send(res, options.batchCheck ?? { status: 200, body: {} })
      }
      if (path === "/v1/credential-offers/batch") {
        world.batch = body
        const offerId = text(body, "offer_id")
        const list = Array.isArray(body["values"]) ? body["values"].filter(isRecord) : []
        const values = list.map((one) => ({ enc: bytes(text(one, "enc")), ciphertext: bytes(text(one, "ciphertext")) }))
        world.openedValues = await Promise.all(values.map((one, i) => openSealed(one, offerInfo(offerId, batchValueUse(i)))))
        const code = options.code ?? (await offerCode(bytes(offerId), await batchSealedSha256(await Promise.all(values.map(sealedSha256)))))
        return send(res, { status: 201, body: { offer_id: offerId, code, expires_at: expiresAt } })
      }
      if (path === "/v1/credential-offers/check") {
        world.check = body
        return send(res, options.check ?? { status: 200, body: {} })
      }
      if (path === "/v1/credential-offers/result") {
        return send(res, options.offerResult?.(offerReads++) ?? { status: 200, body: { state: "waiting", credential_id: "", agents: [], env: [] } })
      }
      if (path === "/v1/credential-requests") {
        world.request = body
        return send(res, options.request ?? { status: 201, body: { request_id: "AAECAwQFBgcICQoLDA0ODw", expires_at: expiresAt } })
      }
      if (path === "/v1/credential-requests/result") {
        return send(
          res,
          options.requestResult?.(requestReads++) ?? { status: 200, body: { state: "asked", credential_id: "", env: [], expires_at: expiresAt } },
        )
      }
      if (path === "/v1/credential-releases") {
        world.release = body
        return send(
          res,
          options.release ?? {
            status: 200,
            body: { agent_id: "zeppelin-claude", released: [], not_used: [], credentials: [], removed_env: [] },
          },
        )
      }
      return send(res, { status: 404, body: { error: "not_found", message: "scro: no such route" } })
    }
    const server = createServer((req, res) => {
      handle(req, res).catch(() => send(res, { status: 500, body: { error: "internal", message: "scro: fake failed" } }))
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
    if (address === null || typeof address === "string") return yield* Effect.die("fake key host has no port")
    return { url: `http://127.0.0.1:${address.port}`, world }
  })
