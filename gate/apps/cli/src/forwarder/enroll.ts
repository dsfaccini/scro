/**
 * 1-tap machine enrollment client (`sudo scro setup forwarder --enroll`)
 * talking to the proxy admin origin's machine-offer endpoints:
 * - `GET /v1/machine-offers/challenge`
 * - `POST /v1/machine-offers`
 * - `POST /v1/machine-offers/status`
 *
 * The machine generates its own P-256 hardware/forwarder key and 32-byte
 * capability token secret locally; only the public key, SHA-256(secret),
 * SHA-256(status_key), and possession proof ever cross the wire.
 */
import { createHash, randomBytes } from "node:crypto"
import { request as httpRequest } from "node:http"
import { request as httpsRequest } from "node:https"
import { isIP } from "node:net"
import { connect as connectTls, type TLSSocket } from "node:tls"
import { Schema } from "effect"
import {
  type KeyTier,
  machineOfferCode,
  machineOfferPossessMessage,
  type MachineKeySigner,
} from "./keys"

const ChallengeReply = Schema.Struct({
  challenge: Schema.String,
  nonce: Schema.String,
  expires_at: Schema.String,
})

const CreateOfferReply = Schema.Struct({
  offer_id: Schema.String,
  code: Schema.String,
  expires_at: Schema.String,
})

const StatusReply = Schema.Union([
  Schema.Struct({
    state: Schema.Literal("offered"),
    expires_at: Schema.String,
  }),
  Schema.Struct({
    state: Schema.Literal("admitted"),
    token_id: Schema.String,
    agent_id: Schema.String,
    expires_at: Schema.String,
    ca_sha256: Schema.optionalKey(Schema.String),
    proxy_host: Schema.optionalKey(Schema.String),
    proxy_port: Schema.optionalKey(Schema.Int),
  }),
  Schema.Struct({
    state: Schema.Literal("ended"),
  }),
])

export interface EnrollOfferOpened {
  readonly offerId: string
  readonly code: string
  readonly expiresAt: string
  readonly vaultLink?: string
  readonly secretRaw: Buffer
  readonly statusKey: Buffer
}

export interface EnrollAdmitted {
  readonly tokenId: string
  readonly agentId: string
  /** Full capability token (`scro_<token_id>_<b64u(secretRaw)>`) assembled locally — never sent over the wire. */
  readonly token: string
  readonly expiresAt: string
  readonly caSha256?: string
  readonly proxyHost?: string
  readonly proxyPort?: number
}

export interface EnrollFetch {
  (url: string, init?: { readonly method?: string; readonly headers?: Record<string, string>; readonly body?: string }): Promise<{
    readonly status: number
    readonly text: () => Promise<string>
  }>
}

const enrollRequestTimeoutMs = 15_000
const maxEnrollResponseBytes = 64 * 1024

/** Direct HTTP(S) client ignoring untrusted `HTTP_PROXY`/`HTTPS_PROXY` environment variables. */
const defaultFetch: EnrollFetch = (url, init) =>
  new Promise((resolve, reject) => {
    const parsed = new URL(url)
    const requestFn = parsed.protocol === "https:" ? httpsRequest : httpRequest
    const req = requestFn(
      parsed,
      {
        method: init?.method ?? "GET",
        headers: {
          ...init?.headers,
          connection: "close",
        },
        agent: false,
        timeout: enrollRequestTimeoutMs,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        let total = 0
        res.on("data", (chunk: Buffer) => {
          total += chunk.length
          if (total <= maxEnrollResponseBytes) chunks.push(chunk)
        })
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8")
          resolve({ status: res.statusCode ?? 0, text: async () => text })
        })
        res.on("error", reject)
      },
    )
    req.on("timeout", () => req.destroy(new Error(`vault request to ${parsed.origin} timed out`)))
    req.on("error", reject)
    if (init?.body !== undefined) req.write(init.body, "utf8")
    req.end()
  })

/**
 * Enrollment transport over the proxy listener (`:8080`) for machines (such as
 * Tailnet `tag:agent` hosts) that cannot reach the vault's `:443` origin directly.
 * Dials TLS to `proxyHost:proxyPort` pinned to `caPem`, opens
 * `CONNECT scro.agent:443` with `Basic enroll:offer`, upgrades inner TLS to
 * `scro.agent` pinned to `caPem`, and runs the unauthenticated machine-offer call.
 */
export const makeProxyEnrollFetch = (config: {
  readonly proxyHost: string
  readonly proxyPort: number
  readonly caPem: string
}): EnrollFetch => {
  const enrollAuth = Buffer.from("enroll:offer", "utf8").toString("base64")
  return (url, init) =>
    new Promise((resolve, reject) => {
      const parsed = new URL(url)
      const path = `${parsed.pathname}${parsed.search}`
      let settled = false
      let outer: TLSSocket | undefined
      let inner: TLSSocket | undefined
      const finish = (err: Error | undefined, res?: { readonly status: number; readonly text: () => Promise<string> }) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        inner?.destroy()
        outer?.destroy()
        if (err !== undefined) reject(err)
        else if (res !== undefined) resolve(res)
      }
      const timer = setTimeout(() => finish(new Error(`enrollment request via ${config.proxyHost}:${config.proxyPort} timed out`)), enrollRequestTimeoutMs)

      const outerSock = connectTls({
        host: config.proxyHost,
        port: config.proxyPort,
        ...(isIP(config.proxyHost) === 0 ? { servername: config.proxyHost } : {}),
        ca: [config.caPem],
        rejectUnauthorized: true,
        ALPNProtocols: ["http/1.1"],
      })
      outer = outerSock
      outerSock.once("error", (err: Error) => finish(err))
      outerSock.once("secureConnect", () => {
        outerSock.write(
          `CONNECT scro.agent:443 HTTP/1.1\r\nHost: scro.agent:443\r\nProxy-Authorization: Basic ${enrollAuth}\r\n\r\n`,
        )
      })
      const headChunks: Array<Buffer> = []
      let headBytes = 0
      const onConnectData = (chunk: Buffer) => {
        headChunks.push(chunk)
        headBytes += chunk.length
        const joined = Buffer.concat(headChunks)
        const end = joined.indexOf("\r\n\r\n")
        if (end < 0) {
          if (headBytes > 8192) finish(new Error("proxy listener sent oversized CONNECT response"))
          return
        }
        outerSock.pause()
        outerSock.removeListener("data", onConnectData)
        const statusLine = joined.subarray(0, end).toString("latin1").split("\r\n")[0] ?? ""
        if (!/^HTTP\/1\.[01] 200(?: |$)/.test(statusLine)) {
          finish(new Error(`proxy listener refused enrollment CONNECT (${statusLine})`))
          return
        }
        const rest = joined.subarray(end + 4)
        if (rest.length > 0) outerSock.unshift(rest)
        const innerSock = connectTls({
          socket: outerSock,
          servername: "scro.agent",
          ca: [config.caPem],
          rejectUnauthorized: true,
          ALPNProtocols: ["http/1.1"],
        })
        inner = innerSock
        innerSock.once("error", (err: Error) => finish(err))
        innerSock.once("secureConnect", () => {
          const req = httpRequest(
            {
              method: init?.method ?? "GET",
              path,
              headers: {
                host: "scro.agent",
                ...init?.headers,
                connection: "close",
              },
              createConnection: () => innerSock,
            },
            (res) => {
              const chunks: Array<Buffer> = []
              let total = 0
              res.on("data", (c: Buffer) => {
                total += c.length
                if (total <= maxEnrollResponseBytes) chunks.push(c)
              })
              res.on("end", () => {
                const text = Buffer.concat(chunks).toString("utf8")
                finish(undefined, { status: res.statusCode ?? 0, text: async () => text })
              })
              res.on("error", (err) => finish(err))
            },
          )
          req.on("error", (err) => finish(err))
          if (init?.body !== undefined) req.write(init.body, "utf8")
          req.end()
        })
      }
      outerSock.on("data", onConnectData)
    })
}

const isLoopbackHost = (hostname: string): boolean => {
  const h = hostname.toLowerCase()
  return h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "::1"
}

export const normalizeVaultOrigin = (vaultUrl: string): string => {
  let parsed: URL
  try {
    parsed = new URL(vaultUrl)
  } catch {
    throw new Error(`--vault must be a valid https:// URL (got ${JSON.stringify(vaultUrl)})`)
  }
  if (parsed.protocol === "https:") return parsed.origin
  if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) return parsed.origin
  throw new Error(`--vault must use https:// (got ${parsed.protocol}; plain http:// is allowed only on loopback)`)
}

const errorDetail = (text: string, status: number): string => {
  try {
    const j: unknown = JSON.parse(text)
    if (typeof j === "object" && j !== null && "message" in j && typeof j.message === "string") {
      return j.message
    }
  } catch {
    // ignore
  }
  const trimmed = text.trim()
  return trimmed === "" ? `HTTP ${status}` : trimmed.slice(0, 200)
}

/**
 * Opens a machine enrollment offer on `vaultUrl`: fetches a fresh challenge,
 * generates a 32-byte token secret and 32-byte status polling key locally,
 * signs the possession proof with `signer`, submits `POST /v1/machine-offers`,
 * and verifies the server's 8-digit code matches the locally derived code.
 */
export const openMachineOffer = async (input: {
  readonly vaultUrl?: string
  readonly agentId: string
  readonly signer: MachineKeySigner
  readonly replaceTokenId?: string
  readonly fetchFn?: EnrollFetch
}): Promise<EnrollOfferOpened> => {
  const normalizedVault = input.vaultUrl !== undefined && input.vaultUrl !== "" ? normalizeVaultOrigin(input.vaultUrl) : undefined
  if (normalizedVault === undefined && input.fetchFn === undefined) {
    throw new Error("machine enrollment requires --vault or a proxy enrollment transport")
  }
  const origin = normalizedVault ?? "https://scro.agent"
  const fetchFn = input.fetchFn ?? defaultFetch
  const agentId = input.agentId.toLowerCase()

  const chRes = await fetchFn(`${origin}/v1/machine-offers/challenge`, { method: "GET" })
  const chText = await chRes.text()
  if (chRes.status !== 200) {
    throw new Error(`vault challenge failed (${chRes.status}): ${errorDetail(chText, chRes.status)}`)
  }
  const ch = Schema.decodeUnknownSync(Schema.fromJsonString(ChallengeReply))(chText)
  const challengeBytes = Buffer.from(ch.challenge, "base64url")

  const secretRaw = randomBytes(32)
  const secretSha256 = createHash("sha256").update(secretRaw).digest()
  const statusKey = randomBytes(32)
  const statusKeySha256 = createHash("sha256").update(statusKey).digest()

  const proofMsg = machineOfferPossessMessage({
    challenge: challengeBytes,
    agentId,
    keyTier: input.signer.keyTier,
    secretSha256,
    statusKeySha256,
    ...(input.replaceTokenId === undefined ? {} : { replaceTokenId: input.replaceTokenId }),
  })
  const proofSig = await input.signer.sign(proofMsg)

  const body: Record<string, unknown> = {
    agent_id: agentId,
    public_key: input.signer.publicKeyB64Url,
    key_tier: input.signer.keyTier,
    secret_sha256: secretSha256.toString("base64url"),
    status_key_sha256: statusKeySha256.toString("base64url"),
    nonce: ch.nonce,
    proof: proofSig.toString("base64url"),
    ...(input.replaceTokenId === undefined ? {} : { replace_token_id: input.replaceTokenId }),
  }

  const createRes = await fetchFn(`${origin}/v1/machine-offers`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  })
  const createText = await createRes.text()
  if (createRes.status !== 201) {
    throw new Error(`machine enrollment offer failed (${createRes.status}): ${errorDetail(createText, createRes.status)}`)
  }
  const created = Schema.decodeUnknownSync(Schema.fromJsonString(CreateOfferReply))(createText)
  const offerIdBytes = Buffer.from(created.offer_id, "base64url")
  const expectedCode = machineOfferCode(offerIdBytes, input.signer.publicKeySpki, secretSha256, input.replaceTokenId ?? "")
  if (created.code !== expectedCode) {
    throw new Error(`vault returned verification code ${created.code} which does not match local derivation ${expectedCode}`)
  }

  return {
    offerId: created.offer_id,
    code: created.code,
    expiresAt: created.expires_at,
    ...(normalizedVault === undefined ? {} : { vaultLink: `${normalizedVault}/#machine-offer=${created.offer_id}` }),
    secretRaw,
    statusKey,
  }
}

/**
 * Polls `POST /v1/machine-offers/status` until the person admits the machine
 * on the vault page, dismisses it, or the deadline passes.
 */
export const waitForMachineOffer = async (input: {
  readonly vaultUrl?: string
  readonly offer: EnrollOfferOpened
  readonly pollIntervalMs?: number
  readonly timeoutMs?: number
  readonly fetchFn?: EnrollFetch
  readonly sleepFn?: (ms: number) => Promise<void>
}): Promise<EnrollAdmitted> => {
  const normalizedVault = input.vaultUrl !== undefined && input.vaultUrl !== "" ? normalizeVaultOrigin(input.vaultUrl) : undefined
  if (normalizedVault === undefined && input.fetchFn === undefined) {
    throw new Error("machine enrollment requires --vault or a proxy enrollment transport")
  }
  const origin = normalizedVault ?? "https://scro.agent"
  const fetchFn = input.fetchFn ?? defaultFetch
  const pollMs = input.pollIntervalMs ?? 2_000
  const timeoutMs = input.timeoutMs ?? 10 * 60 * 1_000
  const sleep = input.sleepFn ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)))
  const deadline = Date.now() + timeoutMs

  const reqBody = JSON.stringify({
    offer_id: input.offer.offerId,
    status_key: input.offer.statusKey.toString("base64url"),
  })

  while (Date.now() < deadline) {
    const res = await fetchFn(`${origin}/v1/machine-offers/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: reqBody,
    })
    const text = await res.text()
    if (res.status === 404) {
      throw new Error("machine enrollment offer expired or was dismissed on the vault page")
    }
    if (res.status !== 200) {
      throw new Error(`machine enrollment status check failed (${res.status}): ${errorDetail(text, res.status)}`)
    }
    const status = Schema.decodeUnknownSync(Schema.fromJsonString(StatusReply))(text)
    if (status.state === "admitted") {
      return {
        tokenId: status.token_id,
        agentId: status.agent_id,
        token: `scro_${status.token_id}_${input.offer.secretRaw.toString("base64url")}`,
        expiresAt: status.expires_at,
        ...(status.ca_sha256 === undefined ? {} : { caSha256: status.ca_sha256 }),
        ...(status.proxy_host === undefined ? {} : { proxyHost: status.proxy_host }),
        ...(status.proxy_port === undefined ? {} : { proxyPort: status.proxy_port }),
      }
    }
    if (status.state === "ended") {
      throw new Error("machine enrollment offer was dismissed or expired before acceptance")
    }
    await sleep(pollMs)
  }
  throw new Error("timed out waiting for machine enrollment acceptance on the vault page")
}

/** Human-readable label for a machine key custody tier. */
export const keyTierDisplayName = (tier: KeyTier | undefined): string => {
  switch (tier) {
    case "secure_enclave":
      return "macOS Secure Enclave (hardware-bound)"
    case "tpm2":
      return "Linux TPM 2.0 (hardware-bound)"
    case "forwarder":
      return "forwarder software key (OS-isolated)"
    default:
      return "bearer token (no machine key)"
  }
}
