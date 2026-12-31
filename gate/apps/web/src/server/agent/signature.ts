/**
 * The agent signature (D33): the proxy process's agent host adds the agent id, a
 * timestamp and an HMAC to every `/v1/agent/` call it forwards. The proxy process's
 * `docs/formats.md` ("Agent signature") is authoritative:
 *
 * ```
 * key = HMAC-SHA256(seam secret, "egress-broker/v1/agent-key")
 * msg = "egress-broker/v3/agent" ‖ LF ‖ agent id ‖ LF ‖ agent addr ‖ LF ‖
 *       agent credentials ‖ LF ‖ timestamp ‖ LF ‖ METHOD ‖ LF ‖
 *       path-and-query ‖ LF ‖ hex(SHA-256(body))
 * X-Scro-Signature = hex(HMAC-SHA256(key, msg))
 * ```
 *
 * `X-Scro-Agent-Addr` carries the agent addr (proxy D114), and
 * `X-Scro-Agent-Credentials` carries the calling token's stored gated
 * credentials (plus `route:id` for ungated credentials with ask rules) as
 * sorted, unique `gate:id` pairs joined by `,`.
 * A call without either header is refused.
 *
 * A call from an ephemeral token also carries `X-Scro-Instance-Id`, its
 * instance id (`docs/design/jwt-trust.md` §3), and signs it under another
 * label with the same key:
 *
 * ```
 * msg = "scro/v1/agent-instance" ‖ LF ‖ agent id ‖ LF ‖ instance id ‖ LF ‖
 *       agent addr ‖ LF ‖ agent credentials ‖ LF ‖ timestamp ‖ LF ‖
 *       METHOD ‖ LF ‖ path-and-query ‖ LF ‖ hex(SHA-256(body))
 * ```
 *
 * An instance id outside `InstanceId`'s syntax is refused.
 *
 * scro trusts the agent id only when the signature verifies, the timestamp
 * is within 60 s of its clock, and it has not seen the signature before.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto"
import { AgentAddr, InstanceId } from "@scro/core"
import { Clock, Context, Effect, Layer, Redacted, Schema } from "effect"
import { WebConfig } from "../config"
import { ApiError, readAtMost } from "../http"

/** How far a timestamp may be from scro's clock. */
export const agentSignatureSkewMillis = 60_000

/** The largest agent call body scro reads. */
export const maxAgentBodyBytes = 256 * 1024

const isAgentAddr = Schema.is(AgentAddr)
const isInstanceId = Schema.is(InstanceId)

/** The proxy process's agent id syntax. */
const agentIdPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

/** One `gate:credential_id` entry in `X-Scro-Agent-Credentials`. */
const agentCredentialsPattern = /^(?:[a-z][a-z0-9]{0,31}:[a-z0-9][a-z0-9._-]{0,63}(?:,[a-z][a-z0-9]{0,31}:[a-z0-9][a-z0-9._-]{0,63})*)?$/

/** One stored credential with a gate (or `route` for an ungated credential with ask rules) that the calling capability token holds. */
export interface AgentCredential {
  readonly gate: string
  readonly id: string
}

const parseAgentCredentials = (raw: string): ReadonlyArray<AgentCredential> =>
  raw === ""
    ? []
    : raw.split(",").flatMap((entry) => {
        const colon = entry.indexOf(":")
        return colon <= 0 ? [] : [{ gate: entry.slice(0, colon), id: entry.slice(colon + 1) }]
      })

export interface AgentSignatureInput {
  readonly agentId: string
  /** The ephemeral token's instance id; absent for a capability token from token.mint. */
  readonly instanceId?: string
  /** The agent connection's peer IP. */
  readonly agentAddr: string
  /** Sorted, unique `gate:id` pairs joined by `,`, or `""` when none. */
  readonly agentCredentials?: string
  readonly timestamp: string
  readonly method: string
  /** The request target as sent: path and query. */
  readonly pathAndQuery: string
  readonly body: Uint8Array
}

/** The `X-Scro-Signature` value for a call. */
export const agentSignature = (secret: string, input: AgentSignatureInput): string => {
  // egress-broker/v1/agent-key and egress-broker/v3/agent are signed domain labels kept across the scro rename.
  const key = createHmac("sha256", secret).update("egress-broker/v1/agent-key").digest()
  const bodyHash = createHash("sha256").update(input.body).digest("hex")
  const creds = input.agentCredentials ?? ""
  const head =
    input.instanceId === undefined ? `egress-broker/v3/agent\n${input.agentId}` : `scro/v1/agent-instance\n${input.agentId}\n${input.instanceId}`
  return createHmac("sha256", key)
    .update(`${head}\n${input.agentAddr}\n${creds}\n${input.timestamp}\n${input.method}\n${input.pathAndQuery}\n${bodyHash}`)
    .digest("hex")
}

/** A call whose signature verified. */
export interface AgentCall {
  readonly agentId: string
  /** The ephemeral token's instance id the proxy process signed; absent for a capability token from token.mint. */
  readonly instanceId?: string
  /** The agent connection's peer IP the proxy process signed. */
  readonly agentAddr: string
  /** The calling capability token's stored credentials that carry a gate, plus `route` entries for ungated credentials with ask rules. */
  readonly credentials: ReadonlyArray<AgentCredential>
  readonly method: string
  readonly url: URL
  readonly body: Uint8Array
  readonly signal?: AbortSignal
}

const unauthorized = new ApiError({ status: 401, message: "Call scro through the proxy process's agent host" })

/** A call the proxy process signed before this process started: refused, but not a bad signature. */
const signedBeforeStart = new ApiError({ status: 503, message: "scro restarted after this call was signed; send it again" })

const tooLarge = new ApiError({ status: 413, message: "Request body too large" })

/** The call body, read with a running count so a body without `Content-Length` cannot grow past the cap (spar-06 §4b). */
const readBody = (request: Request) =>
  Effect.gen(function* () {
    if (Number(request.headers.get("content-length") ?? 0) > maxAgentBodyBytes) return yield* tooLarge
    const bytes = yield* Effect.tryPromise({
      try: () => readAtMost(request.body, maxAgentBodyBytes),
      catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
    })
    return bytes ?? (yield* tooLarge)
  })

/**
 * How long scro remembers a signature. A timestamp is accepted up to 60 s
 * either side of the clock, so a signature stays acceptable at most this long
 * after scro first sees it.
 */
const replayWindowMillis = 2 * agentSignatureSkewMillis

/**
 * The signatures seen in the last two windows: one is checked or added in
 * constant time, whatever the call rate (spar-06 §4a). A signature lands in
 * the current window and is forgotten two windows on, at least one window
 * after it was seen. A clock that steps back keeps both windows.
 */
export const replayMemory = (now: number) => {
  let windowIndex = Math.floor(now / replayWindowMillis)
  let current = new Set<string>()
  let previous = new Set<string>()
  return (signature: string, at: number): "seen" | "new" => {
    const atWindow = Math.floor(at / replayWindowMillis)
    if (atWindow > windowIndex) {
      previous = atWindow === windowIndex + 1 ? current : new Set()
      current = new Set()
      windowIndex = atWindow
    }
    if (current.has(signature) || previous.has(signature)) return "seen"
    current.add(signature)
    return "new"
  }
}

/**
 * Verifies the proxy process's signature on agent calls and remembers every
 * signature it accepted until its timestamp has left the window, so a replay
 * fails. The memory is per process: a signature with a timestamp before the
 * process started is refused with a 503 to send it again, since a previous
 * process may have seen it.
 */
export class AgentSignatures extends Context.Service<
  AgentSignatures,
  {
    /** The verified call, or a 401; a 503 while no seam secret is set, or for a call signed before this process started. */
    verify(request: Request): Effect.Effect<AgentCall, ApiError>
  }
>()("@scro/web/server/agent/signature/AgentSignatures") {
  static readonly layer = Layer.effect(
    AgentSignatures,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const startedAt = yield* Clock.currentTimeMillis
      const remember = replayMemory(startedAt)

      const verify = (request: Request) =>
        Effect.gen(function* () {
          if (config.seamSecret === undefined) {
            return yield* new ApiError({ status: 503, message: "SCRO_GATE_SEAM_SECRET is not set" })
          }
          const agentId = request.headers.get("x-scro-agent-id") ?? ""
          const timestamp = request.headers.get("x-scro-timestamp") ?? ""
          const signature = request.headers.get("x-scro-signature") ?? ""
          const agentAddr = request.headers.get("x-scro-agent-addr") ?? ""
          const rawCredentials = request.headers.get("x-scro-agent-credentials")
          const instanceId = request.headers.get("x-scro-instance-id") ?? undefined
          if (
            !agentIdPattern.test(agentId) ||
            (instanceId !== undefined && !isInstanceId(instanceId)) ||
            !isAgentAddr(agentAddr) ||
            rawCredentials === null ||
            !agentCredentialsPattern.test(rawCredentials) ||
            !/^[0-9]{1,12}$/.test(timestamp) ||
            !/^[0-9a-f]{64}$/.test(signature)
          ) {
            return yield* unauthorized
          }
          const body = yield* readBody(request)
          const url = new URL(request.url)
          const expected = agentSignature(Redacted.value(config.seamSecret), {
            agentId,
            ...(instanceId === undefined ? {} : { instanceId }),
            agentAddr,
            agentCredentials: rawCredentials,
            timestamp,
            method: request.method,
            pathAndQuery: `${url.pathname}${url.search}`,
            body,
          })
          if (!timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(signature, "hex"))) {
            return yield* unauthorized
          }
          const now = yield* Clock.currentTimeMillis
          const signedAt = Number(timestamp) * 1000
          if (Math.abs(now - signedAt) > agentSignatureSkewMillis) return yield* unauthorized
          // A previous process may have seen it. The proxy process signs in whole seconds, so a call in the second
          // this process started lands here too: the CLI sends it again, signed later, as through any restart.
          if (signedAt < startedAt) return yield* signedBeforeStart
          if (remember(signature, now) === "seen") return yield* unauthorized
          return {
            agentId: agentId.toLowerCase(),
            ...(instanceId === undefined ? {} : { instanceId }),
            agentAddr,
            credentials: parseAgentCredentials(rawCredentials),
            method: request.method,
            url,
            body,
            signal: request.signal,
          }
        })

      return AgentSignatures.of({ verify })
    }),
  )
}
