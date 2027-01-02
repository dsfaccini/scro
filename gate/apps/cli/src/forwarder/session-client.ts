/**
 * Loopback control client for `scro session` and `scro run --session/--isolated/--only/--no-credentials/--ttl`.
 *
 * Talks directly to the local token forwarder's loopback listener using
 * `X-Scro-Forwarder-Control: 1` and `Proxy-Authorization: Basic`, inheriting
 * the caller's active `HTTPS_PROXY` (whether a root forwarder secret `scrofw_…`
 * or an already-attenuated session secret `scrofw_s_…`). Works offline with
 * zero passkey taps even while the vault is locked.
 */
import { request as httpRequest } from "node:http"
import { Schema } from "effect"
import { isForwarderUrl } from "../keys/env-file"
import { isSessionSecret } from "./sessions"
import { withUpgradeHint } from "../request-options-compat"

export interface ForwarderEndpoint {
  readonly host: string
  readonly port: number
  readonly agentId: string
  readonly secret: string
  readonly isSession: boolean
}

/** Parses a forwarder `HTTPS_PROXY` URL (`http://AGENT[+LABEL][~CTX]:scrofw_…@localhost:PORT`). */
export const parseForwarderProxyUrl = (raw: string | undefined): ForwarderEndpoint | undefined => {
  if (raw === undefined || raw === "" || !isForwarderUrl(raw)) return undefined
  try {
    const u = new URL(raw)
    const user = decodeURIComponent(u.username)
    const tilde = user.indexOf("~")
    const beforeTilde = tilde === -1 ? user : user.slice(0, tilde)
    const plus = beforeTilde.indexOf("+")
    const agentId = (plus === -1 ? beforeTilde : beforeTilde.slice(0, plus)).toLowerCase()
    const secret = decodeURIComponent(u.password)
    const port = Number(u.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535 || secret === "") return undefined
    const host = u.hostname === "localhost" ? "127.0.0.1" : u.hostname.replace(/^\[|\]$/g, "")
    return { host, port, agentId, secret, isSession: isSessionSecret(secret) }
  } catch {
    return undefined
  }
}

export const ctxIdPattern = /^ctx_[A-Za-z0-9_-]{1,64}$/
export const noteTokenPattern = /^ntk_[A-Za-z0-9_-]{1,128}$/

const RequestContextReplySchema = Schema.Struct({
  ctxId: Schema.String,
  expires_at: Schema.optionalKey(Schema.Number),
})
export type RequestContextCreated = typeof RequestContextReplySchema.Type

const StandingContextReplySchema = Schema.Struct({
  standing: Schema.Literal(true),
  hold_millis: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  reply_timeout_millis: Schema.optionalKey(Schema.NullOr(Schema.Number)),
})
export type StandingContextUpdated = typeof StandingContextReplySchema.Type

export interface RegisterRequestContextInput {
  readonly hold_millis?: number | undefined
  readonly reply_timeout_millis?: number | undefined
  readonly agent_note?: string | undefined
  readonly ttl_seconds?: number | undefined
  readonly pinned?: boolean | undefined
}

/**
 * Registers per-invocation request options on the local forwarder bound to the
 * caller's exact `Proxy-Authorization` secret. Returns `{ ctxId }`.
 */
export const registerForwarderRequestContext = async (
  endpoint: ForwarderEndpoint,
  req: RegisterRequestContextInput,
): Promise<RequestContextCreated> => {
  const res = await controlRequest(endpoint, "POST", "/_scro/v1/request-context", {
    ...(req.hold_millis === undefined ? {} : { hold_millis: req.hold_millis }),
    ...(req.reply_timeout_millis === undefined ? {} : { reply_timeout_millis: req.reply_timeout_millis }),
    ...(req.agent_note === undefined ? {} : { agent_note: req.agent_note }),
    ...(req.ttl_seconds === undefined ? {} : { ttl_seconds: req.ttl_seconds }),
    ...(req.pinned === true ? { pinned: true } : {}),
  })
  if (res.status !== 201) {
    throw new Error(withUpgradeHint("forwarder", res.status, readError(res.text, res.status)))
  }
  const decoded = Schema.decodeUnknownSync(Schema.fromJsonString(RequestContextReplySchema))(res.text)
  if (!ctxIdPattern.test(decoded.ctxId)) {
    throw new Error("local forwarder returned an invalid request-context id")
  }
  return decoded
}

/**
 * Stores or clears standing `hold_millis` / `reply_timeout_millis` defaults on
 * the local forwarder for the caller's exact `(agentId, secret)` principal,
 * without baking an ephemeral `~ctxId` into `HTTPS_PROXY`.
 */
export const setForwarderStandingDefaults = async (
  endpoint: ForwarderEndpoint,
  req: {
    readonly hold_millis?: number | null | undefined
    readonly reply_timeout_millis?: number | null | undefined
  },
): Promise<StandingContextUpdated> => {
  const res = await controlRequest(endpoint, "POST", "/_scro/v1/request-context", {
    standing: true,
    ...(req.hold_millis === undefined ? {} : { hold_millis: req.hold_millis }),
    ...(req.reply_timeout_millis === undefined ? {} : { reply_timeout_millis: req.reply_timeout_millis }),
  })
  if (res.status !== 200) {
    throw new Error(withUpgradeHint("forwarder", res.status, readError(res.text, res.status)))
  }
  return Schema.decodeUnknownSync(Schema.fromJsonString(StandingContextReplySchema))(res.text)
}

/** Attaches `~<suffix>` to a proxy URL's username, replacing any existing `~...` suffix while preserving `+label`. */
export const applyUsernameSuffixToProxyUrl = (proxyUrl: string, suffix: string | undefined): string => {
  const schemeIdx = proxyUrl.indexOf("://")
  if (schemeIdx === -1) return proxyUrl
  const scheme = proxyUrl.slice(0, schemeIdx)
  const rest = proxyUrl.slice(schemeIdx + 3)
  const slashIdx = rest.indexOf("/")
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx)
  const atIdx = authority.lastIndexOf("@")
  if (atIdx === -1) return proxyUrl
  const userInfo = authority.slice(0, atIdx)
  const colonIdx = userInfo.indexOf(":")
  if (colonIdx === -1) return proxyUrl
  const rawUser = userInfo.slice(0, colonIdx)
  const tildeIdx = rawUser.indexOf("~")
  const baseUser = tildeIdx === -1 ? rawUser : rawUser.slice(0, tildeIdx)
  const afterUser = rest.slice(colonIdx)
  if (suffix === undefined || suffix === "") return `${scheme}://${baseUser}${afterUser}`
  return `${scheme}://${baseUser}~${suffix}${afterUser}`
}

/** Removes any `~<suffix>` from a proxy URL's username while preserving `+label`. */
export const stripUsernameSuffixFromProxyUrl = (proxyUrl: string): string =>
  applyUsernameSuffixToProxyUrl(proxyUrl, undefined)

/** Encodes direct non-forwarder token metadata into `~h=<ms>,r=<ms>,n=<ntk_...>`, validating `noteToken`. */
export const encodeDirectRequestOptionsSuffix = (opts: {
  readonly holdMillis?: number | undefined
  readonly replyTimeoutMillis?: number | undefined
  readonly noteToken?: string | undefined
}): string | undefined => {
  const parts: Array<string> = []
  if (opts.holdMillis !== undefined) parts.push(`h=${Math.round(opts.holdMillis)}`)
  if (opts.replyTimeoutMillis !== undefined) parts.push(`r=${Math.round(opts.replyTimeoutMillis)}`)
  if (opts.noteToken !== undefined && opts.noteToken !== "") {
    if (!noteTokenPattern.test(opts.noteToken)) {
      throw new Error("invalid note token returned by /v1/agent/notes/stage")
    }
    parts.push(`n=${opts.noteToken}`)
  }
  return parts.length === 0 ? undefined : parts.join(",")
}

/** Returns true when `raw` is a forwarder subsession URL (`scrofw_s_…`), which nested `scro run` must preserve. */
export const isForwarderSessionUrl = (raw: string | undefined): boolean => parseForwarderProxyUrl(raw)?.isSession === true

const SessionViewSchema = Schema.Struct({
  agent_id: Schema.String,
  group_id: Schema.String,
  member_id: Schema.optionalKey(Schema.String),
  instance_suffix: Schema.String,
  ancestor_suffixes: Schema.optionalKey(Schema.Array(Schema.String)),
  allowed_credential_ids: Schema.optionalKey(Schema.Array(Schema.String)),
  expires_at: Schema.Number,
  display_hint: Schema.optionalKey(Schema.String),
  created_at: Schema.Number,
})

export const LeaseInfoSchema = Schema.Struct({
  port: Schema.Int,
  pool_start: Schema.Int,
  pool_end: Schema.Int,
  management_port: Schema.Int,
})
export type LeaseInfo = typeof LeaseInfoSchema.Type

const MintReplySchema = Schema.Struct({
  secret: Schema.String,
  proxy_url: Schema.String,
  session: SessionViewSchema,
  lease: Schema.optionalKey(LeaseInfoSchema),
})

const ListReplySchema = Schema.Struct({
  agent_id: Schema.String,
  key_tier: Schema.NullOr(Schema.String),
  sessions: Schema.Array(SessionViewSchema),
})

const EndReplySchema = Schema.Struct({
  ended: Schema.Number,
})

export type SessionView = typeof SessionViewSchema.Type
export type MintedSession = typeof MintReplySchema.Type
export type ListedSessions = typeof ListReplySchema.Type

const controlRequest = (
  endpoint: ForwarderEndpoint,
  method: "GET" | "POST",
  path: string,
  body?: unknown,
): Promise<{ readonly status: number; readonly text: string }> =>
  new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8")
    const auth = Buffer.from(`${endpoint.agentId}:${endpoint.secret}`, "utf8").toString("base64")
    const req = httpRequest(
      {
        host: endpoint.host,
        port: endpoint.port,
        method,
        path,
        headers: {
          Host: `localhost:${endpoint.port}`,
          "X-Scro-Forwarder-Control": "1",
          "Proxy-Authorization": `Basic ${auth}`,
          ...(payload === undefined
            ? {}
            : { "Content-Type": "application/json", "Content-Length": String(payload.length) }),
        },
        timeout: 5_000,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        res.on("data", (c: Buffer) => chunks.push(c))
        res.on("end", () => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }))
      },
    )
    req.on("timeout", () => {
      req.destroy(new Error("local forwarder did not answer within 5 s"))
    })
    req.on("error", reject)
    if (payload !== undefined) req.write(payload)
    req.end()
  })

const readError = (text: string, status: number): string => {
  try {
    const parsed: unknown = JSON.parse(text)
    if (typeof parsed === "object" && parsed !== null && "error" in parsed && typeof parsed.error === "string") {
      return parsed.error
    }
  } catch {
    // ignore
  }
  return text.trim() || `HTTP ${status}`
}

/**
 * Parses `--only` and `--no-credentials` strictly:
 * - `--only ""` or empty tokens are rejected (must pass `--no-credentials` explicitly).
 * - `--only` and `--no-credentials` are mutually exclusive.
 */
export const parseCredentialRestriction = (
  only: string | undefined,
  noCredentials: boolean,
): { readonly ok: true; readonly allowedCredentialIds?: ReadonlyArray<string> } | { readonly ok: false; readonly error: string } => {
  if (noCredentials && only !== undefined) {
    return { ok: false, error: "--only and --no-credentials cannot be used together" }
  }
  if (noCredentials) {
    return { ok: true, allowedCredentialIds: [] }
  }
  if (only === undefined) {
    return { ok: true }
  }
  if (only.trim() === "") {
    return { ok: false, error: "--only requires at least one credential id (use --no-credentials for an empty credential set)" }
  }
  const parts = only.split(",").map((s) => s.trim())
  if (parts.some((p) => p === "")) {
    return { ok: false, error: "--only contains an empty credential id; pass comma-separated ids or use --no-credentials" }
  }
  return { ok: true, allowedCredentialIds: [...new Set(parts)].sort() }
}

/** Mints a new local session (`init` / `fork` / `spawn`) on the forwarder. */
export const mintForwarderSession = async (
  endpoint: ForwarderEndpoint,
  req: {
    readonly mode: "init" | "fork" | "spawn"
    readonly label?: string
    readonly allowedCredentialIds?: ReadonlyArray<string>
    readonly ttlSeconds?: number
    readonly lease?: boolean
    readonly allowSshDial?: boolean
  },
): Promise<MintedSession> => {
  const res = await controlRequest(endpoint, "POST", "/_scro/v1/sessions", {
    mode: req.mode,
    ...(req.label === undefined ? {} : { label: req.label }),
    ...(req.allowedCredentialIds === undefined ? {} : { allowed_credential_ids: req.allowedCredentialIds }),
    ...(req.ttlSeconds === undefined ? {} : { ttl_seconds: req.ttlSeconds }),
    ...(req.lease === true ? { lease: true } : {}),
    ...(req.allowSshDial === true ? { allow_ssh_dial: true } : {}),
  })
  if (res.status !== 201) {
    throw new Error(readError(res.text, res.status))
  }
  return Schema.decodeUnknownSync(Schema.fromJsonString(MintReplySchema))(res.text)
}

/** Lists active sessions visible to `endpoint`. */
export const listForwarderSessions = async (endpoint: ForwarderEndpoint): Promise<ListedSessions> => {
  const res = await controlRequest(endpoint, "GET", "/_scro/v1/sessions")
  if (res.status !== 200) {
    throw new Error(readError(res.text, res.status))
  }
  return Schema.decodeUnknownSync(Schema.fromJsonString(ListReplySchema))(res.text)
}

/** Ends one session, a group, or all sessions for the machine. */
export const endForwarderSession = async (
  endpoint: ForwarderEndpoint,
  options: { readonly group?: boolean; readonly instanceSuffix?: string; readonly all?: boolean },
): Promise<number> => {
  const res = await controlRequest(endpoint, "POST", "/_scro/v1/sessions/end", {
    ...(options.group === true ? { group: true } : {}),
    ...(options.all === true ? { all: true } : {}),
    ...(options.instanceSuffix === undefined ? {} : { instance_suffix: options.instanceSuffix }),
  })
  if (res.status !== 200) {
    throw new Error(readError(res.text, res.status))
  }
  return Schema.decodeUnknownSync(Schema.fromJsonString(EndReplySchema))(res.text).ended
}
