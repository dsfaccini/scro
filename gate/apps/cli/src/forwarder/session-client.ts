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

export interface ForwarderEndpoint {
  readonly host: string
  readonly port: number
  readonly agentId: string
  readonly secret: string
  readonly isSession: boolean
}

/** Parses a forwarder `HTTPS_PROXY` URL (`http://AGENT[+LABEL]:scrofw_…@localhost:PORT`). */
export const parseForwarderProxyUrl = (raw: string | undefined): ForwarderEndpoint | undefined => {
  if (raw === undefined || raw === "" || !isForwarderUrl(raw)) return undefined
  try {
    const u = new URL(raw)
    const user = decodeURIComponent(u.username)
    const plus = user.indexOf("+")
    const agentId = (plus === -1 ? user : user.slice(0, plus)).toLowerCase()
    const secret = decodeURIComponent(u.password)
    const port = Number(u.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535 || secret === "") return undefined
    const host = u.hostname === "localhost" ? "127.0.0.1" : u.hostname.replace(/^\[|\]$/g, "")
    return { host, port, agentId, secret, isSession: isSessionSecret(secret) }
  } catch {
    return undefined
  }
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
  },
): Promise<MintedSession> => {
  const res = await controlRequest(endpoint, "POST", "/_scro/v1/sessions", {
    mode: req.mode,
    ...(req.label === undefined ? {} : { label: req.label }),
    ...(req.allowedCredentialIds === undefined ? {} : { allowed_credential_ids: req.allowedCredentialIds }),
    ...(req.ttlSeconds === undefined ? {} : { ttl_seconds: req.ttlSeconds }),
    ...(req.lease === true ? { lease: true } : {}),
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
