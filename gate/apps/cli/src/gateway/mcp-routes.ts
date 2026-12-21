/**
 * Loopback MCP & Two-Leg OAuth 2.1 routing, metadata rewriting, `enroll-intent`
 * posting, and progressive `SEP-2848` / `elicitation.url` helpers for
 * `scro gateway`.
 *
 * Keeps URLs consistent across RFC 9728 PRM, RFC 8414 AS metadata, and
 * RFC 9207 `iss` validation so harnesses outside `scro run` complete OAuth 2.1
 * over plain loopback HTTP without `HTTPS_PROXY` or a custom CA.
 */
import { createHash, randomBytes } from "node:crypto"
import { request as httpRequest } from "node:http"
import type { Socket } from "node:net"
import {
  attachMcpElicitationUrlHint,
  buildCompletedMcpTaskResponse,
  buildDeferredMcpTaskResponse,
  buildWorkingMcpTaskResponse,
  canDeferMcpTask,
  emptyMcpClientCapabilities,
  extractJsonRpcContent,
  extractMcpClientCapabilities,
  type McpClientCapabilities,
} from "@scro/core/mcp"
import { Option, Schema } from "effect"

const hostPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/

export const prmWellKnownPrefix = "/.well-known/oauth-protected-resource/"
export const asMetaWellKnownPrefix = "/.well-known/oauth-authorization-server/"

export const mcpEnrollIntentPath = "/v1/mcp/enroll-intent"

export type ParsedMcpGatewayRoute =
  | {
      readonly _tag: "Mcp"
      readonly kind: "mcp" | "oauth"
      readonly secret: string
      readonly host: string
      readonly port: number
      readonly hostPort: string
      readonly upstreamPath: string
    }
  | {
      readonly _tag: "WellKnownPRM"
      readonly secret: string
      readonly host: string
      readonly port: number
      readonly hostPort: string
      readonly resourcePath: string
      readonly upstreamPath: string
    }
  | {
      readonly _tag: "WellKnownAS"
      readonly secret: string
      readonly host: string
      readonly port: number
      readonly hostPort: string
      readonly upstreamPath: string
    }

const mcpOAuthPaths = new Set([
  "/register",
  "/authorize",
  "/token",
  "/oauth/callback",
  "/oauth/complete",
])

const parseHostPort = (raw: string): { readonly host: string; readonly port: number; readonly hostPort: string } | undefined => {
  if (raw === "" || raw.includes("@") || /\s/.test(raw)) return undefined
  const colon = raw.lastIndexOf(":")
  let host = raw.toLowerCase()
  let port = 443
  if (colon !== -1) {
    host = raw.slice(0, colon).toLowerCase()
    const portStr = raw.slice(colon + 1)
    if (!/^[1-9]\d{0,4}$/.test(portStr)) return undefined
    port = Number(portStr)
    if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined
  }
  if (!hostPattern.test(host)) return undefined
  return { host, port, hostPort: port === 443 ? host : `${host}:${port}` }
}

/**
 * Matches:
 * - `/.well-known/oauth-protected-resource/<secret>/mcp/<host>[:<port>][/<resourcePath>][?<q>]`
 * - `/.well-known/oauth-authorization-server/<secret>/mcp/<host>[:<port>][?<q>]`
 * - `/<secret>/mcp/<host>[:<port>][/<path>][?<q>]`
 *
 * Returns `undefined` when the URL is a classic gateway route.
 */
export const parseMcpGatewayRoute = (rawUrl: string): ParsedMcpGatewayRoute | undefined => {
  if (!rawUrl.startsWith("/")) return undefined
  const qIndex = rawUrl.indexOf("?")
  const rawPath = qIndex === -1 ? rawUrl : rawUrl.slice(0, qIndex)
  const rawQuery = qIndex === -1 ? "" : rawUrl.slice(qIndex)

  if (rawPath.startsWith(prmWellKnownPrefix)) {
    const rest = rawPath.slice(prmWellKnownPrefix.length)
    const parts = rest.split("/")
    // <secret>/mcp/<hostPort>[/<resourcePath...>]
    if (parts.length < 3 || parts[1] !== "mcp") return undefined
    const secret = parts[0] ?? ""
    const hp = parseHostPort(parts[2] ?? "")
    if (secret === "" || hp === undefined) return undefined
    const tail = parts.slice(3).join("/")
    const resourcePath = tail === "" ? "/mcp" : `/${tail}`
    return {
      _tag: "WellKnownPRM",
      secret,
      ...hp,
      resourcePath,
      upstreamPath:
        tail === ""
          ? `/.well-known/oauth-protected-resource${rawQuery}`
          : `/.well-known/oauth-protected-resource/${tail}${rawQuery}`,
    }
  }

  if (rawPath.startsWith(asMetaWellKnownPrefix)) {
    const rest = rawPath.slice(asMetaWellKnownPrefix.length)
    const parts = rest.split("/")
    if (parts.length < 3 || parts[1] !== "mcp") return undefined
    const secret = parts[0] ?? ""
    const hp = parseHostPort(parts[2] ?? "")
    if (secret === "" || hp === undefined) return undefined
    return {
      _tag: "WellKnownAS",
      secret,
      ...hp,
      upstreamPath: `/.well-known/oauth-authorization-server${rawQuery}`,
    }
  }

  const parts = rawPath.split("/")
  // ["", <secret>, "mcp", <hostPort>, ...tail]
  if (parts.length >= 4 && parts[2] === "mcp") {
    const secret = parts[1] ?? ""
    const hp = parseHostPort(parts[3] ?? "")
    if (secret === "" || hp === undefined) return undefined
    const tail = parts.slice(4).join("/")
    const pathname = tail === "" ? "/mcp" : `/${tail}`
    if (pathname === "/.well-known/oauth-authorization-server") {
      return {
        _tag: "WellKnownAS",
        secret,
        ...hp,
        upstreamPath: `/.well-known/oauth-authorization-server${rawQuery}`,
      }
    }
    if (
      pathname === "/.well-known/oauth-protected-resource" ||
      pathname.startsWith("/.well-known/oauth-protected-resource/")
    ) {
      const prmTail = pathname.slice("/.well-known/oauth-protected-resource".length)
      const resourcePath = prmTail === "" || prmTail === "/" ? "/mcp" : prmTail
      return {
        _tag: "WellKnownPRM",
        secret,
        ...hp,
        resourcePath,
        upstreamPath: `${pathname}${rawQuery}`,
      }
    }
    const kind = mcpOAuthPaths.has(pathname) || pathname.startsWith("/.well-known/oauth-") ? "oauth" : "mcp"
    return {
      _tag: "Mcp",
      kind,
      secret,
      ...hp,
      upstreamPath: `${pathname}${rawQuery}`,
    }
  }

  return undefined
}

/** Extracts the first path segment of any well-known or classic route for constant-time secret failure masking. */
export const firstSecretCandidate = (rawUrl: string): string | undefined => {
  if (!rawUrl.startsWith("/")) return undefined
  const rawPath = rawUrl.split("?")[0] ?? ""
  if (rawPath.startsWith(prmWellKnownPrefix)) return rawPath.slice(prmWellKnownPrefix.length).split("/")[0]
  if (rawPath.startsWith(asMetaWellKnownPrefix)) return rawPath.slice(asMetaWellKnownPrefix.length).split("/")[0]
  return rawPath.slice(1).split("/")[0]
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

/** Loopback origin base for one MCP host: `http://<reqHost>/<secret>/mcp/<hostPort>`. */
export const loopbackMcpBase = (reqHostHeader: string, secret: string, hostPort: string): string =>
  `http://${reqHostHeader}/${secret}/mcp/${hostPort}`

/** Rewrites an upstream `https://<hostPort><path>` URL onto `loopbackBase<path>` when origins match. */
export const rewriteUrlToLoopback = (rawUrl: string, targetHost: string, targetPort: number, loopbackBase: string): string => {
  const parsed = URL.parse(rawUrl)
  if (parsed === null || parsed.protocol !== "https:") return rawUrl
  const port = parsed.port === "" ? 443 : Number(parsed.port)
  if (parsed.hostname.toLowerCase() !== targetHost || port !== targetPort) return rawUrl
  return `${loopbackBase}${parsed.pathname}${parsed.search}${parsed.hash}`
}

/** Rewrites Leg 1 RFC 9728 Protected Resource Metadata onto the loopback gateway origin. */
export const rewriteProtectedResourceMetadata = (
  rawJson: string,
  reqHostHeader: string,
  secret: string,
  targetHost: string,
  targetPort: number,
  hostPort: string,
): string => {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return rawJson
  }
  if (!isRecord(parsed)) return rawJson
  const base = loopbackMcpBase(reqHostHeader, secret, hostPort)
  const out: Record<string, unknown> = { ...parsed }
  if (typeof parsed["resource"] === "string") {
    out["resource"] = rewriteUrlToLoopback(parsed["resource"], targetHost, targetPort, base)
  }
  if (Array.isArray(parsed["authorization_servers"])) {
    out["authorization_servers"] = parsed["authorization_servers"].map((entry) => {
      if (typeof entry !== "string") return entry
      const rewritten = rewriteUrlToLoopback(entry, targetHost, targetPort, base)
      return rewritten.endsWith("/") && !entry.endsWith("/") ? rewritten.slice(0, -1) : rewritten
    })
  }
  return JSON.stringify(out)
}

/** Rewrites Leg 1 RFC 8414 Authorization Server Metadata onto the loopback gateway origin. */
export const rewriteAuthServerMetadata = (
  rawJson: string,
  reqHostHeader: string,
  secret: string,
  targetHost: string,
  targetPort: number,
  hostPort: string,
): string => {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return rawJson
  }
  if (!isRecord(parsed)) return rawJson
  const base = loopbackMcpBase(reqHostHeader, secret, hostPort)
  const out: Record<string, unknown> = { ...parsed }
  for (const field of ["issuer", "authorization_endpoint", "token_endpoint", "registration_endpoint"]) {
    if (typeof parsed[field] === "string") {
      const rewritten = rewriteUrlToLoopback(parsed[field], targetHost, targetPort, base)
      out[field] = field === "issuer" && rewritten.endsWith("/") && !parsed[field].endsWith("/") ? rewritten.slice(0, -1) : rewritten
    }
  }
  return JSON.stringify(out)
}

/**
 * Rewrites `WWW-Authenticate: Bearer resource_metadata="https://<host>/..."`
 * onto `http://<reqHost>/.well-known/oauth-protected-resource/<secret>/mcp/<hostPort>...`
 * so Mode B harnesses follow RFC 9728 discovery over loopback without hitting the
 * upstream host directly.
 */
export const rewriteWwwAuthenticate = (
  header: string,
  reqHostHeader: string,
  secret: string,
  targetHost: string,
  targetPort: number,
  hostPort: string,
): string =>
  header.replace(/resource_metadata="([^"]+)"/i, (full, urlStr: string) => {
    const parsed = URL.parse(urlStr)
    if (parsed === null || parsed.protocol !== "https:") return full
    const port = parsed.port === "" ? 443 : Number(parsed.port)
    if (parsed.hostname.toLowerCase() !== targetHost || port !== targetPort) return full
    const prmSuffix = parsed.pathname.startsWith("/.well-known/oauth-protected-resource")
      ? parsed.pathname.slice("/.well-known/oauth-protected-resource".length)
      : ""
    const rewritten = `http://${reqHostHeader}/.well-known/oauth-protected-resource/${secret}/mcp/${hostPort}${prmSuffix}${parsed.search}`
    return `resource_metadata="${rewritten}"`
  })

/**
 * Rewrites `Location` on OAuth redirects (`/oauth/complete`, `/authorize`) so:
 * - RFC 9207 `iss=https://<hostPort>` becomes `iss=http://<reqHost>/<secret>/mcp/<hostPort>`,
 *   matching the rewritten AS metadata `issuer` verbatim.
 * - Any redirect pointing back to `https://<hostPort>/oauth/...` stays on loopback.
 */
export const rewriteOAuthLocation = (
  location: string,
  reqHostHeader: string,
  secret: string,
  targetHost: string,
  targetPort: number,
  hostPort: string,
): string => {
  const parsed = URL.parse(location)
  if (parsed === null) return location
  const base = loopbackMcpBase(reqHostHeader, secret, hostPort)
  const expectedIssuer = `https://${hostPort}`
  const iss = parsed.searchParams.get("iss")
  if (iss !== null) {
    const issParsed = URL.parse(iss)
    const issPort = issParsed === null ? 0 : issParsed.port === "" ? 443 : Number(issParsed.port)
    const matchesIssuer =
      iss === expectedIssuer ||
      (issParsed !== null && issParsed.protocol === "https:" && issParsed.hostname.toLowerCase() === targetHost && issPort === targetPort)
    if (matchesIssuer) {
      parsed.searchParams.set("iss", base)
    }
  }
  if (parsed.protocol === "https:") {
    const port = parsed.port === "" ? 443 : Number(parsed.port)
    if (parsed.hostname.toLowerCase() === targetHost && port === targetPort) {
      return `${base}${parsed.pathname}${parsed.search}${parsed.hash}`
    }
  }
  return parsed.toString()
}

export type EnrollIntentResult =
  | { readonly _tag: "Ok" }
  | { readonly _tag: "Error"; readonly status: number; readonly message: string }

/** Posts `POST https://scro.agent/v1/mcp/enroll-intent` over an already-opened proxy tunnel socket. */
export const postEnrollIntentOverSocket = (
  socket: Socket,
  host: string,
  userAgent: string,
  timeoutMillis = 15_000,
): Promise<EnrollIntentResult> =>
  new Promise<EnrollIntentResult>((resolve) => {
    let settled = false
    const done = (result: EnrollIntentResult) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      resolve(result)
    }
    const timer = setTimeout(
      () => done({ _tag: "Error", status: 503, message: "scro: POST /v1/mcp/enroll-intent timed out" }),
      timeoutMillis,
    )
    const payload = JSON.stringify({ host })
    const req = httpRequest(
      {
        method: "POST",
        path: mcpEnrollIntentPath,
        headers: {
          host: "scro.agent",
          "content-type": "application/json",
          "content-length": String(Buffer.byteLength(payload)),
          accept: "application/json",
          "user-agent": userAgent,
          connection: "close",
        },
        createConnection: () => socket,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        let size = 0
        res.on("data", (chunk: Buffer) => {
          size += chunk.length
          if (size <= 64 * 1024) chunks.push(chunk)
        })
        res.on("end", () => {
          const status = res.statusCode ?? 503
          if (status >= 200 && status < 300) {
            done({ _tag: "Ok" })
            return
          }
          const raw = Buffer.concat(chunks).toString("utf8")
          const errorShape = Schema.decodeUnknownOption(
            Schema.fromJsonString(Schema.Struct({ message: Schema.optional(Schema.String), error: Schema.optional(Schema.String) })),
          )(raw)
          const parsedMsg = Option.isSome(errorShape) ? (errorShape.value.message ?? errorShape.value.error) : undefined
          done({ _tag: "Error", status, message: parsedMsg ?? `scro: POST /v1/mcp/enroll-intent returned ${status}` })
        })
        res.on("error", (err: Error) =>
          done({ _tag: "Error", status: 503, message: `scro: POST /v1/mcp/enroll-intent failed: ${err.message}` }),
        )
      },
    )
    req.on("error", (err: Error) =>
      done({ _tag: "Error", status: 503, message: `scro: POST /v1/mcp/enroll-intent failed: ${err.message}` }),
    )
    req.end(payload)
  })

const verifiedApprovalIdPattern = /^apr_[A-Za-z0-9_-]{4,64}$/

const safeHttpUrl = (raw: string | undefined): string | undefined => {
  if (raw === undefined || raw === "") return undefined
  const parsed = URL.parse(raw)
  if (parsed === null || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) return undefined
  return parsed.toString()
}

/** Hashes a request `Authorization` header (or empty string when absent) for task scoping. */
export const hashAuthHeader = (authHeader: string | undefined): string =>
  createHash("sha256").update(authHeader ?? "").digest("hex")

/** Reports whether a raw JSON-RPC request body is an `initialize` call. */
export const isInitializeRequest = (rawJson: string): boolean => {
  try {
    const parsed: unknown = JSON.parse(rawJson)
    return isRecord(parsed) && parsed["method"] === "initialize"
  } catch {
    return false
  }
}

interface DeferredTaskEntry {
  readonly taskId: string
  readonly approvalId: string
  readonly host: string
  readonly port: number
  readonly sessionId: string
  readonly authSha256: string
  readonly upstreamPath: string
  readonly originalBody: Buffer
  readonly forwardHeaders: Record<string, string | Array<string>>
  readonly approvalUrl?: string
  readonly message: string
  status: "working" | "completed"
  inFlight?: Promise<{ readonly status: "working"; readonly message: string } | { readonly status: "completed" }> | undefined
  completedResult?: {
    readonly disposition: "approved-executed" | "denied-not-executed" | "approved-not-executed" | "execution-error" | "outcome-unknown"
    readonly isError: boolean
    readonly content: ReadonlyArray<unknown>
    readonly structuredContent?: unknown
  }
  readonly createdAt: number
}

const taskTtlMillis = 15 * 60_000
const maxDeferredTasks = 128

/**
 * Tracks per-client progressive MCP capabilities (`SEP-2848` tasks +
 * `actionable-denials`, `elicitation.url`) and deferred tasks held behind
 * pending `apr_…` approvals.
 */
export class McpGatewayExtensionState {
  private readonly capabilities = new Map<string, McpClientCapabilities>()
  private readonly tasks = new Map<string, DeferredTaskEntry>()

  setCapabilities(sessionKey: string, caps: McpClientCapabilities): void {
    if (this.capabilities.size > 512 && !this.capabilities.has(sessionKey)) {
      const oldest = this.capabilities.keys().next().value
      if (oldest !== undefined) this.capabilities.delete(oldest)
    }
    this.capabilities.set(sessionKey, caps)
  }

  recordCapabilities(sessionKey: string, rawJson: string): McpClientCapabilities {
    const prev = this.capabilities.get(sessionKey) ?? emptyMcpClientCapabilities
    const next = extractMcpClientCapabilities(rawJson, prev)
    this.setCapabilities(sessionKey, next)
    return next
  }

  capabilitiesFor(sessionKey: string): McpClientCapabilities {
    return this.capabilities.get(sessionKey) ?? emptyMcpClientCapabilities
  }

  private sweep(now = Date.now()): void {
    for (const [id, entry] of this.tasks) {
      if (now - entry.createdAt > taskTtlMillis) this.tasks.delete(id)
    }
  }

  /**
   * Transforms a pending `CallToolResult` (`isError: true` naming `apr_…`)
   * according to the client's negotiated capabilities.
   * Never emits `resultType: "task"` unless both `tasks` and `actionable-denials`
   * were explicitly advertised by the client.
   */
  maybeTransformPendingResponse(input: {
    readonly caps: McpClientCapabilities
    readonly rawResponse: string
    readonly rpcId: string | number | null
    readonly host: string
    readonly port: number
    readonly sessionId: string
    readonly authSha256: string
    readonly upstreamPath: string
    readonly originalBody: Buffer
    readonly forwardHeaders: Record<string, string | Array<string>>
    readonly gateOrigin?: string
    /** Approval ID from the proxy-authenticated `Scro-Approval-Id` header. */
    readonly verifiedApprovalId?: string
    /** Approval URL from the proxy-authenticated `Scro-Approval-Url` header. */
    readonly verifiedApprovalUrl?: string
  }): string {
    this.sweep()
    const approvalId =
      input.verifiedApprovalId !== undefined && verifiedApprovalIdPattern.test(input.verifiedApprovalId)
        ? input.verifiedApprovalId
        : undefined
    if (approvalId === undefined) return input.rawResponse
    let message = ""
    let isPendingError = false
    try {
      const parsed: unknown = JSON.parse(input.rawResponse)
      if (isRecord(parsed) && isRecord(parsed["result"]) && parsed["result"]["isError"] === true) {
        const content = parsed["result"]["content"]
        if (Array.isArray(content) && isRecord(content[0]) && typeof content[0]["text"] === "string") {
          message = content[0]["text"]
          isPendingError = true
        }
      }
    } catch {
      return input.rawResponse
    }
    if (!isPendingError) return input.rawResponse
    const validatedHeaderUrl = safeHttpUrl(input.verifiedApprovalUrl)
    const approvalUrl = input.caps.elicitationUrl
      ? (validatedHeaderUrl ?? (input.gateOrigin !== undefined ? `${input.gateOrigin.replace(/\/$/, "")}/approvals/${approvalId}` : undefined))
      : undefined

    if (canDeferMcpTask(input.caps)) {
      if (this.tasks.size >= maxDeferredTasks) {
        const oldest = this.tasks.keys().next().value
        if (oldest !== undefined) this.tasks.delete(oldest)
      }
      const taskId = `task_${randomBytes(12).toString("base64url")}`
      this.tasks.set(taskId, {
        taskId,
        approvalId,
        host: input.host,
        port: input.port,
        sessionId: input.sessionId,
        authSha256: input.authSha256,
        upstreamPath: input.upstreamPath,
        originalBody: Buffer.from(input.originalBody),
        forwardHeaders: { ...input.forwardHeaders },
        ...(approvalUrl === undefined ? {} : { approvalUrl }),
        message,
        status: "working",
        createdAt: Date.now(),
      })
      return buildDeferredMcpTaskResponse({
        rpcId: input.rpcId,
        taskId,
        approvalId,
        message,
        ...(approvalUrl === undefined ? {} : { approvalUrl }),
      })
    }

    if (approvalUrl !== undefined) {
      return attachMcpElicitationUrlHint(input.rawResponse, approvalUrl)
    }
    return input.rawResponse
  }

  /**
   * Handles a `tasks/get` request by replaying the original `tools/call` once
   * for completion when `apr_…` resolves, or returning `status: "working"` if
   * it is still pending. Scoped strictly to `(host, port, sessionId, authSha256)`.
   */
  async handleTasksGet(
    scope: { readonly host: string; readonly port: number; readonly sessionId: string; readonly authSha256: string },
    rpcId: string | number | null,
    taskId: string,
    replay: (entry: {
      readonly host: string
      readonly port: number
      readonly upstreamPath: string
      readonly body: Buffer
      readonly headers: Record<string, string | Array<string>>
    }) => Promise<{ readonly status: number; readonly body: string }>,
  ): Promise<string | undefined> {
    this.sweep()
    const entry = this.tasks.get(taskId)
    if (entry === undefined) return undefined
    if (
      entry.host !== scope.host ||
      entry.port !== scope.port ||
      entry.sessionId !== scope.sessionId ||
      entry.authSha256 !== scope.authSha256
    ) {
      return undefined
    }
    if (entry.status === "completed" && entry.completedResult !== undefined) {
      return buildCompletedMcpTaskResponse({
        rpcId,
        taskId,
        ...entry.completedResult,
      })
    }
    if (entry.inFlight === undefined) {
      entry.inFlight = replay({
        host: entry.host,
        port: entry.port,
        upstreamPath: entry.upstreamPath,
        body: entry.originalBody,
        headers: entry.forwardHeaders,
      })
        .then((res) => {
          const extracted = extractJsonRpcContent(res.body)
          const firstText = isRecord(extracted.content[0]) && typeof extracted.content[0]["text"] === "string" ? extracted.content[0]["text"] : ""
          if (extracted.isError && firstText.includes(entry.approvalId)) {
            const working: { readonly status: "working"; readonly message: string } = { status: "working", message: firstText }
            return working
          }
          const disposition = extracted.isError
            ? firstText.includes("scro: denied") || firstText.includes("was denied")
              ? "denied-not-executed"
              : "execution-error"
            : "approved-executed"
          entry.status = "completed"
          entry.completedResult = {
            disposition,
            isError: extracted.isError,
            content: extracted.content,
            ...(extracted.structuredContent === undefined ? {} : { structuredContent: extracted.structuredContent }),
          }
          const done: { readonly status: "completed" } = { status: "completed" }
          return done
        })
        .finally(() => {
          entry.inFlight = undefined
        })
    }
    const outcome = await entry.inFlight
    if (outcome.status === "working") {
      return buildWorkingMcpTaskResponse({
        rpcId,
        taskId,
        approvalId: entry.approvalId,
        message: outcome.message,
        ...(entry.approvalUrl === undefined ? {} : { approvalUrl: entry.approvalUrl }),
      })
    }
    if (entry.completedResult === undefined) return undefined
    return buildCompletedMcpTaskResponse({
      rpcId,
      taskId,
      ...entry.completedResult,
    })
  }
}
