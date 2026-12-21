/**
 * The loopback gateway server (`scro gateway`, `docs/design/loopback-gateway.md`).
 *
 * Accepts plain HTTP on `127.0.0.1` and `::1` at
 * `http://localhost:<port>/<gateway secret>/<host>[:<port>]/<path>[?<query>]`
 * and forwards each request through `HTTPS_PROXY` (either the proxy listener
 * over TLS or the local token forwarder over plain TCP) with inner TLS trusted
 * against the proxy CA alone. Follows no redirects; rewrites a `3xx` `Location`
 * targeting one of the token's hosts back onto the gateway.
 */
import { createHash, timingSafeEqual } from "node:crypto"
import { type FSWatcher, watch } from "node:fs"
import { readFile } from "node:fs/promises"
import { createServer as createHttpServer, type IncomingMessage, request as httpRequest, type Server, type ServerResponse } from "node:http"
import { connect as connectTcp, createServer as createNetServer, isIP, type Server as NetServer, type Socket } from "node:net"
import { basename, dirname } from "node:path"
import { connect as connectTls } from "node:tls"
import { Effect, Option, Schema } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import { isLoopbackHost, proxyUrlOf, readEnvFile } from "../keys/env-file"
import { keyPaths, TokenReply } from "../keys/wire"
import { adoptedListenersProblem, canBindIPv6Loopback, socketAddress } from "../socket-activation"
import { parseGatewayFile, readGatewayFile } from "./config"
import {
  type EnrollIntentResult,
  firstSecretCandidate,
  hashAuthHeader,
  isInitializeRequest,
  McpGatewayExtensionState,
  type ParsedMcpGatewayRoute,
  parseMcpGatewayRoute,
  postEnrollIntentOverSocket,
  rewriteAuthServerMetadata,
  rewriteOAuthLocation,
  rewriteProtectedResourceMetadata,
  rewriteWwwAuthenticate,
} from "./mcp-routes"
import {
  emptyMcpClientCapabilities,
  extractMcpClientCapabilities,
  extractMcpRpcId,
  type McpClientCapabilities,
  parseTasksGetRequest,
} from "@scro/core/mcp"

const connectTimeoutMillis = 15_000
/**
 * Adopted sockets get none of the http server's own timeouts: a connection on one closes when it has not sent a whole
 * request head this long after it opened or after its last response, however many bytes it sent.
 */
const defaultAdoptedHeadTimeoutMillis = 15_000
const maxAdoptedConnections = 512
const maxConnectHeadBytes = 16_384
const maxConnectErrorBytes = 32_768
const defaultRefreshCooldownMillis = 10_000
/**
 * How long a start waits for the token's hosts before the gateway listens without them. Setup waits 15 seconds for a
 * gateway that listens, and an unreachable proxy listener holds that read for at least as long.
 */
const defaultStartHostsWaitMillis = 5_000
/** The proxy process is older than `GET /v1/token`. */
const unsupportedText = "scro: the proxy process does not serve GET /v1/token; upgrade the scro VM to a release that serves it"
const defaultHostsTtlMillis = 60_000
const defaultWatchPollMillis = 2_000

const hopByHopHeaders = new Set([
  "connection",
  "expect",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
])

/** Constant-time string comparison via SHA-256 digests plus length equality. */
export const constantTimeEqual = (a: string, b: string): boolean => {
  const ha = createHash("sha256").update(a).digest()
  const hb = createHash("sha256").update(b).digest()
  return timingSafeEqual(ha, hb) && a.length === b.length
}

/** Valid upstream hostname: lowercase DNS name (as `CanonicalHost` in the proxy process). */
const hostPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/

export type ParsedGatewayTarget =
  | {
      readonly _tag: "Ok"
      readonly secret: string
      readonly host: string
      readonly port: number
      readonly upstreamPath: string
    }
  | { readonly _tag: "BadForm"; readonly reason: string }
  | { readonly _tag: "MissingSecret" }

/**
 * Parses a gateway request target `/<secret>/<host>[:<port>][/<path>][?<query>]`.
 * Rejects absolute-form URLs (not starting with `/`) and malformed host/port segments.
 */
export const parseGatewayTarget = (rawUrl: string): ParsedGatewayTarget => {
  if (!rawUrl.startsWith("/")) {
    return { _tag: "BadForm", reason: "scro: loopback gateway does not accept absolute-form requests" }
  }
  const qIndex = rawUrl.indexOf("?")
  const rawPath = qIndex === -1 ? rawUrl : rawUrl.slice(0, qIndex)
  const rawQuery = qIndex === -1 ? "" : rawUrl.slice(qIndex)
  const secondSlash = rawPath.indexOf("/", 1)
  const secret = secondSlash === -1 ? rawPath.slice(1) : rawPath.slice(1, secondSlash)
  if (secret === "") return { _tag: "MissingSecret" }
  if (secondSlash === -1) {
    return { _tag: "BadForm", reason: "scro: missing upstream host in path; use <base_url>/<host>/<path>" }
  }
  const thirdSlash = rawPath.indexOf("/", secondSlash + 1)
  const hostPort = thirdSlash === -1 ? rawPath.slice(secondSlash + 1) : rawPath.slice(secondSlash + 1, thirdSlash)
  const upstreamPathname = thirdSlash === -1 ? "/" : rawPath.slice(thirdSlash)
  if (hostPort === "" || hostPort.includes("@") || /\s/.test(hostPort)) {
    return { _tag: "BadForm", reason: "scro: invalid upstream host in path" }
  }
  const colon = hostPort.lastIndexOf(":")
  let host = hostPort.toLowerCase()
  let port = 443
  if (colon !== -1) {
    host = hostPort.slice(0, colon).toLowerCase()
    const portStr = hostPort.slice(colon + 1)
    if (!/^[1-9]\d{0,4}$/.test(portStr)) return { _tag: "BadForm", reason: "scro: invalid upstream port in path" }
    port = Number(portStr)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { _tag: "BadForm", reason: "scro: invalid upstream port in path" }
    }
  }
  if (!hostPattern.test(host)) {
    return { _tag: "BadForm", reason: "scro: invalid upstream host in path" }
  }
  return { _tag: "Ok", secret, host, port, upstreamPath: `${upstreamPathname}${rawQuery}` }
}

/** Canonicalizes a gateway upstream host string to `host:port` (defaulting to `:443`), or `undefined` if invalid. */
export const canonicalGatewayHost = (raw: string): string | undefined => {
  const trimmed = raw.trim().toLowerCase()
  if (trimmed === "" || trimmed.includes("@") || /\s/.test(trimmed)) return undefined
  const colon = trimmed.lastIndexOf(":")
  let host = trimmed
  let port = 443
  if (colon !== -1) {
    host = trimmed.slice(0, colon)
    const portStr = trimmed.slice(colon + 1)
    if (!/^[1-9]\d{0,4}$/.test(portStr)) return undefined
    port = Number(portStr)
    if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined
  }
  if (!hostPattern.test(host)) return undefined
  return `${host}:${port}`
}

/** Counts occurrences of header `targetLower` in `rawHeaders`. */
const countRawHeader = (rawHeaders: ReadonlyArray<string>, targetLower: string): number => {
  let count = 0
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if ((rawHeaders[i] ?? "").toLowerCase() === targetLower) count++
  }
  return count
}

/** Checks that the `Host` header is `localhost:<port>`, `127.0.0.1:<port>`, or `[::1]:<port>`. */
export const isAllowedGatewayHostHeader = (hostHeader: string | undefined, listenPort: number): boolean => {
  if (hostHeader === undefined) return false
  const lower = hostHeader.trim().toLowerCase()
  return lower === `localhost:${listenPort}` || lower === `127.0.0.1:${listenPort}` || lower === `[::1]:${listenPort}`
}

/**
 * Rewrites a `3xx` `Location` header onto the gateway when, resolved against the
 * upstream URL, it is `https:` with no userinfo and names one of `tokenHosts`
 * (matching host and port). Otherwise returns `location` unchanged
 * (`docs/design/loopback-gateway.md` §4.2 step 8).
 */
export const rewriteLocation = (
  location: string,
  upstreamHost: string,
  upstreamPort: number,
  upstreamPath: string,
  tokenHosts: ReadonlySet<string>,
  listenPort: number,
  secret: string,
): string => {
  const base = `https://${upstreamHost}${upstreamPort === 443 ? "" : `:${upstreamPort}`}${upstreamPath}`
  const resolved = URL.parse(location, base)
  if (resolved === null) return location
  if (resolved.protocol !== "https:") return location
  if (resolved.username !== "" || resolved.password !== "") return location
  const targetHost = resolved.hostname.toLowerCase()
  const targetPort = resolved.port === "" ? 443 : Number(resolved.port)
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) return location
  const canonical = `${targetHost}:${targetPort}`
  if (!tokenHosts.has(canonical) && !(targetPort === 443 && tokenHosts.has(targetHost))) return location
  const portPart = targetPort === 443 ? "" : `:${targetPort}`
  return `http://localhost:${listenPort}/${secret}/${targetHost}${portPart}${resolved.pathname}${resolved.search}${resolved.hash}`
}

/** Collects the unique canonical `host:port` entries of every `stored` credential in a `GET /v1/token` reply. */
export const hostsFromTokenReply = (reply: TokenReply): ReadonlySet<string> => {
  const hosts = new Set<string>()
  for (const cred of reply.credentials) {
    if (cred.status !== "stored") continue
    for (const host of cred.hosts ?? []) {
      const normalized = canonicalGatewayHost(host)
      if (normalized !== undefined) hosts.add(normalized)
    }
  }
  return hosts
}

/**
 * Builds an outgoing headers map from `rawHeaders`, stripping hop-by-hop headers
 * (including any listed in `Connection`), `Proxy-*`, and optionally `Host` or CORS headers.
 */
const filterHeaders = (
  rawHeaders: ReadonlyArray<string>,
  options: { readonly stripHost: boolean; readonly stripCors: boolean },
): Record<string, string | Array<string>> => {
  const connectionTokens = new Set<string>()
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = (rawHeaders[i] ?? "").toLowerCase()
    if (name === "connection") {
      for (const token of (rawHeaders[i + 1] ?? "").split(",")) {
        const t = token.trim().toLowerCase()
        if (t !== "") connectionTokens.add(t)
      }
    }
  }
  const out: Record<string, string | Array<string>> = {}
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const rawName = rawHeaders[i] ?? ""
    const name = rawName.toLowerCase()
    const value = rawHeaders[i + 1] ?? ""
    if (hopByHopHeaders.has(name) || connectionTokens.has(name) || name.startsWith("proxy-")) continue
    if (options.stripHost && name === "host") continue
    if (options.stripCors && (name.startsWith("access-control-") || name === "timing-allow-origin")) continue
    const prev = out[name]
    if (prev === undefined) out[name] = value
    else if (Array.isArray(prev)) prev.push(value)
    else out[name] = [prev, value]
  }
  return out
}

const sendPlain = (res: ServerResponse, status: number, text: string): void => {
  if (res.headersSent) {
    res.end()
    return
  }
  const body = text.endsWith("\n") ? text : `${text}\n`
  res.writeHead(status, {
    "content-type": "text/plain; charset=utf-8",
    "content-length": String(Buffer.byteLength(body)),
    "x-content-type-options": "nosniff",
    "cross-origin-resource-policy": "same-origin",
    // A refused request's connection closes, so a body sent slowly after the refusal holds no connection.
    ...(status >= 400 && status < 500 ? { connection: "close" } : {}),
  })
  res.end(body)
}

/** Extracts the first `scro:` line from a non-200 CONNECT response body, if present. */
const extractScroLine = (body: Buffer): string | undefined => {
  const [line = ""] = body.toString("utf8").split("\n")
  const text = line.trim()
  return /^scro: [\x20-\x7e]{1,400}$/.test(text) ? text : undefined
}

type ConnectResult =
  | { readonly _tag: "Connected"; readonly socket: Socket }
  | { readonly _tag: "Refused"; readonly status: number; readonly reason: string }
  | { readonly _tag: "Error"; readonly reason: string }

/** Checks whether a chunked-encoded HTTP body buffer ends with the `0\r\n\r\n` terminator. */
const hasChunkedTerminator = (body: Buffer): boolean => {
  if (body.length < 5) return false
  if (body.subarray(0, 5).equals(Buffer.from("0\r\n\r\n"))) return true
  return body.includes("\r\n0\r\n\r\n")
}

/**
 * Opens a `CONNECT` tunnel to `targetHost:targetPort` through `proxyUrl` (`https:`
 * proxy listener or loopback `http:` token forwarder), then upgrades the tunnel socket to
 * TLS verified against `proxyCaPem` alone.
 */
export const openProxyTunnel = (
  proxyUrl: URL,
  targetHost: string,
  targetPort: number,
  proxyCaPem: string,
  timeoutMillis = connectTimeoutMillis,
): Promise<ConnectResult> =>
  new Promise((resolve) => {
    const proxyIsTls = proxyUrl.protocol === "https:"
    if (!proxyIsTls && proxyUrl.protocol !== "http:") {
      resolve({ _tag: "Error", reason: `scro: unsupported proxy protocol ${proxyUrl.protocol}` })
      return
    }
    const proxyHost = proxyUrl.hostname.replace(/^\[(.*)\]$/, "$1")
    if (!proxyIsTls && !isLoopbackHost(proxyHost)) {
      resolve({ _tag: "Error", reason: "scro: plain http:// HTTPS_PROXY is allowed only for loopback (localhost, 127.0.0.1, [::1])" })
      return
    }
    const proxyPort = proxyUrl.port === "" ? (proxyIsTls ? 443 : 80) : Number(proxyUrl.port)
    const target = `${targetHost}:${targetPort}`
    const credentials = `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`
    const connectReq = [
      `CONNECT ${target} HTTP/1.1`,
      `Host: ${target}`,
      ...(proxyUrl.username !== "" || proxyUrl.password !== ""
        ? [`Proxy-Authorization: Basic ${Buffer.from(credentials).toString("base64")}`]
        : []),
      "",
      "",
    ].join("\r\n")

    const outerSocket: Socket = proxyIsTls
      ? connectTls({
          host: proxyHost,
          port: proxyPort,
          ...(isIP(proxyHost) === 0 ? { servername: proxyHost } : {}),
          // Pin the proxy listener to the proxy CA alone; never send the capability token to a public-CA MITM.
          ca: [proxyCaPem],
          rejectUnauthorized: true,
          ALPNProtocols: ["http/1.1"],
        })
      : connectTcp({ host: proxyHost, port: proxyPort })
    // Stays on for the socket's life: a proxy listener that hangs up before its TLS handshake ends makes the socket emit
    // `end`, where `finish` removes `onError`, then `error`, which with no listener ends the whole gateway process.
    outerSocket.on("error", () => undefined)

    let settled = false
    const chunks: Array<Buffer> = []
    let totalBytes = 0
    let headFound = false
    let tailBytes: Buffer = Buffer.alloc(0)
    let parsedNon200:
      | {
          readonly status: number
          readonly headEnd: number
          readonly expectedLen: number | undefined
          readonly chunked: boolean
        }
      | undefined
    const finish = (result: ConnectResult, keepSocket = false) => {
      if (settled) return
      settled = true
      outerSocket.setTimeout(0)
      outerSocket.removeListener("data", onData)
      outerSocket.removeListener("end", onEnd)
      outerSocket.removeListener("error", onError)
      if (!keepSocket) outerSocket.destroy()
      resolve(result)
    }

    const handleConnectResponse = (eof: boolean) => {
      if (!headFound) {
        if (totalBytes > maxConnectHeadBytes) {
          finish({ _tag: "Error", reason: "scro: proxy listener sent an oversized CONNECT response" })
          return
        }
        if (eof) {
          finish({ _tag: "Error", reason: "scro: proxy listener closed the connection before answering CONNECT" })
          return
        }
        return
      }

      if (parsedNon200 === undefined) {
        const buf = chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks)
        const headEnd = buf.indexOf("\r\n\r\n")
        if (headEnd < 0 || headEnd > maxConnectHeadBytes) {
          if (headEnd > maxConnectHeadBytes || buf.length > maxConnectHeadBytes) {
            finish({ _tag: "Error", reason: "scro: proxy listener sent an oversized CONNECT response" })
          } else if (eof) {
            finish({ _tag: "Error", reason: "scro: proxy listener closed the connection before answering CONNECT" })
          }
          return
        }
        const headLines = buf.subarray(0, headEnd).toString("latin1").split("\r\n")
        const statusMatch = /^HTTP\/1\.[01] (\d{3})(?: |$)/.exec(headLines[0] ?? "")
        if (statusMatch === null) {
          finish({ _tag: "Error", reason: "scro: proxy listener sent a malformed CONNECT response" })
          return
        }
        const status = Number(statusMatch[1])
        const rest = buf.subarray(headEnd + 4)

        if (status === 200) {
          outerSocket.pause()
          outerSocket.removeListener("data", onData)
          outerSocket.removeListener("end", onEnd)
          outerSocket.removeListener("error", onError)
          outerSocket.setTimeout(0)
          if (rest.length > 0) outerSocket.unshift(rest)
          const inner = connectTls({
            socket: outerSocket,
            servername: targetHost,
            // Step 6: trust the proxy CA alone. A blind-tunneled host presents its real cert, which fails here.
            ca: [proxyCaPem],
            rejectUnauthorized: true,
            ALPNProtocols: ["http/1.1"],
          })
          // Forward outer socket errors onto inner so no uncaught 'error' crashes the gateway.
          outerSocket.on("error", (err: Error) => {
            inner.destroy(err)
          })
          let tlsSettled = false
          const tlsDone = (result: ConnectResult) => {
            if (tlsSettled) return
            tlsSettled = true
            inner.setTimeout(0)
            if (result._tag !== "Connected") inner.destroy()
            settled = true
            resolve(result)
          }
          inner.setTimeout(timeoutMillis, () =>
            tlsDone({ _tag: "Error", reason: `scro: TLS handshake through proxy timed out for ${targetHost}` }),
          )
          inner.once("error", (err: Error) => {
            tlsDone({
              _tag: "Error",
              reason: `scro: upstream TLS for ${targetHost} failed against the proxy CA (${err.message})`,
            })
          })
          inner.once("secureConnect", () => tlsDone({ _tag: "Connected", socket: inner }))
          return
        }

        const chunked = headLines.some((l) => /^transfer-encoding:.*\bchunked\b/i.test(l))
        const clHeader = headLines.find((l) => /^content-length:/i.test(l))
        const clValue = clHeader === undefined ? undefined : clHeader.slice(clHeader.indexOf(":") + 1).trim()
        const rawLen = clValue !== undefined && /^\d{1,6}$/.test(clValue) ? Number(clValue) : undefined
        const maxBody = Math.max(0, maxConnectErrorBytes - (headEnd + 4))
        const expectedLen = rawLen === undefined ? undefined : Math.min(rawLen, maxBody)
        parsedNon200 = { status, headEnd, expectedLen, chunked }
      }

      // Non-200 CONNECT response: wait for Content-Length, chunked terminator, EOF, or cap before concatenating body.
      const { status, headEnd, expectedLen, chunked } = parsedNon200
      const bodyBytesReceived = totalBytes - (headEnd + 4)
      if (!eof && totalBytes < maxConnectErrorBytes) {
        if (chunked) {
          const buf = chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks)
          if (!hasChunkedTerminator(buf.subarray(headEnd + 4))) return
        } else if (expectedLen !== undefined) {
          if (bodyBytesReceived < expectedLen) return
        } else {
          return
        }
      }

      const buf = chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks)
      const rest = buf.subarray(headEnd + 4, Math.min(buf.length, maxConnectErrorBytes))
      const rawBody = expectedLen === undefined ? rest : rest.subarray(0, expectedLen)
      // For chunked bodies, strip framing lines when looking for the first `scro:` line.
      const body = chunked
        ? Buffer.from(
            rawBody
              .toString("utf8")
              .split(/\r?\n/)
              .find((l) => l.trim().startsWith("scro:")) ?? "",
            "utf8",
          )
        : rawBody
      const scroLine = extractScroLine(body)
      finish({
        _tag: "Refused",
        status,
        reason: scroLine ?? `scro: proxy listener refused CONNECT with ${status}`,
      })
    }

    const onData = (chunk: Buffer) => {
      chunks.push(chunk)
      totalBytes += chunk.length
      if (!headFound) {
        const probe = tailBytes.length > 0 ? Buffer.concat([tailBytes, chunk]) : chunk
        if (probe.includes("\r\n\r\n")) {
          headFound = true
        } else {
          tailBytes = probe.length > 3 ? probe.subarray(probe.length - 3) : probe
        }
      }
      handleConnectResponse(false)
    }
    const onEnd = () => handleConnectResponse(true)
    const onError = (err: Error) => {
      finish({ _tag: "Error", reason: `scro: could not reach proxy at ${proxyUrl.host}: ${err.message}` })
    }

    outerSocket.setTimeout(timeoutMillis, () => {
      finish({ _tag: "Error", reason: `scro: proxy at ${proxyUrl.host} did not answer CONNECT` })
    })
    outerSocket.on("error", onError)
    outerSocket.on("data", onData)
    outerSocket.on("end", onEnd)
    outerSocket.once(proxyIsTls ? "secureConnect" : "connect", () => {
      outerSocket.write(connectReq)
    })
  })

export type TokenFetchResult =
  | { readonly _tag: "Ok"; readonly hosts: ReadonlySet<string> }
  | { readonly _tag: "Unsupported" }
  | { readonly _tag: "Error"; readonly status: number; readonly message: string }

/**
 * Fetches `GET /v1/token` on `scro.agent:443` through `openProxyTunnel`,
 * pinning both outer and inner TLS strictly to `proxyCaPem` alone.
 */
export const fetchTokenHostsViaTunnel = async (
  proxyUrl: URL,
  proxyCaPem: string,
  host = "scro.agent",
): Promise<TokenFetchResult> => {
  const tunnel = await openProxyTunnel(proxyUrl, host, 443, proxyCaPem)
  if (tunnel._tag === "Refused") {
    return { _tag: "Error", status: tunnel.status, message: tunnel.reason }
  }
  if (tunnel._tag === "Error") {
    return { _tag: "Error", status: 503, message: tunnel.reason }
  }
  return new Promise<TokenFetchResult>((resolve) => {
    let settled = false
    const done = (result: TokenFetchResult) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      tunnel.socket.destroy()
      resolve(result)
    }
    const timer = setTimeout(
      () => done({ _tag: "Error", status: 503, message: "scro: GET /v1/token timed out" }),
      connectTimeoutMillis,
    )
    const req = httpRequest(
      {
        method: "GET",
        path: keyPaths.token,
        headers: {
          host,
          accept: "application/json",
          "user-agent": `scro-cli/${packageJson.version}`,
          connection: "close",
        },
        createConnection: () => tunnel.socket,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        let size = 0
        res.on("data", (chunk: Buffer) => {
          size += chunk.length
          if (size > 1024 * 1024) {
            done({ _tag: "Error", status: 502, message: "scro: GET /v1/token reply too large" })
            return
          }
          chunks.push(chunk)
        })
        res.on("end", () => {
          const status = res.statusCode ?? 503
          if (status === 404) {
            done({ _tag: "Unsupported" })
            return
          }
          const raw = Buffer.concat(chunks).toString("utf8")
          if (status === 200) {
            const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(TokenReply))(raw)
            if (Option.isSome(decoded)) {
              done({ _tag: "Ok", hosts: hostsFromTokenReply(decoded.value) })
              return
            }
            done({ _tag: "Error", status: 502, message: "scro: GET /v1/token returned malformed JSON" })
            return
          }
          const errorShape = Schema.decodeUnknownOption(
            Schema.fromJsonString(Schema.Struct({ message: Schema.optional(Schema.String), error: Schema.optional(Schema.String) })),
          )(raw)
          const parsedMsg = Option.isSome(errorShape) ? (errorShape.value.message ?? errorShape.value.error) : undefined
          const fallback = raw.trim().split("\n")[0] ?? ""
          const message = parsedMsg ?? (fallback !== "" ? fallback : `scro: GET /v1/token returned ${status}`)
          done({ _tag: "Error", status, message })
        })
        res.on("error", (err: Error) =>
          done({ _tag: "Error", status: 503, message: `scro: GET /v1/token failed: ${err.message}` }),
        )
      },
    )
    req.on("error", (err: Error) =>
      done({ _tag: "Error", status: 503, message: `scro: GET /v1/token failed: ${err.message}` }),
    )
    req.end()
  })
}

export interface GatewayServerOptions {
  readonly agent: string
  readonly port: number
  readonly secret: string
  readonly displayGatewayFile: string
  readonly gatewayFilePath?: string
  readonly envFilePath?: string
  readonly caFilePath?: string
  readonly proxyUrl: URL
  readonly proxyCaPem: string
  readonly fetchTokenHosts: () => Promise<TokenFetchResult>
  readonly refreshCooldownMillis?: number
  readonly hostsTtlMillis?: number
  readonly startHostsWaitMillis?: number
  readonly watchPollMillis?: number
  readonly onEnvProxyChanged?: () => void
  /** Bind `127.0.0.1` only when true (useful in tests with ephemeral port 0). */
  readonly ipv4Only?: boolean
  /** Inherited listening socket fds from systemd or launchd socket activation; when non-empty, the server adopts them and never binds ports itself. */
  readonly listenFds?: ReadonlyArray<number>
  /** How long a connection on an adopted socket has to send a whole request head, from its start or its last response. */
  readonly adoptedHeadTimeoutMillis?: number
  /** The setup command a refusal names, such as `scro setup gateway --agent box1`. */
  readonly setupCommand?: string
  /** Optional gate UI origin used only when a client advertises `elicitation.url`. */
  readonly gateOrigin?: string
  /** Optional override for posting `POST /v1/mcp/enroll-intent` (defaults to `scro.agent` over `openProxyTunnel`). */
  readonly enrollIntent?: (host: string) => Promise<EnrollIntentResult>
  /** Optional override for opening CONNECT tunnels (used in unit tests). */
  readonly openTunnel?: typeof openProxyTunnel
}

export interface RunningGateway {
  readonly port: number
  readonly close: () => Promise<void>
}

const normalizeHostSet = (hosts: ReadonlySet<string>): ReadonlySet<string> => {
  const out = new Set<string>()
  for (const h of hosts) {
    const canonical = canonicalGatewayHost(h)
    if (canonical !== undefined) out.add(canonical)
  }
  return out
}

/**
 * Starts the loopback gateway HTTP server(s) on `127.0.0.1` and (when available) `::1`.
 * Fails if `GET /v1/token` returns 404 (older proxy process) within `startHostsWaitMillis`.
 */
export const startGatewayServer = async (options: GatewayServerOptions): Promise<RunningGateway> => {
  // Refuse handed sockets that are not loopback at the port before any other work (docs/design/loopback-gateway.md §4.5).
  if (options.listenFds !== undefined && options.listenFds.length > 0) {
    const handed = await Promise.all(options.listenFds.map(socketAddress))
    const problem = adoptedListenersProblem(handed, options.port, await canBindIPv6Loopback())
    if (problem !== undefined) {
      const setupCommand = options.setupCommand ?? "scro setup gateway"
      throw new Error(
        problem._tag === "NotLoopback"
          ? `scro: refused to start: the service manager handed over ${problem.handed}, not ${problem.expected}, so another process held the port when the gateway loaded and may have received the gateway secret. Stop that process, then run ${setupCommand} --new-secret`
          : `scro: refused to start: the service manager handed over no [::1]:${options.port} socket, so another process could take that address. Run ${setupCommand} again`,
      )
    }
  }
  const cooldownMillis = options.refreshCooldownMillis ?? defaultRefreshCooldownMillis
  const hostsTtlMillis = options.hostsTtlMillis ?? defaultHostsTtlMillis
  let currentSecret: string | undefined = options.secret
  let tokenHosts: ReadonlySet<string> = new Set()
  let hasLoadedHosts = false
  let lastFetchError: { readonly status: number; readonly message: string } | undefined
  let lastRefreshAt = 0
  let inFlightRefresh: Promise<TokenFetchResult> | undefined

  const refreshHosts = async (): Promise<TokenFetchResult> => {
    if (inFlightRefresh !== undefined) return inFlightRefresh
    inFlightRefresh = options
      .fetchTokenHosts()
      .then((result) => {
        lastRefreshAt = Date.now()
        if (result._tag === "Ok") {
          tokenHosts = normalizeHostSet(result.hosts)
          hasLoadedHosts = true
          lastFetchError = undefined
        } else if (result._tag === "Error") {
          lastFetchError = { status: result.status, message: result.message }
        } else {
          lastFetchError = { status: 503, message: unsupportedText }
        }
        return result
      })
      .finally(() => {
        inFlightRefresh = undefined
      })
    return inFlightRefresh
  }

  // Initial host read at startup (§4.3).
  let startWait: ReturnType<typeof setTimeout> | undefined
  const initial = await Promise.race([
    refreshHosts(),
    new Promise<undefined>((resolve) => {
      startWait = setTimeout(() => resolve(undefined), options.startHostsWaitMillis ?? defaultStartHostsWaitMillis)
    }),
  ])
  clearTimeout(startWait)
  if (initial?._tag === "Unsupported") {
    throw new Error(unsupportedText)
  }

  let actualPort = options.port
  const activeUpstreamSockets = new Set<Socket>()
  const activeClientSockets = new Set<Socket>()
  const mcpExt = new McpGatewayExtensionState()
  const enrolledHosts = new Map<string, number>()
  const enrollCacheTtlMillis = 10 * 60_000
  const maxBufferedMcpBytes = 128 * 1024

  const openTunnel = options.openTunnel ?? openProxyTunnel
  const defaultEnrollIntent = async (host: string): Promise<EnrollIntentResult> => {
    const tunnel = await openTunnel(options.proxyUrl, "scro.agent", 443, options.proxyCaPem)
    if (tunnel._tag === "Refused") return { _tag: "Error", status: tunnel.status, message: tunnel.reason }
    if (tunnel._tag === "Error") return { _tag: "Error", status: 503, message: tunnel.reason }
    return postEnrollIntentOverSocket(tunnel.socket, host, `scro-cli/${packageJson.version}`, connectTimeoutMillis)
  }
  const enrollHost = options.enrollIntent ?? defaultEnrollIntent

  type ReadBodyResult =
    | { readonly _tag: "Complete"; readonly body: Buffer }
    | { readonly _tag: "Overflow"; readonly prefix: Buffer }
    | { readonly _tag: "Error" }

  const readRequestBodyBounded = (req: IncomingMessage, limit: number): Promise<ReadBodyResult> =>
    new Promise((resolve) => {
      const chunks: Array<Buffer> = []
      let total = 0
      let settled = false
      const cleanup = () => {
        req.removeListener("data", onData)
        req.removeListener("end", onEnd)
        req.removeListener("error", onError)
      }
      const onData = (chunk: Buffer) => {
        if (settled) return
        chunks.push(chunk)
        total += chunk.length
        if (total > limit) {
          settled = true
          req.pause()
          cleanup()
          resolve({ _tag: "Overflow", prefix: Buffer.concat(chunks) })
        }
      }
      const onEnd = () => {
        if (settled) return
        settled = true
        cleanup()
        resolve({ _tag: "Complete", body: Buffer.concat(chunks) })
      }
      const onError = () => {
        if (settled) return
        settled = true
        cleanup()
        resolve({ _tag: "Error" })
      }
      req.on("data", onData)
      req.on("end", onEnd)
      req.on("error", onError)
      req.resume()
    })

  const sendJson = (res: ServerResponse, status: number, body: string, headers: Record<string, string | Array<string>> = {}): void => {
    if (res.headersSent) {
      res.end()
      return
    }
    res.writeHead(status, {
      ...headers,
      "content-type": "application/json",
      "content-length": String(Buffer.byteLength(body)),
      "x-content-type-options": "nosniff",
      "cross-origin-resource-policy": "same-origin",
      "cache-control": "no-store",
    })
    res.end(body)
  }

  const doBufferedMcpCall = async (input: {
    readonly host: string
    readonly port: number
    readonly upstreamPath: string
    readonly body: Buffer
    readonly headers: Record<string, string | Array<string>>
  }): Promise<{ readonly status: number; readonly body: string }> => {
    const tunnel = await openTunnel(options.proxyUrl, input.host, input.port, options.proxyCaPem)
    if (tunnel._tag !== "Connected") {
      return { status: 502, body: JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32001, message: tunnel.reason } }) }
    }
    return new Promise((resolve) => {
      activeUpstreamSockets.add(tunnel.socket)
      const done = (status: number, body: string) => {
        activeUpstreamSockets.delete(tunnel.socket)
        tunnel.socket.destroy()
        resolve({ status, body })
      }
      const req = httpRequest(
        {
          method: "POST",
          path: input.upstreamPath,
          headers: {
            ...input.headers,
            host: input.port === 443 ? input.host : `${input.host}:${input.port}`,
            "content-length": String(input.body.length),
            connection: "close",
          },
          createConnection: () => tunnel.socket,
        },
        (upstreamRes) => {
          const chunks: Array<Buffer> = []
          let size = 0
          upstreamRes.on("data", (chunk: Buffer) => {
            size += chunk.length
            if (size <= maxBufferedMcpBytes) chunks.push(chunk)
          })
          upstreamRes.on("end", () => done(upstreamRes.statusCode ?? 502, Buffer.concat(chunks).toString("utf8")))
          upstreamRes.on("error", (err: Error) =>
            done(502, JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32001, message: err.message } })),
          )
        },
      )
      req.on("error", (err: Error) =>
        done(502, JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32001, message: err.message } })),
      )
      req.end(input.body)
    })
  }

  const handleMcpRoute = async (req: IncomingMessage, res: ServerResponse, route: ParsedMcpGatewayRoute): Promise<void> => {
    if (currentSecret === undefined || !constantTimeEqual(route.secret, currentSecret)) {
      sendPlain(
        res,
        403,
        `scro: this gateway takes its secret as the first path segment; the base URL is in ${options.displayGatewayFile}`,
      )
      return
    }
    const reqHostHeader = (req.headers.host ?? `localhost:${actualPort}`).trim()
    const canonicalTarget = `${route.host}:${route.port}`
    const now = Date.now()
    const stale = hasLoadedHosts && now - lastRefreshAt >= hostsTtlMillis
    if (!hasLoadedHosts || !tokenHosts.has(canonicalTarget) || stale) {
      if (stale || now - lastRefreshAt >= cooldownMillis) {
        await refreshHosts()
      }
    }
    if (!tokenHosts.has(canonicalTarget)) {
      const lastEnroll = enrolledHosts.get(canonicalTarget)
      if (lastEnroll === undefined || now - lastEnroll >= enrollCacheTtlMillis) {
        const enrolled = await enrollHost(route.hostPort)
        if (enrolled._tag === "Error") {
          const msg = enrolled.message.startsWith("scro:") ? enrolled.message : `scro: ${enrolled.message}`
          sendPlain(res, enrolled.status === 407 ? 502 : enrolled.status, msg)
          return
        }
        enrolledHosts.set(canonicalTarget, now)
      }
    }

    const upstreamHeaders = filterHeaders(req.rawHeaders, { stripHost: true, stripCors: false })
    upstreamHeaders["host"] = route.hostPort
    upstreamHeaders["connection"] = "close"

    const rawSessionId = req.headers["mcp-session-id"]
    const sessionId = typeof rawSessionId === "string" ? rawSessionId : ""
    const authSha256 = hashAuthHeader(req.headers["authorization"])
    const capKey = sessionId !== "" ? `${route.hostPort}|${sessionId}` : undefined
    let bufferedReqBody: Buffer | undefined
    let overflowPrefix: Buffer | undefined
    let isInitReq = false
    let initCaps: McpClientCapabilities | undefined
    let activeCaps: McpClientCapabilities = capKey !== undefined ? mcpExt.capabilitiesFor(capKey) : emptyMcpClientCapabilities

    if (route._tag === "Mcp" && route.kind === "mcp" && req.method === "POST") {
      const clHeader = req.headers["content-length"]
      const clNum = clHeader === undefined ? undefined : Number(clHeader)
      const shouldBuffer = clNum === undefined || (Number.isFinite(clNum) && clNum >= 0 && clNum <= maxBufferedMcpBytes)
      if (shouldBuffer) {
        const readRes = await readRequestBodyBounded(req, maxBufferedMcpBytes)
        if (readRes._tag === "Error") {
          sendPlain(res, 400, "scro: failed to read MCP request body")
          return
        }
        if (readRes._tag === "Overflow") {
          overflowPrefix = readRes.prefix
        } else {
          bufferedReqBody = readRes.body
          const reqText = bufferedReqBody.toString("utf8")
          isInitReq = isInitializeRequest(reqText)
          if (isInitReq) {
            initCaps = extractMcpClientCapabilities(reqText, emptyMcpClientCapabilities)
            activeCaps = initCaps
          } else if (capKey !== undefined) {
            activeCaps = extractMcpClientCapabilities(reqText, mcpExt.capabilitiesFor(capKey))
          } else {
            activeCaps = extractMcpClientCapabilities(reqText, emptyMcpClientCapabilities)
          }
          const taskGet = parseTasksGetRequest(reqText)
          if (taskGet !== undefined) {
            const taskReply = await mcpExt.handleTasksGet(
              { host: route.host, port: route.port, sessionId, authSha256 },
              taskGet.rpcId,
              taskGet.taskId,
              doBufferedMcpCall,
            )
            if (taskReply !== undefined) {
              sendJson(res, 200, taskReply)
              return
            }
          }
        }
      }
    }

    const rewriteMeta = route._tag === "WellKnownPRM" || route._tag === "WellKnownAS"
    const shouldInspectMcpResponse =
      route._tag === "Mcp" &&
      route.kind === "mcp" &&
      req.method === "POST" &&
      bufferedReqBody !== undefined &&
      ((activeCaps.tasks && activeCaps.actionableDenials) || activeCaps.elicitationUrl)

    const methodUpper = (req.method ?? "").toUpperCase()
    const canRetryAfterReenroll =
      overflowPrefix === undefined &&
      (methodUpper === "GET" ||
        methodUpper === "HEAD" ||
        methodUpper === "OPTIONS" ||
        methodUpper === "DELETE" ||
        bufferedReqBody !== undefined)

    const attemptUpstream = async (allowEnrollRetry: boolean): Promise<void> => {
      const tunnel = await openTunnel(options.proxyUrl, route.host, route.port, options.proxyCaPem)
      if (tunnel._tag === "Refused" || tunnel._tag === "Error") {
        if (allowEnrollRetry && canRetryAfterReenroll && !tokenHosts.has(canonicalTarget) && enrolledHosts.has(canonicalTarget)) {
          enrolledHosts.delete(canonicalTarget)
          const reenrolled = await enrollHost(route.hostPort)
          if (reenrolled._tag === "Ok") {
            enrolledHosts.set(canonicalTarget, Date.now())
            await attemptUpstream(false)
            return
          }
          const msg = reenrolled.message.startsWith("scro:") ? reenrolled.message : `scro: ${reenrolled.message}`
          sendPlain(res, reenrolled.status === 407 ? 502 : reenrolled.status, msg)
          return
        }
        sendPlain(res, 502, tunnel.reason)
        return
      }

      let retryNeeded = false
      await new Promise<void>((resolveReq) => {
        let finished = false
        activeUpstreamSockets.add(tunnel.socket)
        const done = () => {
          if (finished) return
          finished = true
          activeUpstreamSockets.delete(tunnel.socket)
          res.removeListener("close", onResClose)
          resolveReq()
        }
        if (bufferedReqBody !== undefined) {
          upstreamHeaders["content-length"] = String(bufferedReqBody.length)
          delete upstreamHeaders["transfer-encoding"]
        }
        const upstreamReq = httpRequest(
          {
            method: req.method,
            path: route.upstreamPath,
            headers: upstreamHeaders,
            createConnection: () => tunnel.socket,
          },
          (upstreamRes) => {
            const status = upstreamRes.statusCode ?? 502
            if (
              status === 403 &&
              allowEnrollRetry &&
              !tokenHosts.has(canonicalTarget) &&
              enrolledHosts.has(canonicalTarget)
            ) {
              enrolledHosts.delete(canonicalTarget)
              if (canRetryAfterReenroll) {
                retryNeeded = true
                upstreamRes.resume()
                tunnel.socket.destroy()
                done()
                return
              }
            }
            const outHeaders = filterHeaders(upstreamRes.rawHeaders, { stripHost: false, stripCors: true })
            const rawApprovalId = outHeaders["scro-approval-id"]
            const verifiedApprovalId = typeof rawApprovalId === "string" ? rawApprovalId : undefined
            const rawApprovalUrl = outHeaders["scro-approval-url"]
            const verifiedApprovalUrl = typeof rawApprovalUrl === "string" ? rawApprovalUrl : undefined
            delete outHeaders["scro-approval-id"]
            delete outHeaders["scro-approval-url"]
            outHeaders["cross-origin-resource-policy"] = "same-origin"
            if (outHeaders["x-content-type-options"] === undefined) {
              outHeaders["x-content-type-options"] = "nosniff"
            }
            const respSessionId = outHeaders["mcp-session-id"]
            if (isInitReq && initCaps !== undefined) {
              const targetSession =
                typeof respSessionId === "string" && respSessionId !== ""
                  ? respSessionId
                  : sessionId
              if (targetSession !== "") {
                mcpExt.setCapabilities(`${route.hostPort}|${targetSession}`, initCaps)
              }
            }
            if (outHeaders["www-authenticate"] !== undefined) {
              const rawAuth = Array.isArray(outHeaders["www-authenticate"])
                ? outHeaders["www-authenticate"][0]
                : outHeaders["www-authenticate"]
              if (rawAuth !== undefined) {
                outHeaders["www-authenticate"] = rewriteWwwAuthenticate(
                  rawAuth,
                  reqHostHeader,
                  route.secret,
                  route.host,
                  route.port,
                  route.hostPort,
                )
              }
            }
            if (status >= 300 && status < 400 && outHeaders["location"] !== undefined) {
              const loc = Array.isArray(outHeaders["location"]) ? outHeaders["location"][0] : outHeaders["location"]
              if (loc !== undefined) {
                outHeaders["location"] = rewriteOAuthLocation(
                  loc,
                  reqHostHeader,
                  route.secret,
                  route.host,
                  route.port,
                  route.hostPort,
                )
              }
            }
            const contentTypeHeader = outHeaders["content-type"]
            const contentType = Array.isArray(contentTypeHeader) ? (contentTypeHeader[0] ?? "") : (contentTypeHeader ?? "")
            const isJson = contentType.toLowerCase().includes("application/json")
            const isSse = contentType.toLowerCase().includes("text/event-stream")

            if (!isSse && (rewriteMeta || (shouldInspectMcpResponse && status === 200 && isJson))) {
              const chunks: Array<Buffer> = []
              let size = 0
              let overflow = false
              upstreamRes.on("data", (chunk: Buffer) => {
                if (overflow) {
                  if (res.headersSent) res.write(chunk)
                  return
                }
                size += chunk.length
                if (size > maxBufferedMcpBytes) {
                  overflow = true
                  delete outHeaders["content-length"]
                  res.writeHead(status, outHeaders)
                  res.flushHeaders()
                  for (const c of chunks) res.write(c)
                  res.write(chunk)
                  return
                }
                chunks.push(chunk)
              })
              upstreamRes.on("end", () => {
                if (overflow) {
                  res.end()
                } else {
                  let text = Buffer.concat(chunks).toString("utf8")
                  if (route._tag === "WellKnownPRM" && status === 200 && isJson) {
                    text = rewriteProtectedResourceMetadata(text, reqHostHeader, route.secret, route.host, route.port, route.hostPort)
                  } else if (route._tag === "WellKnownAS" && status === 200 && isJson) {
                    text = rewriteAuthServerMetadata(text, reqHostHeader, route.secret, route.host, route.port, route.hostPort)
                  } else if (shouldInspectMcpResponse && bufferedReqBody !== undefined && status === 200 && isJson) {
                    const effectiveSessionId =
                      typeof respSessionId === "string" && respSessionId !== "" ? respSessionId : sessionId
                    text = mcpExt.maybeTransformPendingResponse({
                      caps: activeCaps,
                      rawResponse: text,
                      rpcId: extractMcpRpcId(bufferedReqBody),
                      host: route.host,
                      port: route.port,
                      sessionId: effectiveSessionId,
                      authSha256,
                      upstreamPath: route.upstreamPath,
                      originalBody: bufferedReqBody,
                      forwardHeaders: upstreamHeaders,
                      ...(options.gateOrigin === undefined ? {} : { gateOrigin: options.gateOrigin }),
                      ...(verifiedApprovalId === undefined ? {} : { verifiedApprovalId }),
                      ...(verifiedApprovalUrl === undefined ? {} : { verifiedApprovalUrl }),
                    })
                  }
                  delete outHeaders["transfer-encoding"]
                  outHeaders["content-length"] = String(Buffer.byteLength(text))
                  res.writeHead(status, outHeaders)
                  res.end(text)
                }
                tunnel.socket.destroy()
                done()
              })
              upstreamRes.on("error", () => {
                tunnel.socket.destroy()
                res.destroy()
                done()
              })
              return
            }

            res.writeHead(status, outHeaders)
            res.flushHeaders()
            upstreamRes.pipe(res)
            upstreamRes.on("end", () => {
              tunnel.socket.destroy()
              done()
            })
            upstreamRes.on("error", () => {
              tunnel.socket.destroy()
              res.destroy()
              done()
            })
          },
        )

        const onResClose = () => {
          if (!res.writableEnded) {
            upstreamReq.destroy()
            tunnel.socket.destroy()
            done()
          }
        }
        res.on("close", onResClose)
        upstreamReq.on("error", (err: Error) => {
          tunnel.socket.destroy()
          sendPlain(res, 502, `scro: upstream request to ${route.host} failed: ${err.message}`)
          done()
        })
        req.on("aborted", () => {
          upstreamReq.destroy()
          tunnel.socket.destroy()
          done()
        })
        if (bufferedReqBody !== undefined) upstreamReq.end(bufferedReqBody)
        else {
          if (overflowPrefix !== undefined) upstreamReq.write(overflowPrefix)
          if (req.readableEnded) upstreamReq.end()
          else req.pipe(upstreamReq)
        }
      })

      if (retryNeeded) {
        const reenrolled = await enrollHost(route.hostPort)
        if (reenrolled._tag === "Error") {
          const msg = reenrolled.message.startsWith("scro:") ? reenrolled.message : `scro: ${reenrolled.message}`
          sendPlain(res, reenrolled.status === 407 ? 502 : reenrolled.status, msg)
          return
        }
        enrolledHosts.set(canonicalTarget, Date.now())
        await attemptUpstream(false)
      }
    }

    await attemptUpstream(true)
  }
  const adoptedHeadTimeoutMillis = options.adoptedHeadTimeoutMillis ?? defaultAdoptedHeadTimeoutMillis
  // Data does not reset a head deadline, so a connection that sends its head a byte at a time still closes.
  const headDeadlines = new Map<Socket, ReturnType<typeof setTimeout>>()
  const clearHeadDeadline = (sock: Socket): void => {
    clearTimeout(headDeadlines.get(sock))
    headDeadlines.delete(sock)
  }
  const startHeadDeadline = (sock: Socket): void => {
    clearHeadDeadline(sock)
    headDeadlines.set(sock, setTimeout(() => sock.destroy(), adoptedHeadTimeoutMillis))
  }
  // Pipelined requests overlap: a response that closes while a later request is in flight leaves the deadline stopped.
  const requestsInFlight = new Map<Socket, number>()

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    // Pause before any await so body chunks and 'end' are not lost while opening the tunnel.
    req.pause()
    // On an adopted socket the head deadline stops while a request is in flight, so a quiet stream stays open.
    const adopted = req.socket
    if (activeClientSockets.has(adopted)) {
      requestsInFlight.set(adopted, (requestsInFlight.get(adopted) ?? 0) + 1)
      clearHeadDeadline(adopted)
      res.once("close", () => {
        const left = (requestsInFlight.get(adopted) ?? 1) - 1
        if (left > 0) {
          requestsInFlight.set(adopted, left)
          return
        }
        requestsInFlight.delete(adopted)
        if (!adopted.destroyed) startHeadDeadline(adopted)
      })
    }
    if (req.method === "CONNECT") {
      sendPlain(res, 400, "scro: loopback gateway does not accept CONNECT requests")
      return
    }
    if (countRawHeader(req.rawHeaders, "host") !== 1 || !isAllowedGatewayHostHeader(req.headers.host, actualPort)) {
      sendPlain(res, 403, `scro: invalid Host header; send requests to localhost:${actualPort}`)
      return
    }
    const mcpRoute = parseMcpGatewayRoute(req.url ?? "")
    if (mcpRoute !== undefined) {
      await handleMcpRoute(req, res, mcpRoute)
      return
    }
    const parsed = parseGatewayTarget(req.url ?? "")
    if (parsed._tag === "MissingSecret") {
      sendPlain(
        res,
        403,
        `scro: this gateway takes its secret as the first path segment; the base URL is in ${options.displayGatewayFile}`,
      )
      return
    }
    if (parsed._tag === "BadForm") {
      // Check whether the first segment was a wrong secret before revealing path structure,
      // except for absolute-form targets which always fail step 4 with 400.
      if (!(req.url ?? "").startsWith("/")) {
        sendPlain(res, 400, parsed.reason)
        return
      }
      const firstSeg = firstSecretCandidate(req.url ?? "") ?? ""
      if (currentSecret === undefined || !constantTimeEqual(firstSeg, currentSecret)) {
        sendPlain(
          res,
          403,
          `scro: this gateway takes its secret as the first path segment; the base URL is in ${options.displayGatewayFile}`,
        )
        return
      }
      sendPlain(res, 400, parsed.reason)
      return
    }

    // Step 2: constant-time secret check.
    if (currentSecret === undefined || !constantTimeEqual(parsed.secret, currentSecret)) {
      sendPlain(
        res,
        403,
        `scro: this gateway takes its secret as the first path segment; the base URL is in ${options.displayGatewayFile}`,
      )
      return
    }

    // Step 3: token's hosts check (host + port), refreshing on miss (at most once in cooldown) or when TTL expires.
    const canonicalTarget = `${parsed.host}:${parsed.port}`
    const now = Date.now()
    const stale = hasLoadedHosts && now - lastRefreshAt >= hostsTtlMillis
    if (!hasLoadedHosts || !tokenHosts.has(canonicalTarget) || stale) {
      if (stale || now - lastRefreshAt >= cooldownMillis) {
        await refreshHosts()
      }
    }
    if (!hasLoadedHosts) {
      const status = lastFetchError?.status === 407 ? 502 : 503
      const msg = lastFetchError?.message ?? "scro: vault locked; could not read the token's hosts"
      sendPlain(res, status, msg.startsWith("scro:") ? msg : `scro: ${msg}`)
      return
    }
    if (!tokenHosts.has(canonicalTarget)) {
      const shownTarget = parsed.port === 443 ? parsed.host : canonicalTarget
      sendPlain(
        res,
        403,
        `scro: ${shownTarget} is not a host of ${options.agent}'s credentials; the gateway sends only to those`,
      )
      return
    }

    // Steps 5 & 6: open CONNECT tunnel and verify upstream TLS against proxy CA alone.
    const tunnel = await openTunnel(options.proxyUrl, parsed.host, parsed.port, options.proxyCaPem)
    if (tunnel._tag === "Refused") {
      sendPlain(res, 502, tunnel.reason)
      return
    }
    if (tunnel._tag === "Error") {
      sendPlain(res, 502, tunnel.reason)
      return
    }

    const upstreamHeaders = filterHeaders(req.rawHeaders, { stripHost: true, stripCors: false })
    upstreamHeaders["host"] = parsed.port === 443 ? parsed.host : `${parsed.host}:${parsed.port}`
    upstreamHeaders["connection"] = "close"

    await new Promise<void>((resolveReq) => {
      let finished = false
      activeUpstreamSockets.add(tunnel.socket)
      const done = () => {
        if (finished) return
        finished = true
        activeUpstreamSockets.delete(tunnel.socket)
        res.removeListener("close", onResClose)
        resolveReq()
      }
      const upstreamReq = httpRequest(
        {
          method: req.method,
          path: parsed.upstreamPath,
          headers: upstreamHeaders,
          createConnection: () => tunnel.socket,
        },
        (upstreamRes) => {
          const status = upstreamRes.statusCode ?? 502
          const outHeaders = filterHeaders(upstreamRes.rawHeaders, { stripHost: false, stripCors: true })
          outHeaders["cross-origin-resource-policy"] = "same-origin"
          if (outHeaders["x-content-type-options"] === undefined) {
            outHeaders["x-content-type-options"] = "nosniff"
          }
          // Step 8: rewrite 3xx Location naming a token host onto the gateway; follow none.
          // Never echo a newly rotated currentSecret to an in-flight client that authenticated with an old secret.
          if (
            status >= 300 &&
            status < 400 &&
            outHeaders["location"] !== undefined &&
            currentSecret !== undefined &&
            constantTimeEqual(parsed.secret, currentSecret)
          ) {
            const loc = Array.isArray(outHeaders["location"]) ? outHeaders["location"][0] : outHeaders["location"]
            if (loc !== undefined) {
              outHeaders["location"] = rewriteLocation(
                loc,
                parsed.host,
                parsed.port,
                parsed.upstreamPath,
                tokenHosts,
                actualPort,
                parsed.secret,
              )
            }
          }
          res.writeHead(status, outHeaders)
          res.flushHeaders()
          upstreamRes.pipe(res)
          upstreamRes.on("end", () => {
            tunnel.socket.destroy()
            done()
          })
          upstreamRes.on("error", () => {
            tunnel.socket.destroy()
            res.destroy()
            done()
          })
        },
      )

      const onResClose = () => {
        if (!res.writableEnded) {
          upstreamReq.destroy()
          tunnel.socket.destroy()
          done()
        }
      }
      res.on("close", onResClose)

      upstreamReq.on("error", (err: Error) => {
        tunnel.socket.destroy()
        sendPlain(res, 502, `scro: upstream request to ${parsed.host} failed: ${err.message}`)
        done()
      })
      req.on("aborted", () => {
        upstreamReq.destroy()
        tunnel.socket.destroy()
        done()
      })
      if (req.readableEnded) upstreamReq.end()
      else req.pipe(upstreamReq)
    })
  }

  const makeServer = (): Server => {
    const server = createHttpServer((req, res) => {
      void handleRequest(req, res).catch(() => {
        sendPlain(res, 502, "scro: gateway internal error")
      })
    })
    server.on("connect", (_req, socket) => {
      socket.end(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nscro: loopback gateway does not accept CONNECT requests\n",
      )
    })
    server.on("upgrade", (_req, socket) => {
      socket.end(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nscro: loopback gateway does not accept protocol upgrades\n",
      )
    })
    return server
  }

  const listen = (server: Server, host: string, port: number): Promise<number> =>
    new Promise((resolve, reject) => {
      const onError = (err: Error) => reject(err)
      server.once("error", onError)
      server.listen(port, host, () => {
        server.removeListener("error", onError)
        const addr = server.address()
        resolve(typeof addr === "object" && addr !== null ? addr.port : port)
      })
    })

  const listenNetFd = (server: NetServer, fd: number): Promise<void> =>
    new Promise((resolve, reject) => {
      const onError = (err: Error) => reject(err)
      server.once("error", onError)
      server.listen({ fd }, () => {
        server.removeListener("error", onError)
        resolve()
      })
    })

  const servers: Array<Server> = []
  const netServers: Array<NetServer> = []
  if (options.listenFds !== undefined && options.listenFds.length > 0) {
    // Bun's http.Server.listen({ fd }) ignores `fd`, whereas net.Server.listen({ fd })
    // adopts inherited systemd/launchd fds and feeds accepted sockets into httpServer.
    const httpServer = makeServer()
    servers.push(httpServer)
    try {
      for (const fd of options.listenFds) {
        const netSrv = createNetServer((sock) => {
          activeClientSockets.add(sock)
          sock.once("close", () => {
            activeClientSockets.delete(sock)
            requestsInFlight.delete(sock)
            clearHeadDeadline(sock)
          })
          startHeadDeadline(sock)
          httpServer.emit("connection", sock)
        })
        netSrv.maxConnections = maxAdoptedConnections
        await listenNetFd(netSrv, fd)
        netServers.push(netSrv)
      }
    } catch (error) {
      for (const sock of activeClientSockets) sock.destroy()
      activeClientSockets.clear()
      await Promise.all(netServers.map((s) => new Promise<void>((r) => s.close(() => r()))))
      throw error
    }
  } else {
    const ipv4Server = makeServer()
    actualPort = await listen(ipv4Server, "127.0.0.1", options.port)
    servers.push(ipv4Server)

    if (options.ipv4Only !== true) {
      const ipv6Server = makeServer()
      try {
        await listen(ipv6Server, "::1", actualPort)
        servers.push(ipv6Server)
      } catch (error) {
        const code = error instanceof Error && "code" in error ? error.code : undefined
        if (code !== "EAFNOSUPPORT" && code !== "EADDRNOTAVAIL") {
          await new Promise<void>((r) => ipv4Server.close(() => r()))
          throw error
        }
      }
    }
  }

  // Watch gateway file for --new-secret / deletion, env file for HTTPS_PROXY changes, and ca.pem for CA rotation.
  // Compare directly against the running process's values (options.proxyUrl.href and options.proxyCaPem) so a change
  // between shell load and listen is never masked by a second read.
  const watchers: Array<FSWatcher> = []
  let pollTimer: ReturnType<typeof setInterval> | undefined
  const activeProxyHref = options.proxyUrl.href
  const activeCaPem = options.proxyCaPem
  let envChangedTriggered = false

  const checkWatchedFiles = async (): Promise<void> => {
    if (options.gatewayFilePath !== undefined) {
      const updated = await Effect.runPromise(readGatewayFile(options.gatewayFilePath))
      // Fail closed if the gateway file is deleted or becomes unreadable/invalid.
      currentSecret = updated?.secret
    }
    if (options.envFilePath !== undefined && !envChangedTriggered) {
      const envText = await Effect.runPromise(readEnvFile(options.envFilePath))
      const currentProxy = envText === undefined ? undefined : proxyUrlOf(envText)
      const currentHref = currentProxy === undefined ? undefined : URL.parse(currentProxy)?.href
      if (currentHref !== undefined && currentHref !== activeProxyHref) {
        envChangedTriggered = true
        options.onEnvProxyChanged?.()
      }
    }
    if (options.caFilePath !== undefined && !envChangedTriggered) {
      const currentCa = await readFile(options.caFilePath, "utf8").catch(() => undefined)
      if (currentCa !== undefined && currentCa !== activeCaPem) {
        envChangedTriggered = true
        options.onEnvProxyChanged?.()
      }
    }
  }

  const watchedDirs = new Set<string>()
  const watchedNames = new Set<string>()
  if (options.gatewayFilePath !== undefined) {
    watchedDirs.add(dirname(options.gatewayFilePath))
    watchedNames.add(basename(options.gatewayFilePath))
  }
  if (options.envFilePath !== undefined) {
    watchedDirs.add(dirname(options.envFilePath))
    watchedNames.add(basename(options.envFilePath))
  }
  if (options.caFilePath !== undefined) {
    watchedDirs.add(dirname(options.caFilePath))
    watchedNames.add(basename(options.caFilePath))
  }

  for (const dir of watchedDirs) {
    try {
      const w = watch(dir, (_event, filename) => {
        if (filename === null || watchedNames.has(String(filename))) {
          void checkWatchedFiles()
        }
      })
      w.on("error", () => undefined)
      watchers.push(w)
    } catch {
      // Fallback poll below handles directories that cannot be watched.
    }
  }
  if (watchedDirs.size > 0) {
    pollTimer = setInterval(() => {
      void checkWatchedFiles()
    }, options.watchPollMillis ?? defaultWatchPollMillis)
    pollTimer.unref()
  }

  const close = async (): Promise<void> => {
    if (pollTimer !== undefined) clearInterval(pollTimer)
    for (const w of watchers) w.close()
    for (const sock of activeUpstreamSockets) sock.destroy()
    activeUpstreamSockets.clear()
    for (const sock of activeClientSockets) sock.destroy()
    activeClientSockets.clear()
    await Promise.all([
      ...netServers.map((s) => new Promise<void>((resolve) => s.close(() => resolve()))),
      ...servers.map(
        (s) =>
          new Promise<void>((resolve) => {
            if (netServers.length > 0) {
              s.closeAllConnections()
              resolve()
              return
            }
            s.close(() => resolve())
            s.closeAllConnections()
          }),
      ),
    ])
  }

  return { port: actualPort, close }
}

/** Parses a gateway file's JSON string; re-exported for watchers/tests. */
export { parseGatewayFile }
