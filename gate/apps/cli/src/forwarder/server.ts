/**
 * The token forwarder TCP `CONNECT` server (`scro forwarder`,
 * `docs/design/token-forwarder.md` §4.2).
 *
 * Listens on `127.0.0.1` and `::1` only. Accepts only `CONNECT`, authenticates
 * each request by its `Proxy-Authorization: Basic` agent id and forwarder
 * secret (SHA-256 compared in constant time), connects over TLS pinned to that
 * agent's proxy CA, swaps in the capability token, and returns the proxy
 * listener's answer as it came before piping tunnel bytes on `200`.
 */
import { execFile } from "node:child_process"
import { createHash, randomBytes, timingSafeEqual } from "node:crypto"
import { lookup } from "node:dns/promises"
import { type FSWatcher, watch } from "node:fs"
import { readFile, stat } from "node:fs/promises"
import { request as httpRequest } from "node:http"
import { connect as connectTcp, createServer as createTcpServer, isIP, type Server, type Socket } from "node:net"
import { join } from "node:path"
import { connect as connectTls, type TLSSocket } from "node:tls"
import { Effect, Result } from "effect"
import { hasBannedPlainTextControlChar } from "../cli-config"
import { storedAgentIdShape } from "../keys/env-file"
import { adoptedListenersProblem, canBindIPv6Loopback, socketAddress } from "../socket-activation"
import {
  exportConnectKeyingMaterial,
  hardenForwarderProcess,
  KEY_PROOF_HEADER,
  type KeyCustodyOptions,
  loadMachineSigner,
  type MachineKeySigner,
  signKeyProofHeader,
  tokenIdFromCapabilityToken,
} from "./keys"
import {
  type ForwarderSession,
  hashSessionSecret,
  isSessionSecret,
  lookupLoopbackPeerUid,
  recordGenerationOf,
  sessionKeyProofClaims,
  SessionRegistry,
} from "./sessions"
import {
  type AgentTokenRecord,
  defaultLeasePoolEnd,
  defaultLeasePoolStart,
  loadAgentRecordsTolerant,
  readForwarderConfig,
  validateLeasePoolBounds,
} from "./store"
import {
  checkCanaryReceiptHealth,
  forwarderCanaryDir,
  type ForwarderCanaryEntry,
  loadForwarderCanaries,
  loadLocalCanaryKey,
  matchForwarderCanary,
} from "./canaries"
import { CanaryReportQueue, sendForwarderCanaryRequest } from "./canary-report"

const maxHeadBytes = 16_384
const maxUpstreamErrorBytes = 32_768
const readHeadTimeoutMillis = 5_000
const upstreamConnectTimeoutMillis = 15_000
const defaultMaxUnauthenticated = 256
const defaultMaxTunnelsPerAgent = 128
const defaultMaxTotalTunnels = 1024
const defaultTunnelIdleTimeoutMillis = 10 * 60 * 1000
/** Long enough for a client to read a refusal, short enough that held-open sockets cannot pile up to the backstop. */
const defaultCloseLingerMillis = 150
const reloadCooldownMillis = 250

const dnsHostPattern = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/
const portPattern = /^[1-9]\d{0,4}$/

/** Validates a `CONNECT` authority-form target `host:port` (DNS, IPv4, or `[IPv6]`, port 1..65535 without leading zeros). */
export const isValidConnectTarget = (target: string): boolean => {
  const colon = target.lastIndexOf(":")
  if (colon <= 0) return false
  const hostPart = target.slice(0, colon)
  const portPart = target.slice(colon + 1)
  if (!portPattern.test(portPart)) return false
  const port = Number(portPart)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false
  if (hostPart.startsWith("[")) {
    if (!hostPart.endsWith("]")) return false
    const inner = hostPart.slice(1, -1)
    return inner.length > 0 && isIP(inner) === 6
  }
  if (hostPart.includes("[") || hostPart.includes("]") || hostPart.includes(":")) return false
  if (isIP(hostPart) === 4) return true
  return hostPart.length <= 253 && dnsHostPattern.test(hostPart)
}

export interface ForwarderLogEntry {
  readonly agent: string
  readonly target: string
  readonly status: number
  readonly bytesIn: number
  readonly bytesOut: number
}

/** Verifies a forwarder secret against its stored hex SHA-256 in constant time. */
export const verifyForwarderSecret = (secret: string, expectedSha256Hex: string): boolean => {
  if (!/^[0-9a-f]{64}$/.test(expectedSha256Hex)) return false
  const got = createHash("sha256").update(secret, "utf8").digest()
  const expected = Buffer.from(expectedSha256Hex, "hex")
  return got.length === expected.length && timingSafeEqual(got, expected)
}

interface ForwarderAuth {
  readonly agent: string
  /** The `+LABEL` that `scro run --label` adds to the username, else empty. */
  readonly label: string
  /** Optional `~ctx_<id>` request-context tag stripped before forwarding upstream. */
  readonly ctxId: string
  readonly secret: string
}

/** Parses a single `Proxy-Authorization: Basic <b64>` header, rejecting duplicates. */
export const parseProxyBasicAuth = (headers: ReadonlyArray<string>): ForwarderAuth | undefined => {
  const matches = headers.filter((h) => /^proxy-authorization:/i.test(h))
  if (matches.length !== 1) return undefined
  const line = matches[0]
  if (line === undefined) return undefined
  const value = line.slice(line.indexOf(":") + 1).trim()
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(value)
  if (match === null) return undefined
  const decoded = Buffer.from(match[1] ?? "", "base64").toString("utf8")
  const colon = decoded.indexOf(":")
  if (colon <= 0) return undefined
  const user = decoded.slice(0, colon)
  const tilde = user.indexOf("~")
  const beforeTilde = tilde === -1 ? user : user.slice(0, tilde)
  const ctxId = tilde === -1 ? "" : user.slice(tilde + 1)
  const plus = beforeTilde.indexOf("+")
  const agent = plus === -1 ? beforeTilde : beforeTilde.slice(0, plus)
  const secret = decoded.slice(colon + 1)
  if (!storedAgentIdShape.test(agent) || secret === "") return undefined
  return { agent: agent.toLowerCase(), label: plus === -1 ? "" : beforeTilde.slice(plus), ctxId, secret }
}

/** Checks whether request headers carry a body framing header (`Transfer-Encoding` or non-zero/malformed `Content-Length`). */
const hasRequestBodyHeaders = (headers: ReadonlyArray<string>): boolean => {
  let contentLengthCount = 0
  for (const h of headers) {
    if (/^transfer-encoding:/i.test(h)) return true
    if (/^content-length:/i.test(h)) {
      contentLengthCount++
      const val = h.slice(h.indexOf(":") + 1).trim()
      if (val !== "0" || contentLengthCount > 1) return true
    }
  }
  return false
}

/** Checks whether the client requested `Connection: close` or `Proxy-Connection: close`. */
const hasCloseHeader = (headers: ReadonlyArray<string>): boolean => {
  for (const h of headers) {
    if (!/^(?:proxy-)?connection:/i.test(h)) continue
    const tokens = h
      .slice(h.indexOf(":") + 1)
      .split(",")
      .map((t) => t.trim().toLowerCase())
    if (tokens.includes("close")) return true
  }
  return false
}

/** Reads an HTTP/1.x header block ending in `\r\n\r\n` from `socket` in linear time, pausing the socket on completion. */
const readHttpHead = (
  socket: Socket,
  initialBuffer: Buffer,
  timeoutMillis: number,
): Promise<{ readonly head: Buffer; readonly rest: Buffer } | undefined> =>
  new Promise((resolve) => {
    const chunks: Array<Buffer> = initialBuffer.length > 0 ? [initialBuffer] : []
    let totalBytes = initialBuffer.length
    let tailBytes: Buffer = initialBuffer.length > 3 ? initialBuffer.subarray(initialBuffer.length - 3) : initialBuffer
    let settled = false

    const finish = (result: { readonly head: Buffer; readonly rest: Buffer } | undefined) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.pause()
      socket.removeListener("data", onData)
      socket.removeListener("end", onClose)
      socket.removeListener("close", onClose)
      socket.removeListener("error", onClose)
      resolve(result)
    }

    const trySplit = (): boolean => {
      if (totalBytes > maxHeadBytes) {
        const joined = chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks)
        const end = joined.indexOf("\r\n\r\n")
        if (end >= 0 && end <= maxHeadBytes) {
          finish({ head: joined.subarray(0, end), rest: joined.subarray(end + 4) })
          return true
        }
        finish(undefined)
        return true
      }
      const joined = chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks)
      const end = joined.indexOf("\r\n\r\n")
      if (end >= 0) {
        finish({ head: joined.subarray(0, end), rest: joined.subarray(end + 4) })
        return true
      }
      return false
    }

    const onData = (chunk: Buffer) => {
      chunks.push(chunk)
      totalBytes += chunk.length
      const probe = tailBytes.length > 0 ? Buffer.concat([tailBytes, chunk]) : chunk
      const found = probe.includes("\r\n\r\n")
      if (!found) {
        tailBytes = probe.length > 3 ? probe.subarray(probe.length - 3) : probe
      }
      if (found || totalBytes > maxHeadBytes) {
        trySplit()
      }
    }

    const onClose = () => finish(undefined)
    const timer = setTimeout(() => finish(undefined), timeoutMillis)

    if (initialBuffer.length > 0 && (initialBuffer.includes("\r\n\r\n") || initialBuffer.length > maxHeadBytes)) {
      if (trySplit()) return
    }
    socket.on("data", onData)
    socket.once("end", onClose)
    socket.once("close", onClose)
    socket.once("error", onClose)
    socket.resume()
  })

/** Checks whether a chunked-encoded HTTP body buffer ends with the `0\r\n\r\n` terminator. */
const hasChunkedTerminator = (body: Buffer): boolean => {
  if (body.length < 5) return false
  if (body.subarray(0, 5).equals(Buffer.from("0\r\n\r\n"))) return true
  return body.includes("\r\n0\r\n\r\n")
}

/** Reads the complete upstream CONNECT response (head, plus bounded body if status !== 200), pausing upstream on completion. */
const readUpstreamConnectResponse = (
  upstream: Socket,
): Promise<{ readonly status: number; readonly raw: Buffer; readonly rest: Buffer } | undefined> =>
  new Promise((resolve) => {
    const chunks: Array<Buffer> = []
    let totalBytes = 0
    let headFound = false
    let tailBytes: Buffer = Buffer.alloc(0)
    let settled = false

    const done = (result: { readonly status: number; readonly raw: Buffer; readonly rest: Buffer } | undefined) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      upstream.pause()
      upstream.removeListener("data", onData)
      upstream.removeListener("end", onEnd)
      upstream.removeListener("error", onError)
      resolve(result)
    }

    const tryParse = (eof: boolean) => {
      if (!headFound) {
        if (totalBytes > maxHeadBytes || eof) done(undefined)
        return
      }
      const buf = chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks)
      const headEnd = buf.indexOf("\r\n\r\n")
      if (headEnd < 0 || headEnd > maxHeadBytes) {
        if (headEnd > maxHeadBytes || buf.length > maxHeadBytes || eof) done(undefined)
        return
      }
      const headLines = buf.subarray(0, headEnd).toString("latin1").split("\r\n")
      const match = /^HTTP\/1\.[01] (\d{3})(?: |$)/.exec(headLines[0] ?? "")
      if (match === null) {
        done(undefined)
        return
      }
      const status = Number(match[1])
      const afterHead = buf.subarray(headEnd + 4)
      if (status === 200) {
        done({ status, raw: buf.subarray(0, headEnd + 4), rest: afterHead })
        return
      }
      const teChunked = headLines.some((l) => /^transfer-encoding:.*\bchunked\b/i.test(l))
      if (teChunked) {
        if (hasChunkedTerminator(afterHead) || eof || buf.length >= maxUpstreamErrorBytes) {
          done({ status, raw: buf.subarray(0, Math.min(buf.length, maxUpstreamErrorBytes)), rest: Buffer.alloc(0) })
        }
        return
      }
      const clLine = headLines.find((l) => /^content-length:/i.test(l))
      const clStr = clLine === undefined ? undefined : clLine.slice(clLine.indexOf(":") + 1).trim()
      const cl = clStr !== undefined && /^\d{1,6}$/.test(clStr) ? Number(clStr) : undefined
      if (cl !== undefined) {
        const cappedLen = Math.max(0, Math.min(cl, maxUpstreamErrorBytes - (headEnd + 4)))
        if (afterHead.length >= cappedLen) {
          done({ status, raw: buf.subarray(0, headEnd + 4 + cappedLen), rest: afterHead.subarray(cappedLen) })
        } else if (eof) {
          done({ status, raw: buf, rest: Buffer.alloc(0) })
        }
        return
      }
      if (eof || buf.length >= maxUpstreamErrorBytes) {
        done({ status, raw: buf.subarray(0, Math.min(buf.length, maxUpstreamErrorBytes)), rest: Buffer.alloc(0) })
      }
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
      tryParse(false)
    }
    const onEnd = () => tryParse(true)
    const onError = () => done(undefined)
    const timer = setTimeout(() => done(undefined), upstreamConnectTimeoutMillis)
    upstream.on("data", onData)
    upstream.once("end", onEnd)
    upstream.once("error", onError)
    upstream.resume()
  })

/** Writes `payload`, half-closes `socket`, and force-destroys it after `lingerMillis` if the peer holds its side open. */
const endAndDestroySoon = (socket: Socket, payload: Buffer, lingerMillis: number): void => {
  if (socket.destroyed || !socket.writable) {
    socket.destroy()
    return
  }
  const timer = setTimeout(() => {
    if (!socket.destroyed) socket.destroy()
  }, lingerMillis)
  timer.unref()
  socket.once("close", () => clearTimeout(timer))
  socket.end(payload)
}

const writeResponse = (
  socket: Socket,
  statusLine: string,
  headers: ReadonlyArray<string>,
  body: string,
  close: boolean,
  closeLingerMillis: number = defaultCloseLingerMillis,
): void => {
  if (socket.destroyed || !socket.writable) return
  const bytes = Buffer.from(body, "utf8")
  const payload = [
    statusLine,
    "Content-Type: text/plain; charset=utf-8",
    `Content-Length: ${bytes.length}`,
    `Connection: ${close ? "close" : "keep-alive"}`,
    ...headers,
    "",
    "",
  ].join("\r\n")
  const wire = Buffer.concat([Buffer.from(payload, "latin1"), bytes])
  if (close) endAndDestroySoon(socket, wire, closeLingerMillis)
  else socket.write(wire)
}

export interface ForwarderServerOptions {
  readonly port: number
  readonly storeDir: string
  readonly onLog?: (entry: ForwarderLogEntry) => void
  readonly onStoreWarning?: (message: string) => void
  readonly maxUnauthenticated?: number
  readonly maxTunnelsPerAgent?: number
  readonly maxTotalTunnels?: number
  readonly tunnelIdleTimeoutMillis?: number
  readonly closeLingerMillis?: number
  /** Bind `127.0.0.1` only when true (useful in tests with ephemeral port 0). */
  readonly ipv4Only?: boolean
  /** Inherited listening socket fds from systemd or launchd socket activation; when non-empty, the server adopts them and never binds ports itself. */
  readonly listenFds?: ReadonlyArray<number>
  /** Optional key custody overrides for tests (SE client / TPM transport). */
  readonly keyCustody?: KeyCustodyOptions
  /** Optional clock override for session expiry tests. */
  readonly now?: () => number
  /** Optional Linux peer UID lookup override for tests; defaults to `/proc/net/tcp*` on Linux. */
  readonly lookupPeerUid?: (socket: Socket) => Promise<number | undefined>
  /** Optional OS username -> UID resolver for Linux peer UID enforcement; defaults to `/etc/passwd`. */
  readonly resolveUserUid?: (username: string) => Promise<number | undefined>
  /** Optional confinement lease pool range (defaults to `49100..49199`). */
  readonly leasePool?: { readonly start: number; readonly end: number }
  /** Optional periodic expiry sweep interval for active leases (defaults to 1000 ms). */
  readonly leaseSweepIntervalMillis?: number
  /** Optional recheck interval for forwarder-hosted SSH dial lifelines (defaults to 5000 ms). */
  readonly sshDialRecheckMillis?: number
  /** Test-only escape hatch allowing SSH dial lifelines to connect to loopback hosts (never forwarder own ports). */
  readonly allowLoopbackSshDial?: boolean
  /** Optional agent host (e.g. `scro.agent`) for authenticated canary reports & receipt checks. */
  readonly agentHost?: string
  /** Optional test/hook callback invoked when a local forwarder decoy is presented. */
  readonly onCanaryHit?: (event: {
    readonly agentId: string
    readonly canaryId: string
    readonly generation: number
    readonly shouldAlert: boolean
    readonly uid?: number
  }) => void
}

export interface RunningForwarder {
  readonly port: number
  readonly close: () => Promise<void>
}

type LeaseState = "binding" | "active" | "closing" | "closed"

interface LeaseEntry {
  readonly leaseId: string
  readonly port: number
  readonly secretHash: string
  readonly agentId: string
  readonly recordGeneration: string
  readonly expiresAt: number
  readonly allowSshDial: boolean
  readonly servers: Array<Server>
  readonly clientSockets: Set<Socket>
  readonly upstreamSockets: Set<Socket>
  state: LeaseState
  closePromise?: Promise<void>
}

const SSH_BANNER_LINE = /^SSH-2\.0-[!-~]+(?: [ -~]*)?\r?\n$/
const SSH_BANNER_LINE_MAX_BYTES = 255
const SSH_SERVER_BANNER_MAX_BYTES = 4096
const SSH_SERVER_PRE_BANNER_MAX_LINES = 16
const SSH_CLIENT_BANNER_MAX_BYTES = 255
const SSH_BANNER_TIMEOUT_MS = 10_000

const isValidSshBannerLine = (lineBuf: Buffer): boolean =>
  lineBuf.length <= SSH_BANNER_LINE_MAX_BYTES && SSH_BANNER_LINE.test(lineBuf.toString("latin1"))

const expandIpv6 = (raw: string): ReadonlyArray<number> | undefined => {
  const lower = raw.toLowerCase()
  const doubleColon = lower.indexOf("::")
  if (doubleColon !== -1 && lower.indexOf("::", doubleColon + 2) !== -1) return undefined
  const parsePart = (part: string): ReadonlyArray<number> | undefined => {
    if (part === "") return []
    const tokens = part.split(":")
    const nums: Array<number> = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i] ?? ""
      if (tok.includes(".")) {
        if (i !== tokens.length - 1 || isIP(tok) !== 4) return undefined
        const octets = tok.split(".").map((s) => Number(s))
        if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return undefined
        const a = octets[0] ?? 0
        const b = octets[1] ?? 0
        const c = octets[2] ?? 0
        const d = octets[3] ?? 0
        nums.push((a << 8) | b, (c << 8) | d)
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return undefined
        nums.push(Number.parseInt(tok, 16))
      }
    }
    return nums
  }
  if (doubleColon === -1) {
    const groups = parsePart(lower)
    return groups !== undefined && groups.length === 8 ? groups : undefined
  }
  const head = parsePart(lower.slice(0, doubleColon))
  const tail = parsePart(lower.slice(doubleColon + 2))
  if (head === undefined || tail === undefined || head.length + tail.length > 7) return undefined
  const fill = 8 - head.length - tail.length
  return [...head, ...Array.from({ length: fill }, () => 0), ...tail]
}

const isForbiddenSshDialIp = (
  addr: string,
  port: number,
  allowLoopback: boolean,
  ownPort: number,
  poolStart: number,
  poolEnd: number,
): boolean => {
  if (addr.includes("%")) return true
  const ownForwarderPort = port === ownPort || (port >= poolStart && port <= poolEnd)
  const checkV4 = (a: number, b: number, c: number, d: number): boolean => {
    if (a === 0) return true // 0.0.0.0/8 unspecified
    if (a >= 224 && a <= 239) return true // 224.0.0.0/4 multicast
    if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local / metadata
    if (a === 168 && b === 63 && c === 129 && d === 16) return true // cloud metadata
    if (a === 100 && b === 100 && c === 100 && d === 200) return true // cloud metadata
    if (a === 127) return !allowLoopback || ownForwarderPort // 127.0.0.0/8 loopback
    return false
  }
  const ipKind = isIP(addr)
  if (ipKind === 4) {
    const octets = addr.split(".").map((s) => Number(s))
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return true
    return checkV4(octets[0] ?? 0, octets[1] ?? 0, octets[2] ?? 0, octets[3] ?? 0)
  }
  if (ipKind === 6) {
    const g = expandIpv6(addr)
    if (g === undefined) return true
    const g0 = g[0] ?? 0
    const g1 = g[1] ?? 0
    const g2 = g[2] ?? 0
    const g3 = g[3] ?? 0
    const g4 = g[4] ?? 0
    const g5 = g[5] ?? 0
    const g6 = g[6] ?? 0
    const g7 = g[7] ?? 0
    // IPv4-mapped IPv6 (::ffff:0:0/96)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
      return checkV4((g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff)
    }
    // Unspecified ::
    if (g.every((x) => x === 0)) return true
    // Loopback ::1
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
      return !allowLoopback || ownForwarderPort
    }
    // Link-local fe80::/10
    if ((g0 & 0xffc0) === 0xfe80) return true
    // Multicast ff00::/8
    if ((g0 & 0xff00) === 0xff00) return true
    return false
  }
  return true
}

const isLocalhostName = (host: string): boolean => {
  const lower = host.toLowerCase().replace(/\.$/, "")
  return lower === "localhost" || lower.endsWith(".localhost")
}

/** Reads the remote server's RFC 4253 §4.2 `SSH-2.0-` identification line (allowing up to 16 pre-banner text lines). */
const readRemoteSshBanner = (remote: Socket): Promise<Buffer | undefined> =>
  new Promise((resolve) => {
    let done = false
    const chunks: Array<Buffer> = []
    let total = 0
    const finish = (buf: Buffer | undefined) => {
      if (done) return
      done = true
      clearTimeout(timer)
      remote.removeListener("data", onData)
      remote.removeListener("error", onEnd)
      remote.removeListener("end", onEnd)
      remote.removeListener("close", onEnd)
      if (buf !== undefined) remote.pause()
      resolve(buf)
    }
    const onEnd = () => finish(undefined)
    const onData = (chunk: Buffer) => {
      total += chunk.length
      if (total > SSH_SERVER_BANNER_MAX_BYTES) {
        finish(undefined)
        return
      }
      chunks.push(chunk)
      const buf = Buffer.concat(chunks)
      let offset = 0
      let preBannerLines = 0
      while (offset < buf.length) {
        const nl = buf.indexOf(0x0a, offset)
        if (nl === -1) return
        const lineBuf = buf.subarray(offset, nl + 1)
        const line = lineBuf.toString("latin1")
        offset = nl + 1
        if (line.startsWith("SSH-")) {
          if (isValidSshBannerLine(lineBuf)) finish(buf)
          else finish(undefined)
          return
        }
        preBannerLines++
        if (preBannerLines > SSH_SERVER_PRE_BANNER_MAX_LINES) {
          finish(undefined)
          return
        }
      }
    }
    const timer = setTimeout(() => finish(undefined), SSH_BANNER_TIMEOUT_MS)
    timer.unref()
    remote.on("data", onData)
    remote.once("error", onEnd)
    remote.once("end", onEnd)
    remote.once("close", onEnd)
  })

/** Reads and validates the client's RFC 4253 §4.2 `SSH-2.0-` banner before any client byte reaches `remote`. */
const readClientSshBanner = (client: Socket, initialCarry: Buffer): Promise<Buffer | undefined> => {
  const check = (buf: Buffer): "ok" | "bad" | "need_more" => {
    const nl = buf.indexOf(0x0a)
    if (nl === -1) return buf.length > SSH_CLIENT_BANNER_MAX_BYTES ? "bad" : "need_more"
    const lineLen = nl + 1
    if (lineLen > SSH_CLIENT_BANNER_MAX_BYTES) return "bad"
    return isValidSshBannerLine(buf.subarray(0, lineLen)) ? "ok" : "bad"
  }
  const initialVerdict = check(initialCarry)
  if (initialVerdict === "ok") return Promise.resolve(initialCarry)
  if (initialVerdict === "bad") return Promise.resolve(undefined)
  return new Promise((resolve) => {
    let done = false
    const chunks: Array<Buffer> = initialCarry.length > 0 ? [initialCarry] : []
    let total = initialCarry.length
    const finish = (buf: Buffer | undefined) => {
      if (done) return
      done = true
      clearTimeout(timer)
      client.removeListener("data", onData)
      client.removeListener("error", onEnd)
      client.removeListener("end", onEnd)
      client.removeListener("close", onEnd)
      if (buf !== undefined) client.pause()
      resolve(buf)
    }
    const onEnd = () => finish(undefined)
    const onData = (chunk: Buffer) => {
      chunks.push(chunk)
      total += chunk.length
      const buf = Buffer.concat(chunks)
      const verdict = check(buf)
      if (verdict === "ok") finish(buf)
      else if (verdict === "bad" || total > SSH_CLIENT_BANNER_MAX_BYTES + 65_536) finish(undefined)
    }
    const timer = setTimeout(() => finish(undefined), SSH_BANNER_TIMEOUT_MS)
    timer.unref()
    client.on("data", onData)
    client.once("error", onEnd)
    client.once("end", onEnd)
    client.once("close", onEnd)
    client.resume()
  })
}

const verifySecretHash = (secret: string, expectedSha256Hex: string): boolean => {
  if (!/^[0-9a-f]{64}$/.test(expectedSha256Hex)) return false
  const got = createHash("sha256").update(hashSessionSecret(secret), "utf8").digest()
  const expected = createHash("sha256").update(expectedSha256Hex, "utf8").digest()
  return timingSafeEqual(got, expected)
}

/**
 * Starts the token forwarder on `127.0.0.1` and (when available) `::1`.
 * Serves auth lookups from an in-memory map kept current by `fs.watch` and
 * a rate-limited directory mtime fallback so unauthenticated floods never
 * amplify disk reads or exhaust file descriptors. One corrupt record is skipped
 * (never locking out valid agents), and a failed directory read preserves the
 * previous in-memory map.
 */
export const startForwarderServer = async (options: ForwarderServerOptions): Promise<RunningForwarder> => {
  const agentHost = options.agentHost ?? "scro.agent"
  const maxUnauthenticated = options.maxUnauthenticated ?? defaultMaxUnauthenticated
  const maxTunnelsPerAgent = options.maxTunnelsPerAgent ?? defaultMaxTunnelsPerAgent
  const maxTotalTunnels = options.maxTotalTunnels ?? defaultMaxTotalTunnels
  const tunnelIdleTimeoutMillis = options.tunnelIdleTimeoutMillis ?? defaultTunnelIdleTimeoutMillis
  const closeLingerMillis = options.closeLingerMillis ?? defaultCloseLingerMillis
  const sendResponse = (socket: Socket, statusLine: string, headers: ReadonlyArray<string>, body: string, close: boolean) =>
    writeResponse(socket, statusLine, headers, body, close, closeLingerMillis)
  const warnStore = (msg: string) => {
    if (options.onStoreWarning !== undefined) options.onStoreWarning(msg)
    else console.error(`scro forwarder: ${msg}`)
  }

  const records = new Map<string, AgentTokenRecord>()
  const generations = new Map<string, string>()
  const signers = new Map<string, { readonly generation: string; readonly signer: MachineKeySigner }>()
  const userUidCache = new Map<string, number>()
  const canaryEntries = new Map<string, ReadonlyArray<ForwarderCanaryEntry>>()
  let localCanaryKey: Buffer | undefined
  const canaryQueue = new CanaryReportQueue(options.now)
  const sessions = new SessionRegistry(options.now)
  const nowMs = options.now ?? (() => Date.now())
  let leasePoolStart = options.leasePool?.start ?? defaultLeasePoolStart
  let leasePoolEnd = options.leasePool?.end ?? defaultLeasePoolEnd
  const poolCheck = validateLeasePoolBounds(leasePoolStart, leasePoolEnd)
  if (!poolCheck.ok) {
    throw new Error(`scro: invalid forwarder lease pool configuration: ${poolCheck.error}`)
  }
  const leaseSweepIntervalMillis = options.leaseSweepIntervalMillis ?? 1_000
  const leasesByPort = new Map<number, LeaseEntry>()
  const leasesBySecretHash = new Map<string, LeaseEntry>()
  const reservingPorts = new Set<number>()
  const closingPorts = new Set<number>()
  let hasLoadedStore = false
  let actualPort = options.port
  let closingAll = false

  void hardenForwarderProcess()

  const defaultResolveUserUid = async (username: string): Promise<number | undefined> => {
    const cached = userUidCache.get(username)
    if (cached !== undefined) return cached
    try {
      const passwd = await readFile("/etc/passwd", "utf8")
      for (const line of passwd.split("\n")) {
        const parts = line.split(":")
        if (parts[0] === username && parts[2] !== undefined) {
          const uid = Number(parts[2])
          if (Number.isInteger(uid) && uid >= 0) {
            userUidCache.set(username, uid)
            return uid
          }
        }
      }
    } catch {
      // Fall through to NSS lookup via `id -u`.
    }
    const nssUid = await new Promise<number | undefined>((resolve) => {
      execFile("id", ["-u", username], { timeout: 2_000 }, (err, stdout) => {
        if (err !== null) {
          resolve(undefined)
          return
        }
        const parsed = Number(stdout.trim())
        resolve(Number.isInteger(parsed) && parsed >= 0 ? parsed : undefined)
      })
    })
    if (nssUid !== undefined) userUidCache.set(username, nssUid)
    return nssUid
  }
  const resolveUserUid = options.resolveUserUid ?? defaultResolveUserUid

  interface RequestContextOptions {
    readonly hold_millis?: number
    readonly reply_timeout_millis?: number
    readonly agent_note?: string
  }
  interface RequestContextEntry {
    readonly agentId: string
    readonly secretSha256Hex: string
    readonly expiresAtMs: number
    readonly options: RequestContextOptions
    readonly pinned?: boolean
  }
  interface RootStandingDefaultsEntry {
    readonly secretSha256Hex: string
    readonly options: RequestContextOptions
  }
  // Partitioned strictly by principal (`${agentId}:${secretSha256Hex}`) so one session/agent can never evict another's contexts.
  const requestContextsByPrincipal = new Map<string, Map<string, RequestContextEntry>>()
  const requestContextOwnerById = new Map<string, string>()
  // Root standing defaults are isolated by agentId so ephemeral sessions can never evict them.
  const rootStandingDefaultsByAgent = new Map<string, RootStandingDefaultsEntry>()
  // Session standing defaults are bounded per agent and globally, returning 429 instead of evicting other principals.
  const sessionStandingDefaultsByAgent = new Map<string, Map<string, RequestContextOptions>>()
  const maxRequestContextsPerPrincipal = 64
  const maxRequestContextsPerAgent = 256
  const maxTotalRequestContexts = 1_024
  const maxStandingSessionsPerAgent = 64
  const maxTotalStandingSessions = 512
  const defaultRequestContextTtlMs = 15 * 60_000
  const maxRequestContextTtlMs = 24 * 60 * 60_000
  const maxSerializedRequestOptionsBytes = 4_096

  const serializeAsciiJson = (value: unknown): string =>
    JSON.stringify(value).replace(/[\u007f-\uffff]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`)

  const principalKeyOf = (agentId: string, secretSha256Hex: string): string => `${agentId.toLowerCase()}:${secretSha256Hex}`

  const countTotalStandingSessions = (): number => {
    let count = 0
    for (const bucket of sessionStandingDefaultsByAgent.values()) count += bucket.size
    return count
  }

  const isLivePrincipal = (agentKey: string, secretHashHex: string, activeHashes: ReadonlySet<string>): boolean => {
    if (activeHashes.has(secretHashHex)) return true
    const rec = records.get(agentKey)
    return rec !== undefined && rec.secret_sha256.toLowerCase() === secretHashHex
  }

  const purgePrincipal = (agentId: string, secretHashHex: string): void => {
    const agentKey = agentId.toLowerCase()
    const pKey = principalKeyOf(agentKey, secretHashHex)
    const bucket = requestContextsByPrincipal.get(pKey)
    if (bucket !== undefined) {
      for (const id of bucket.keys()) requestContextOwnerById.delete(id)
      requestContextsByPrincipal.delete(pKey)
    }
    const standingBucket = sessionStandingDefaultsByAgent.get(agentKey)
    if (standingBucket !== undefined) {
      standingBucket.delete(secretHashHex)
      if (standingBucket.size === 0) sessionStandingDefaultsByAgent.delete(agentKey)
    }
    const rootEntry = rootStandingDefaultsByAgent.get(agentKey)
    if (rootEntry !== undefined && rootEntry.secretSha256Hex === secretHashHex) {
      rootStandingDefaultsByAgent.delete(agentKey)
    }
  }

  const sweepRequestContexts = (atMs: number, preSweptActiveHashes?: ReadonlySet<string>) => {
    let activeHashes = preSweptActiveHashes
    if (activeHashes === undefined) {
      sessions.sweep(generations)
      activeHashes = sessions.activeSecretHashes()
    }
    for (const [pKey, bucket] of requestContextsByPrincipal) {
      const colon = pKey.indexOf(":")
      const agentKey = colon === -1 ? "" : pKey.slice(0, colon)
      const hashHex = colon === -1 ? "" : pKey.slice(colon + 1)
      if (!isLivePrincipal(agentKey, hashHex, activeHashes)) {
        for (const id of bucket.keys()) requestContextOwnerById.delete(id)
        requestContextsByPrincipal.delete(pKey)
        continue
      }
      for (const [id, entry] of bucket) {
        if (entry.expiresAtMs <= atMs) {
          bucket.delete(id)
          requestContextOwnerById.delete(id)
        }
      }
      if (bucket.size === 0) requestContextsByPrincipal.delete(pKey)
    }
    for (const [agentKey, standingBucket] of sessionStandingDefaultsByAgent) {
      for (const hashHex of standingBucket.keys()) {
        if (!activeHashes.has(hashHex)) standingBucket.delete(hashHex)
      }
      if (standingBucket.size === 0) sessionStandingDefaultsByAgent.delete(agentKey)
    }
    for (const [agentKey, rootEntry] of rootStandingDefaultsByAgent) {
      const rec = records.get(agentKey)
      if (rec === undefined || rec.secret_sha256.toLowerCase() !== rootEntry.secretSha256Hex) {
        rootStandingDefaultsByAgent.delete(agentKey)
      }
    }
  }
  const sha256Hex = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex")
  const verifySecretMatchesHash = (secret: string, expectedSha256Hex: string): boolean => {
    if (!/^[0-9a-f]{64}$/.test(expectedSha256Hex)) return false
    const got = createHash("sha256").update(secret, "utf8").digest()
    const expected = Buffer.from(expectedSha256Hex, "hex")
    return got.length === expected.length && timingSafeEqual(got, expected)
  }
  const lookupPeerUid = async (sock: Socket): Promise<{ readonly checked: boolean; readonly uid?: number }> => {
    if (options.lookupPeerUid !== undefined) {
      const uid = await options.lookupPeerUid(sock)
      return { checked: uid !== undefined, ...(uid === undefined ? {} : { uid }) }
    }
    return lookupLoopbackPeerUid(sock.remoteAddress, sock.remotePort, sock.localAddress, sock.localPort)
  }
  let storeUnavailable = false
  let lastDirMtimeMs = -1
  let lastCanaryDirMtimeMs = -1
  let lastReloadAt = 0
  let watcherActive = false
  let inFlightReload: Promise<void> | undefined
  let reloadPending = false
  const activeClients = new Set<Socket>()
  const activeUpstreams = new Set<Socket>()
  // Insertion-ordered set of connections waiting for auth; oldest is evicted when full so floods never block new CONNECTs.
  const pendingUnauth = new Set<Socket>()
  let totalTunnels = 0
  const agentTunnels = new Map<string, number>()

  const closeLease = (lease: LeaseEntry): Promise<void> => {
    if (lease.closePromise !== undefined) return lease.closePromise
    lease.state = "closing"
    leasesBySecretHash.delete(lease.secretHash)
    purgePrincipal(lease.agentId, lease.secretHash)
    closingPorts.add(lease.port)
    lease.closePromise = (async () => {
      for (const sock of lease.clientSockets) sock.destroy()
      for (const sock of lease.upstreamSockets) sock.destroy()
      await Promise.all(
        lease.servers.map(
          (s) =>
            new Promise<void>((resolve) => {
              s.close(() => resolve())
            }),
        ),
      )
      lease.clientSockets.clear()
      lease.upstreamSockets.clear()
      lease.state = "closed"
      leasesByPort.delete(lease.port)
      closingPorts.delete(lease.port)
    })()
    return lease.closePromise
  }

  const sweepLeases = (): Promise<void> => {
    sessions.sweep(generations)
    const activeHashes = sessions.activeSecretHashes()
    sweepRequestContexts(nowMs(), activeHashes)
    const nowSec = Math.floor(nowMs() / 1000)
    const toClose: Array<Promise<void>> = []
    for (const lease of leasesByPort.values()) {
      if (lease.state !== "active") continue
      const currentGen = generations.get(lease.agentId)
      const expired = lease.expiresAt > 0 && nowSec >= lease.expiresAt
      const genMismatch = currentGen === undefined || currentGen !== lease.recordGeneration
      const sessionGone = !activeHashes.has(lease.secretHash)
      if (expired || genMismatch || sessionGone) {
        toClose.push(closeLease(lease))
      }
    }
    return toClose.length === 0 ? Promise.resolve() : Promise.all(toClose).then(() => undefined)
  }

  const reloadAll = async (): Promise<void> => {
    if (inFlightReload !== undefined) {
      reloadPending = true
      return inFlightReload
    }
    inFlightReload = (async () => {
      do {
        reloadPending = false
        const dirStat = await stat(options.storeDir).catch(() => undefined)
        const outcome = await Effect.runPromise(Effect.result(loadAgentRecordsTolerant(options.storeDir)))
        if (Result.isFailure(outcome)) {
          // Preserve the last good map on transient read errors; mark unavailable only if we never loaded.
          if (!hasLoadedStore) storeUnavailable = true
          warnStore(`could not read token store at ${options.storeDir}: ${outcome.failure}`)
          lastReloadAt = Date.now()
          continue
        }
        const { records: loaded, skipped } = outcome.success
        for (const badName of skipped) {
          warnStore(`skipped unreadable or corrupt agent record ${badName}`)
        }
        records.clear()
        generations.clear()
        for (const r of loaded) {
          const key = r.agent_id.toLowerCase()
          records.set(key, r)
          generations.set(key, recordGenerationOf(r))
        }
        canaryEntries.clear()
        // Sample canaries/ mtime before reading so a write during reloadAll triggers the next refresh.
        const cStat = await stat(forwarderCanaryDir(options.storeDir)).catch(() => undefined)
        if (cStat !== undefined) {
          localCanaryKey = await loadLocalCanaryKey(options.storeDir).catch(() => undefined)
          if (localCanaryKey !== undefined) {
            for (const r of loaded) {
              const key = r.agent_id.toLowerCase()
              const cFile = await loadForwarderCanaries(options.storeDir, key).catch(() => ({ version: 1, entries: [] }))
              canaryEntries.set(key, cFile.entries)
            }
          }
        } else {
          localCanaryKey = undefined
        }
        for (const [key, cached] of signers) {
          if (generations.get(key) !== cached.generation) signers.delete(key)
        }
        const cfgOutcome = await Effect.runPromise(Effect.result(readForwarderConfig(options.storeDir)))
        if (Result.isSuccess(cfgOutcome)) {
          const cfg = cfgOutcome.success
          if (cfg?.lease_pool_start !== undefined && cfg.lease_pool_end !== undefined) {
            const nextPoolCheck = validateLeasePoolBounds(cfg.lease_pool_start, cfg.lease_pool_end)
            if (nextPoolCheck.ok) {
              leasePoolStart = cfg.lease_pool_start
              leasePoolEnd = cfg.lease_pool_end
            } else {
              warnStore(`ignoring invalid lease pool in _config.json: ${nextPoolCheck.error}`)
            }
          } else {
            leasePoolStart = options.leasePool?.start ?? defaultLeasePoolStart
            leasePoolEnd = options.leasePool?.end ?? defaultLeasePoolEnd
          }
        }
        await sweepLeases()
        hasLoadedStore = true
        storeUnavailable = false
        if (dirStat !== undefined) lastDirMtimeMs = dirStat.mtimeMs
        lastCanaryDirMtimeMs = cStat !== undefined && localCanaryKey !== undefined ? cStat.mtimeMs : -1
        lastReloadAt = Date.now()
      } while (reloadPending)
    })().finally(() => {
      inFlightReload = undefined
    })
    return inFlightReload
  }

  await reloadAll()

  const maybeRefreshFromDisk = async (): Promise<void> => {
    const now = Date.now()
    if (now - lastReloadAt < reloadCooldownMillis) return
    const dirStat = await stat(options.storeDir).catch(() => undefined)
    const cStat = await stat(forwarderCanaryDir(options.storeDir)).catch(() => undefined)
    const cMtime = cStat?.mtimeMs ?? -1
    // Reload when mtime changed, when fs.watch is inactive, when store was unavailable, or within 1.5 s (coarse 1 s fs granularity).
    const coarseSameSecond = dirStat !== undefined && Math.abs(dirStat.mtimeMs - lastReloadAt) < 1_500
    if (storeUnavailable || !watcherActive || dirStat === undefined || dirStat.mtimeMs !== lastDirMtimeMs || cMtime !== lastCanaryDirMtimeMs || coarseSameSecond) {
      await reloadAll()
    } else {
      lastReloadAt = now
    }
  }

  const getMachineSigner = async (record: AgentTokenRecord): Promise<MachineKeySigner | undefined> => {
    if (record.key_tier === undefined && record.public_key === undefined && record.key_file === undefined) {
      return undefined
    }
    if (record.key_tier === undefined || record.public_key === undefined || record.key_file === undefined) {
      throw new Error(`agent record ${record.agent_id} has incomplete hardware key metadata; re-enroll this machine`)
    }
    const agentKey = record.agent_id.toLowerCase()
    const gen = generations.get(agentKey) ?? recordGenerationOf(record)
    const cached = signers.get(agentKey)
    if (cached !== undefined && cached.generation === gen) return cached.signer
    const keyPath = record.key_file.startsWith("/") ? record.key_file : join(options.storeDir, record.key_file)
    const loaded = await loadMachineSigner(
      keyPath,
      { keyTier: record.key_tier, publicKeyB64Url: record.public_key },
      options.keyCustody,
    )
    signers.set(agentKey, { generation: gen, signer: loaded })
    return loaded
  }

  const flushCanaryReports = async (agentId: string): Promise<void> => {
    const record = records.get(agentId.toLowerCase())
    if (record === undefined) return
    const signer = await getMachineSigner(record).catch(() => undefined)
    if (signer === undefined) return
    for (const item of canaryQueue.pending()) {
      if (item.agent_id.toLowerCase() !== record.agent_id.toLowerCase()) continue
      const res = await sendForwarderCanaryRequest({
        record,
        signer,
        agentHost,
        path: "/v1/forwarder/canary-report",
        payload: {
          event_id: item.event_id,
          canary_id: item.canary_id,
          generation: item.generation,
          ...(item.local_peer === undefined ? {} : { local_peer: item.local_peer }),
        },
      }).catch(() => undefined)
      if (res !== undefined && res.status >= 200 && res.status < 300) {
        canaryQueue.remove(item.event_id)
      }
    }
  }

  const checkForwarderDecoyOnDenied = async (auth: ForwarderAuth | undefined, client: Socket): Promise<void> => {
    if (auth === undefined || localCanaryKey === undefined) return
    const entries = canaryEntries.get(auth.agent)
    if (entries === undefined || entries.length === 0) return
    const match = matchForwarderCanary(entries, localCanaryKey, auth.agent, auth.secret)
    if (match === undefined) return
    const peer = await lookupPeerUid(client).catch(() => ({ checked: false, uid: undefined }))
    const uid = peer.checked ? peer.uid : undefined
    options.onCanaryHit?.({
      agentId: auth.agent,
      canaryId: match.entry.canary_id,
      generation: match.entry.generation,
      shouldAlert: match.shouldAlert,
      ...(uid === undefined ? {} : { uid }),
    })
    if (!match.shouldAlert) return
    canaryQueue.enqueue({
      agent_id: auth.agent,
      canary_id: match.entry.canary_id,
      generation: match.entry.generation,
      ...(uid === undefined ? {} : { local_peer: { uid } }),
    })
    void flushCanaryReports(auth.agent)
  }

  const retryTimer = setInterval(() => {
    const pending = canaryQueue.pending()
    if (pending.length === 0) return
    const agents = new Set<string>()
    for (const item of pending) agents.add(item.agent_id.toLowerCase())
    for (const id of agents) void flushCanaryReports(id)
  }, 30_000)
  retryTimer.unref()

  const healthTimer = setInterval(() => {
    void (async () => {
      for (const [agentKey, entries] of canaryEntries) {
        const record = records.get(agentKey)
        if (record === undefined) continue
        const signer = await getMachineSigner(record).catch(() => undefined)
        if (signer === undefined) continue
        const items: Array<{ readonly canary_id: string; readonly health: string }> = []
        for (const entry of entries) {
          if (entry.state !== "active" || entry.receipt === undefined) continue
          const check = await checkCanaryReceiptHealth(entry.receipt)
          if (!check.ok) continue
          items.push({ canary_id: entry.canary_id, health: check.health })
        }
        if (items.length === 0) continue
        await sendForwarderCanaryRequest({
          record,
          signer,
          agentHost,
          path: "/v1/forwarder/canary-status",
          payload: { items },
        }).catch(() => undefined)
      }
    })()
  }, 15 * 60_000)
  healthTimer.unref()

  const authenticate = async (
    auth: ForwarderAuth | undefined,
    client: Socket,
  ): Promise<
    | { readonly _tag: "Ok"; readonly record: AgentTokenRecord; readonly generation: string; readonly session?: ForwarderSession }
    | { readonly _tag: "Unavailable" }
    | { readonly _tag: "PeerMismatch" }
    | { readonly _tag: "Denied" }
  > => {
    await maybeRefreshFromDisk()
    if (storeUnavailable) return { _tag: "Unavailable" }
    if (auth === undefined) return { _tag: "Denied" }
    const record = records.get(auth.agent)
    if (record === undefined) return { _tag: "Denied" }
    const gen = generations.get(auth.agent) ?? recordGenerationOf(record)
    let matchedSession: ForwarderSession | undefined
    if (isSessionSecret(auth.secret)) {
      matchedSession = sessions.lookup(auth.agent, auth.secret, gen)
      if (matchedSession === undefined) return { _tag: "Denied" }
    } else if (!verifyForwarderSecret(auth.secret, record.secret_sha256)) {
      return { _tag: "Denied" }
    }
    // Enforce Linux loopback peer UID matches record.user when peer UID verification is active (fail closed when checked).
    const peerLookup = await lookupPeerUid(client)
    if (peerLookup.checked) {
      const expectedUid = await resolveUserUid(record.user)
      if (peerLookup.uid === undefined || expectedUid === undefined || peerLookup.uid !== expectedUid) {
        return { _tag: "PeerMismatch" }
      }
    }
    return { _tag: "Ok", record, generation: gen, ...(matchedSession === undefined ? {} : { session: matchedSession }) }
  }

  const readBoundedBody = async (socket: Socket, initial: Buffer, contentLength: number): Promise<Buffer | undefined> => {
    if (contentLength === 0) return Buffer.alloc(0)
    if (contentLength < 0 || contentLength > 16_384) return undefined
    if (initial.length >= contentLength) return initial.subarray(0, contentLength)
    return new Promise((resolve) => {
      const chunks: Array<Buffer> = initial.length > 0 ? [initial] : []
      let total = initial.length
      let settled = false
      const done = (res: Buffer | undefined) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        socket.pause()
        socket.removeListener("data", onData)
        socket.removeListener("end", onClose)
        socket.removeListener("close", onClose)
        socket.removeListener("error", onClose)
        resolve(res)
      }
      const onData = (chunk: Buffer) => {
        chunks.push(chunk)
        total += chunk.length
        if (total >= contentLength) {
          const joined = Buffer.concat(chunks)
          done(joined.subarray(0, contentLength))
        }
      }
      const onClose = () => done(undefined)
      const timer = setTimeout(() => done(undefined), readHeadTimeoutMillis)
      socket.on("data", onData)
      socket.once("end", onClose)
      socket.once("close", onClose)
      socket.once("error", onClose)
      socket.resume()
    })
  }

  const sendJson = (socket: Socket, statusLine: string, payload: unknown) => {
    const body = `${JSON.stringify(payload)}\n`
    if (socket.destroyed || !socket.writable) return
    const bytes = Buffer.from(body, "utf8")
    const head = [
      statusLine,
      "Content-Type: application/json; charset=utf-8",
      `Content-Length: ${bytes.length}`,
      "Connection: close",
      "Cache-Control: no-store",
      "",
      "",
    ].join("\r\n")
    endAndDestroySoon(socket, Buffer.concat([Buffer.from(head, "latin1"), bytes]), closeLingerMillis)
  }

  const handleRegisterRequestContext = (
    client: Socket,
    agentId: string,
    secretHashHex: string,
    obj: Record<string, unknown>,
    opts: {
      readonly allowStanding: boolean
      readonly isSession: boolean
      readonly isKeyBound: boolean
      readonly maxExpiresAtMs?: number | undefined
    },
  ): void => {
    const agentKey = agentId.toLowerCase()
    const pKey = principalKeyOf(agentKey, secretHashHex)
    if (obj["standing"] === true) {
      if (!opts.allowStanding) {
        sendJson(client, "HTTP/1.1 403 Forbidden", { error: "standing defaults cannot be mutated on confinement lease ports" })
        return
      }
      if (obj["agent_note"] !== undefined) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "agent_note cannot be set as a standing default" })
        return
      }
      sweepRequestContexts(nowMs())
      const prev = opts.isSession
        ? sessionStandingDefaultsByAgent.get(agentKey)?.get(secretHashHex)
        : (() => {
            const rootEntry = rootStandingDefaultsByAgent.get(agentKey)
            return rootEntry !== undefined && rootEntry.secretSha256Hex === secretHashHex ? rootEntry.options : undefined
          })()
      let holdMillis = prev?.hold_millis
      let replyTimeoutMillis = prev?.reply_timeout_millis
      if (Object.hasOwn(obj, "hold_millis")) {
        const rawHold = obj["hold_millis"]
        if (rawHold === null) {
          holdMillis = undefined
        } else if (typeof rawHold === "number" && Number.isInteger(rawHold) && rawHold >= 0 && rawHold <= 90_000) {
          holdMillis = rawHold
        } else {
          sendJson(client, "HTTP/1.1 400 Bad Request", { error: "hold_millis must be null or an integer between 0 and 90000" })
          return
        }
      }
      if (Object.hasOwn(obj, "reply_timeout_millis")) {
        const rawReply = obj["reply_timeout_millis"]
        if (rawReply === null) {
          replyTimeoutMillis = undefined
        } else if (typeof rawReply === "number" && Number.isInteger(rawReply) && rawReply >= 0 && rawReply <= 900_000) {
          replyTimeoutMillis = rawReply
        } else {
          sendJson(client, "HTTP/1.1 400 Bad Request", { error: "reply_timeout_millis must be null or an integer between 0 and 900000" })
          return
        }
      }
      const nextOpts: RequestContextOptions = {
        ...(holdMillis === undefined ? {} : { hold_millis: holdMillis }),
        ...(replyTimeoutMillis === undefined ? {} : { reply_timeout_millis: replyTimeoutMillis }),
      }
      if (opts.isSession) {
        if (holdMillis === undefined && replyTimeoutMillis === undefined) {
          const standingBucket = sessionStandingDefaultsByAgent.get(agentKey)
          if (standingBucket !== undefined) {
            standingBucket.delete(secretHashHex)
            if (standingBucket.size === 0) sessionStandingDefaultsByAgent.delete(agentKey)
          }
        } else {
          let standingBucket = sessionStandingDefaultsByAgent.get(agentKey)
          const exists = standingBucket?.has(secretHashHex) === true
          if (
            !exists &&
            ((standingBucket?.size ?? 0) >= maxStandingSessionsPerAgent ||
              countTotalStandingSessions() >= maxTotalStandingSessions)
          ) {
            sendJson(client, "HTTP/1.1 429 Too Many Requests", {
              error: "forwarder standing-defaults capacity reached; end unused sessions and retry",
            })
            return
          }
          if (standingBucket === undefined) {
            standingBucket = new Map<string, RequestContextOptions>()
            sessionStandingDefaultsByAgent.set(agentKey, standingBucket)
          }
          standingBucket.set(secretHashHex, nextOpts)
        }
      } else {
        if (holdMillis === undefined && replyTimeoutMillis === undefined) {
          rootStandingDefaultsByAgent.delete(agentKey)
        } else {
          rootStandingDefaultsByAgent.set(agentKey, {
            secretSha256Hex: secretHashHex,
            options: nextOpts,
          })
        }
      }
      sendJson(client, "HTTP/1.1 200 OK", {
        standing: true,
        hold_millis: holdMillis ?? null,
        reply_timeout_millis: replyTimeoutMillis ?? null,
      })
      return
    }

    const ctxOpts: { hold_millis?: number; reply_timeout_millis?: number; agent_note?: string } = {}
    const rawHold = obj["hold_millis"]
    if (rawHold !== undefined) {
      if (typeof rawHold !== "number" || !Number.isInteger(rawHold) || rawHold < 0 || rawHold > 90_000) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "hold_millis must be an integer between 0 and 90000" })
        return
      }
      ctxOpts.hold_millis = rawHold
    }
    const rawReply = obj["reply_timeout_millis"]
    if (rawReply !== undefined) {
      if (typeof rawReply !== "number" || !Number.isInteger(rawReply) || rawReply < 0 || rawReply > 900_000) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "reply_timeout_millis must be an integer between 0 and 900000" })
        return
      }
      ctxOpts.reply_timeout_millis = rawReply
    }
    const wantsPinned = obj["pinned"] === true
    if (wantsPinned) {
      if (!opts.allowStanding) {
        sendJson(client, "HTTP/1.1 403 Forbidden", { error: "pinned session request contexts cannot be created on confinement lease ports" })
        return
      }
      if (!opts.isSession) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "pinned request contexts require a forwarder session" })
        return
      }
    }
    const rawNote = obj["agent_note"]
    if (rawNote !== undefined) {
      if (!opts.isKeyBound) {
        sendJson(client, "HTTP/1.1 400 Bad Request", {
          error: "agent_note requires a key-bound machine forwarder record; re-enroll with sudo scro setup forwarder --enroll or remove --note / SCRO_NOTE",
        })
        return
      }
      if (typeof rawNote !== "string" || rawNote.length > 2_000) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "agent_note must be a string up to 2000 characters" })
        return
      }
      if (hasBannedPlainTextControlChar(rawNote)) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "agent_note cannot contain control or invisible formatting characters" })
        return
      }
      ctxOpts.agent_note = rawNote
    }
    const serializedPreview = serializeAsciiJson(ctxOpts)
    if (Buffer.byteLength(serializedPreview, "utf8") > maxSerializedRequestOptionsBytes) {
      sendJson(client, "HTTP/1.1 400 Bad Request", { error: `serialized request options exceed ${maxSerializedRequestOptionsBytes} bytes` })
      return
    }
    const rawTtl = obj["ttl_seconds"]
    let ttlMs = wantsPinned ? maxRequestContextTtlMs : defaultRequestContextTtlMs
    if (rawTtl !== undefined) {
      if (typeof rawTtl !== "number" || !Number.isFinite(rawTtl) || rawTtl < 1) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "ttl_seconds must be a positive number" })
        return
      }
      ttlMs = Math.min(maxRequestContextTtlMs, Math.round(rawTtl * 1000))
    }
    const currentMs = nowMs()
    sweepRequestContexts(currentMs)
    const expiresAtMs =
      wantsPinned && opts.maxExpiresAtMs !== undefined
        ? opts.maxExpiresAtMs
        : opts.maxExpiresAtMs === undefined
          ? currentMs + ttlMs
          : Math.min(currentMs + ttlMs, opts.maxExpiresAtMs)
    if (expiresAtMs <= currentMs) {
      sendJson(client, "HTTP/1.1 403 Forbidden", { error: "session or lease has expired" })
      return
    }
    let bucket = requestContextsByPrincipal.get(pKey)
    if (bucket === undefined) {
      bucket = new Map<string, RequestContextEntry>()
      requestContextsByPrincipal.set(pKey, bucket)
    }
    if (wantsPinned) {
      // Each session holds at most one pinned context, exempt from short-lived FIFO eviction.
      let pinnedCountForAgent = 0
      let totalPinnedCount = 0
      for (const [otherKey, otherBucket] of requestContextsByPrincipal) {
        for (const [existingId, existing] of otherBucket) {
          if (existing.pinned !== true) continue
          if (otherKey === pKey) {
            otherBucket.delete(existingId)
            requestContextOwnerById.delete(existingId)
            continue
          }
          totalPinnedCount += 1
          if (otherKey.startsWith(`${agentKey}:`)) pinnedCountForAgent += 1
        }
      }
      if (pinnedCountForAgent >= maxStandingSessionsPerAgent || totalPinnedCount >= maxTotalStandingSessions) {
        if (bucket.size === 0) requestContextsByPrincipal.delete(pKey)
        sendJson(client, "HTTP/1.1 429 Too Many Requests", {
          error: "forwarder pinned request-context capacity reached; end unused sessions and retry",
        })
        return
      }
    } else {
      // Evict strictly non-pinned contexts within the caller's own bucket; never evict pinned session contexts or another principal's contexts.
      const unpinnedIds: Array<string> = []
      for (const [existingId, existing] of bucket) {
        if (existing.pinned !== true) unpinnedIds.push(existingId)
      }
      while (unpinnedIds.length >= maxRequestContextsPerPrincipal) {
        const oldest = unpinnedIds.shift()
        if (oldest === undefined) break
        bucket.delete(oldest)
        requestContextOwnerById.delete(oldest)
      }
      let unpinnedForAgent = 0
      let totalUnpinned = 0
      for (const [otherKey, otherBucket] of requestContextsByPrincipal) {
        const isAgent = otherKey.startsWith(`${agentKey}:`)
        for (const existing of otherBucket.values()) {
          if (existing.pinned === true) continue
          totalUnpinned += 1
          if (isAgent) unpinnedForAgent += 1
        }
      }
      if (unpinnedForAgent >= maxRequestContextsPerAgent || totalUnpinned >= maxTotalRequestContexts) {
        if (bucket.size === 0) requestContextsByPrincipal.delete(pKey)
        sendJson(client, "HTTP/1.1 429 Too Many Requests", { error: "forwarder request-context capacity reached; retry shortly" })
        return
      }
    }
    const ctxId = `ctx_${randomBytes(12).toString("base64url")}`
    bucket.set(ctxId, {
      agentId: agentKey,
      secretSha256Hex: secretHashHex,
      expiresAtMs,
      options: ctxOpts,
      ...(wantsPinned ? { pinned: true } : {}),
    })
    requestContextOwnerById.set(ctxId, pKey)
    sendJson(client, "HTTP/1.1 201 Created", {
      ctxId,
      expires_at: Math.floor(expiresAtMs / 1000),
    })
  }

  const handleSessionControl = async (
    client: Socket,
    method: string,
    target: string,
    headerLines: ReadonlyArray<string>,
    carry: Buffer,
  ): Promise<void> => {
    const auth = parseProxyBasicAuth(headerLines)
    const authResult = await authenticate(auth, client)
    if (authResult._tag === "Unavailable") {
      sendJson(client, "HTTP/1.1 503 Service Unavailable", { error: "token store unavailable" })
      return
    }
    if (authResult._tag === "PeerMismatch") {
      sendJson(client, "HTTP/1.1 403 Forbidden", { error: "connecting user does not match this machine record" })
      return
    }
    if (authResult._tag === "Denied") {
      sendJson(client, "HTTP/1.1 407 Proxy Authentication Required", { error: "forwarder secret missing or unknown" })
      return
    }

    const { record, generation, session } = authResult
    if (method === "GET" && target === "/_scro/v1/sessions") {
      sendJson(client, "HTTP/1.1 200 OK", {
        agent_id: record.agent_id,
        key_tier: record.key_tier ?? null,
        sessions: sessions.list(record.agent_id, generation, session),
      })
      return
    }

    const clLine = headerLines.find((l) => /^content-length:/i.test(l))
    const clRaw = clLine === undefined ? "0" : clLine.slice(clLine.indexOf(":") + 1).trim()
    const cl = /^\d{1,5}$/.test(clRaw) ? Number(clRaw) : -1
    const bodyBuf = await readBoundedBody(client, carry, cl)
    if (bodyBuf === undefined) {
      sendJson(client, "HTTP/1.1 400 Bad Request", { error: "invalid or oversized request body" })
      return
    }
    let parsed: unknown = {}
    if (bodyBuf.length > 0) {
      try {
        parsed = JSON.parse(bodyBuf.toString("utf8"))
      } catch {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "invalid JSON body" })
        return
      }
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      sendJson(client, "HTTP/1.1 400 Bad Request", { error: "request body must be a JSON object" })
      return
    }
    const obj: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(parsed)) obj[k] = v

    if (method === "POST" && target === "/_scro/v1/sessions") {
      if (record.key_tier === undefined || record.public_key === undefined || record.key_file === undefined) {
        sendJson(client, "HTTP/1.1 409 Conflict", {
          error: "local sessions require a key-bound machine token; re-enroll with sudo scro setup forwarder --enroll",
        })
        return
      }
      const modeVal = obj["mode"]
      const mode = modeVal === "init" || modeVal === "fork" || modeVal === "spawn" ? modeVal : undefined
      if (mode === undefined) {
        sendJson(client, "HTTP/1.1 400 Bad Request", { error: "mode must be init, fork, or spawn" })
        return
      }
      const label = typeof obj["label"] === "string" ? obj["label"] : undefined
      const rawCreds = obj["allowed_credential_ids"]
      let allowedCreds: ReadonlyArray<string> | undefined
      if (rawCreds !== undefined) {
        if (!Array.isArray(rawCreds) || !rawCreds.every((x) => typeof x === "string")) {
          sendJson(client, "HTTP/1.1 400 Bad Request", { error: "allowed_credential_ids must be a string array" })
          return
        }
        allowedCreds = rawCreds
      }
      const ttl = typeof obj["ttl_seconds"] === "number" ? obj["ttl_seconds"] : undefined
      const wantsLease = obj["lease"] === true
      const allowSshDial = obj["allow_ssh_dial"] === true
      const minted = sessions.mint(record.agent_id, generation, session, {
        mode,
        ...(label === undefined ? {} : { label }),
        ...(allowedCreds === undefined ? {} : { allowed_credential_ids: allowedCreds }),
        ...(ttl === undefined ? {} : { ttl_seconds: ttl }),
      })
      if (!minted.ok) {
        sendJson(client, `HTTP/1.1 ${minted.status} Error`, { error: minted.error })
        return
      }
      if (!wantsLease) {
        sendJson(client, "HTTP/1.1 201 Created", {
          secret: minted.secret,
          proxy_url: `http://${record.agent_id.toLowerCase()}:${minted.secret}@localhost:${actualPort}`,
          session: minted.session,
        })
        return
      }
      const lease = await allocateLease({
        secret: minted.secret,
        agentId: record.agent_id.toLowerCase(),
        recordGeneration: generation,
        expiresAt: minted.session.expires_at,
        allowSshDial,
      })
      if (lease === undefined) {
        sessions.endBySecretHash(hashSessionSecret(minted.secret))
        sendJson(client, "HTTP/1.1 503 Service Unavailable", {
          error: `scro: local confinement lease pool exhausted (${leasePoolStart}-${leasePoolEnd}); stop unused confined runs or widen the pool with sudo scro setup forwarder --upgrade --user NAME --lease-pool START-END`,
        })
        return
      }
      sendJson(client, "HTTP/1.1 201 Created", {
        secret: minted.secret,
        proxy_url: `http://${record.agent_id.toLowerCase()}:${minted.secret}@localhost:${lease.port}`,
        session: minted.session,
        lease: {
          port: lease.port,
          pool_start: leasePoolStart,
          pool_end: leasePoolEnd,
          management_port: actualPort,
        },
      })
      return
    }

    if (method === "POST" && target === "/_scro/v1/sessions/end") {
      const ended = sessions.end(record.agent_id, session, {
        ...(obj["group"] === true ? { group: true } : {}),
        ...(obj["all"] === true ? { all: true } : {}),
        ...(typeof obj["instance_suffix"] === "string" ? { instance_suffix: obj["instance_suffix"] } : {}),
      })
      await sweepLeases()
      sendJson(client, "HTTP/1.1 200 OK", { ended })
      return
    }

    if (method === "POST" && target === "/_scro/v1/request-context") {
      const isKeyBound =
        record.key_tier !== undefined && record.public_key !== undefined && record.key_file !== undefined
      handleRegisterRequestContext(client, record.agent_id, sha256Hex(auth?.secret ?? ""), obj, {
        allowStanding: true,
        isSession: session !== undefined,
        isKeyBound,
        ...(session !== undefined && session.expiresAt > 0 ? { maxExpiresAtMs: session.expiresAt * 1000 } : {}),
      })
      return
    }

    sendJson(client, "HTTP/1.1 404 Not Found", { error: "unknown forwarder control route" })
  }

  /** Counts `client` among the connections still to send a request head, refusing the oldest such one when full. */
  const awaitHead = (client: Socket) => {
    while (pendingUnauth.size >= maxUnauthenticated) {
      const oldest = pendingUnauth.values().next().value
      if (oldest === undefined) break
      pendingUnauth.delete(oldest)
      sendResponse(
        oldest,
        "HTTP/1.1 503 Service Unavailable",
        ["Retry-After: 1"],
        "scro: the token forwarder has too many connections waiting to send a request; retry in a few seconds\n",
        true,
      )
    }
    pendingUnauth.add(client)
  }

  const openAndPipeUpstreamTunnel = async (params: {
    readonly client: Socket
    readonly target: string
    readonly record: AgentTokenRecord
    readonly activeSession: ForwarderSession | undefined
    readonly label: string
    readonly ctxId: string
    readonly callerSecret: string
    readonly carry: Buffer
    readonly lease?: LeaseEntry
  }): Promise<void> => {
    const { client, target, record, activeSession, label, ctxId, callerSecret, lease } = params
    let carry = params.carry
    const agentKey = record.agent_id.toLowerCase()

    // Resolve hop-by-hop Scro-Request-Options before dialing upstream so invalid/cross-session ctxIds fail closed.
    // Merge ~ctx_ overrides onto standing defaults so note-only contexts preserve standing timeouts.
    let requestOptions: RequestContextOptions | undefined
    const callerHashHex = sha256Hex(callerSecret)
    const standingDefaults =
      activeSession !== undefined
        ? sessionStandingDefaultsByAgent.get(agentKey)?.get(callerHashHex)
        : (() => {
            const rootEntry = rootStandingDefaultsByAgent.get(agentKey)
            return rootEntry !== undefined && rootEntry.secretSha256Hex === callerHashHex ? rootEntry.options : undefined
          })()
    if (ctxId !== "") {
      const currentMs = nowMs()
      sweepRequestContexts(currentMs)
      const ownerKey = requestContextOwnerById.get(ctxId)
      const entry = ownerKey === undefined ? undefined : requestContextsByPrincipal.get(ownerKey)?.get(ctxId)
      if (
        entry === undefined ||
        entry.expiresAtMs <= currentMs ||
        entry.agentId !== agentKey ||
        !verifySecretMatchesHash(callerSecret, entry.secretSha256Hex)
      ) {
        sendResponse(
          client,
          "HTTP/1.1 403 Forbidden",
          [],
          "scro: request context not found, expired, or bound to another session\n",
          true,
        )
        options.onLog?.({ agent: record.agent_id, target, status: 403, bytesIn: 0, bytesOut: 0 })
        return
      }
      const merged: { hold_millis?: number; reply_timeout_millis?: number; agent_note?: string } = {
        ...(standingDefaults?.hold_millis === undefined ? {} : { hold_millis: standingDefaults.hold_millis }),
        ...(standingDefaults?.reply_timeout_millis === undefined ? {} : { reply_timeout_millis: standingDefaults.reply_timeout_millis }),
        ...(entry.options.hold_millis === undefined ? {} : { hold_millis: entry.options.hold_millis }),
        ...(entry.options.reply_timeout_millis === undefined ? {} : { reply_timeout_millis: entry.options.reply_timeout_millis }),
        ...(entry.options.agent_note === undefined ? {} : { agent_note: entry.options.agent_note }),
      }
      if (
        merged.hold_millis !== undefined ||
        merged.reply_timeout_millis !== undefined ||
        merged.agent_note !== undefined
      ) {
        requestOptions = merged
      }
    } else {
      requestOptions = standingDefaults
    }
    const currentForAgent = agentTunnels.get(agentKey) ?? 0
    if (currentForAgent >= maxTunnelsPerAgent || totalTunnels >= maxTotalTunnels) {
      sendResponse(
        client,
        "HTTP/1.1 503 Service Unavailable",
        [],
        `scro: token forwarder tunnel limit reached for ${record.agent_id}; close idle connections and retry\n`,
        true,
      )
      options.onLog?.({ agent: record.agent_id, target, status: 503, bytesIn: 0, bytesOut: 0 })
      return
    }

    totalTunnels++
    agentTunnels.set(agentKey, currentForAgent + 1)
    let tunnelReleased = false
    const releaseTunnel = () => {
      if (tunnelReleased) return
      tunnelReleased = true
      totalTunnels = Math.max(0, totalTunnels - 1)
      const left = (agentTunnels.get(agentKey) ?? 1) - 1
      if (left <= 0) agentTunnels.delete(agentKey)
      else agentTunnels.set(agentKey, left)
    }

    try {
      // Load machine key signer before dialing upstream so a missing/corrupt enrolled key fails closed immediately.
      let signer: MachineKeySigner | undefined
      try {
        signer = await getMachineSigner(record)
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error)
        sendResponse(client, "HTTP/1.1 503 Service Unavailable", [], `scro: ${msg}\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 503, bytesIn: 0, bytesOut: 0 })
        return
      }
      if (lease !== undefined && lease.state !== "active") {
        client.destroy()
        return
      }

      // Connect to the proxy listener over TLS pinned to that agent's proxy CA alone.
      const upstream = await new Promise<TLSSocket | Error>((resolve) => {
        const sock = connectTls({
          host: record.proxy_host,
          port: record.proxy_port,
          ...(isIP(record.proxy_host) === 0 ? { servername: record.proxy_host } : {}),
          ca: [record.ca_pem],
          rejectUnauthorized: true,
          ALPNProtocols: ["http/1.1"],
          ...(signer !== undefined ? { minVersion: "TLSv1.3" as const } : {}),
        })
        activeUpstreams.add(sock)
        if (lease !== undefined) lease.upstreamSockets.add(sock)
        sock.once("close", () => {
          activeUpstreams.delete(sock)
          lease?.upstreamSockets.delete(sock)
        })
        let done = false
        const settle = (res: TLSSocket | Error) => {
          if (done) return
          done = true
          sock.setTimeout(0)
          sock.removeListener("error", onHandshakeError)
          if (!(res instanceof Error)) {
            sock.on("error", () => sock.destroy())
          }
          resolve(res)
        }
        const onHandshakeError = (err: Error) => settle(err)
        sock.setTimeout(upstreamConnectTimeoutMillis, () => {
          sock.destroy()
          settle(new Error(`proxy listener at ${record.proxy_host}:${record.proxy_port} timed out`))
        })
        sock.once("error", onHandshakeError)
        sock.once("secureConnect", () => settle(sock))
      })

      if (upstream instanceof Error) {
        sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], `scro: could not reach proxy listener: ${upstream.message}\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
        return
      }
      if (client.destroyed || !client.writable || (lease !== undefined && lease.state !== "active")) {
        upstream.destroy()
        return
      }

      let keyProofHeaderLine: string | undefined
      if (signer !== undefined) {
        const tokenId = record.token_id ?? tokenIdFromCapabilityToken(record.token)
        if (tokenId === undefined) {
          upstream.destroy()
          sendResponse(client, "HTTP/1.1 503 Service Unavailable", [], "scro: enrolled token record lacks a valid token id\n", true)
          options.onLog?.({ agent: record.agent_id, target, status: 503, bytesIn: 0, bytesOut: 0 })
          return
        }
        try {
          const ekm = exportConnectKeyingMaterial(upstream)
          const claims = activeSession !== undefined ? sessionKeyProofClaims(activeSession, label) : undefined
          const proofVal = await signKeyProofHeader(signer, {
            ekm,
            tokenId,
            agentId: record.agent_id,
            target,
            ...(claims === undefined ? {} : { claims }),
          })
          keyProofHeaderLine = `${KEY_PROOF_HEADER}: ${proofVal}`
        } catch (error) {
          upstream.destroy()
          const msg = error instanceof Error ? error.message : String(error)
          sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], `scro: could not sign machine key proof: ${msg}\n`, true)
          options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
          return
        }
      }

      // The session label goes on as the agent sent it; any ~<ctxId> suffix is stripped above.
      // For key-bound records send strictly ASCII Scro-Request-Options (under TLS 1.3 EKM).
      // For non-key-bound records encode numeric timers in the authenticated username suffix so Proxy honors them.
      let upstreamSuffix = ""
      let requestOptionsHeader: string | undefined
      if (requestOptions !== undefined) {
        if (signer !== undefined) {
          const serialized = serializeAsciiJson(requestOptions)
          if (Buffer.byteLength(serialized, "utf8") <= maxSerializedRequestOptionsBytes) {
            requestOptionsHeader = `Scro-Request-Options: ${serialized}`
          }
        } else {
          const parts: Array<string> = []
          if (requestOptions.hold_millis !== undefined) parts.push(`h=${Math.round(requestOptions.hold_millis)}`)
          if (requestOptions.reply_timeout_millis !== undefined) parts.push(`r=${Math.round(requestOptions.reply_timeout_millis)}`)
          if (parts.length > 0) upstreamSuffix = `~${parts.join(",")}`
        }
      }
      const upstreamAuth = Buffer.from(`${record.agent_id}${label}${upstreamSuffix}:${record.token}`, "utf8").toString("base64")
      const connectPayload = [
        `CONNECT ${target} HTTP/1.1`,
        `Host: ${target}`,
        `Proxy-Authorization: Basic ${upstreamAuth}`,
        ...(keyProofHeaderLine === undefined ? [] : [keyProofHeaderLine]),
        ...(requestOptionsHeader === undefined ? [] : [requestOptionsHeader]),
        "",
        "",
      ].join("\r\n")
      upstream.write(connectPayload)

      // Pass the proxy listener's answer back as it came.
      const answer = await readUpstreamConnectResponse(upstream)
      if (client.destroyed || !client.writable || (lease !== undefined && lease.state !== "active")) {
        upstream.destroy()
        return
      }
      if (answer === undefined) {
        upstream.destroy()
        sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], "scro: proxy listener closed the connection\n", true)
        options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
        return
      }

      if (answer.status !== 200) {
        upstream.destroy()
        endAndDestroySoon(client, answer.raw, closeLingerMillis)
        options.onLog?.({ agent: record.agent_id, target, status: answer.status, bytesIn: 0, bytesOut: answer.raw.length })
        return
      }

      client.write(answer.raw)
      let bytesIn = 0
      let bytesOut = 0
      if (answer.rest.length > 0) {
        bytesOut += answer.rest.length
        client.write(answer.rest)
      }
      if (carry.length > 0) {
        bytesIn += carry.length
        upstream.write(carry)
        carry = Buffer.alloc(0)
      }

      await new Promise<void>((resolve) => {
        let finished = false
        let idleTimer: ReturnType<typeof setTimeout> | undefined
        const finish = () => {
          if (finished) return
          finished = true
          if (idleTimer !== undefined) clearTimeout(idleTimer)
          client.destroy()
          upstream.destroy()
          resolve()
        }
        const bumpIdle = () => {
          if (tunnelIdleTimeoutMillis <= 0) return
          if (idleTimer !== undefined) clearTimeout(idleTimer)
          idleTimer = setTimeout(finish, tunnelIdleTimeoutMillis)
          idleTimer.unref()
        }
        bumpIdle()
        client.on("data", (chunk: Buffer) => {
          bytesIn += chunk.length
          bumpIdle()
        })
        upstream.on("data", (chunk: Buffer) => {
          bytesOut += chunk.length
          bumpIdle()
        })
        client.once("error", finish)
        upstream.once("error", finish)
        client.once("close", finish)
        upstream.once("close", finish)
        client.pipe(upstream)
        upstream.pipe(client)
      })

      options.onLog?.({ agent: record.agent_id, target, status: 200, bytesIn, bytesOut })
    } finally {
      releaseTunnel()
    }
  }

  type SshDialCheckResult =
    | { readonly _tag: "Held"; readonly until: number }
    | { readonly _tag: "Refused"; readonly status: number; readonly body: string; readonly isJson: boolean }
    | { readonly _tag: "Unreachable"; readonly reason: string }

  const runUpstreamSshDialCheck = async (params: {
    readonly host: string
    readonly port: number
    readonly record: AgentTokenRecord
    readonly activeSession: ForwarderSession | undefined
    readonly label: string
    readonly signer: MachineKeySigner | undefined
    readonly confined: boolean
  }): Promise<SshDialCheckResult> => {
    const { host, port, record, activeSession, label, signer, confined } = params
    const askedAt = nowMs()
    const dialTarget = "ssh.scro.agent:443"
    const upstream = await new Promise<TLSSocket | Error>((resolve) => {
      const sock = connectTls({
        host: record.proxy_host,
        port: record.proxy_port,
        ...(isIP(record.proxy_host) === 0 ? { servername: record.proxy_host } : {}),
        ca: [record.ca_pem],
        rejectUnauthorized: true,
        ALPNProtocols: ["http/1.1"],
        ...(signer !== undefined ? { minVersion: "TLSv1.3" as const } : {}),
      })
      activeUpstreams.add(sock)
      sock.once("close", () => {
        activeUpstreams.delete(sock)
      })
      let done = false
      const settle = (res: TLSSocket | Error) => {
        if (done) return
        done = true
        sock.setTimeout(0)
        sock.removeListener("error", onHandshakeError)
        if (!(res instanceof Error)) sock.on("error", () => sock.destroy())
        resolve(res)
      }
      const onHandshakeError = (err: Error) => settle(err)
      sock.setTimeout(5_000, () => {
        sock.destroy()
        settle(new Error("proxy listener timed out during SSH dial-check"))
      })
      sock.once("error", onHandshakeError)
      sock.once("secureConnect", () => settle(sock))
    })
    if (upstream instanceof Error) {
      return { _tag: "Unreachable", reason: upstream.message }
    }
    let keyProofHeaderLine: string | undefined
    if (signer !== undefined) {
      const tokenId = record.token_id ?? tokenIdFromCapabilityToken(record.token)
      if (tokenId === undefined) {
        upstream.destroy()
        return { _tag: "Refused", status: 503, body: "scro: enrolled token record lacks a valid token id\n", isJson: false }
      }
      try {
        const ekm = exportConnectKeyingMaterial(upstream)
        const claims = activeSession !== undefined ? sessionKeyProofClaims(activeSession, label) : undefined
        const proofVal = await signKeyProofHeader(signer, {
          ekm,
          tokenId,
          agentId: record.agent_id,
          target: dialTarget,
          ...(claims === undefined ? {} : { claims }),
        })
        keyProofHeaderLine = `${KEY_PROOF_HEADER}: ${proofVal}`
      } catch (error) {
        upstream.destroy()
        return { _tag: "Unreachable", reason: error instanceof Error ? error.message : String(error) }
      }
    }
    const upstreamAuth = Buffer.from(`${record.agent_id}${label}:${record.token}`, "utf8").toString("base64")
    const connectPayload = [
      `CONNECT ${dialTarget} HTTP/1.1`,
      `Host: ${dialTarget}`,
      `Proxy-Authorization: Basic ${upstreamAuth}`,
      ...(keyProofHeaderLine === undefined ? [] : [keyProofHeaderLine]),
      "",
      "",
    ].join("\r\n")
    upstream.write(connectPayload)
    const answer = await readUpstreamConnectResponse(upstream)
    if (answer === undefined) {
      upstream.destroy()
      return { _tag: "Unreachable", reason: "proxy listener closed during SSH dial-check" }
    }
    if (answer.status !== 200) {
      upstream.destroy()
      const headEnd = answer.raw.indexOf("\r\n\r\n")
      const body = headEnd >= 0 ? answer.raw.subarray(headEnd + 4).toString("utf8") : answer.raw.toString("utf8")
      return { _tag: "Refused", status: answer.status, body: body || `scro: proxy refused SSH dial-check (HTTP ${answer.status})\n`, isJson: false }
    }
    if (answer.rest.length > 0) upstream.unshift(answer.rest)
    const inner = await new Promise<TLSSocket | Error>((resolve) => {
      const tlsSock = connectTls({
        socket: upstream,
        servername: "ssh.scro.agent",
        ca: [record.ca_pem],
        rejectUnauthorized: true,
        ALPNProtocols: ["http/1.1"],
      })
      let done = false
      const settle = (res: TLSSocket | Error) => {
        if (done) return
        done = true
        tlsSock.setTimeout(0)
        tlsSock.removeListener("error", onErr)
        if (!(res instanceof Error)) tlsSock.on("error", () => tlsSock.destroy())
        resolve(res)
      }
      const onErr = (err: Error) => settle(err)
      tlsSock.setTimeout(5_000, () => {
        tlsSock.destroy()
        settle(new Error("TLS handshake with ssh.scro.agent timed out"))
      })
      tlsSock.once("error", onErr)
      tlsSock.once("secureConnect", () => settle(tlsSock))
    })
    if (inner instanceof Error) {
      upstream.destroy()
      return { _tag: "Unreachable", reason: inner.message }
    }
    const payload = Buffer.from(
      JSON.stringify({
        host: host.toLowerCase(),
        port,
        forwarder: true,
        ...(confined ? { confined: true } : {}),
      }),
      "utf8",
    )
    const reply = await new Promise<{ readonly status: number; readonly text: string } | string>((resolve) => {
      let settled = false
      const done = (v: { readonly status: number; readonly text: string } | string) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        inner.destroy()
        upstream.destroy()
        resolve(v)
      }
      const timer = setTimeout(() => done("the proxy process did not answer dial-check in time"), 5_000)
      const req = httpRequest(
        {
          host: "ssh.scro.agent",
          port: 443,
          method: "POST",
          path: "/v1/dial-check",
          headers: {
            Host: "ssh.scro.agent",
            Accept: "application/json",
            "Content-Type": "application/json",
            "Content-Length": payload.length,
            Connection: "close",
          },
          createConnection: () => inner,
        },
        (res) => {
          const chunks: Array<Buffer> = []
          let total = 0
          res.on("data", (chunk: Buffer) => {
            total += chunk.length
            if (total > 64 * 1024) done("oversized dial-check reply")
            else chunks.push(chunk)
          })
          res.on("end", () => done({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }))
          res.on("error", (err) => done(err.message))
        },
      )
      req.on("error", (err) => done(err.message))
      req.end(payload)
    })
    if (typeof reply === "string") {
      return { _tag: "Unreachable", reason: reply }
    }
    if (reply.status !== 200) {
      return { _tag: "Refused", status: reply.status, body: reply.text, isJson: true }
    }
    try {
      const parsed: unknown = JSON.parse(reply.text)
      if (
        typeof parsed === "object" &&
        parsed !== null &&
        "ok" in parsed &&
        parsed.ok === true &&
        "lease_ttl_ms" in parsed &&
        typeof parsed.lease_ttl_ms === "number" &&
        Number.isInteger(parsed.lease_ttl_ms) &&
        parsed.lease_ttl_ms > 0
      ) {
        return { _tag: "Held", until: askedAt + parsed.lease_ttl_ms }
      }
    } catch {
      // fall through
    }
    return { _tag: "Unreachable", reason: "proxy returned an unreadable dial-check reply" }
  }

  /**
   * Forwarder-hosted TCP lifeline for `scro ssh dial` (`X-Scro-SSH-Dial: 1`):
   * validates `POST https://ssh.scro.agent/v1/dial-check` upstream with the
   * caller's capability token and `Scro-Key-Proof`, opens TCP to `host:port`
   * from outside any agent sandbox, relays bytes, and destroys both sockets
   * immediately on vault lock, machine/group block, session end, or lease expiry.
   */
  const openAndPipeSshDialLifeline = async (params: {
    readonly client: Socket
    readonly target: string
    readonly record: AgentTokenRecord
    readonly activeSession: ForwarderSession | undefined
    readonly label: string
    readonly callerSecret: string
    readonly carry: Buffer
    readonly lease?: LeaseEntry
  }): Promise<void> => {
    const { client, target, record, activeSession, label, callerSecret, lease } = params
    let carry = params.carry
    const agentKey = record.agent_id.toLowerCase()
    const recordGen = generations.get(agentKey)
    const sessionSecretHash = activeSession !== undefined ? hashSessionSecret(callerSecret) : undefined
    const colon = target.lastIndexOf(":")
    const rawHost = target.slice(0, colon)
    const host = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost
    const port = Number(target.slice(colon + 1))

    const currentForAgent = agentTunnels.get(agentKey) ?? 0
    if (currentForAgent >= maxTunnelsPerAgent || totalTunnels >= maxTotalTunnels) {
      sendResponse(
        client,
        "HTTP/1.1 503 Service Unavailable",
        [],
        `scro: token forwarder tunnel limit reached for ${record.agent_id}; close idle connections and retry\n`,
        true,
      )
      options.onLog?.({ agent: record.agent_id, target, status: 503, bytesIn: 0, bytesOut: 0 })
      return
    }
    totalTunnels++
    agentTunnels.set(agentKey, currentForAgent + 1)
    let tunnelReleased = false
    const releaseTunnel = () => {
      if (tunnelReleased) return
      tunnelReleased = true
      totalTunnels = Math.max(0, totalTunnels - 1)
      const left = (agentTunnels.get(agentKey) ?? 1) - 1
      if (left <= 0) agentTunnels.delete(agentKey)
      else agentTunnels.set(agentKey, left)
    }

    try {
      let signer: MachineKeySigner | undefined
      try {
        signer = await getMachineSigner(record)
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error)
        sendResponse(client, "HTTP/1.1 503 Service Unavailable", [], `scro: ${msg}\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 503, bytesIn: 0, bytesOut: 0 })
        return
      }
      if (client.destroyed || (lease !== undefined && lease.state !== "active")) {
        client.destroy()
        return
      }

      const allowLoopback = options.allowLoopbackSshDial === true
      const ownForwarderPort = port === actualPort || (port >= leasePoolStart && port <= leasePoolEnd)
      if (isLocalhostName(host) && (!allowLoopback || ownForwarderPort)) {
        sendResponse(client, "HTTP/1.1 403 Forbidden", [], `scro: SSH dial to ${host}:${port} is forbidden\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 403, bytesIn: 0, bytesOut: 0 })
        return
      }
      if (isIP(host) !== 0 && isForbiddenSshDialIp(host, port, allowLoopback, actualPort, leasePoolStart, leasePoolEnd)) {
        sendResponse(client, "HTTP/1.1 403 Forbidden", [], `scro: SSH dial to ${host}:${port} is forbidden\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 403, bytesIn: 0, bytesOut: 0 })
        return
      }

      const confined = lease !== undefined
      const first = await runUpstreamSshDialCheck({ host, port, record, activeSession, label, signer, confined })
      if (client.destroyed || !client.writable || (lease !== undefined && lease.state !== "active")) {
        client.destroy()
        return
      }
      if (first._tag === "Refused") {
        const bytes = Buffer.from(first.body, "utf8")
        const ct = first.isJson ? "application/json" : "text/plain; charset=utf-8"
        const head = [
          `HTTP/1.1 ${first.status} Refused`,
          `Content-Type: ${ct}`,
          `Content-Length: ${bytes.length}`,
          "Connection: close",
          "",
          "",
        ].join("\r\n")
        endAndDestroySoon(client, Buffer.concat([Buffer.from(head, "latin1"), bytes]), closeLingerMillis)
        options.onLog?.({ agent: record.agent_id, target, status: first.status, bytesIn: 0, bytesOut: bytes.length })
        return
      }
      if (first._tag === "Unreachable") {
        sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], `scro: ${first.reason}\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
        return
      }

      let resolvedIps: ReadonlyArray<string>
      if (isIP(host) !== 0) {
        resolvedIps = [host]
      } else {
        try {
          const looked = await lookup(host, { all: true, verbatim: true })
          resolvedIps = looked.map((a) => a.address)
        } catch {
          sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], `scro: could not resolve ${host}\n`, true)
          options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
          return
        }
      }
      if (resolvedIps.length === 0) {
        sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], `scro: could not resolve ${host}\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
        return
      }
      if (resolvedIps.some((ip) => isForbiddenSshDialIp(ip, port, allowLoopback, actualPort, leasePoolStart, leasePoolEnd))) {
        sendResponse(client, "HTTP/1.1 403 Forbidden", [], `scro: SSH dial to ${host}:${port} is forbidden\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 403, bytesIn: 0, bytesOut: 0 })
        return
      }
      const pinnedIp = resolvedIps[0]
      if (pinnedIp === undefined) {
        sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], `scro: could not resolve ${host}\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
        return
      }

      const remote = await new Promise<Socket | Error>((resolve) => {
        const sock = connectTcp({ host: pinnedIp, port })
        activeUpstreams.add(sock)
        if (lease !== undefined) lease.upstreamSockets.add(sock)
        sock.once("close", () => {
          activeUpstreams.delete(sock)
          lease?.upstreamSockets.delete(sock)
        })
        let done = false
        const settle = (res: Socket | Error) => {
          if (done) return
          done = true
          clearTimeout(timer)
          sock.removeListener("error", onErr)
          if (!(res instanceof Error)) sock.on("error", () => sock.destroy())
          resolve(res)
        }
        const onErr = (err: Error) => settle(err)
        const timer = setTimeout(() => {
          sock.destroy()
          settle(new Error(`${host}:${port} did not answer in 30 s`))
        }, 30_000)
        sock.once("error", onErr)
        sock.once("connect", () => settle(sock))
      })

      if (remote instanceof Error) {
        sendResponse(client, "HTTP/1.1 502 Bad Gateway", [], `scro: cannot reach ${host}:${port}: ${remote.message}\n`, true)
        options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
        return
      }
      if (remote.destroyed || client.destroyed || !client.writable || (lease !== undefined && lease.state !== "active")) {
        remote.destroy()
        client.destroy()
        return
      }
      remote.setNoDelay(true)

      const serverBanner = await readRemoteSshBanner(remote)
      if (serverBanner === undefined) {
        remote.destroy()
        if (!client.destroyed && client.writable) {
          sendResponse(
            client,
            "HTTP/1.1 502 Bad Gateway",
            [],
            "scro: remote server did not present an SSH-2.0 banner\n",
            true,
          )
        } else {
          client.destroy()
        }
        options.onLog?.({ agent: record.agent_id, target, status: 502, bytesIn: 0, bytesOut: 0 })
        return
      }
      if (remote.destroyed || client.destroyed || !client.writable || (lease !== undefined && lease.state !== "active")) {
        remote.destroy()
        client.destroy()
        return
      }

      client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      let bytesIn = 0
      let bytesOut = serverBanner.length
      client.write(serverBanner)

      const recheckMs = options.sshDialRecheckMillis ?? 5_000
      await new Promise<void>((resolve) => {
        let finished = false
        let asking = false
        let until = first.until
        let idleTimer: ReturnType<typeof setTimeout> | undefined
        const finish = () => {
          if (finished) return
          finished = true
          clearInterval(recheckTimer)
          clearTimeout(expiryTimer)
          if (idleTimer !== undefined) clearTimeout(idleTimer)
          client.destroy()
          remote.destroy()
          resolve()
        }
        const bumpIdle = () => {
          if (tunnelIdleTimeoutMillis <= 0) return
          if (idleTimer !== undefined) clearTimeout(idleTimer)
          idleTimer = setTimeout(finish, tunnelIdleTimeoutMillis)
          idleTimer.unref()
        }
        let expiryTimer = setTimeout(finish, Math.max(0, until - nowMs()))
        expiryTimer.unref()
        const recheckTimer = setInterval(() => {
          if (finished) return
          if (nowMs() >= until) {
            finish()
            return
          }
          if (lease !== undefined && lease.state !== "active") {
            finish()
            return
          }
          const currentGen = generations.get(agentKey)
          if (recordGen === undefined || currentGen !== recordGen) {
            finish()
            return
          }
          if (
            sessionSecretHash !== undefined &&
            sessions.lookupByHash(sessionSecretHash, agentKey, recordGen) === undefined
          ) {
            finish()
            return
          }
          if (asking) return
          asking = true
          void runUpstreamSshDialCheck({ host, port, record, activeSession, label, signer, confined })
            .then((next) => {
              if (finished) return
              if (next._tag === "Refused") {
                finish()
              } else if (next._tag === "Held") {
                until = next.until
                clearTimeout(expiryTimer)
                expiryTimer = setTimeout(finish, Math.max(0, until - nowMs()))
                expiryTimer.unref()
              }
            })
            .catch(() => undefined)
            .finally(() => {
              asking = false
            })
        }, recheckMs)
        recheckTimer.unref()

        bumpIdle()
        remote.on("data", (chunk: Buffer) => {
          bytesOut += chunk.length
          bumpIdle()
        })
        client.once("error", finish)
        remote.once("error", finish)
        client.once("close", finish)
        remote.once("close", finish)
        remote.pipe(client)

        const initialCarry = carry
        carry = Buffer.alloc(0)
        void readClientSshBanner(client, initialCarry).then((clientBanner) => {
          if (finished) return
          if (clientBanner === undefined) {
            finish()
            return
          }
          bytesIn += clientBanner.length
          bumpIdle()
          remote.write(clientBanner)
          client.on("data", (chunk: Buffer) => {
            bytesIn += chunk.length
            bumpIdle()
          })
          client.pipe(remote)
        })
      })

      options.onLog?.({ agent: record.agent_id, target, status: 200, bytesIn, bytesOut })
    } finally {
      releaseTunnel()
    }
  }

  const handleLeaseClient = async (lease: LeaseEntry, client: Socket): Promise<void> => {
    const releaseUnauth = () => {
      pendingUnauth.delete(client)
    }
    let authFailures = 0
    let carry: Buffer = Buffer.alloc(0)

    try {
      while (!client.destroyed) {
        if (lease.state !== "active") {
          client.destroy()
          return
        }
        awaitHead(client)
        const read = await readHttpHead(client, carry, readHeadTimeoutMillis)
        if (read === undefined) {
          client.destroy()
          return
        }
        releaseUnauth()
        if (!client.writable || lease.state !== "active") {
          client.destroy()
          return
        }
        carry = read.rest
        const lines = read.head.toString("latin1").split("\r\n")
        const requestLine = lines[0] ?? ""
        const reqMatch = /^([A-Z]+) (\S+) HTTP\/(1\.[01])$/.exec(requestLine)
        if (reqMatch === null) {
          sendResponse(client, "HTTP/1.1 400 Bad Request", [], "scro: malformed HTTP request\n", true)
          return
        }
        const method = reqMatch[1] ?? ""
        const target = reqMatch[2] ?? ""
        const httpVersion = reqMatch[3] ?? "1.1"
        const headerLines = lines.slice(1)

        // On data-only lease ports, forbid all session/admin control routes except strictly POST /_scro/v1/request-context bound to this lease's secretHash.
        const hasControlHeader = headerLines.some((h) => /^x-scro-forwarder-control:/i.test(h.trim()))
        const isExactControlHeader = headerLines.some((h) => /^x-scro-forwarder-control:\s*1$/i.test(h.trim()))
        if (hasControlHeader) {
          if (!isExactControlHeader || method !== "POST" || target !== "/_scro/v1/request-context") {
            sendResponse(
              client,
              "HTTP/1.1 403 Forbidden",
              [],
              "scro: control requests are forbidden on confinement lease ports\n",
              true,
            )
            return
          }
          await maybeRefreshFromDisk()
          if (storeUnavailable) {
            sendJson(client, "HTTP/1.1 503 Service Unavailable", { error: "token store unavailable" })
            return
          }
          const nowSecLease = Math.floor(nowMs() / 1000)
          const genLease = generations.get(lease.agentId)
          const expiredLease = lease.expiresAt > 0 && nowSecLease >= lease.expiresAt
          if (lease.state !== "active" || expiredLease || genLease === undefined || genLease !== lease.recordGeneration) {
            void closeLease(lease)
            sendJson(client, "HTTP/1.1 407 Proxy Authentication Required", { error: "confinement lease is no longer active" })
            return
          }
          const leaseAuth = parseProxyBasicAuth(headerLines)
          const leaseSession =
            leaseAuth !== undefined &&
            leaseAuth.agent === lease.agentId &&
            isSessionSecret(leaseAuth.secret) &&
            verifySecretHash(leaseAuth.secret, lease.secretHash)
              ? sessions.lookupByHash(lease.secretHash, lease.agentId, lease.recordGeneration)
              : undefined
          const leaseRecord = leaseSession === undefined ? undefined : records.get(lease.agentId)
          if (leaseSession === undefined || leaseRecord === undefined) {
            sendJson(client, "HTTP/1.1 407 Proxy Authentication Required", { error: "confinement lease requires its mapped session secret" })
            return
          }
          const leasePeer = await lookupPeerUid(client)
          if (leasePeer.checked) {
            const expectedUid = await resolveUserUid(leaseRecord.user)
            if (leasePeer.uid === undefined || expectedUid === undefined || leasePeer.uid !== expectedUid) {
              sendJson(client, "HTTP/1.1 403 Forbidden", { error: "connecting user does not match this machine record" })
              return
            }
          }
          const clLine = headerLines.find((l) => /^content-length:/i.test(l))
          const clRaw = clLine === undefined ? "0" : clLine.slice(clLine.indexOf(":") + 1).trim()
          const cl = /^\d{1,5}$/.test(clRaw) ? Number(clRaw) : -1
          const bodyBuf = await readBoundedBody(client, carry, cl)
          if (bodyBuf === undefined) {
            sendJson(client, "HTTP/1.1 400 Bad Request", { error: "invalid or oversized request body" })
            return
          }
          let parsed: unknown = {}
          if (bodyBuf.length > 0) {
            try {
              parsed = JSON.parse(bodyBuf.toString("utf8"))
            } catch {
              sendJson(client, "HTTP/1.1 400 Bad Request", { error: "invalid JSON body" })
              return
            }
          }
          if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
            sendJson(client, "HTTP/1.1 400 Bad Request", { error: "request body must be a JSON object" })
            return
          }
          const obj: Record<string, unknown> = {}
          for (const [k, v] of Object.entries(parsed)) obj[k] = v
          const leaseMaxExpSec =
            leaseSession.expiresAt > 0 && lease.expiresAt > 0
              ? Math.min(leaseSession.expiresAt, lease.expiresAt)
              : leaseSession.expiresAt > 0
                ? leaseSession.expiresAt
                : lease.expiresAt
          const isKeyBound =
            leaseRecord.key_tier !== undefined &&
            leaseRecord.public_key !== undefined &&
            leaseRecord.key_file !== undefined
          handleRegisterRequestContext(client, leaseRecord.agent_id, sha256Hex(leaseAuth?.secret ?? ""), obj, {
            allowStanding: false,
            isSession: true,
            isKeyBound,
            ...(leaseMaxExpSec > 0 ? { maxExpiresAtMs: leaseMaxExpSec * 1000 } : {}),
          })
          return
        }
        if (method !== "CONNECT") {
          sendResponse(
            client,
            "HTTP/1.1 403 Forbidden",
            [],
            "scro: confinement lease port accepts CONNECT only\n",
            true,
          )
          return
        }
        if (!isValidConnectTarget(target)) {
          sendResponse(client, "HTTP/1.1 400 Bad Request", [], "scro: invalid CONNECT target\n", true)
          return
        }
        if (hasRequestBodyHeaders(headerLines)) {
          sendResponse(client, "HTTP/1.1 400 Bad Request", [], "scro: CONNECT request cannot carry a body\n", true)
          return
        }

        await maybeRefreshFromDisk()
        if (storeUnavailable) {
          sendResponse(
            client,
            "HTTP/1.1 503 Service Unavailable",
            [],
            "scro: token forwarder could not read its token store; check the forwarder service\n",
            true,
          )
          return
        }
        const nowSec = Math.floor(nowMs() / 1000)
        const currentGen = generations.get(lease.agentId)
        const expired = lease.expiresAt > 0 && nowSec >= lease.expiresAt
        if (lease.state !== "active" || expired || currentGen === undefined || currentGen !== lease.recordGeneration) {
          void closeLease(lease)
          sendResponse(
            client,
            "HTTP/1.1 407 Proxy Authentication Required",
            ['Proxy-Authenticate: Basic realm="scro"'],
            "scro: confinement lease is no longer active\n",
            true,
          )
          return
        }

        const auth = parseProxyBasicAuth(headerLines)
        const matchedSession =
          auth !== undefined &&
          auth.agent === lease.agentId &&
          isSessionSecret(auth.secret) &&
          verifySecretHash(auth.secret, lease.secretHash)
            ? sessions.lookupByHash(lease.secretHash, lease.agentId, lease.recordGeneration)
            : undefined
        const record = matchedSession === undefined ? undefined : records.get(lease.agentId)
        if (matchedSession === undefined || record === undefined) {
          authFailures++
          const closeAfter = authFailures >= 2 || httpVersion === "1.0" || hasCloseHeader(headerLines)
          sendResponse(
            client,
            "HTTP/1.1 407 Proxy Authentication Required",
            ['Proxy-Authenticate: Basic realm="scro"'],
            "scro: confinement lease requires its mapped session secret\n",
            closeAfter,
          )
          if (closeAfter) return
          continue
        }

        const peerLookup = await lookupPeerUid(client)
        if (peerLookup.checked) {
          const expectedUid = await resolveUserUid(record.user)
          if (peerLookup.uid === undefined || expectedUid === undefined || peerLookup.uid !== expectedUid) {
            sendResponse(
              client,
              "HTTP/1.1 403 Forbidden",
              [],
              "scro: connecting user does not match this machine record\n",
              true,
            )
            return
          }
        }

        releaseUnauth()
        if (client.destroyed || lease.state !== "active") return
        const isSshDial = headerLines.some((h) => /^x-scro-ssh-dial:\s*1$/i.test(h.trim()))
        if (isSshDial) {
          if (!lease.allowSshDial) {
            sendResponse(
              client,
              "HTTP/1.1 403 Forbidden",
              [],
              "scro: SSH dial is not enabled for this confinement lease\n",
              true,
            )
            return
          }
          await openAndPipeSshDialLifeline({
            client,
            target,
            record,
            activeSession: matchedSession,
            label: auth?.label ?? "",
            callerSecret: auth?.secret ?? "",
            carry,
            lease,
          })
          return
        }
        await openAndPipeUpstreamTunnel({
          client,
          target,
          record,
          activeSession: matchedSession,
          label: auth?.label ?? "",
          ctxId: auth?.ctxId ?? "",
          callerSecret: auth?.secret ?? "",
          carry,
          lease,
        })
        return
      }
    } finally {
      releaseUnauth()
    }
  }

  const handleClient = async (client: Socket): Promise<void> => {
    const releaseUnauth = () => {
      pendingUnauth.delete(client)
    }

    let authFailures = 0
    let carry: Buffer = Buffer.alloc(0)

    try {
      while (!client.destroyed) {
        awaitHead(client)
        const read = await readHttpHead(client, carry, readHeadTimeoutMillis)
        if (read === undefined) {
          client.destroy()
          return
        }
        // A whole head is read: the connection no longer counts as waiting, and so cannot be refused for it.
        releaseUnauth()
        // Refused while its head arrived: the 503 is on its way.
        if (!client.writable) return
        carry = read.rest
        const lines = read.head.toString("latin1").split("\r\n")
        const requestLine = lines[0] ?? ""
        const reqMatch = /^([A-Z]+) (\S+) HTTP\/(1\.[01])$/.exec(requestLine)
        if (reqMatch === null) {
          sendResponse(client, "HTTP/1.1 400 Bad Request", [], "scro: malformed HTTP request\n", true)
          return
        }
        const method = reqMatch[1] ?? ""
        const target = reqMatch[2] ?? ""
        const httpVersion = reqMatch[3] ?? "1.1"
        const headerLines = lines.slice(1)

        // Local loopback session control API: requires explicit X-Scro-Forwarder-Control: 1 header + /_scro/v1/sessions* path.
        const hasControlHeader = headerLines.some((h) => /^x-scro-forwarder-control:\s*1$/i.test(h.trim()))
        if (
          hasControlHeader &&
          ((method === "GET" && target === "/_scro/v1/sessions") ||
            (method === "POST" &&
              (target === "/_scro/v1/sessions" ||
                target === "/_scro/v1/sessions/end" ||
                target === "/_scro/v1/request-context")))
        ) {
          await handleSessionControl(client, method, target, headerLines, carry)
          return
        }

        // Step 1: take only CONNECT; anything else -> 405 and close.
        if (method !== "CONNECT") {
          sendResponse(client, "HTTP/1.1 405 Method Not Allowed", ["Allow: CONNECT"], "scro: token forwarder accepts CONNECT only\n", true)
          return
        }
        if (!isValidConnectTarget(target)) {
          sendResponse(client, "HTTP/1.1 400 Bad Request", [], "scro: invalid CONNECT target\n", true)
          return
        }
        if (hasRequestBodyHeaders(headerLines)) {
          sendResponse(client, "HTTP/1.1 400 Bad Request", [], "scro: CONNECT request cannot carry a body\n", true)
          return
        }

        // Step 2: check Proxy-Authorization: Basic against the agent's forwarder secret SHA-256 (or active session secret).
        const auth = parseProxyBasicAuth(headerLines)
        const authResult = await authenticate(auth, client)
        if (authResult._tag === "Unavailable") {
          sendResponse(
            client,
            "HTTP/1.1 503 Service Unavailable",
            [],
            "scro: token forwarder could not read its token store; check the forwarder service\n",
            true,
          )
          return
        }
        if (authResult._tag === "PeerMismatch") {
          sendResponse(
            client,
            "HTTP/1.1 403 Forbidden",
            [],
            "scro: connecting user does not match this machine record\n",
            true,
          )
          return
        }
        if (authResult._tag === "Denied") {
          // Capture peer UID before sendResponse tears down the client socket.
          await checkForwarderDecoyOnDenied(auth, client)
          authFailures++
          const closeAfter = authFailures >= 2 || httpVersion === "1.0" || hasCloseHeader(headerLines)
          sendResponse(
            client,
            "HTTP/1.1 407 Proxy Authentication Required",
            ['Proxy-Authenticate: Basic realm="scro"'],
            "scro: forwarder secret missing or unknown\n",
            closeAfter,
          )
          if (closeAfter) return
          continue
        }

        const record = authResult.record
        const activeSession = authResult.session
        releaseUnauth()
        if (client.destroyed) return
        const isSshDial = headerLines.some((h) => /^x-scro-ssh-dial:\s*1$/i.test(h.trim()))
        if (isSshDial) {
          await openAndPipeSshDialLifeline({
            client,
            target,
            record,
            activeSession,
            label: auth?.label ?? "",
            callerSecret: auth?.secret ?? "",
            carry,
          })
          return
        }
        await openAndPipeUpstreamTunnel({
          client,
          target,
          record,
          activeSession,
          label: auth?.label ?? "",
          ctxId: auth?.ctxId ?? "",
          callerSecret: auth?.secret ?? "",
          carry,
        })
        return
      }
    } finally {
      releaseUnauth()
    }
  }

  const kernelBackstop = maxTotalTunnels + maxUnauthenticated * 2
  const makeServer = (): Server => {
    const server = createTcpServer((socket) => {
      activeClients.add(socket)
      socket.once("close", () => {
        activeClients.delete(socket)
        pendingUnauth.delete(socket)
      })
      // Keep a persistent error handler on every client socket so writes/resets on paused sockets never crash the daemon.
      socket.on("error", () => socket.destroy())
      void handleClient(socket).catch(() => {
        socket.destroy()
      })
    })
    server.maxConnections = kernelBackstop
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

  const listenFd = (server: Server, fd: number): Promise<void> =>
    new Promise((resolve, reject) => {
      const onError = (err: Error) => reject(err)
      server.once("error", onError)
      server.listen({ fd }, () => {
        server.removeListener("error", onError)
        resolve()
      })
    })

  const servers: Array<Server> = []
  if (options.listenFds !== undefined && options.listenFds.length > 0) {
    const handed = await Promise.all(options.listenFds.map(socketAddress))
    const problem = adoptedListenersProblem(handed, options.port, await canBindIPv6Loopback())
    if (problem !== undefined) {
      throw new Error(
        problem._tag === "NotLoopback"
          ? `scro: refused to start: the service manager handed over ${problem.handed}, not ${problem.expected}, so another process held the port when the forwarder loaded and may have received forwarder secrets. Stop that process, then rotate each forwarded machine's secret: sudo scro setup forwarder --user NAME --new-secret for each user it serves, with --agent ID for a user with several`
          : `scro: refused to start: the service manager handed over no [::1]:${options.port} socket, so another process could take that address. Run sudo scro setup forwarder --user NAME again`,
      )
    }
    try {
      for (const fd of options.listenFds) {
        const srv = makeServer()
        await listenFd(srv, fd)
        servers.push(srv)
      }
    } catch (error) {
      await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))))
      throw error
    }
  } else {
    const ipv4 = makeServer()
    actualPort = await listen(ipv4, "127.0.0.1", options.port)
    servers.push(ipv4)

    if (options.ipv4Only !== true) {
      const ipv6 = makeServer()
      try {
        await listen(ipv6, "::1", actualPort)
        servers.push(ipv6)
      } catch (error) {
        const code = error instanceof Error && "code" in error ? error.code : undefined
        if (code !== "EAFNOSUPPORT" && code !== "EADDRNOTAVAIL") {
          await new Promise<void>((r) => ipv4.close(() => r()))
          throw error
        }
      }
    }
  }

  const allocateLease = async (params: {
    readonly secret: string
    readonly agentId: string
    readonly recordGeneration: string
    readonly expiresAt: number
    readonly allowSshDial: boolean
  }): Promise<LeaseEntry | undefined> => {
    await sweepLeases()
    if (closingAll) return undefined
    const secretHash = hashSessionSecret(params.secret)
    for (let port = leasePoolStart; port <= leasePoolEnd; port++) {
      if (port === actualPort || leasesByPort.has(port) || reservingPorts.has(port) || closingPorts.has(port)) continue
      reservingPorts.add(port)
      const leaseServers: Array<Server> = []
      const entry: LeaseEntry = {
        leaseId: randomBytes(9).toString("base64url"),
        port,
        secretHash,
        agentId: params.agentId,
        recordGeneration: params.recordGeneration,
        expiresAt: params.expiresAt,
        allowSshDial: params.allowSshDial,
        servers: leaseServers,
        clientSockets: new Set<Socket>(),
        upstreamSockets: new Set<Socket>(),
        state: "binding",
      }
      const abortLeaseBind = async (): Promise<void> => {
        entry.state = "closing"
        for (const sock of entry.clientSockets) sock.destroy()
        for (const sock of entry.upstreamSockets) sock.destroy()
        await Promise.all(leaseServers.map((s) => new Promise<void>((r) => s.close(() => r()))))
        entry.clientSockets.clear()
        entry.upstreamSockets.clear()
        entry.state = "closed"
      }
      const makeLeaseServer = (): Server => {
        const srv = createTcpServer((socket) => {
          activeClients.add(socket)
          entry.clientSockets.add(socket)
          socket.once("close", () => {
            activeClients.delete(socket)
            entry.clientSockets.delete(socket)
            pendingUnauth.delete(socket)
          })
          socket.on("error", () => socket.destroy())
          void handleLeaseClient(entry, socket).catch(() => {
            socket.destroy()
          })
        })
        srv.maxConnections = kernelBackstop
        return srv
      }
      try {
        const ipv4 = makeLeaseServer()
        try {
          await listen(ipv4, "127.0.0.1", port)
          leaseServers.push(ipv4)
        } catch {
          entry.state = "closed"
          continue
        }
        if (options.ipv4Only !== true) {
          const ipv6 = makeLeaseServer()
          try {
            await listen(ipv6, "::1", port)
            leaseServers.push(ipv6)
          } catch (error) {
            const code = error instanceof Error && "code" in error ? error.code : undefined
            if (code !== "EAFNOSUPPORT" && code !== "EADDRNOTAVAIL") {
              await abortLeaseBind()
              continue
            }
          }
        }
        // Recheck liveness and generation after async bind before publishing the lease.
        const currentGen = generations.get(params.agentId)
        const sessionStillActive = sessions.lookupByHash(secretHash, params.agentId, params.recordGeneration) !== undefined
        if (closingAll || currentGen !== params.recordGeneration || !sessionStillActive) {
          await abortLeaseBind()
          return undefined
        }
        entry.state = "active"
        leasesByPort.set(port, entry)
        leasesBySecretHash.set(secretHash, entry)
        return entry
      } finally {
        reservingPorts.delete(port)
      }
    }
    return undefined
  }

  const sweepTimer = setInterval(() => {
    if (leasesByPort.size > 0) {
      void maybeRefreshFromDisk().then(() => sweepLeases())
    } else {
      void sweepLeases()
    }
  }, Math.max(50, leaseSweepIntervalMillis))
  sweepTimer.unref()

  let watcher: FSWatcher | undefined
  try {
    watcher = watch(options.storeDir, () => {
      void reloadAll()
    })
    watcherActive = true
    watcher.on("error", () => {
      watcherActive = false
    })
  } catch {
    watcherActive = false
    // Store reloads on every request (rate-limited) via mtime/fallback if fs.watch is unavailable.
  }

  const close = async (): Promise<void> => {
    closingAll = true
    clearInterval(sweepTimer)
    clearInterval(retryTimer)
    clearInterval(healthTimer)
    watcher?.close()
    await Promise.all([...leasesByPort.values()].map((lease) => closeLease(lease)))
    for (const sock of activeClients) sock.destroy()
    activeClients.clear()
    pendingUnauth.clear()
    for (const sock of activeUpstreams) sock.destroy()
    activeUpstreams.clear()
    await Promise.all(
      servers.map(
        (s) =>
          new Promise<void>((resolve) => {
            s.close(() => resolve())
          }),
      ),
    )
  }

  return { port: actualPort, close }
}
