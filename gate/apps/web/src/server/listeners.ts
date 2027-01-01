/**
 * Route partitioning and Node HTTP/HTTPS/UDS listeners for the gate process.
 *
 * When `SCRO_GATE_SEAM_SOCKET` is set, the seam endpoints (`/v1/*` and
 * `GET /api/health`) bind to a private mode-`0600` Unix domain socket inside a
 * mode-`0700` directory, and the UI listener can run with `uiOnly` enabled
 * (returning `404` on `/v1` and `/v1/*` before static middleware or routing)
 * and optional native TLS 1.3.
 */
import { randomBytes, timingSafeEqual } from "node:crypto"
import { chmodSync, fstatSync, lstatSync, unlinkSync } from "node:fs"
import {
  STATUS_CODES,
  createServer as createHttpServer,
  request as httpRequest,
  type IncomingMessage,
  type Server as HttpServer,
  type ServerResponse,
} from "node:http"
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https"
import { dirname, posix } from "node:path"
import { Effect } from "effect"
import { validateSocketPath } from "./config"
import { verifyPrivateDir, verifyPrivateSocket } from "./fetch-listener"

const hstsHeaderName = "strict-transport-security"
const hstsHeaderValue = "max-age=31536000"
const defaultCloseGraceMillis = 5_000
const maxActivatedFds = 16
const maxRawCloseBodyBytes = 64 * 1024
const activationProbeHeader = "x-scro-activation-probe"
const activationProbeAckHeader = "x-scro-activation-probe-ack"
const activationProbeTimeoutMillis = 500
const flushCloseDestroyGraceMillis = 250
const systemdActivationEnvVars = [
  "SCRO_SOCKET_ACTIVATED",
  "LISTEN_PID",
  "LISTEN_FDS",
  "LISTEN_FDNAMES",
] as const

export interface SystemdActivatedFds {
  readonly uiFds: ReadonlyArray<number>
  readonly seamFd?: number
}

export interface ResolveSystemdActivatedFdsOptions {
  readonly requireSeam?: boolean
}

const assertSocketFd = (fd: number, label: string): void => {
  if (!Number.isInteger(fd) || fd < 0) {
    throw new Error(`SCRO_SOCKET_ACTIVATED=1 invalid file descriptor ${fd} for "${label}"`)
  }
  let stat
  try {
    stat = fstatSync(fd)
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause)
    throw new Error(`SCRO_SOCKET_ACTIVATED=1 fd ${fd} ("${label}") cannot be inspected: ${detail}`, { cause })
  }
  if (!stat.isSocket()) {
    throw new Error(`SCRO_SOCKET_ACTIVATED=1 fd ${fd} ("${label}") is not a socket`)
  }
}

/**
 * Parses systemd named multi-socket activation (`SCRO_SOCKET_ACTIVATED=1`,
 * `LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`). Allowed fd names are `"ui"`
 * and `"seam"`. Always deletes the four activation env vars from `env` when
 * `SCRO_SOCKET_ACTIVATED=1` is present so child processes never inherit them.
 * Returns `undefined` when `SCRO_SOCKET_ACTIVATED` is not `"1"`; otherwise
 * validates strictly and throws (fail closed) on any mismatch or non-socket fd.
 */
export const resolveSystemdActivatedFds = (
  env: Record<string, string | undefined> = process.env,
  pid: number = process.pid,
  options?: ResolveSystemdActivatedFdsOptions,
): SystemdActivatedFds | undefined => {
  const rawActivated = env.SCRO_SOCKET_ACTIVATED
  if (rawActivated === undefined || rawActivated === "" || rawActivated === "0") return undefined
  const rawPid = env.LISTEN_PID
  const rawFds = env.LISTEN_FDS
  const rawNames = env.LISTEN_FDNAMES
  const requireSeam =
    options?.requireSeam ?? (env.SCRO_GATE_SEAM_SOCKET !== undefined || env.SCRO_GATE_UI_ONLY === "true")
  for (const name of systemdActivationEnvVars) {
    delete env[name]
  }
  if (rawActivated !== "1") {
    throw new Error(`Invalid SCRO_SOCKET_ACTIVATED value "${rawActivated}" (expected "1", "0", or unset)`)
  }

  if (rawPid === undefined || !/^[0-9]+$/.test(rawPid)) {
    throw new Error("SCRO_SOCKET_ACTIVATED=1 requires a numeric LISTEN_PID")
  }
  const parsedPid = Number(rawPid)
  if (!Number.isSafeInteger(parsedPid) || parsedPid !== pid) {
    throw new Error(`SCRO_SOCKET_ACTIVATED=1 LISTEN_PID (${rawPid}) does not match current pid (${pid})`)
  }

  if (rawFds === undefined || !/^[0-9]+$/.test(rawFds)) {
    throw new Error("SCRO_SOCKET_ACTIVATED=1 requires a positive integer LISTEN_FDS")
  }
  const count = Number(rawFds)
  if (!Number.isInteger(count) || count < 1 || count > maxActivatedFds) {
    throw new Error(`SCRO_SOCKET_ACTIVATED=1 LISTEN_FDS must be an integer between 1 and ${maxActivatedFds}, got ${rawFds}`)
  }

  if (rawNames === undefined) {
    throw new Error("SCRO_SOCKET_ACTIVATED=1 requires LISTEN_FDNAMES matching LISTEN_FDS")
  }
  const names = rawNames.split(":")
  if (names.length !== count) {
    throw new Error(
      `SCRO_SOCKET_ACTIVATED=1 LISTEN_FDNAMES count (${names.length}) does not match LISTEN_FDS (${count})`,
    )
  }

  const uiFds: Array<number> = []
  const seamFds: Array<number> = []
  for (let i = 0; i < count; i++) {
    const fd = 3 + i
    const name = names[i]
    if (name === "ui") {
      uiFds.push(fd)
    } else if (name === "seam") {
      seamFds.push(fd)
    } else {
      throw new Error(`SCRO_SOCKET_ACTIVATED=1 unexpected fd name "${name ?? ""}" in LISTEN_FDNAMES (allowed: "ui", "seam")`)
    }
  }

  if (uiFds.length === 0) {
    throw new Error('SCRO_SOCKET_ACTIVATED=1 requires at least one "ui" fd in LISTEN_FDNAMES')
  }
  if (seamFds.length > 1) {
    throw new Error(`SCRO_SOCKET_ACTIVATED=1 allows at most one "seam" fd in LISTEN_FDNAMES, got ${seamFds.length}`)
  }
  if (requireSeam && seamFds.length === 0) {
    throw new Error('SCRO_SOCKET_ACTIVATED=1 requires a "seam" fd in LISTEN_FDNAMES when seam socket or uiOnly is enabled')
  }

  for (let i = 0; i < count; i++) {
    assertSocketFd(3 + i, names[i] ?? "")
  }

  const [seamFd] = seamFds
  return seamFd === undefined ? { uiFds } : { uiFds, seamFd }
}

/** Pure pathname decoder/normalizer for route boundary checks. Returns `null` for malformed encodings or null bytes. */
export const normalizePathname = (rawPathname: string): string | null => {
  let decoded: string
  try {
    decoded = decodeURIComponent(rawPathname)
  } catch {
    return null
  }
  if (decoded.includes("\0") || decoded.includes("\\")) return null
  const collapsed = decoded.replace(/\/{2,}/g, "/")
  return posix.normalize(collapsed.startsWith("/") ? collapsed : `/${collapsed}`)
}

/** True iff `pathname` is strictly lowercase `/v1` or sits under `/v1/`. */
export const isSeamPath = (pathname: string): boolean => pathname === "/v1" || pathname.startsWith("/v1/")

/** Case-insensitive seam path check for the UI listener (`@tanstack/router-core` defaults `caseSensitive: false`). */
export const isSeamPathCaseInsensitive = (pathname: string): boolean => {
  const lower = pathname.toLowerCase()
  return lower === "/v1" || lower.startsWith("/v1/")
}

const hasControlOrNonPrintableAscii = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code < 0x21 || code > 0x7e) return true
  }
  return false
}

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

const isValidHostHeader = (host: string): boolean => {
  if (host === "" || hasControlOrNonPrintableAscii(host) || /[/?#@\\]/.test(host)) return false
  const parsed = URL.parse(`http://${host}`)
  if (parsed === null) return false
  return (
    parsed.hostname !== "" &&
    parsed.username === "" &&
    parsed.password === "" &&
    parsed.pathname === "/" &&
    parsed.search === "" &&
    parsed.hash === ""
  )
}

const isOriginFormUrl = (rawUrl: string): boolean =>
  rawUrl.startsWith("/") && !hasControlChar(rawUrl) && !rawUrl.includes("\\")

const notFoundResponse = (nativeTls: boolean): Response => {
  const headers = new Headers({ "content-type": "text/plain; charset=utf-8" })
  if (nativeTls) headers.set(hstsHeaderName, hstsHeaderValue)
  return new Response("Not Found", { status: 404, headers })
}

const withHsts = (response: Response): Response => {
  try {
    response.headers.set(hstsHeaderName, hstsHeaderValue)
    return response
  } catch {
    const headers = new Headers(response.headers)
    headers.set(hstsHeaderName, hstsHeaderValue)
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
  }
}

export interface UiHandlerOptions {
  readonly uiOnly: boolean
  readonly nativeTls: boolean
}

/**
 * Wraps the gate app fetch handler for the UI listener. When `uiOnly` is true,
 * unconditionally answers `404` for `/v1` and `/v1/*` (raw or decoded,
 * case-insensitively) before `baseFetch` runs. Adds HSTS when `nativeTls` is true.
 */
export const createUiHandler = (
  baseFetch: (request: Request) => Promise<Response> | Response,
  opts: UiHandlerOptions,
): ((request: Request) => Promise<Response>) => {
  return async (request: Request): Promise<Response> => {
    if (opts.uiOnly) {
      const parsed = URL.parse(request.url)
      if (parsed === null) return notFoundResponse(opts.nativeTls)
      const normalized = normalizePathname(parsed.pathname)
      if (
        normalized === null ||
        isSeamPathCaseInsensitive(parsed.pathname) ||
        isSeamPathCaseInsensitive(normalized)
      ) {
        return notFoundResponse(opts.nativeTls)
      }
    }
    const response = await baseFetch(request)
    return opts.nativeTls ? withHsts(response) : response
  }
}

/**
 * Wraps the gate app fetch handler for the private UDS seam listener. Allows
 * ONLY strictly lowercase `/v1`, `/v1/*`, and `GET /api/health`; every other
 * route, case variant, method, static asset, or UI page answers `404`.
 */
export const createSeamHandler = (
  baseFetch: (request: Request) => Promise<Response> | Response,
): ((request: Request) => Promise<Response>) => {
  return async (request: Request): Promise<Response> => {
    const parsed = URL.parse(request.url)
    if (parsed === null) return notFoundResponse(false)
    const normalized = normalizePathname(parsed.pathname)
    if (normalized === null) return notFoundResponse(false)
    const allowSeam = isSeamPath(parsed.pathname) && isSeamPath(normalized)
    const allowHealth = request.method === "GET" && parsed.pathname === "/api/health" && normalized === "/api/health"
    if (!allowSeam && !allowHealth) {
      return notFoundResponse(false)
    }
    return await baseFetch(request)
  }
}

const isNodeErrorWithCode = (value: unknown, code: string): boolean =>
  typeof value === "object" && value !== null && "code" in value && value.code === code

const removeStaleSocketIfOwned = (socketPath: string, euid: number): void => {
  let stat
  try {
    stat = lstatSync(socketPath)
  } catch (cause) {
    if (isNodeErrorWithCode(cause, "ENOENT")) return
    throw cause
  }
  if (!stat.isSocket()) {
    throw new Error(`refusing to remove existing non-socket path at ${socketPath}`)
  }
  if (stat.uid !== euid) {
    throw new Error(`refusing to remove socket owned by another uid at ${socketPath}`)
  }
  unlinkSync(socketPath)
}

interface NodeStreamingRequestInit extends RequestInit {
  readonly duplex?: "half"
}

const incomingBodyStream = (req: IncomingMessage, onCancel?: () => void): ReadableStream<Uint8Array> => {
  let closed = false
  let onData: ((chunk: Buffer | string) => void) | undefined
  let onEnd: (() => void) | undefined
  let onError: ((err: Error) => void) | undefined
  let onClose: (() => void) | undefined
  const detach = () => {
    if (onData !== undefined) req.removeListener("data", onData)
    if (onEnd !== undefined) req.removeListener("end", onEnd)
    if (onError !== undefined) req.removeListener("error", onError)
    if (onClose !== undefined) req.removeListener("close", onClose)
    onData = undefined
    onEnd = undefined
    onError = undefined
    onClose = undefined
  }
  return new ReadableStream<Uint8Array>(
    {
      start(controller) {
        req.pause()
        onData = (chunk: Buffer | string) => {
          if (closed) return
          const bytes = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk
          const copy = new Uint8Array(bytes.byteLength)
          copy.set(bytes)
          controller.enqueue(copy)
          if ((controller.desiredSize ?? 0) <= 0) req.pause()
        }
        onEnd = () => {
          if (closed) return
          closed = true
          detach()
          controller.close()
        }
        onError = (err) => {
          if (closed) return
          closed = true
          detach()
          controller.error(err)
        }
        onClose = () => {
          if (closed) return
          closed = true
          detach()
          if (req.complete) {
            controller.close()
          } else {
            controller.error(new Error("request body closed before completion"))
          }
        }
        req.on("data", onData)
        req.on("end", onEnd)
        req.on("error", onError)
        req.on("close", onClose)
      },
      pull() {
        if (!closed) req.resume()
      },
      cancel() {
        if (closed) return
        closed = true
        req.pause()
        detach()
        onCancel?.()
      },
    },
    { highWaterMark: 0 },
  )
}

const waitForResponseFinish = (res: ServerResponse): Promise<void> =>
  new Promise((resolve) => {
    if (res.writableFinished || res.destroyed) {
      resolve()
      return
    }
    const done = () => {
      res.removeListener("finish", done)
      res.removeListener("close", done)
      res.removeListener("error", done)
      resolve()
    }
    res.once("finish", done)
    res.once("close", done)
    res.once("error", done)
  })

const headerSafe = (value: string): boolean => !/[\r\n\0]/.test(value)

const isBodylessStatus = (status: number): boolean =>
  status === 204 || status === 304 || (status >= 100 && status < 200)

const canWriteRawClose = (res: ServerResponse): boolean => {
  const socket = res.socket
  return (
    socket !== null &&
    !socket.destroyed &&
    socket.writable &&
    !socket.writableEnded &&
    !res.headersSent &&
    !res.writableEnded
  )
}

const armHalfCloseAfterFlush = (socket: NonNullable<ServerResponse["socket"]>, err?: Error | null): void => {
  if (err !== undefined && err !== null) {
    if (!socket.destroyed) socket.destroy()
    return
  }
  if (!socket.destroyed) {
    socket.end()
    const destroyTimer = setTimeout(() => {
      if (!socket.destroyed) socket.destroy()
    }, flushCloseDestroyGraceMillis)
    destroyTimer.unref()
    socket.once("close", () => clearTimeout(destroyTimer))
  }
}

const writeRawCloseFrame = async (
  response: Response,
  res: ServerResponse,
  bodyBytes: Buffer,
  bodyless: boolean,
): Promise<boolean> => {
  if (!canWriteRawClose(res)) return false
  const socket = res.socket
  if (socket === null) return false
  const candidateStatusText =
    response.statusText !== "" && headerSafe(response.statusText)
      ? response.statusText
      : (STATUS_CODES[response.status] ?? "")
  const statusText = headerSafe(candidateStatusText) ? candidateStatusText : ""
  const lines: Array<string> = [`HTTP/1.1 ${response.status}${statusText === "" ? "" : ` ${statusText}`}`]
  response.headers.forEach((value, name) => {
    const lower = name.toLowerCase()
    if (lower === "set-cookie" || lower === "connection" || lower === "content-length" || lower === "transfer-encoding") {
      return
    }
    if (headerSafe(name) && headerSafe(value)) lines.push(`${name}: ${value}`)
  })
  for (const cookie of response.headers.getSetCookie()) {
    if (headerSafe(cookie)) lines.push(`set-cookie: ${cookie}`)
  }
  if (!bodyless) lines.push(`content-length: ${bodyBytes.byteLength}`)
  lines.push("connection: close")
  const head = Buffer.from(`${lines.join("\r\n")}\r\n\r\n`, "latin1")
  const frame = bodyless || bodyBytes.byteLength === 0 ? head : Buffer.concat([head, bodyBytes])
  // Write the complete HTTP/1.1 response directly and half-close with FIN
  // instead of letting http.ServerResponse call destroySoon() immediately,
  // which can drop the response with EPIPE/RST on small UDS buffers while an
  // oversized upload still has unread bytes in flight.
  await new Promise<void>((resolve) => {
    let finished = false
    const done = () => {
      if (finished) return
      finished = true
      resolve()
    }
    socket.once("close", done)
    socket.once("error", done)
    socket.write(frame, (err?: Error | null) => {
      socket.removeListener("close", done)
      socket.removeListener("error", done)
      armHalfCloseAfterFlush(socket, err)
      done()
    })
  })
  return true
}

const drainBodyToResponse = async (
  res: ServerResponse,
  initialChunks: ReadonlyArray<Uint8Array>,
  reader: ReadableStreamDefaultReader<Uint8Array>,
): Promise<void> => {
  try {
    for (const chunk of initialChunks) {
      if (chunk.byteLength === 0) continue
      const ok = res.write(chunk)
      if (!ok && !res.destroyed) {
        await new Promise<void>((resolve) => {
          res.once("drain", resolve)
          res.once("close", resolve)
        })
      }
    }
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value !== undefined && value.byteLength > 0) {
        const ok = res.write(value)
        if (!ok && !res.destroyed) {
          await new Promise<void>((resolve) => {
            res.once("drain", resolve)
            res.once("close", resolve)
          })
        }
      }
    }
  } finally {
    reader.releaseLock()
    if (!res.writableEnded) res.end()
  }
}

const writeNodeHeaders = (response: Response, res: ServerResponse, closeConnection: boolean): void => {
  const headers: Record<string, string | Array<string>> = {}
  response.headers.forEach((value, name) => {
    if (name === "set-cookie") return
    headers[name] = value
  })
  const setCookies = response.headers.getSetCookie()
  if (setCookies.length > 0) headers["set-cookie"] = setCookies
  if (closeConnection) headers.connection = "close"
  res.writeHead(response.status, response.statusText, headers)
}

const finishCloseConnection = async (res: ServerResponse): Promise<void> => {
  await waitForResponseFinish(res)
  const socket = res.socket
  if (socket !== null && !socket.destroyed) {
    armHalfCloseAfterFlush(socket)
  }
}

const writeWebResponse = async (response: Response, res: ServerResponse, closeConnection: boolean): Promise<void> => {
  const bodyless = isBodylessStatus(response.status)
  if (closeConnection && canWriteRawClose(res)) {
    if (bodyless || response.body === null) {
      if (bodyless && response.body !== null) {
        void response.body.cancel().catch(() => undefined)
      }
      if (await writeRawCloseFrame(response, res, Buffer.alloc(0), bodyless)) {
        return
      }
    } else {
      const rawCl = response.headers.get("content-length")
      const clNum = rawCl === null ? Number.NaN : Number(rawCl)
      if (!Number.isFinite(clNum) || clNum <= maxRawCloseBodyBytes) {
        const reader = response.body.getReader()
        const chunks: Array<Uint8Array> = []
        let total = 0
        let overflowed = false
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          if (value !== undefined && value.byteLength > 0) {
            chunks.push(value)
            total += value.byteLength
            if (total > maxRawCloseBodyBytes) {
              overflowed = true
              break
            }
          }
        }
        if (!overflowed) {
          reader.releaseLock()
          const bodyBytes = Buffer.concat(chunks, total)
          if (await writeRawCloseFrame(response, res, bodyBytes, false)) {
            return
          }
          writeNodeHeaders(response, res, true)
          if (!res.writableEnded) res.end(bodyBytes)
          await finishCloseConnection(res)
          return
        }
        // Body exceeded maxRawCloseBodyBytes: stream already-read chunks plus remainder with backpressure.
        writeNodeHeaders(response, res, true)
        await drainBodyToResponse(res, chunks, reader)
        await finishCloseConnection(res)
        return
      }
    }
  }
  writeNodeHeaders(response, res, closeConnection)
  if (bodyless || response.body === null) {
    if (bodyless && response.body !== null) {
      void response.body.cancel().catch(() => undefined)
    }
    res.end()
  } else {
    await drainBodyToResponse(res, [], response.body.getReader())
  }
  if (closeConnection) {
    await finishCloseConnection(res)
  }
}

const toNodeHandler =
  (fetchHandler: (request: Request) => Promise<Response>, scheme: "http" | "https") =>
  async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const abortController = new AbortController()
    const onClose = () => {
      if (!res.writableEnded) abortController.abort()
    }
    res.once("close", onClose)
    try {
      const rawHost = req.headers.host
      const host = rawHost === undefined ? "localhost" : rawHost
      const rawUrl = req.url ?? ""
      if (Array.isArray(host) || !isValidHostHeader(host) || !isOriginFormUrl(rawUrl)) {
        res.writeHead(400, { "content-type": "text/plain; charset=utf-8", connection: "close" })
        res.end("Bad Request")
        return
      }
      const targetUrl = `${scheme}://${host}${rawUrl}`
      const headers = new Headers()
      for (const [name, value] of Object.entries(req.headers)) {
        if (value === undefined) continue
        if (Array.isArray(value)) {
          for (const item of value) headers.append(name, item)
        } else {
          headers.append(name, value)
        }
      }
      const method = (req.method ?? "GET").toUpperCase()
      const hasBody = method !== "GET" && method !== "HEAD"
      let bodyCancelled = false
      const requestInit: NodeStreamingRequestInit = hasBody
        ? {
            method,
            headers,
            signal: abortController.signal,
            body: incomingBodyStream(req, () => {
              bodyCancelled = true
            }),
            duplex: "half",
          }
        : {
            method,
            headers,
            signal: abortController.signal,
          }
      const request = new Request(targetUrl, requestInit)
      if (req.socket.remoteAddress !== undefined) {
        Object.defineProperty(request, "ip", { value: req.socket.remoteAddress, enumerable: true })
      }
      const response = await fetchHandler(request)
      const closeConnection = bodyCancelled || (hasBody && !request.bodyUsed && req.readable && !req.readableEnded)
      await writeWebResponse(response, res, closeConnection)
    } catch {
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "text/plain; charset=utf-8" })
      }
      if (!res.writableEnded) res.end("Internal Server Error")
    } finally {
      res.removeListener("close", onClose)
    }
  }

const closeHttpServer = (server: HttpServer | HttpsServer, graceMillis = defaultCloseGraceMillis): Promise<void> =>
  new Promise((resolve) => {
    if (!server.listening) {
      resolve()
      return
    }
    const forceCloseTimer = setTimeout(() => {
      server.closeAllConnections()
    }, graceMillis)
    forceCloseTimer.unref()
    server.close(() => {
      clearTimeout(forceCloseTimer)
      resolve()
    })
    server.closeIdleConnections()
  })

export interface SeamUnixListener {
  readonly server: HttpServer
  readonly socketPath: string
  readonly close: () => Promise<void>
}

/**
 * Starts the private mode-`0600` Unix domain socket seam listener serving only
 * `/v1/*` and `GET /api/health`. Verifies the parent dir is a real mode-`0700`
 * directory owned by the current effective UID, refuses to unlink existing
 * non-socket files or sockets owned by another UID, chmods the bound socket to
 * `0600`, re-verifies it via `lstatSync`, and unlinks it cleanly on close.
 */
export const startSeamUnixListener = async (
  socketPath: string,
  baseFetch: (request: Request) => Promise<Response> | Response,
): Promise<SeamUnixListener> => {
  await Effect.runPromise(validateSocketPath(socketPath, "SCRO_GATE_SEAM_SOCKET"))
  const euid = process.geteuid?.()
  if (euid === undefined) {
    throw new Error("cannot determine effective uid for seam Unix socket listener")
  }
  verifyPrivateDir(dirname(socketPath))
  removeStaleSocketIfOwned(socketPath, euid)

  const server = createHttpServer(toNodeHandler(createSeamHandler(baseFetch), "http"))
  server.keepAliveTimeout = 5_000

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      server.removeListener("listening", onListening)
      reject(err)
    }
    const onListening = () => {
      server.removeListener("error", onError)
      resolve()
    }
    server.once("error", onError)
    server.once("listening", onListening)
    server.listen(socketPath)
  })

  try {
    chmodSync(socketPath, 0o600)
    verifyPrivateSocket(socketPath)
  } catch (cause) {
    await closeHttpServer(server)
    try {
      removeStaleSocketIfOwned(socketPath, euid)
    } catch {
      // Preserve the original verification error.
    }
    throw cause
  }

  let closing: Promise<void> | undefined
  const close = (): Promise<void> => {
    if (closing !== undefined) return closing
    closing = (async () => {
      await closeHttpServer(server)
      removeStaleSocketIfOwned(socketPath, euid)
    })()
    return closing
  }

  return { server, socketPath, close }
}

export interface UiListenerOptions {
  readonly hostname: string
  readonly port: number
  readonly uiOnly: boolean
  readonly tls?: { readonly cert: string; readonly key: string }
}

export interface UiListener {
  readonly server: HttpServer | HttpsServer
  readonly port: number
  readonly close: () => Promise<void>
}

/** Starts the UI listener over plain HTTP or native TLS 1.3. */
export const startUiListener = async (
  opts: UiListenerOptions,
  baseFetch: (request: Request) => Promise<Response> | Response,
): Promise<UiListener> => {
  const uiFetch = createUiHandler(baseFetch, { uiOnly: opts.uiOnly, nativeTls: opts.tls !== undefined })
  const server =
    opts.tls === undefined
      ? createHttpServer(toNodeHandler(uiFetch, "http"))
      : createHttpsServer({ cert: opts.tls.cert, key: opts.tls.key, minVersion: "TLSv1.3" }, toNodeHandler(uiFetch, "https"))
  server.keepAliveTimeout = 5_000

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      server.removeListener("listening", onListening)
      reject(err)
    }
    const onListening = () => {
      server.removeListener("error", onError)
      resolve()
    }
    server.once("error", onError)
    server.once("listening", onListening)
    server.listen(opts.port, opts.hostname)
  })

  const addr = server.address()
  const port = addr !== null && typeof addr === "object" ? addr.port : opts.port

  let closing: Promise<void> | undefined
  const close = (): Promise<void> => {
    if (closing !== undefined) return closing
    closing = closeHttpServer(server)
    return closing
  }

  return { server, port, close }
}

const listenOnFd = (server: HttpServer | HttpsServer, fd: number): Promise<void> =>
  new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      server.removeListener("listening", onListening)
      reject(err)
    }
    const onListening = () => {
      server.removeListener("error", onError)
      resolve()
    }
    server.once("error", onError)
    server.once("listening", onListening)
    server.listen({ fd })
  })

export interface SeamActivatedListener {
  readonly server: HttpServer
  readonly fd: number
  readonly close: () => Promise<void>
}

export interface SeamActivatedListenerOptions {
  readonly expectedUnixPath?: string
  readonly onPendingRequest?: (() => void) | undefined
}

const tokensMatch = (received: string | ReadonlyArray<string> | undefined, expected: string): boolean => {
  if (typeof received !== "string") return false
  const actualBuf = Buffer.from(received, "utf8")
  const expectedBuf = Buffer.from(expected, "utf8")
  if (actualBuf.byteLength !== expectedBuf.byteLength) return false
  return timingSafeEqual(actualBuf, expectedBuf)
}

const probeActivatedUnixPath = (
  socketPath: string,
  reqToken: string,
  ackToken: string,
): Promise<{ readonly status: number; readonly ackMatches: boolean }> =>
  new Promise((resolve, reject) => {
    let settled = false
    const settleResolve = (value: { readonly status: number; readonly ackMatches: boolean }) => {
      if (settled) return
      settled = true
      resolve(value)
    }
    const settleReject = (err: Error) => {
      if (settled) return
      settled = true
      reject(err)
    }
    const req = httpRequest(
      {
        socketPath,
        host: "localhost",
        path: "/api/health",
        method: "HEAD",
        headers: {
          [activationProbeHeader]: reqToken,
          connection: "close",
        },
        timeout: activationProbeTimeoutMillis,
      },
      (res) => {
        const ackMatches = tokensMatch(res.headers[activationProbeAckHeader], ackToken)
        res.on("error", settleReject)
        res.on("close", () => {
          if (!res.complete) {
            settleReject(new Error("activation probe response closed before completion"))
          }
        })
        res.resume()
        res.on("end", () => settleResolve({ status: res.statusCode ?? 0, ackMatches }))
      },
    )
    req.on("timeout", () => {
      req.destroy(new Error(`timed out after ${activationProbeTimeoutMillis}ms`))
    })
    req.on("error", settleReject)
    req.end()
  })

/**
 * Adopts an externally activated seam socket file descriptor serving only
 * `/v1/*` and `GET /api/health`. Closes gracefully on shutdown without
 * unlinking any Unix socket path. When `expectedUnixPath` is set, rejects any
 * TCP socket address (object) or mismatched Unix socket path string, verifies
 * the directory/socket permissions, and confirms via an authenticated
 * in-process self-dial probe that `fd` serves `expectedUnixPath`. Incoming
 * non-probe requests wait behind a verification barrier and never reach
 * `baseFetch` if verification fails.
 */
export const startSeamActivatedListener = async (
  fd: number,
  baseFetch: (request: Request) => Promise<Response> | Response,
  options?: SeamActivatedListenerOptions,
): Promise<SeamActivatedListener> => {
  assertSocketFd(fd, "seam")
  const seamNodeHandler = toNodeHandler(createSeamHandler(baseFetch), "http")
  let activeProbe: { readonly reqToken: string; readonly ackToken: string; seen: boolean } | undefined
  let resolveReady: (() => void) | undefined
  let rejectReady: ((err: Error) => void) | undefined
  const ready = new Promise<void>((resolve, reject) => {
    resolveReady = resolve
    rejectReady = reject
  })
  ready.catch(() => undefined)
  const failActivation = async (err: Error): Promise<never> => {
    rejectReady?.(err)
    await closeHttpServer(server)
    throw err
  }
  const server = createHttpServer((req, res) => {
    if (
      activeProbe !== undefined &&
      req.method === "HEAD" &&
      req.url === "/api/health" &&
      tokensMatch(req.headers[activationProbeHeader], activeProbe.reqToken)
    ) {
      activeProbe.seen = true
      res.writeHead(204, {
        [activationProbeAckHeader]: activeProbe.ackToken,
        connection: "close",
      })
      res.end()
      return
    }
    if (activeProbe !== undefined) {
      options?.onPendingRequest?.()
    }
    ready.then(
      () => {
        void seamNodeHandler(req, res)
      },
      () => {
        if (!res.headersSent && !res.destroyed) {
          res.writeHead(503, { "content-type": "text/plain; charset=utf-8", connection: "close" })
          res.end("Service Unavailable")
        } else {
          res.socket?.destroy()
        }
      },
    )
  })
  server.keepAliveTimeout = 5_000
  await listenOnFd(server, fd)
  if (!server.listening) {
    return await failActivation(new Error(`activated seam listener on fd ${fd} is not listening`))
  }
  const addr = server.address()
  if (options?.expectedUnixPath !== undefined) {
    if (typeof addr === "object" && addr !== null) {
      return await failActivation(
        new Error(
          `activated seam listener on fd ${fd} must be a Unix domain socket, not a TCP socket (${addr.address}:${addr.port})`,
        ),
      )
    }
    if (typeof addr === "string" && addr !== options.expectedUnixPath) {
      return await failActivation(
        new Error(
          `activated seam listener on fd ${fd} bound path (${addr}) does not match expected SCRO_GATE_SEAM_SOCKET (${options.expectedUnixPath})`,
        ),
      )
    }
    try {
      verifyPrivateDir(dirname(options.expectedUnixPath))
      verifyPrivateSocket(options.expectedUnixPath)
    } catch (cause) {
      const detail = cause instanceof Error ? cause.message : String(cause)
      return await failActivation(
        new Error(
          `activated seam listener on fd ${fd} expected SCRO_GATE_SEAM_SOCKET (${options.expectedUnixPath}) verification failed: ${detail}`,
          { cause },
        ),
      )
    }
    const probe = {
      reqToken: randomBytes(32).toString("hex"),
      ackToken: randomBytes(32).toString("hex"),
      seen: false,
    }
    activeProbe = probe
    try {
      const result = await probeActivatedUnixPath(options.expectedUnixPath, probe.reqToken, probe.ackToken)
      if (!probe.seen || result.status !== 204 || !result.ackMatches) {
        throw new Error(
          `probe received unexpected response (seen=${probe.seen}, status=${result.status}, ackMatches=${result.ackMatches})`,
        )
      }
    } catch (cause) {
      const detail = cause instanceof Error ? cause.message : String(cause)
      return await failActivation(
        new Error(
          `activated seam listener on fd ${fd} does not serve expected SCRO_GATE_SEAM_SOCKET (${options.expectedUnixPath}): ${detail}`,
          { cause },
        ),
      )
    } finally {
      activeProbe = undefined
    }
  } else if (addr !== null && typeof addr === "object" && (!Number.isInteger(addr.port) || addr.port <= 0)) {
    return await failActivation(
      new Error(`activated seam listener on fd ${fd} must be bound to a non-zero TCP port, got ${addr.port}`),
    )
  }
  resolveReady?.()

  let closing: Promise<void> | undefined
  const close = (): Promise<void> => {
    if (closing !== undefined) return closing
    closing = closeHttpServer(server)
    return closing
  }

  return { server, fd, close }
}

export interface UiActivatedListenerOptions {
  readonly uiOnly: boolean
  readonly tls?: { readonly cert: string; readonly key: string }
}

export interface UiActivatedListeners {
  readonly servers: ReadonlyArray<HttpServer | HttpsServer>
  readonly ports: ReadonlyArray<number>
  readonly close: () => Promise<void>
}

/**
 * Adopts one or more externally activated UI socket file descriptors over
 * plain HTTP or native TLS 1.3. Closes all already-bound servers cleanly if
 * adopting a later fd fails, and never unlinks Unix socket paths on close.
 */
export const startUiActivatedListeners = async (
  fds: ReadonlyArray<number>,
  opts: UiActivatedListenerOptions,
  baseFetch: (request: Request) => Promise<Response> | Response,
): Promise<UiActivatedListeners> => {
  if (fds.length === 0) {
    throw new Error("startUiActivatedListeners requires at least one file descriptor")
  }
  const uiFetch = createUiHandler(baseFetch, { uiOnly: opts.uiOnly, nativeTls: opts.tls !== undefined })
  const servers: Array<HttpServer | HttpsServer> = []
  const ports: Array<number> = []

  try {
    for (const fd of fds) {
      assertSocketFd(fd, "ui")
      const server =
        opts.tls === undefined
          ? createHttpServer(toNodeHandler(uiFetch, "http"))
          : createHttpsServer(
              { cert: opts.tls.cert, key: opts.tls.key, minVersion: "TLSv1.3" },
              toNodeHandler(uiFetch, "https"),
            )
      server.keepAliveTimeout = 5_000
      await listenOnFd(server, fd)
      servers.push(server)
      if (!server.listening) {
        throw new Error(`activated ui listener on fd ${fd} is not listening`)
      }
      const addr = server.address()
      if (typeof addr === "object" && addr !== null) {
        if (!Number.isInteger(addr.port) || addr.port <= 0) {
          throw new Error(`activated ui listener on fd ${fd} must be bound to a non-zero TCP port, got ${addr.port}`)
        }
        ports.push(addr.port)
      }
    }
  } catch (cause) {
    await Promise.allSettled(servers.map((server) => closeHttpServer(server)))
    throw cause
  }

  let closing: Promise<void> | undefined
  const close = (): Promise<void> => {
    if (closing !== undefined) return closing
    closing = Promise.all(servers.map((server) => closeHttpServer(server))).then(() => undefined)
    return closing
  }

  return { servers, ports, close }
}
