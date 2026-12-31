/**
 * Route partitioning and Node HTTP/HTTPS/UDS listeners for the gate process.
 *
 * When `SCRO_GATE_SEAM_SOCKET` is set, the seam endpoints (`/v1/*` and
 * `GET /api/health`) bind to a private mode-`0600` Unix domain socket inside a
 * mode-`0700` directory, and the UI listener can run with `uiOnly` enabled
 * (returning `404` on `/v1` and `/v1/*` before static middleware or routing)
 * and optional native TLS 1.3.
 */
import { chmodSync, lstatSync, unlinkSync } from "node:fs"
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http"
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https"
import { dirname, posix } from "node:path"
import { Effect } from "effect"
import { validateSocketPath } from "./config"
import { verifyPrivateDir, verifyPrivateSocket } from "./fetch-listener"

const hstsHeaderName = "strict-transport-security"
const hstsHeaderValue = "max-age=31536000"
const defaultCloseGraceMillis = 5_000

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

const incomingBodyStream = (req: IncomingMessage): ReadableStream<Uint8Array> => {
  let closed = false
  return new ReadableStream<Uint8Array>(
    {
      start(controller) {
        req.pause()
        req.on("data", (chunk: Buffer | string) => {
          if (closed) return
          const bytes = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk
          const copy = new Uint8Array(bytes.byteLength)
          copy.set(bytes)
          controller.enqueue(copy)
          if ((controller.desiredSize ?? 0) <= 0) req.pause()
        })
        req.on("end", () => {
          if (closed) return
          closed = true
          controller.close()
        })
        req.on("error", (err) => {
          if (closed) return
          closed = true
          controller.error(err)
        })
        req.on("close", () => {
          if (closed) return
          closed = true
          if (req.complete) {
            controller.close()
          } else {
            controller.error(new Error("request body closed before completion"))
          }
        })
      },
      pull() {
        if (!closed) req.resume()
      },
      cancel() {
        closed = true
        req.destroy()
      },
    },
    { highWaterMark: 0 },
  )
}

const writeWebResponse = async (response: Response, res: ServerResponse, closeConnection: boolean): Promise<void> => {
  const headers: Record<string, string | Array<string>> = {}
  response.headers.forEach((value, name) => {
    if (name === "set-cookie") return
    headers[name] = value
  })
  const setCookies = response.headers.getSetCookie()
  if (setCookies.length > 0) headers["set-cookie"] = setCookies
  if (closeConnection) headers.connection = "close"
  res.writeHead(response.status, response.statusText, headers)
  if (response.body === null) {
    res.end()
    return
  }
  const reader = response.body.getReader()
  try {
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
      const requestInit: NodeStreamingRequestInit = hasBody
        ? {
            method,
            headers,
            signal: abortController.signal,
            body: incomingBodyStream(req),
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
      const closeConnection = hasBody && !request.bodyUsed && req.readable && !req.readableEnded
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
