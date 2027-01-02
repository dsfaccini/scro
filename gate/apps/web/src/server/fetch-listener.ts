/**
 * The proxy process's fetch listener (`SCRO_GATE_PROXY_FETCH_URL` or
 * `SCRO_GATE_PROXY_FETCH_SOCKET`), where the gate process sends the seam
 * secret for the read-through fetch and the seam reads (`proxy/docs/seam.md`).
 */
import { lstatSync } from "node:fs"
import { Agent as HttpAgent, request as httpRequest } from "node:http"
import { BlockList, createConnection, isIP, type NetConnectOpts } from "node:net"
import { dirname } from "node:path"
import { type Duplex, PassThrough } from "node:stream"
import { Effect } from "effect"
import { type BrokerFetchTarget, InvalidWebConfig, validateSocketPath } from "./config"

const invalid = (message: string) => Effect.fail(new InvalidWebConfig({ message }))

const privateNetworks = new BlockList()
privateNetworks.addSubnet("127.0.0.0", 8, "ipv4")
privateNetworks.addSubnet("10.0.0.0", 8, "ipv4")
privateNetworks.addSubnet("172.16.0.0", 12, "ipv4")
privateNetworks.addSubnet("192.168.0.0", 16, "ipv4")
privateNetworks.addAddress("::1", "ipv6")
privateNetworks.addSubnet("fc00::", 7, "ipv6")

/**
 * A compose service name, a name under `internal`, the top-level domain reserved for private networks (a Railway or
 * Fly.io service), `localhost`, or a loopback or private address: where plain http keeps the secret off the internet.
 */
const privateHost = (hostname: string) => {
  const address = hostname.replace(/^\[(.*)\]$/, "$1")
  const family = isIP(address)
  if (family === 4) return privateNetworks.check(address, "ipv4")
  if (family === 6) return privateNetworks.check(address, "ipv6")
  return hostname === "localhost" || !hostname.includes(".") || hostname.toLowerCase().endsWith(".internal")
}

/** A resolved proxy seam endpoint for either TCP (`URL`) or Unix domain socket (`socketPath` + `path`). */
export type ResolvedProxySeamTarget =
  | { readonly _tag: "Tcp"; readonly url: URL }
  | { readonly _tag: "Unix"; readonly socketPath: string; readonly path: string }

/**
 * Verifies a Unix socket parent directory is a real directory (not a symlink),
 * mode `0700`, owned by the current effective UID.
 */
export const verifyPrivateDir = (dirPath: string): void => {
  const euid = process.geteuid?.()
  if (euid === undefined) throw new Error("cannot determine effective uid for Unix socket directory check")
  const stat = lstatSync(dirPath)
  if (!stat.isDirectory()) throw new Error("Unix socket parent directory must be a real directory (not a symlink)")
  if ((stat.mode & 0o7777) !== 0o700) throw new Error("Unix socket parent directory must have mode 0700")
  if (stat.uid !== euid) throw new Error("Unix socket parent directory must be owned by the current user")
}

/**
 * Verifies a Unix socket path exists, is a socket (not a regular file or symlink),
 * has mode `0600`, and is owned by the current effective UID.
 */
export const verifyPrivateSocket = (socketPath: string): void => {
  const euid = process.geteuid?.()
  if (euid === undefined) throw new Error("cannot determine effective uid for Unix socket check")
  const stat = lstatSync(socketPath)
  if (!stat.isSocket()) throw new Error("Unix socket path must be a socket (not a file or symlink)")
  if ((stat.mode & 0o7777) !== 0o600) throw new Error("Unix socket must have mode 0600")
  if (stat.uid !== euid) throw new Error("Unix socket must be owned by the current user")
}

/**
 * `path` on the proxy process's fetch listener, whose base URL is
 * `SCRO_GATE_PROXY_FETCH_URL`: the read-through fetch and the passkey read
 * both send the seam secret there.
 */
export const fetchListenerUrl = (url: string, path: string) =>
  Effect.gen(function* () {
    const base = URL.parse(url)
    if (base === null || (base.protocol !== "http:" && base.protocol !== "https:")) {
      return yield* invalid("SCRO_GATE_PROXY_FETCH_URL must be an http or https URL")
    }
    if (base.username !== "" || base.password !== "" || base.search !== "" || base.hash !== "") {
      return yield* invalid("SCRO_GATE_PROXY_FETCH_URL must not carry user info, a query or a fragment")
    }
    if (base.protocol === "http:" && !privateHost(base.hostname)) {
      return yield* invalid(
        "SCRO_GATE_PROXY_FETCH_URL may use http only for a loopback, private, single-label or .internal host; the secret would cross the network in clear text",
      )
    }
    return new URL(`${base.pathname.replace(/\/$/, "")}${path}`, base)
  })

/** Resolves `path` against a TCP or Unix `BrokerFetchTarget`, validating socket paths strictly. */
export const fetchListenerTarget = (
  target: BrokerFetchTarget,
  path: string,
): Effect.Effect<ResolvedProxySeamTarget, InvalidWebConfig> => {
  if (!path.startsWith("/") || /[\r\n]/.test(path)) {
    return invalid("proxy seam request path must start with '/' and contain no newlines")
  }
  if (target._tag === "Tcp") {
    return Effect.map(fetchListenerUrl(target.url, path), (url): ResolvedProxySeamTarget => ({ _tag: "Tcp", url }))
  }
  return Effect.map(
    validateSocketPath(target.socketPath, "SCRO_GATE_PROXY_FETCH_SOCKET"),
    (socketPath): ResolvedProxySeamTarget => ({ _tag: "Unix", socketPath, path }),
  )
}

/** Returns a copy of `target` with query parameters replaced by `params`. */
export const withSeamQuery = (target: ResolvedProxySeamTarget, params: URLSearchParams): ResolvedProxySeamTarget => {
  const qs = params.toString()
  if (target._tag === "Tcp") {
    const url = new URL(target.url)
    url.search = qs
    return { _tag: "Tcp", url }
  }
  const basePath = target.path.split("?")[0] ?? target.path
  return { _tag: "Unix", socketPath: target.socketPath, path: qs === "" ? basePath : `${basePath}?${qs}` }
}

/** Returns a copy of `target` with one URI-encoded path segment appended. */
export const withSeamSuffix = (target: ResolvedProxySeamTarget, segment: string): ResolvedProxySeamTarget => {
  const encoded = encodeURIComponent(segment)
  if (target._tag === "Tcp") {
    return { _tag: "Tcp", url: new URL(encoded, target.url) }
  }
  return { _tag: "Unix", socketPath: target.socketPath, path: `${target.path}${encoded}` }
}

class VerifiedUnixAgent extends HttpAgent {
  readonly #socketPath: string

  constructor(socketPath: string) {
    super({ keepAlive: true, keepAliveMsecs: 2_000 })
    this.#socketPath = socketPath
  }

  override createConnection(_options: NetConnectOpts, callback?: (err: Error | null, stream: Duplex) => void): Duplex | undefined {
    try {
      verifyPrivateDir(dirname(this.#socketPath))
      verifyPrivateSocket(this.#socketPath)
    } catch (cause) {
      const error = cause instanceof Error ? cause : new Error(String(cause))
      if (callback !== undefined) {
        queueMicrotask(() => callback(error, new PassThrough()))
      }
      return undefined
    }
    return createConnection({ path: this.#socketPath })
  }
}

const unixAgents = new Map<string, VerifiedUnixAgent>()

const getVerifiedUnixAgent = (socketPath: string): VerifiedUnixAgent => {
  const existing = unixAgents.get(socketPath)
  if (existing !== undefined) return existing
  const created = new VerifiedUnixAgent(socketPath)
  unixAgents.set(socketPath, created)
  return created
}

const bodyToBytes = (body: RequestInit["body"]): Uint8Array | undefined => {
  if (body === undefined || body === null) return undefined
  if (typeof body === "string") return Buffer.from(body, "utf8")
  if (body instanceof Uint8Array) return body
  if (body instanceof ArrayBuffer) return new Uint8Array(body)
  if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength)
  throw new TypeError("fetchProxySeam Unix requests only support string, Uint8Array, ArrayBuffer, or ArrayBufferView bodies")
}

const abortError = (signal: AbortSignal): Error => {
  if (signal.reason instanceof Error) return signal.reason
  return new DOMException("The operation was aborted.", "AbortError")
}

/**
 * Sends one request to the proxy seam over either TCP (`globalThis.fetch` with
 * `redirect: "manual"`) or a verified private `0600` Unix domain socket inside
 * a `0700` directory owned by the current effective UID. Fails closed with zero
 * TCP fallback on any Unix socket validation or connection error.
 */
export const fetchProxySeam = (target: ResolvedProxySeamTarget, init: RequestInit = {}): Promise<Response> => {
  if (target._tag === "Tcp") {
    return globalThis.fetch(target.url, { ...init, redirect: "manual" })
  }

  return new Promise<Response>((resolve, reject) => {
    const signal = init.signal ?? undefined
    if (signal?.aborted === true) {
      reject(abortError(signal))
      return
    }

    try {
      verifyPrivateDir(dirname(target.socketPath))
      verifyPrivateSocket(target.socketPath)
    } catch (cause) {
      unixAgents.get(target.socketPath)?.destroy()
      unixAgents.delete(target.socketPath)
      reject(cause instanceof Error ? cause : new Error(String(cause)))
      return
    }

    let bodyBytes: Uint8Array | undefined
    try {
      bodyBytes = bodyToBytes(init.body)
    } catch (cause) {
      reject(cause instanceof Error ? cause : new Error(String(cause)))
      return
    }

    const method = (init.method ?? "GET").toUpperCase()
    const webHeaders = new Headers(init.headers)
    if (!webHeaders.has("host")) webHeaders.set("host", "localhost")
    if (bodyBytes !== undefined && !webHeaders.has("content-length")) {
      webHeaders.set("content-length", String(bodyBytes.byteLength))
    }

    const nodeHeaders: Record<string, string> = {}
    webHeaders.forEach((value, key) => {
      nodeHeaders[key] = value
    })

    const agent = getVerifiedUnixAgent(target.socketPath)
    let settled = false

    const req = httpRequest(
      {
        agent,
        hostname: "localhost",
        path: target.path,
        method,
        headers: nodeHeaders,
      },
      (res) => {
        const chunks: Array<Uint8Array> = []
        res.on("data", (chunk: Buffer) => {
          chunks.push(chunk)
        })
        res.on("error", (err) => {
          if (settled) return
          settled = true
          cleanupAbort()
          reject(err)
        })
        res.on("close", () => {
          if (settled || res.complete) return
          settled = true
          cleanupAbort()
          reject(new Error("proxy seam connection closed before response completed"))
        })
        res.on("end", () => {
          if (settled) return
          settled = true
          cleanupAbort()
          const responseHeaders = new Headers()
          for (const [name, value] of Object.entries(res.headers)) {
            if (value === undefined) continue
            if (Array.isArray(value)) {
              for (const item of value) responseHeaders.append(name, item)
            } else {
              responseHeaders.append(name, value)
            }
          }
          const status = res.statusCode ?? 502
          const bytes = chunks.length === 0 ? null : new Uint8Array(Buffer.concat(chunks))
          const emptyBody = bytes === null || method === "HEAD" || status === 204 || status === 304
          resolve(
            new Response(emptyBody ? null : bytes, {
              status,
              statusText: res.statusMessage ?? "",
              headers: responseHeaders,
            }),
          )
        })
      },
    )

    const onAbort = () => {
      if (settled) return
      settled = true
      const err = signal === undefined ? new DOMException("The operation was aborted.", "AbortError") : abortError(signal)
      req.destroy(err)
      reject(err)
    }

    const cleanupAbort = () => {
      signal?.removeEventListener("abort", onAbort)
    }

    if (signal !== undefined) {
      signal.addEventListener("abort", onAbort, { once: true })
    }

    req.on("error", (err) => {
      if (settled) return
      settled = true
      cleanupAbort()
      reject(err)
    })

    if (bodyBytes !== undefined) {
      req.write(bodyBytes)
    }
    req.end()
  })
}
