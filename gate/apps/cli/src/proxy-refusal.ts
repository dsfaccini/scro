/**
 * The proxy listener's reason for refusing a CONNECT with `407`. The proxy
 * process writes it as the body of that answer, such as "scro: capability
 * token expired at …" (`refuseKeepingOpen`, `proxy/internal/proxy/proxy.go`),
 * but Bun's `fetch`, like gh, git and curl, reports only the status. So after
 * a `407` the CLI sends one CONNECT of its own and reads the body.
 *
 * The CONNECT carries the capability token from `HTTPS_PROXY` as `fetch` does,
 * only to that proxy host, and over TLS only once the listener's certificate
 * verifies against the system roots and the CAs in `SSL_CERT_FILE` and
 * `NODE_EXTRA_CA_CERTS`. Nothing here prints the token.
 */
import { readFileSync } from "node:fs"
import { connect as connectTcp, isIP, type Socket } from "node:net"
import { connect as connectTls, rootCertificates } from "node:tls"
import { Effect } from "effect"

/** How long the CONNECT and its answer may take. */
const timeoutMillis = 10_000

/** The longest answer read: a refusal is one short line. */
const maxBytes = 16_384

/** The CAs Bun's `fetch` trusts besides the system roots. */
const extraCAs = (): Array<string> =>
  ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"].flatMap((name) => {
    const path = process.env[name]
    if (path === undefined || path === "") return []
    try {
      return [readFileSync(path, "utf8")]
    } catch {
      return []
    }
  })

/**
 * The `scro:` line of a complete `407` answer in `data`; `null` for a complete
 * answer without one, or any other answer; `undefined` while the answer is
 * incomplete.
 */
export const refusalIn = (data: Buffer): string | null | undefined => {
  const end = data.indexOf("\r\n\r\n")
  if (end < 0) return undefined
  const head = data.subarray(0, end).toString("latin1").split("\r\n")
  if (!/^HTTP\/1\.[01] 407(?: |$)/.test(head[0] ?? "")) return null
  const lengths = head.filter((line) => /^content-length:/i.test(line)).map((line) => line.slice(line.indexOf(":") + 1).trim())
  const [length] = lengths
  if (lengths.length !== 1 || length === undefined || !/^\d{1,5}$/.test(length)) return null
  const body = data.subarray(end + 4)
  if (body.length < Number(length)) return undefined
  const [line = ""] = body.subarray(0, Number(length)).toString("utf8").split("\n")
  const text = line.trim()
  return /^scro: [\x20-\x7e]{1,400}$/.test(text) ? text : null
}

/**
 * The reason the proxy listener at `proxy` gives for refusing a CONNECT to
 * `target` (`host:port`), or `undefined` when it gives none, cannot be
 * reached, or does not refuse with `407`. `cas` are the CAs trusted besides
 * the system roots.
 */
export const proxyRefusal = (proxy: URL, target: string, cas: ReadonlyArray<string> = extraCAs()) =>
  Effect.callback<string | undefined>((resume) => {
    const tls = proxy.protocol === "https:"
    if (!tls && proxy.protocol !== "http:") return resume(Effect.succeed(undefined))
    const host = proxy.hostname.replace(/^\[(.*)\]$/, "$1")
    const port = proxy.port === "" ? (tls ? 443 : 80) : Number(proxy.port)
    const credentials = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`
    const request = [
      `CONNECT ${target} HTTP/1.1`,
      `Host: ${target}`,
      ...(proxy.username === "" ? [] : [`Proxy-Authorization: Basic ${Buffer.from(credentials).toString("base64")}`]),
      "",
      "",
    ].join("\r\n")
    const socket: Socket = tls
      ? connectTls({
          host,
          port,
          ...(isIP(host) === 0 ? { servername: host } : {}),
          ca: [...rootCertificates, ...cas],
          ALPNProtocols: ["http/1.1"],
        })
      : connectTcp({ host, port })
    let data = Buffer.alloc(0)
    let settled = false
    const done = (reason: string | undefined) => {
      if (settled) return
      settled = true
      socket.destroy()
      resume(Effect.succeed(reason))
    }
    socket.setTimeout(timeoutMillis, () => done(undefined))
    socket.on("error", () => done(undefined))
    socket.once(tls ? "secureConnect" : "connect", () => socket.write(request))
    socket.on("data", (chunk: Buffer) => {
      data = Buffer.concat([data, chunk])
      const reason = refusalIn(data)
      if (reason !== undefined || data.length > maxBytes) done(reason ?? undefined)
    })
    socket.on("end", () => done(refusalIn(data) ?? undefined))
    return Effect.sync(() => socket.destroy())
  })
