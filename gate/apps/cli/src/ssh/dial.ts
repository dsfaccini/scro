/**
 * `scro ssh dial`, an `ssh` `ProxyCommand`: it opens the TCP connection to the
 * server and holds it only while scro lets this machine keep it. A vault that
 * locks, a block or a session that ends cuts the connection, which an approval
 * alone cannot do once the login is done.
 *
 * When `HTTPS_PROXY` points at the local token forwarder, `dialSsh` opens the
 * lifeline through the forwarder (`CONNECT <host>:<port>` with
 * `X-Scro-SSH-Dial: 1`), so the forwarder runs `dial-check` upstream, dials TCP
 * from outside any agent sandbox, and severs the socket itself on vault lock,
 * block, or session end. Without a local forwarder, it falls back to direct
 * TCP + periodic `/v1/dial-check`.
 */
import { connect, isIP, type Socket } from "node:net"
import type { Readable, Writable } from "node:stream"
import { Option, Schema } from "effect"
import { parseForwarderProxyUrl } from "../forwarder/session-client"
import { followSshAgent } from "./agent-server"
import { type BrokerEndpoint, type BrokerReply, callSshBroker, DialCheckReply } from "./broker-client"

const connectTimeoutMillis = 30_000
/** How often an open direct connection asks scro whether it may stay. */
const defaultRecheckMillis = 5_000

const ForwarderRefusalBody = Schema.Struct({
  error: Schema.String,
  message: Schema.String,
})

export interface DialOptions {
  readonly host: string
  readonly port: number
  readonly endpoint: () => Promise<BrokerEndpoint | string>
  /** The SSH agent whose notices about this login go to `say`. */
  readonly agentSocket: string | undefined
  readonly input: Readable
  readonly output: Writable
  readonly say: (line: string) => void
  readonly recheckMillis?: number
}

/** Whether the connection may stay: yes until when, no and why, or no answer. */
type Lease = { readonly _tag: "Held"; readonly until: number } | { readonly _tag: "Ended"; readonly reason: string } | { readonly _tag: "Unknown"; readonly reason: string }

const askLease = async (options: DialOptions): Promise<Lease> => {
  const askedAt = Date.now()
  const endpoint = await options.endpoint()
  if (typeof endpoint === "string") return { _tag: "Ended", reason: endpoint }
  const reply: BrokerReply<typeof DialCheckReply.Type> = await callSshBroker(endpoint, "POST", "/v1/dial-check", DialCheckReply, {
    body: { host: options.host.toLowerCase(), port: options.port },
    timeoutMillis: 5_000,
  })
  if (reply._tag === "Ok") return { _tag: "Held", until: askedAt + reply.value.lease_ttl_ms }
  return { _tag: reply.code === "unreachable" ? "Unknown" : "Ended", reason: reply.message }
}

const formatConnectTarget = (host: string, port: number): string =>
  isIP(host) === 6 ? `[${host}]:${port}` : `${host}:${port}`

const openViaForwarder = (
  proxyUrl: string,
  host: string,
  port: number,
): Promise<{ readonly socket: Socket; readonly rest: Buffer } | string> => {
  const forwarder = parseForwarderProxyUrl(proxyUrl)
  if (forwarder === undefined) return Promise.resolve("scro: HTTPS_PROXY is not a forwarder URL")
  const parsedUrl = URL.parse(proxyUrl)
  const rawUser = parsedUrl === null ? forwarder.agentId : decodeURIComponent(parsedUrl.username)
  const target = formatConnectTarget(host, port)
  const auth = Buffer.from(`${rawUser}:${forwarder.secret}`, "utf8").toString("base64")
  return new Promise((resolve) => {
    const socket = connect({ host: forwarder.host, port: forwarder.port })
    let settled = false
    const chunks: Array<Buffer> = []
    let total = 0
    const finish = (value: { readonly socket: Socket; readonly rest: Buffer } | string) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.removeListener("data", onData)
      socket.removeListener("error", onError)
      socket.removeListener("end", onEnd)
      if (typeof value === "string") socket.destroy()
      resolve(value)
    }
    const timer = setTimeout(() => finish(`scro: local forwarder did not open ${target} in ${connectTimeoutMillis / 1000} s`), connectTimeoutMillis)
    const parseResponse = (eof: boolean) => {
      const buf = Buffer.concat(chunks)
      const headEnd = buf.indexOf("\r\n\r\n")
      if (headEnd < 0) {
        if (eof || total > 16_384) finish("scro: local forwarder closed before answering SSH dial")
        return
      }
      const head = buf.subarray(0, headEnd).toString("latin1")
      const statusLine = head.split("\r\n")[0] ?? ""
      const statusMatch = /^HTTP\/1\.[01] (\d{3})/.exec(statusLine)
      const status = statusMatch === null ? 0 : Number(statusMatch[1])
      const rest = buf.subarray(headEnd + 4)
      if (status === 200) {
        finish({ socket, rest })
        return
      }
      const clLine = head.split("\r\n").find((l) => /^content-length:/i.test(l))
      const cl = clLine === undefined ? undefined : Number(clLine.slice(clLine.indexOf(":") + 1).trim())
      if (!eof && cl !== undefined && Number.isFinite(cl) && rest.length < cl) return
      const body = rest.toString("utf8").trim()
      const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(ForwarderRefusalBody))(body)
      if (Option.isSome(decoded)) finish(decoded.value.message)
      else finish(body !== "" ? body : `scro: local forwarder refused SSH dial (HTTP ${status})`)
    }
    const onData = (chunk: Buffer) => {
      chunks.push(chunk)
      total += chunk.length
      parseResponse(false)
    }
    const onError = (error: Error) => finish(`scro: cannot reach local forwarder: ${error.message}`)
    const onEnd = () => parseResponse(true)
    socket.on("data", onData)
    socket.once("error", onError)
    socket.once("end", onEnd)
    socket.once("connect", () => {
      const req = [
        `CONNECT ${target} HTTP/1.1`,
        `Host: ${target}`,
        `Proxy-Authorization: Basic ${auth}`,
        "X-Scro-SSH-Dial: 1",
        "",
        "",
      ].join("\r\n")
      socket.write(req)
    })
  })
}

const open = (host: string, port: number): Promise<Socket | string> =>
  new Promise((resolve) => {
    const socket = connect({ host, port })
    const timer = setTimeout(() => {
      socket.destroy()
      resolve(`scro: ${host}:${port} did not answer in ${connectTimeoutMillis / 1000} s`)
    }, connectTimeoutMillis)
    socket.once("error", (error) => {
      clearTimeout(timer)
      resolve(`scro: cannot reach ${host}:${port}: ${error.message}`)
    })
    socket.once("connect", () => {
      clearTimeout(timer)
      resolve(socket)
    })
  })

/** Carries one SSH connection. The exit code: 0 when either end closed it, 1 when scro or the network did. */
export const dialSsh = async (options: DialOptions): Promise<number> => {
  const endpoint = await options.endpoint()
  if (typeof endpoint === "string") {
    options.say(endpoint)
    return 1
  }

  // When running behind the local token forwarder, route the TCP lifeline through the forwarder
  // so it works inside whole-agent network confinement and enforces hard teardown outside the sandbox.
  if (parseForwarderProxyUrl(endpoint.proxyUrl) !== undefined) {
    const agent =
      options.agentSocket === undefined
        ? undefined
        : followSshAgent(options.agentSocket, { host: options.host, port: options.port }, (notice) => options.say(notice.message))
    await agent?.ready
    const opened = await openViaForwarder(endpoint.proxyUrl, options.host, options.port)
    if (typeof opened === "string") {
      agent?.stop()
      options.say(opened)
      return 1
    }
    const { socket, rest } = opened
    socket.setNoDelay(true)
    if (rest.length > 0) options.output.write(rest)
    return new Promise<number>((resolve) => {
      let settled = false
      let cleanRemoteEnd = false
      const settle = (code: number, reason?: string) => {
        if (settled) return
        settled = true
        agent?.stop()
        options.input.unpipe(socket)
        socket.destroy()
        if (reason !== undefined) options.say(reason)
        resolve(code)
      }
      socket.once("end", () => {
        cleanRemoteEnd = true
      })
      socket.on("error", (error) => settle(1, `scro: the SSH connection broke: ${error.message}`))
      socket.on("close", (hadError) => settle(hadError ? 1 : cleanRemoteEnd ? 0 : 1))
      options.output.on("error", () => settle(0))
      options.input.on("error", () => settle(0))
      options.input.once("end", () => {
        cleanRemoteEnd = true
      })
      options.input.pipe(socket)
      socket.pipe(options.output, { end: false })
    })
  }

  const first = await askLease(options)
  if (first._tag !== "Held") {
    options.say(first.reason)
    return 1
  }
  const agent =
    options.agentSocket === undefined
      ? undefined
      : followSshAgent(options.agentSocket, { host: options.host, port: options.port }, (notice) => options.say(notice.message))
  // Registered before the first byte, so the agent knows the host by the time the login asks.
  await agent?.ready
  const socket = await open(options.host, options.port)
  if (typeof socket === "string") {
    agent?.stop()
    options.say(socket)
    return 1
  }
  socket.setNoDelay(true)

  return new Promise<number>((resolve) => {
    let until = first.until
    let asking = false
    let settled = false
    const settle = (code: number, reason?: string) => {
      if (settled) return
      settled = true
      clearInterval(recheck)
      clearTimeout(expiry)
      agent?.stop()
      options.input.unpipe(socket)
      socket.destroy()
      if (reason !== undefined) options.say(reason)
      resolve(code)
    }
    const expire = () => settle(1, "scro: the proxy process stopped answering, so scro closed this SSH connection")
    let expiry = setTimeout(expire, until - Date.now())
    const recheck = setInterval(() => {
      // A timer stands still while the machine sleeps, and the lease does not.
      if (Date.now() >= until) return expire()
      if (asking) return
      asking = true
      void askLease(options)
        .then((lease) => {
          if (settled) return
          if (lease._tag === "Ended") settle(1, `${lease.reason}\nscro: closed this SSH connection`)
          else if (lease._tag === "Held") {
            until = lease.until
            clearTimeout(expiry)
            expiry = setTimeout(expire, until - Date.now())
          }
        })
        .catch(() => undefined)
        .finally(() => {
          asking = false
        })
    }, options.recheckMillis ?? defaultRecheckMillis)

    socket.on("error", (error) => settle(1, `scro: the SSH connection broke: ${error.message}`))
    socket.on("close", () => settle(0))
    options.output.on("error", () => settle(0))
    options.input.on("error", () => settle(0))
    options.input.pipe(socket)
    socket.pipe(options.output, { end: false })
  })
}
