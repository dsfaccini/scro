/**
 * `scro ssh dial`, an `ssh` `ProxyCommand`: it opens the TCP connection to the
 * server and holds it only while scro lets this machine keep it. A vault that
 * locks, a block or a session that ends cuts the connection, which an approval
 * alone cannot do once the login is done.
 */
import { connect, type Socket } from "node:net"
import type { Readable, Writable } from "node:stream"
import { followSshAgent } from "./agent-server"
import { type BrokerEndpoint, type BrokerReply, callSshBroker, DialCheckReply } from "./broker-client"

const connectTimeoutMillis = 30_000
/** How often an open connection asks scro whether it may stay. */
const defaultRecheckMillis = 5_000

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
