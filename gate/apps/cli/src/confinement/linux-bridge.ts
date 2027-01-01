/**
 * Pure `node:net` UDS-to-TCP (host) and TCP-to-UDS (in-sandbox) byte relays
 * for Linux `bwrap --unshare-net` whole-agent confinement.
 *
 * Requires no external `socat` binary. Each bridge forwards every accepted
 * connection strictly to one fixed destination (never client-selected) and
 * caps concurrent active tunnels at `MAX_BRIDGE_CONNECTIONS`.
 */
import { spawn } from "node:child_process"
import { closeSync, createReadStream, lstatSync, openSync } from "node:fs"
import { chmod, mkdtemp, rm, unlink } from "node:fs/promises"
import { createConnection, createServer, type Server, type Socket } from "node:net"
import { constants as osConstants } from "node:os"
import { isAbsolute, join } from "node:path"
import { gitCredentialResetForProxy } from "./env-extract"

export const innerBridgeArg = "__scro-sandbox-bridge"
export const MAX_BRIDGE_CONNECTIONS = 128

export type BridgeTargetHost = "127.0.0.1" | "::1"

export interface HostUdsToTcpBridge {
  readonly socketDir: string
  readonly socketPath: string
  readonly close: () => Promise<void>
}

interface TunnelPool {
  readonly activeSockets: Set<Socket>
  readonly tryAccept: (inbound: Socket, dial: () => Socket) => void
  readonly closeAll: () => void
}

const createTunnelPool = (maxConnections: number): TunnelPool => {
  const activeSockets = new Set<Socket>()
  let activeTunnels = 0

  const trackSocket = (socket: Socket) => {
    activeSockets.add(socket)
    socket.once("close", () => {
      activeSockets.delete(socket)
    })
  }

  const tryAccept = (inbound: Socket, dial: () => Socket) => {
    if (inbound.destroyed) return
    if (activeTunnels >= maxConnections) {
      inbound.destroy()
      return
    }
    activeTunnels += 1
    let released = false
    const release = () => {
      if (released) return
      released = true
      activeTunnels = Math.max(0, activeTunnels - 1)
    }

    let upstream: Socket | undefined
    let inboundClosed = false
    let upstreamClosed = false
    let dialed = false

    const maybeRelease = () => {
      if (inboundClosed && (!dialed || upstreamClosed)) {
        release()
      }
    }

    const destroyPeer = (peer: Socket | undefined) => {
      if (peer !== undefined && !peer.destroyed) {
        peer.destroy()
      }
    }

    // Track and bind close/error handlers on inbound BEFORE calling dial()
    // so early close or dial failure never leaks a tunnel slot.
    trackSocket(inbound)
    inbound.once("close", () => {
      inboundClosed = true
      destroyPeer(upstream)
      maybeRelease()
    })
    inbound.on("error", () => {
      destroyPeer(upstream)
      if (!inbound.destroyed) inbound.destroy()
    })

    try {
      upstream = dial()
      dialed = true
    } catch {
      if (!inbound.destroyed) inbound.destroy()
      maybeRelease()
      return
    }

    trackSocket(upstream)
    upstream.once("close", () => {
      upstreamClosed = true
      destroyPeer(inbound)
      maybeRelease()
    })
    upstream.on("error", () => {
      destroyPeer(inbound)
      if (!upstream.destroyed) upstream.destroy()
    })

    if (inbound.destroyed || inboundClosed) {
      inboundClosed = true
      if (!upstream.destroyed) upstream.destroy()
      maybeRelease()
      return
    }
    if (upstream.destroyed || upstreamClosed) {
      upstreamClosed = true
      if (!inbound.destroyed) inbound.destroy()
      maybeRelease()
      return
    }

    inbound.pipe(upstream)
    upstream.pipe(inbound)
  }

  const closeAll = () => {
    for (const sock of activeSockets) {
      sock.destroy()
    }
    activeSockets.clear()
  }

  return { activeSockets, tryAccept, closeAll }
}

const closeServer = (server: Server): Promise<void> =>
  new Promise((resolve) => {
    if (!server.listening) {
      resolve()
      return
    }
    server.close(() => resolve())
  })

/**
 * Starts a host-side Unix domain socket listener in a fresh mode-`0700`
 * temp directory under `/tmp` that relays every connection strictly to
 * `(targetHost, targetPort)`.
 */
export const startHostUdsToTcpBridge = async (
  targetHost: BridgeTargetHost,
  targetPort: number,
  options?: { readonly maxConnections?: number },
): Promise<HostUdsToTcpBridge> => {
  if (targetHost !== "127.0.0.1" && targetHost !== "::1") {
    throw new Error(`scro: invalid bridge target host (${String(targetHost)}); expected 127.0.0.1 or ::1`)
  }
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    throw new Error(`scro: invalid bridge target port (${String(targetPort)}); expected 1..65535`)
  }

  const socketDir = await mkdtemp("/tmp/scro-bridge-")
  const socketPath = join(socketDir, "proxy.sock")
  try {
    await chmod(socketDir, 0o700)
  } catch (error) {
    await rm(socketDir, { recursive: true, force: true }).catch(() => undefined)
    throw new Error(
      `scro: failed to restrict bridge socket directory ${socketDir}: ${error instanceof Error ? error.message : String(error)}`,
    )
  }

  const pool = createTunnelPool(options?.maxConnections ?? MAX_BRIDGE_CONNECTIONS)
  const server = createServer((client) => {
    pool.tryAccept(client, () => createConnection({ host: targetHost, port: targetPort }))
  })

  try {
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        server.off("listening", onListening)
        reject(err)
      }
      const onListening = () => {
        server.off("error", onError)
        resolve()
      }
      server.once("error", onError)
      server.once("listening", onListening)
      server.listen(socketPath)
    })
    await chmod(socketPath, 0o600)
  } catch (error) {
    pool.closeAll()
    await closeServer(server).catch(() => undefined)
    await unlink(socketPath).catch(() => undefined)
    await rm(socketDir, { recursive: true, force: true }).catch(() => undefined)
    throw new Error(
      `scro: failed to start UDS-to-TCP proxy bridge at ${socketPath}: ${error instanceof Error ? error.message : String(error)}`,
    )
  }

  server.on("error", () => undefined)

  let closePromise: Promise<void> | undefined
  const close = (): Promise<void> => {
    if (closePromise !== undefined) return closePromise
    closePromise = (async () => {
      pool.closeAll()
      await closeServer(server).catch(() => undefined)
      await unlink(socketPath).catch(() => undefined)
      await rm(socketDir, { recursive: true, force: true }).catch(() => undefined)
    })()
    return closePromise
  }

  return { socketDir, socketPath, close }
}

/**
 * Rewrites `proxyUrl`'s host and port to `localhost:<port>`, preserving scheme
 * (`http:` / `https:`), `user:pass` auth (and any `+label`), trailing
 * path/query/hash, and TLS SNI hostname `localhost`.
 */
export const rewriteProxyUrlForLocalPort = (proxyUrl: string, port: number): string => {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`scro: invalid inner bridge port (${String(port)}); expected 1..65535`)
  }
  const schemeIdx = proxyUrl.indexOf("://")
  if (schemeIdx <= 0) return proxyUrl
  const scheme = proxyUrl.slice(0, schemeIdx)
  const rest = proxyUrl.slice(schemeIdx + 3)

  let suffixIdx = rest.length
  for (const delim of ["/", "?", "#"]) {
    const idx = rest.indexOf(delim)
    if (idx !== -1 && idx < suffixIdx) suffixIdx = idx
  }
  const authority = rest.slice(0, suffixIdx)
  const suffix = rest.slice(suffixIdx)
  const atIdx = authority.lastIndexOf("@")
  if (atIdx === -1) {
    return `${scheme}://localhost:${port}${suffix}`
  }
  const userInfo = authority.slice(0, atIdx)
  return `${scheme}://${userInfo}@localhost:${port}${suffix}`
}

const rewriteGitConfigParameters = (
  existing: string | undefined,
  oldProxyUrls: ReadonlyArray<string>,
  newProxyUrl: string,
): string | undefined => {
  if (existing === undefined || existing === "") return existing
  const newReset = gitCredentialResetForProxy(newProxyUrl)
  if (newReset === undefined) return existing
  const oldResets = new Set<string>()
  for (const url of oldProxyUrls) {
    const oldReset = gitCredentialResetForProxy(url)
    if (oldReset !== undefined) oldResets.add(oldReset)
  }
  if (oldResets.size === 0) return existing
  const rewritten = existing
    .split(" ")
    .map((token) => (oldResets.has(token) ? newReset : token))
  return rewritten.join(" ")
}

interface ParsedInnerBridgeArgs {
  readonly socketPath: string
  readonly signalFd?: number
  readonly command: ReadonlyArray<string>
}

const parseInnerBridgeArgs = (
  argv: ReadonlyArray<string>,
): { readonly ok: true; readonly value: ParsedInnerBridgeArgs } | { readonly ok: false; readonly error: string } => {
  let socketPath: string | undefined
  let signalFd: number | undefined
  let i = 0
  let sepIdx = -1
  while (i < argv.length) {
    const arg = argv[i]
    if (arg === "--") {
      sepIdx = i
      break
    }
    if (arg === "--socket") {
      const next = argv[i + 1]
      if (next === undefined || next === "") {
        return { ok: false, error: "scro: --socket requires a Unix socket path" }
      }
      socketPath = next
      i += 2
      continue
    }
    if (arg === "--signal-fd") {
      const next = argv[i + 1]
      if (next === undefined || !/^[0-9]+$/.test(next)) {
        return { ok: false, error: "scro: --signal-fd requires a non-negative integer file descriptor" }
      }
      const fd = Number(next)
      if (!Number.isSafeInteger(fd) || fd < 3 || fd > 1024) {
        return { ok: false, error: `scro: invalid --signal-fd (${next}); expected 3..1024` }
      }
      signalFd = fd
      i += 2
      continue
    }
    return { ok: false, error: `scro: unexpected argument to ${innerBridgeArg}: ${arg ?? ""}` }
  }
  if (socketPath === undefined) {
    return { ok: false, error: `scro: ${innerBridgeArg} requires --socket <path> -- <cmd> [args...]` }
  }
  if (!isAbsolute(socketPath)) {
    return { ok: false, error: `scro: bridge socket path must be absolute: ${socketPath}` }
  }
  if (sepIdx === -1 || sepIdx + 1 >= argv.length) {
    return { ok: false, error: `scro: ${innerBridgeArg} requires a command after --` }
  }
  const command = argv.slice(sepIdx + 1)
  if ((command[0] ?? "") === "") {
    return { ok: false, error: `scro: ${innerBridgeArg} requires a non-empty command after --` }
  }
  return {
    ok: true,
    value: signalFd === undefined ? { socketPath, command } : { socketPath, signalFd, command },
  }
}

const listenLoopback = (
  server: Server,
  host: BridgeTargetHost,
  port: number,
): Promise<number> =>
  new Promise((resolve, reject) => {
    const onError = (err: Error) => {
      server.off("listening", onListening)
      reject(err)
    }
    const onListening = () => {
      server.off("error", onError)
      const addr = server.address()
      if (addr === null || typeof addr !== "object") {
        reject(new Error("scro: loopback bridge listener did not report a TCP port"))
        return
      }
      resolve(addr.port)
    }
    server.once("error", onError)
    server.once("listening", onListening)
    server.listen({ host, port })
  })

/**
 * In-sandbox entrypoint invoked via `bin.ts` (`__scro-sandbox-bridge --socket
 * <path> -- <cmd> [args...]`). Binds an ephemeral loopback listener inside the
 * isolated network namespace, relays all connections to `<path>`, rewrites
 * `HTTPS_PROXY`/`https_proxy` to `localhost:<innerPort>`, runs `<cmd>` directly
 * (no shell), forwards `SIGINT`/`SIGTERM`/`SIGHUP`, and cleans up on exit.
 */
export const runInnerTcpToUdsBridge = async (argv: ReadonlyArray<string>): Promise<number> => {
  const parsed = parseInnerBridgeArgs(argv)
  if (!parsed.ok) {
    process.stderr.write(`${parsed.error}\n`)
    return 1
  }
  const { socketPath, signalFd, command } = parsed.value

  let isSocket = false
  try {
    isSocket = lstatSync(socketPath).isSocket()
  } catch (error) {
    process.stderr.write(
      `scro: bridge socket ${socketPath} is not accessible: ${error instanceof Error ? error.message : String(error)}\n`,
    )
    return 1
  }
  if (!isSocket) {
    process.stderr.write(`scro: bridge path ${socketPath} is not a Unix socket\n`)
    return 1
  }

  const pool = createTunnelPool(MAX_BRIDGE_CONNECTIONS)
  const makeServer = (): Server =>
    createServer((client) => {
      pool.tryAccept(client, () => createConnection({ path: socketPath }))
    })

  const v4Server = makeServer()
  let innerPort: number
  try {
    innerPort = await listenLoopback(v4Server, "127.0.0.1", 0)
  } catch (error) {
    pool.closeAll()
    await closeServer(v4Server).catch(() => undefined)
    process.stderr.write(
      `scro: failed to bind inner loopback proxy listener: ${error instanceof Error ? error.message : String(error)}\n`,
    )
    return 1
  }
  v4Server.on("error", () => undefined)

  let v6Server: Server | undefined
  try {
    const candidate = makeServer()
    await listenLoopback(candidate, "::1", innerPort)
    candidate.on("error", () => undefined)
    v6Server = candidate
  } catch {
    // Gracefully ignore IPv6 unavailable or port conflict in isolated netns.
    v6Server = undefined
  }

  const cleanup = async () => {
    pool.closeAll()
    await Promise.all([
      closeServer(v4Server).catch(() => undefined),
      v6Server === undefined ? Promise.resolve() : closeServer(v6Server).catch(() => undefined),
    ])
  }

  const childEnv: Record<string, string> = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) childEnv[key] = value
  }
  const oldProxyUrls: Array<string> = []
  let rewrittenProxy: string | undefined
  for (const varName of ["HTTPS_PROXY", "https_proxy"] as const) {
    const raw = childEnv[varName]
    if (raw !== undefined && raw !== "") {
      oldProxyUrls.push(raw)
      const rewritten = rewriteProxyUrlForLocalPort(raw, innerPort)
      childEnv[varName] = rewritten
      rewrittenProxy ??= rewritten
    }
  }
  if (rewrittenProxy !== undefined) {
    const nextGitCfg = rewriteGitConfigParameters(
      childEnv["GIT_CONFIG_PARAMETERS"],
      oldProxyUrls,
      rewrittenProxy,
    )
    if (nextGitCfg !== undefined) {
      childEnv["GIT_CONFIG_PARAMETERS"] = nextGitCfg
    }
  }

  const cmd = command[0]
  if (cmd === undefined) {
    await cleanup()
    return 1
  }

  return new Promise<number>((resolve) => {
    let devNullFd: number | undefined
    let child: ReturnType<typeof spawn>
    try {
      let stdio: Array<"inherit" | "ignore" | number> | "inherit" = "inherit"
      if (signalFd !== undefined) {
        devNullFd = openSync("/dev/null", "r")
        const slots: Array<"inherit" | "ignore" | number> = ["inherit", "inherit", "inherit"]
        while (slots.length < signalFd) slots.push("ignore")
        slots.push(devNullFd)
        stdio = slots
      }
      child = spawn(cmd, command.slice(1), {
        stdio,
        env: childEnv,
        detached: signalFd !== undefined,
      })
    } catch (error) {
      process.stderr.write(
        `scro: failed to exec ${cmd}: ${error instanceof Error ? error.message : String(error)}\n`,
      )
      void cleanup().then(() => resolve(127))
      return
    } finally {
      if (devNullFd !== undefined) {
        try {
          closeSync(devNullFd)
        } catch {
          // Ignore close error after spawn.
        }
      }
    }

    let settled = false
    const signalChildGroup = (sig: NodeJS.Signals) => {
      if (settled) return
      const pid = child.pid
      if (signalFd !== undefined && pid !== undefined) {
        try {
          process.kill(-pid, sig)
          return
        } catch {
          // Fall back to signaling the direct child if process-group kill fails.
        }
      }
      child.kill(sig)
    }
    const forwardSigint = () => signalChildGroup("SIGINT")
    const forwardSigterm = () => signalChildGroup("SIGTERM")
    const forwardSighup = () => signalChildGroup("SIGHUP")
    process.on("SIGINT", forwardSigint)
    process.on("SIGTERM", forwardSigterm)
    process.on("SIGHUP", forwardSighup)

    // Optional parent-to-child signal pipe for Linux bwrap --new-session, where
    // bwrap itself exits on SIGINT instead of forwarding it into the child session.
    const signalStream =
      signalFd === undefined
        ? undefined
        : createReadStream("", { fd: signalFd, autoClose: true, encoding: "utf8" })
    if (signalStream !== undefined) {
      let pending = ""
      signalStream.on("data", (chunk: string | Buffer) => {
        pending += typeof chunk === "string" ? chunk : chunk.toString("utf8")
        const lines = pending.split("\n")
        pending = lines.pop() ?? ""
        for (const line of lines) {
          if (line === "I") forwardSigint()
          else if (line === "T") forwardSigterm()
          else if (line === "H") forwardSighup()
        }
      })
      signalStream.on("error", () => undefined)
    }

    const finish = (code: number) => {
      if (settled) return
      settled = true
      signalStream?.destroy()
      process.off("SIGINT", forwardSigint)
      process.off("SIGTERM", forwardSigterm)
      process.off("SIGHUP", forwardSighup)
      void cleanup().then(() => resolve(code))
    }

    child.on("error", (error) => {
      process.stderr.write(`scro: failed to exec ${cmd}: ${error.message}\n`)
      finish(127)
    })
    child.on("exit", (exitCode, signal) => {
      if (exitCode !== null) {
        finish(exitCode)
        return
      }
      const sigNum = signal === null ? 0 : osConstants.signals[signal]
      finish(128 + sigNum)
    })
  })
}
