/**
 * Host preflight checks for opt-in local per-agent kernel confinement.
 *
 * Verifies:
 * 1. The selected machine uses a forwarder URL,
 * 2. The forwarder management API confirms a key-bound `key_tier` record,
 * 3. `~/.config/scro/ca.pem` is readable,
 * 4. The native confinement backend (`sandbox-exec` on Darwin + lease pool
 *    capacity, root-owned `bwrap` on Linux) passes a disposable execution probe.
 *
 * Never falls back silently to unconfined execution.
 */
import { spawn } from "node:child_process"
import { constants } from "node:fs"
import { access, open, readdir, stat } from "node:fs/promises"
import { createServer } from "node:net"
import { isAbsolute, join } from "node:path"
import { Effect } from "effect"
import { listForwarderSessions, parseForwarderProxyUrl, type ForwarderEndpoint, type ListedSessions } from "../forwarder/session-client"
import { checkRootOwnedPath, defaultForwarderPaths, type PathCheckOps, readForwarderStatus } from "../forwarder/store"
import { agentIdOf, proxyUrlOf, readEnvFile } from "../keys/env-file"
import {
  type ConfinementBackend,
  type ConfinementNetworkBoundary,
  defaultDarwinLeasePoolEnd,
  defaultDarwinLeasePoolStart,
  detectConfinementBackend,
  detectNetworkBoundary,
} from "./policy"
import { SEATBELT_BINARY } from "./seatbelt"

export {
  defaultDarwinLeasePoolEnd,
  defaultDarwinLeasePoolStart,
  detectConfinementBackend,
  detectNetworkBoundary,
  type ConfinementBackend,
  type ConfinementNetworkBoundary,
}

export const DEFAULT_BWRAP_PATHS: ReadonlyArray<string> = ["/usr/bin/bwrap", "/bin/bwrap"]

export interface ResolveBwrapOptions {
  readonly candidates?: ReadonlyArray<string>
  readonly pathCheckOps?: PathCheckOps
  readonly accessFn?: (path: string, mode: number) => Promise<void>
}

export interface ConfinementPreflightResult {
  readonly ok: boolean
  readonly backend: ConfinementBackend
  readonly networkBoundary: ConfinementNetworkBoundary
  readonly agentId?: string
  readonly keyTier?: string
  readonly forwarderPort?: number
  readonly leasePool?: { readonly start: number; readonly end: number }
  readonly reason?: string
}

export interface ConfinementPreflightDeps {
  readonly platform?: string
  readonly forwarderStatusPath?: string
  readonly listSessions?: (endpoint: ForwarderEndpoint) => Promise<ListedSessions>
  readonly resolveBwrap?: () => Promise<string | undefined>
  readonly runProbe?: (binary: string, args: ReadonlyArray<string>) => Promise<{ readonly code: number; readonly stderr: string }>
  readonly checkPortAvailable?: (port: number) => Promise<boolean>
}

const runProbeDefault = (binary: string, args: ReadonlyArray<string>): Promise<{ readonly code: number; readonly stderr: string }> =>
  new Promise((resolve) => {
    const child = spawn(binary, [...args], { stdio: ["ignore", "ignore", "pipe"], timeout: 10_000 })
    const errChunks: Array<Buffer> = []
    let settled = false
    const done = (code: number) => {
      if (settled) return
      settled = true
      resolve({ code, stderr: Buffer.concat(errChunks).toString("utf8").trim() })
    }
    child.stderr.on("data", (chunk: Buffer) => {
      if (errChunks.reduce((n, c) => n + c.length, 0) < 8192) errChunks.push(chunk)
    })
    child.on("error", (err) => {
      errChunks.push(Buffer.from(err.message))
      done(127)
    })
    child.on("close", (code) => done(code ?? 1))
  })

/**
 * Finds `bwrap` only at fixed root-owned system paths (`/usr/bin/bwrap`,
 * `/bin/bwrap`), never searching untrusted `env.PATH`. Verifies full ancestor
 * and symlink-hop ownership via `checkRootOwnedPath`.
 */
export const resolveBwrapBinary = async (options?: ResolveBwrapOptions): Promise<string | undefined> => {
  const candidates = options?.candidates ?? DEFAULT_BWRAP_PATHS
  const accessFn = options?.accessFn ?? access
  for (const candidate of candidates) {
    if (!isAbsolute(candidate) || candidate.split("/").includes("..")) continue
    try {
      await accessFn(candidate, constants.X_OK)
      const err = await checkRootOwnedPath(candidate, options?.pathCheckOps)
      if (err === undefined) return candidate
    } catch {
      // try next fixed path
    }
  }
  return undefined
}

const tryBindLoopback = (host: string, port: number, allowMissingFamily = false): Promise<boolean> =>
  new Promise((resolve) => {
    const srv = createServer()
    srv.once("error", (error: unknown) => {
      const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined
      if (allowMissingFamily && (code === "EAFNOSUPPORT" || code === "EADDRNOTAVAIL")) {
        resolve(true)
        return
      }
      resolve(false)
    })
    srv.listen(port, host, () => {
      srv.close(() => resolve(true))
    })
  })

const tryBindDualStackLoopback = async (port: number): Promise<boolean> => {
  const v4 = await tryBindLoopback("127.0.0.1", port, false)
  if (!v4) return false
  return tryBindLoopback("::1", port, true)
}

const checkCaReadable = async (home: string): Promise<string | undefined> => {
  const caPath = join(home, ".config", "scro", "ca.pem")
  let handle: Awaited<ReturnType<typeof open>>
  try {
    handle = await open(caPath, constants.O_RDONLY | constants.O_NONBLOCK)
  } catch (error) {
    return `scro: proxy CA at ~/.config/scro/ca.pem is not readable (${error instanceof Error ? error.message : String(error)}). Run sudo scro setup forwarder --enroll`
  }
  try {
    const st = await handle.stat()
    if (!st.isFile() || st.size === 0) {
      return "scro: proxy CA at ~/.config/scro/ca.pem is empty or not a regular file"
    }
    return undefined
  } finally {
    await handle.close()
  }
}

export const resolveEnvFileForPreflight = async (home: string, agent: string | undefined): Promise<string> => {
  const defaultPath = join(home, ".config", "scro", "env")
  if (agent === undefined) return defaultPath
  const lower = agent.toLowerCase()
  const primaryText = await Effect.runPromise(readEnvFile(defaultPath))
  if (primaryText !== undefined && agentIdOf(primaryText) === lower) return defaultPath
  const preferred = `${defaultPath}.${lower}`
  const preferredInfo = await stat(preferred).catch(() => undefined)
  if (preferredInfo?.isFile() === true) return preferred
  const entries: ReadonlyArray<string> = await readdir(join(home, ".config", "scro")).catch(() => [])
  const legacy = entries.find((name) => name.startsWith("env.") && name.slice(4).toLowerCase() === lower)
  return legacy === undefined ? preferred : join(home, ".config", "scro", legacy)
}

const diagnoseLinuxBwrapFailure = (stderr: string): string => {
  const detail = stderr === "" ? "probe exited non-zero" : stderr.split("\n")[0] ?? stderr
  const hints: Array<string> = []
  if (/namespace|permission|eperm|denied/i.test(stderr)) {
    hints.push(
      "check sysctl kernel.unprivileged_userns_clone, user.max_user_namespaces, and kernel.apparmor_restrict_unprivileged_userns (or add an AppArmor profile permitting userns for bwrap)",
    )
  } else {
    hints.push("ensure bubblewrap is installed and unprivileged user namespaces are allowed")
  }
  return `scro: local confinement preflight failed on Linux (bwrap): ${detail}; ${hints.join("; ")}`
}

export const runConfinementPreflight = async (
  input: {
    readonly home: string
    readonly env: Readonly<Record<string, string>>
    readonly agent?: string
    readonly endpoint?: ForwarderEndpoint
  },
  deps: ConfinementPreflightDeps = {},
): Promise<ConfinementPreflightResult> => {
  const platform = deps.platform ?? process.platform
  const backend = detectConfinementBackend(platform)
  const networkBoundary = detectNetworkBoundary(backend)
  const fail = (reason: string, extra?: Partial<ConfinementPreflightResult>): ConfinementPreflightResult => ({
    ok: false,
    backend,
    networkBoundary,
    ...extra,
    reason,
  })

  if (backend === "unsupported") {
    return fail(`scro: local confinement is not supported on platform ${platform} (supported: darwin, linux)`)
  }

  let endpoint = input.endpoint
  if (endpoint === undefined) {
    const proxyFromEnv = [input.env["HTTPS_PROXY"], input.env["https_proxy"]].find((v) => v !== undefined && v !== "")
    if (proxyFromEnv !== undefined && input.agent === undefined) {
      endpoint = parseForwarderProxyUrl(proxyFromEnv)
    }
  }
  if (endpoint === undefined) {
    const envPath = await resolveEnvFileForPreflight(input.home, input.agent)
    const envText = await Effect.runPromise(readEnvFile(envPath))
    const fileProxy = envText === undefined ? undefined : proxyUrlOf(envText)
    endpoint = parseForwarderProxyUrl(fileProxy)
    if (endpoint === undefined) {
      return fail(
        "scro: local confinement requires a key-bound token forwarder (bearer env-file tokens are not supported). Run sudo scro setup forwarder --enroll --user NAME --vault URL",
      )
    }
  }

  const caErr = await checkCaReadable(input.home)
  if (caErr !== undefined) return fail(caErr, { agentId: endpoint.agentId, forwarderPort: endpoint.port })

  const listFn = deps.listSessions ?? listForwarderSessions
  let listed: ListedSessions
  try {
    listed = await listFn(endpoint)
  } catch (error) {
    return fail(
      `scro: local confinement could not reach the forwarder session API (${error instanceof Error ? error.message : String(error)}). Check that the forwarder service is running and re-enroll with sudo scro setup forwarder --enroll if needed`,
      { agentId: endpoint.agentId, forwarderPort: endpoint.port },
    )
  }

  if (listed.key_tier === null || listed.key_tier === "") {
    return fail(
      `scro: machine ${listed.agent_id} does not use a key-bound token forwarder record. Re-enroll with sudo scro setup forwarder --enroll --user NAME --vault URL before enabling sandbox confinement`,
      { agentId: listed.agent_id, forwarderPort: endpoint.port },
    )
  }

  const probe = deps.runProbe ?? runProbeDefault

  if (backend === "darwin-seatbelt") {
    const probeRes = await probe(SEATBELT_BINARY, ["-p", "(version 1) (allow default)", "/usr/bin/true"])
    if (probeRes.code !== 0) {
      const detail = probeRes.stderr === "" ? `exited ${probeRes.code}` : probeRes.stderr
      return fail(`scro: local confinement preflight failed on macOS (${SEATBELT_BINARY}): ${detail}`, {
        agentId: listed.agent_id,
        keyTier: listed.key_tier,
        forwarderPort: endpoint.port,
      })
    }
    const statusPath = deps.forwarderStatusPath ?? defaultForwarderPaths("darwin").statusPath
    const status = await Effect.runPromise(readForwarderStatus(statusPath))
    const pool = status?.lease_pool ?? { start: defaultDarwinLeasePoolStart, end: defaultDarwinLeasePoolEnd }
    if (!Number.isInteger(pool.start) || !Number.isInteger(pool.end) || pool.start < 1024 || pool.end > 65535 || pool.start > pool.end) {
      return fail(`scro: invalid Darwin lease pool range ${pool.start}-${pool.end}`, {
        agentId: listed.agent_id,
        keyTier: listed.key_tier,
        forwarderPort: endpoint.port,
      })
    }
    const checkPort = deps.checkPortAvailable ?? tryBindDualStackLoopback
    let hasCapacity = false
    for (let p = pool.start; p <= pool.end; p++) {
      if (p === endpoint.port) continue
      if (await checkPort(p)) {
        hasCapacity = true
        break
      }
    }
    if (!hasCapacity) {
      return fail(
        `scro: local confinement lease pool exhausted (${pool.start}-${pool.end}); stop unused confined runs or widen the pool with sudo scro setup forwarder --upgrade --user NAME --lease-pool START-END`,
        {
          agentId: listed.agent_id,
          keyTier: listed.key_tier,
          forwarderPort: endpoint.port,
          leasePool: pool,
        },
      )
    }
    return {
      ok: true,
      backend,
      networkBoundary,
      agentId: listed.agent_id,
      keyTier: listed.key_tier,
      forwarderPort: endpoint.port,
      leasePool: pool,
    }
  }

  // linux-bwrap
  const resolveBwrap = deps.resolveBwrap ?? (() => resolveBwrapBinary())
  const bwrap = await resolveBwrap()
  if (bwrap === undefined) {
    return fail(
      "scro: local confinement requires a root-owned bubblewrap binary at /usr/bin/bwrap or /bin/bwrap. Install bubblewrap (e.g. sudo apt-get install -y bubblewrap) and retry",
      {
        agentId: listed.agent_id,
        keyTier: listed.key_tier,
        forwarderPort: endpoint.port,
      },
    )
  }
  const probeRes = await probe(bwrap, [
    "--ro-bind",
    "/",
    "/",
    "--dev",
    "/dev",
    "--unshare-user",
    "--unshare-pid",
    "--new-session",
    "--proc",
    "/proc",
    "--tmpfs",
    "/tmp",
    "/usr/bin/true",
  ])
  if (probeRes.code !== 0) {
    return fail(diagnoseLinuxBwrapFailure(probeRes.stderr), {
      agentId: listed.agent_id,
      keyTier: listed.key_tier,
      forwarderPort: endpoint.port,
    })
  }
  return {
    ok: true,
    backend,
    networkBoundary,
    agentId: listed.agent_id,
    keyTier: listed.key_tier,
    forwarderPort: endpoint.port,
  }
}

/**
 * Preflight check for whole-agent confinement:
 * - On Linux: verifies forwarder `key_tier`, CA readability, root-owned `bwrap`,
 *   and a disposable `bwrap --unshare-net --unshare-user --unshare-pid
 *   --unshare-ipc --unshare-uts --new-session ... /usr/bin/true` probe.
 * - On macOS: verifies forwarder `key_tier`, CA readability, lease pool
 *   capacity, and a disposable deny-default Seatbelt probe.
 */
export const runWholeAgentPreflight = async (
  input: {
    readonly home: string
    readonly env: Readonly<Record<string, string>>
    readonly agent?: string
    readonly endpoint?: ForwarderEndpoint
  },
  deps: ConfinementPreflightDeps = {},
): Promise<ConfinementPreflightResult> => {
  const platform = deps.platform ?? process.platform
  const backend = detectConfinementBackend(platform)
  const networkBoundary = detectNetworkBoundary(backend, "whole-agent")
  const fail = (reason: string, extra?: Partial<ConfinementPreflightResult>): ConfinementPreflightResult => ({
    ok: false,
    backend,
    networkBoundary,
    ...extra,
    reason,
  })

  if (backend === "unsupported") {
    return fail(`scro: whole-agent confinement is not supported on platform ${platform} (supported: darwin, linux)`)
  }

  let endpoint = input.endpoint
  if (endpoint === undefined) {
    const proxyFromEnv = [input.env["HTTPS_PROXY"], input.env["https_proxy"]].find((v) => v !== undefined && v !== "")
    if (proxyFromEnv !== undefined && input.agent === undefined) {
      endpoint = parseForwarderProxyUrl(proxyFromEnv)
    }
  }
  if (endpoint === undefined) {
    const envPath = await resolveEnvFileForPreflight(input.home, input.agent)
    const envText = await Effect.runPromise(readEnvFile(envPath))
    const fileProxy = envText === undefined ? undefined : proxyUrlOf(envText)
    endpoint = parseForwarderProxyUrl(fileProxy)
    if (endpoint === undefined) {
      return fail(
        "scro: whole-agent confinement requires a key-bound token forwarder (bearer env-file tokens are not supported). Run sudo scro setup forwarder --enroll --user NAME --vault URL",
      )
    }
  }

  const caErr = await checkCaReadable(input.home)
  if (caErr !== undefined) return fail(caErr, { agentId: endpoint.agentId, forwarderPort: endpoint.port })

  const listFn = deps.listSessions ?? listForwarderSessions
  let listed: ListedSessions
  try {
    listed = await listFn(endpoint)
  } catch (error) {
    return fail(
      `scro: whole-agent confinement could not reach the forwarder session API (${error instanceof Error ? error.message : String(error)}). Check that the forwarder service is running and re-enroll with sudo scro setup forwarder --enroll if needed`,
      { agentId: endpoint.agentId, forwarderPort: endpoint.port },
    )
  }

  if (listed.key_tier === null || listed.key_tier === "") {
    return fail(
      `scro: machine ${listed.agent_id} does not use a key-bound token forwarder record. Re-enroll with sudo scro setup forwarder --enroll --user NAME --vault URL before enabling whole-agent confinement`,
      { agentId: listed.agent_id, forwarderPort: endpoint.port },
    )
  }

  const probe = deps.runProbe ?? runProbeDefault

  if (backend === "darwin-seatbelt") {
    const probeProfile = [
      "(version 1)",
      "(deny default)",
      '(import "system.sb")',
      "(allow process-fork)",
      "(allow process-exec)",
      '(allow file-read* (subpath "/usr") (subpath "/bin") (subpath "/System"))',
      '(allow file-map-executable (subpath "/usr") (subpath "/bin") (subpath "/System"))',
    ].join("\n")
    const probeRes = await probe(SEATBELT_BINARY, ["-p", probeProfile, "/usr/bin/true"])
    if (probeRes.code !== 0) {
      const detail = probeRes.stderr === "" ? `exited ${probeRes.code}` : probeRes.stderr
      return fail(`scro: whole-agent confinement preflight failed on macOS (${SEATBELT_BINARY}): ${detail}`, {
        agentId: listed.agent_id,
        keyTier: listed.key_tier,
        forwarderPort: endpoint.port,
      })
    }
    const statusPath = deps.forwarderStatusPath ?? defaultForwarderPaths("darwin").statusPath
    const status = await Effect.runPromise(readForwarderStatus(statusPath))
    const pool = status?.lease_pool ?? { start: defaultDarwinLeasePoolStart, end: defaultDarwinLeasePoolEnd }
    if (!Number.isInteger(pool.start) || !Number.isInteger(pool.end) || pool.start < 1024 || pool.end > 65535 || pool.start > pool.end) {
      return fail(`scro: invalid Darwin lease pool range ${pool.start}-${pool.end}`, {
        agentId: listed.agent_id,
        keyTier: listed.key_tier,
        forwarderPort: endpoint.port,
      })
    }
    const checkPort = deps.checkPortAvailable ?? tryBindDualStackLoopback
    let hasCapacity = false
    for (let p = pool.start; p <= pool.end; p++) {
      if (p === endpoint.port) continue
      if (await checkPort(p)) {
        hasCapacity = true
        break
      }
    }
    if (!hasCapacity) {
      return fail(
        `scro: local confinement lease pool exhausted (${pool.start}-${pool.end}); stop unused confined runs or widen the pool with sudo scro setup forwarder --upgrade --user NAME --lease-pool START-END`,
        {
          agentId: listed.agent_id,
          keyTier: listed.key_tier,
          forwarderPort: endpoint.port,
          leasePool: pool,
        },
      )
    }
    return {
      ok: true,
      backend,
      networkBoundary,
      agentId: listed.agent_id,
      keyTier: listed.key_tier,
      forwarderPort: endpoint.port,
      leasePool: pool,
    }
  }

  const resolveBwrap = deps.resolveBwrap ?? (() => resolveBwrapBinary())
  const bwrap = await resolveBwrap()
  if (bwrap === undefined) {
    return fail(
      "scro: whole-agent confinement requires a root-owned bubblewrap binary at /usr/bin/bwrap or /bin/bwrap. Install bubblewrap (e.g. sudo apt-get install -y bubblewrap) and retry",
      {
        agentId: listed.agent_id,
        keyTier: listed.key_tier,
        forwarderPort: endpoint.port,
      },
    )
  }

  const probeRes = await probe(bwrap, [
    "--ro-bind",
    "/",
    "/",
    "--dev",
    "/dev",
    "--proc",
    "/proc",
    "--unshare-user",
    "--unshare-pid",
    "--unshare-net",
    "--unshare-ipc",
    "--unshare-uts",
    "--new-session",
    "--die-with-parent",
    "--tmpfs",
    "/tmp",
    "--tmpfs",
    "/dev/shm",
    "--tmpfs",
    "/run",
    "/usr/bin/true",
  ])
  if (probeRes.code !== 0) {
    return fail(diagnoseLinuxBwrapFailure(probeRes.stderr), {
      agentId: listed.agent_id,
      keyTier: listed.key_tier,
      forwarderPort: endpoint.port,
    })
  }
  return {
    ok: true,
    backend,
    networkBoundary,
    agentId: listed.agent_id,
    keyTier: listed.key_tier,
    forwarderPort: endpoint.port,
  }
}
