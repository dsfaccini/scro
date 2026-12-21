/**
 * Token forwarder storage, paths, schemas and binary ownership checks
 * (`docs/design/token-forwarder.md` §4.1).
 */
import { createHash, randomBytes } from "node:crypto"
import { constants as fsConstants } from "node:fs"
import { lstat, open, readdir, readFile, readlink, rename, rm } from "node:fs/promises"
import { isIP } from "node:net"
import { dirname, join, resolve } from "node:path"
import { Effect, Option, Schema } from "effect"
import { agentIdShape, storedAgentIdShape } from "../keys/env-file"

export const KeyTierSchema = Schema.Literals(["secure_enclave", "tpm2", "forwarder"])
export type KeyTier = typeof KeyTierSchema.Type

export const osUserShape = /^[a-z_][a-z0-9._-]{0,31}$/
const proxyDnsHostPattern = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/
const maxPrivateRecordBytes = 1024 * 1024

export const isValidProxyHost = (host: string): boolean =>
  host.length > 0 && host.length <= 253 && (isIP(host) !== 0 || proxyDnsHostPattern.test(host))

export const forwarderSecretPrefix = "scrofw_"

export interface ForwarderPaths {
  readonly user: string
  readonly baseDir: string
  readonly storeDir: string
  readonly binaryPath: string
  readonly statusPath: string
  readonly servicePath: string
  readonly socketPath?: string
  /** The launch daemon's stderr (macOS); on Linux the journal keeps it. */
  readonly logPath?: string
}

/** Platform-specific root-owned and forwarder-owned paths. */
export const defaultForwarderPaths = (platform: string): ForwarderPaths =>
  platform === "darwin"
    ? {
        user: "_scro",
        baseDir: "/Library/Application Support/scro",
        storeDir: "/Library/Application Support/scro/tokens",
        binaryPath: "/Library/Application Support/scro/scro",
        statusPath: "/Library/Application Support/scro/status.json",
        servicePath: "/Library/LaunchDaemons/dev.scro.forwarder.plist",
        logPath: "/Library/Logs/scro/forwarder.log",
      }
    : {
        user: "scro",
        baseDir: "/var/lib/scro",
        storeDir: "/var/lib/scro/tokens",
        binaryPath: "/opt/scro/scro",
        statusPath: "/var/lib/scro/status.json",
        servicePath: "/etc/systemd/system/scro-forwarder.service",
        socketPath: "/etc/systemd/system/scro-forwarder.socket",
      }

export const defaultLeasePoolStart = 49_100
export const defaultLeasePoolEnd = 49_199
export const maxLeasePoolSpan = 256

export const LeasePoolSchema = Schema.Struct({
  start: Schema.Int,
  end: Schema.Int,
})
export type LeasePool = typeof LeasePoolSchema.Type

/** Parses `START-END`, enforcing `1024 <= start <= end <= 65535` and span `<= 256`. */
export const parseLeasePoolRange = (raw: string): { readonly ok: true; readonly start: number; readonly end: number } | { readonly ok: false; readonly error: string } => {
  const match = /^(\d{4,5})-(\d{4,5})$/.exec(raw.trim())
  if (match === null) {
    return { ok: false, error: `--lease-pool must be START-END (for example ${defaultLeasePoolStart}-${defaultLeasePoolEnd})` }
  }
  const start = Number(match[1])
  const end = Number(match[2])
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1024 || end > 65535 || start > end) {
    return { ok: false, error: `--lease-pool bounds must satisfy 1024 <= start <= end <= 65535 (got ${raw})` }
  }
  if (end - start + 1 > maxLeasePoolSpan) {
    return { ok: false, error: `--lease-pool range cannot exceed ${maxLeasePoolSpan} ports (got ${end - start + 1})` }
  }
  return { ok: true, start, end }
}

export const ForwarderConfigSchema = Schema.Struct({
  port: Schema.Int,
  lease_pool_start: Schema.optionalKey(Schema.Int),
  lease_pool_end: Schema.optionalKey(Schema.Int),
})
export type ForwarderConfig = typeof ForwarderConfigSchema.Type

export const AgentTokenRecordSchema = Schema.Struct({
  agent_id: Schema.String,
  proxy_host: Schema.String,
  proxy_port: Schema.Int,
  token: Schema.String,
  ca_pem: Schema.String,
  secret_sha256: Schema.String,
  user: Schema.String,
  key_tier: Schema.optionalKey(KeyTierSchema),
  key_file: Schema.optionalKey(Schema.String),
  public_key: Schema.optionalKey(Schema.String),
  token_id: Schema.optionalKey(Schema.String),
})
export type AgentTokenRecord = typeof AgentTokenRecordSchema.Type

/** World-readable non-secret status written by `scro setup forwarder` for `scro doctor`. */
export const ForwarderStatusSchema = Schema.Struct({
  version: Schema.String,
  port: Schema.Int,
  agents: Schema.Record(Schema.String, Schema.String),
  binary_sha256: Schema.optionalKey(Schema.String),
  key_tiers: Schema.optionalKey(Schema.Record(Schema.String, KeyTierSchema)),
  lease_pool: Schema.optionalKey(LeasePoolSchema),
})
export type ForwarderStatus = typeof ForwarderStatusSchema.Type

/** Generates a fresh forwarder secret: `scrofw_` and 32 random bytes in base64url. */
export const newForwarderSecret = (): string => `${forwarderSecretPrefix}${randomBytes(32).toString("base64url")}`

/** Lowercase hex SHA-256 of a forwarder secret. */
export const hashForwarderSecret = (secret: string): string => createHash("sha256").update(secret, "utf8").digest("hex")

/** Formats the env file's forwarder line URL: `http://AGENT:scrofw_…@localhost:PORT`. */
export const formatForwarderUrl = (agent: string, secret: string, port: number): string =>
  `http://${agent.toLowerCase()}:${secret}@localhost:${port}`

/** Leading underscore cannot match `storedAgentIdShape`, preventing collision with an agent named `config`. */
export const forwarderConfigPath = (storeDir: string): string => join(storeDir, "_config.json")

/** Validates `agent` against `storedAgentIdShape` before constructing its record path inside `storeDir`. */
export const agentRecordPath = (storeDir: string, agent: string): string => {
  if (!storedAgentIdShape.test(agent)) {
    throw new Error(`invalid machine name: ${JSON.stringify(agent)}`)
  }
  return join(storeDir, `${agent.toLowerCase()}.json`)
}

export interface FileOwner {
  readonly uid: number
  readonly gid: number
}

/**
 * Atomically writes UTF-8 text to `path`, applying `fchmod(mode)` (immune to
 * process `umask`) and optional `fchown(owner)` on the open temp fd before `rename`.
 */
export const writeTextAtomically = (
  path: string,
  content: string,
  mode: number,
  owner?: FileOwner,
): Effect.Effect<void, string> =>
  Effect.tryPromise({
    try: async () => {
      const temp = join(dirname(path), `.scro.${process.pid}.${randomBytes(6).toString("hex")}`)
      const handle = await open(temp, "wx", 0o600)
      try {
        await handle.writeFile(content, "utf8")
        await handle.chmod(mode)
        if (owner !== undefined) {
          await handle.chown(owner.uid, owner.gid)
        }
        await handle.sync()
      } catch (error) {
        await handle.close().catch(() => undefined)
        await rm(temp, { force: true }).catch(() => undefined)
        throw error
      }
      await handle.close()
      try {
        await rename(temp, path)
      } catch (error) {
        await rm(temp, { force: true }).catch(() => undefined)
        throw error
      }
    },
    catch: (error) => (error instanceof Error ? error.message : String(error)),
  })

/**
 * Atomically writes JSON to `path`, applying `fchmod(mode)` (immune to process
 * `umask`) and optional `fchown(owner)` on the open temp fd before `rename`.
 */
export const writeJsonAtomically = (
  path: string,
  value: unknown,
  mode: number,
  owner?: FileOwner,
): Effect.Effect<void, string> => writeTextAtomically(path, `${JSON.stringify(value, null, 2)}\n`, mode, owner)

/** Validates optional `lease_pool_start`/`lease_pool_end` bounds and rejects partial one-sided configs. */
export const validateLeasePoolBounds = (
  start: number | undefined,
  end: number | undefined,
): { readonly ok: true; readonly pool?: LeasePool } | { readonly ok: false; readonly error: string } => {
  if (start === undefined && end === undefined) return { ok: true }
  if (start === undefined || end === undefined) {
    return { ok: false, error: "lease_pool_start and lease_pool_end must both be set together" }
  }
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1024 || end > 65535 || start > end) {
    return { ok: false, error: `lease pool bounds must satisfy 1024 <= start <= end <= 65535 (got ${start}-${end})` }
  }
  if (end - start + 1 > maxLeasePoolSpan) {
    return { ok: false, error: `lease pool range cannot exceed ${maxLeasePoolSpan} ports (got ${end - start + 1})` }
  }
  return { ok: true, pool: { start, end } }
}

export const readForwarderConfig = (storeDir: string): Effect.Effect<ForwarderConfig | undefined> =>
  Effect.tryPromise(() => readFile(forwarderConfigPath(storeDir), "utf8")).pipe(
    Effect.map((raw) => {
      const cfg = Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(ForwarderConfigSchema))(raw))
      if (cfg === undefined) return undefined
      return validateLeasePoolBounds(cfg.lease_pool_start, cfg.lease_pool_end).ok ? cfg : undefined
    }),
    Effect.orElseSucceed(() => undefined),
  )

export const readAgentRecord = (storeDir: string, agent: string): Effect.Effect<AgentTokenRecord | undefined> => {
  if (!storedAgentIdShape.test(agent)) return Effect.succeed(undefined)
  return Effect.tryPromise(() => readFile(agentRecordPath(storeDir, agent), "utf8")).pipe(
    Effect.map((raw) => Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(AgentTokenRecordSchema))(raw))),
    Effect.orElseSucceed(() => undefined),
  )
}

const errorCodeOf = (error: unknown): string | undefined =>
  error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined

/**
 * Reads all agent records in `storeDir`, failing closed on directory read errors
 * (other than `ENOENT`) or unreadable/corrupt agent record files.
 */
export const listAgentRecordsStrict = (storeDir: string): Effect.Effect<ReadonlyArray<AgentTokenRecord>, string> =>
  Effect.tryPromise({
    try: async () => {
      let entries: ReadonlyArray<string>
      try {
        entries = await readdir(storeDir)
      } catch (error) {
        if (errorCodeOf(error) === "ENOENT") return []
        throw error
      }
      const names = entries
        .filter((n) => n.endsWith(".json") && storedAgentIdShape.test(n.slice(0, -".json".length)))
        .sort()
      const records: Array<AgentTokenRecord> = []
      for (const name of names) {
        const raw = await readFile(join(storeDir, name), "utf8")
        const parsed = Schema.decodeUnknownOption(Schema.fromJsonString(AgentTokenRecordSchema))(raw)
        if (Option.isNone(parsed)) {
          throw new Error(`corrupt agent record at ${join(storeDir, name)}`)
        }
        records.push(parsed.value)
      }
      return records
    },
    catch: (error) => (error instanceof Error ? error.message : String(error)),
  })

export interface TolerantRecordLoad {
  readonly records: ReadonlyArray<AgentTokenRecord>
  readonly skipped: ReadonlyArray<string>
}

/**
 * Reads all valid agent records in `storeDir`, skipping individual corrupt or
 * unreadable files (reported in `skipped`) so one bad file never locks out
 * other agents. Fails only when `readdir(storeDir)` itself fails (other than `ENOENT`).
 */
export const loadAgentRecordsTolerant = (storeDir: string): Effect.Effect<TolerantRecordLoad, string> =>
  Effect.tryPromise({
    try: async () => {
      let entries: ReadonlyArray<string>
      try {
        entries = await readdir(storeDir)
      } catch (error) {
        if (errorCodeOf(error) === "ENOENT") return { records: [], skipped: [] }
        throw error
      }
      const names = entries
        .filter((n) => n.endsWith(".json") && storedAgentIdShape.test(n.slice(0, -".json".length)))
        .sort()
      const records: Array<AgentTokenRecord> = []
      const skipped: Array<string> = []
      for (const name of names) {
        try {
          const raw = await readFile(join(storeDir, name), "utf8")
          const parsed = Schema.decodeUnknownOption(Schema.fromJsonString(AgentTokenRecordSchema))(raw)
          if (Option.isSome(parsed)) records.push(parsed.value)
          else skipped.push(name)
        } catch {
          skipped.push(name)
        }
      }
      return { records, skipped }
    },
    catch: (error) => (error instanceof Error ? error.message : String(error)),
  })

export const listAgentRecords = (storeDir: string): Effect.Effect<ReadonlyArray<AgentTokenRecord>> =>
  loadAgentRecordsTolerant(storeDir).pipe(
    Effect.map((res) => res.records),
    Effect.orElseSucceed((): ReadonlyArray<AgentTokenRecord> => []),
  )

export const readForwarderStatus = (statusPath: string): Effect.Effect<ForwarderStatus | undefined> =>
  Effect.tryPromise(() => readFile(statusPath, "utf8")).pipe(
    Effect.map((raw) => Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(ForwarderStatusSchema))(raw))),
    Effect.orElseSucceed(() => undefined),
  )

export interface StatInfo {
  readonly uid: number
  readonly gid?: number
  readonly mode: number
  readonly isSymbolicLink?: boolean
  readonly isDirectory?: boolean
  readonly isFile?: boolean
}

export interface PathCheckOps {
  readonly lstat: (p: string) => Promise<StatInfo>
  readonly readlink?: (p: string) => Promise<string>
}

const defaultPathCheckOps: PathCheckOps = {
  lstat: (p) =>
    lstat(p).then((s) => ({
      uid: s.uid,
      gid: s.gid,
      mode: s.mode,
      isSymbolicLink: s.isSymbolicLink(),
      isDirectory: s.isDirectory(),
      isFile: s.isFile(),
    })),
  readlink: (p) => readlink(p),
}

const maxSymlinkHops = 40

/**
 * Walks `targetPath` component-by-component from `/`, processing `.` and `..`
 * strictly after inspecting each prior segment (never lexically collapsing
 * `<symlink>/..`), resolving each symlink one hop at a time, and invoking
 * `check` on every entry along the way (including `/` if a final symlink
 * resolves directly to `/`).
 */
const walkPathComponents = async (
  targetPath: string,
  ops: PathCheckOps,
  check: (path: string, info: StatInfo, isFinal: boolean) => string | undefined,
): Promise<string | undefined> => {
  const initial = targetPath.startsWith("/") ? targetPath : resolve(targetPath)
  const queue: Array<string> = initial.split("/")
  const stack: Array<string> = []
  let hops = 0

  const currentPath = (): string => (stack.length === 0 ? "/" : `/${stack.join("/")}`)
  const hasMoreSegments = (): boolean => queue.some((s) => s !== "" && s !== ".")

  const inspect = async (p: string, isFinal: boolean): Promise<{ readonly info?: StatInfo; readonly err?: string }> => {
    let info: StatInfo
    try {
      info = await ops.lstat(p)
    } catch (error) {
      return { err: `${p} cannot be inspected: ${error instanceof Error ? error.message : String(error)}` }
    }
    const err = check(p, info, isFinal)
    if (err !== undefined) return { err }
    return { info }
  }

  const rootCheck = await inspect("/", !hasMoreSegments())
  if (rootCheck.err !== undefined) return rootCheck.err

  while (queue.length > 0) {
    const part = queue.shift()
    if (part === undefined || part === "" || part === ".") continue
    if (part === "..") {
      stack.pop()
      if (!hasMoreSegments()) {
        const res = await inspect(currentPath(), true)
        if (res.err !== undefined) return res.err
      }
      continue
    }
    const next = stack.length === 0 ? `/${part}` : `/${stack.join("/")}/${part}`
    const isFinal = !hasMoreSegments()
    const res = await inspect(next, isFinal)
    if (res.err !== undefined) return res.err
    const info = res.info
    if (info?.isSymbolicLink === true) {
      hops++
      if (hops > maxSymlinkHops) return `${targetPath} has too many symlink hops`
      if (ops.readlink === undefined) return `${next} is a symlink and cannot be resolved`
      let linkTarget: string
      try {
        linkTarget = await ops.readlink(next)
      } catch (error) {
        return `${next} symlink cannot be read: ${error instanceof Error ? error.message : String(error)}`
      }
      const targetParts = linkTarget.split("/")
      if (linkTarget.startsWith("/")) {
        stack.length = 0
      }
      queue.unshift(...targetParts)
      // If a final symlink resolved to `/` or `.` (no remaining real segments), check the landing dir as final!
      if (!hasMoreSegments()) {
        const landCheck = await inspect(currentPath(), true)
        if (landCheck.err !== undefined) return landCheck.err
      }
      continue
    }
    if (!isFinal && info?.isDirectory === false) {
      return `${next} is not a directory`
    }
    stack.push(part)
  }

  return undefined
}

/**
 * Checks that `targetPath`, every directory above it, and every symlink hop
 * along the path belong to root (`uid === 0`), with no group or other write
 * permission (`(mode & 0o022) === 0`) on non-symlinks. On Linux, symlinks
 * always report mode `0777` so symlink ownership (`uid === 0`) is checked while
 * mode bits are checked on non-symlinks. When `requireRegularFile` is true
 * (default), also requires the final target to be a regular file.
 */
export const checkRootOwnedPath = async (
  targetPath: string,
  ops: PathCheckOps = defaultPathCheckOps,
  options: { readonly requireRegularFile?: boolean } = {},
): Promise<string | undefined> => {
  const requireRegular = options.requireRegularFile ?? true
  return walkPathComponents(targetPath, ops, (p, info, isFinal) => {
    if (info.uid !== 0) {
      return `${p} is owned by uid ${info.uid}, not root (uid 0); the agents' user could replace the forwarder binary`
    }
    if (info.isSymbolicLink === true) return undefined
    if ((info.mode & 0o022) !== 0) {
      return `${p} is writable by group or others (mode ${(info.mode & 0o777).toString(8)}); the agents' user could replace the forwarder binary`
    }
    if (isFinal && requireRegular && info.isFile === false) {
      return `${p} is not a regular file`
    }
    return undefined
  })
}

/**
 * Checks the deepest existing ancestor of `dirPath` with `checkRootOwnedPath`
 * (allowing directories), before `mkdir` or writing inside `dirPath`.
 */
export const checkRootOwnedAncestors = async (
  dirPath: string,
  ops: PathCheckOps = defaultPathCheckOps,
): Promise<string | undefined> => {
  let cursor = resolve(dirPath)
  while (true) {
    try {
      await ops.lstat(cursor)
      return checkRootOwnedPath(cursor, ops, { requireRegularFile: false })
    } catch (error) {
      if (errorCodeOf(error) !== "ENOENT") {
        return `${cursor} cannot be inspected: ${error instanceof Error ? error.message : String(error)}`
      }
      const parent = dirname(cursor)
      if (parent === cursor) return `${cursor} cannot be inspected`
      cursor = parent
    }
  }
}

/**
 * Checks that `srcPath` (and every directory/symlink hop leading to it) cannot
 * be written or replaced by `targetUser`: not owned by `targetUser.uid`, not
 * world-writable, and not group-writable by any primary or supplementary group
 * of `targetUser`.
 */
export const checkSourceBinarySafe = async (
  srcPath: string,
  targetUser: { readonly uid: number; readonly gid: number; readonly gids?: ReadonlyArray<number> },
  ops: PathCheckOps = defaultPathCheckOps,
): Promise<string | undefined> => {
  const targetGids = new Set<number>([targetUser.gid, ...(targetUser.gids ?? [])])
  return walkPathComponents(srcPath, ops, (p, info, isFinal) => {
    if (info.uid === targetUser.uid) {
      return `${p} is owned by uid ${targetUser.uid} (the agents' user), who could have replaced scro before setup`
    }
    if (info.isSymbolicLink === true) return undefined
    if ((info.mode & 0o002) !== 0) {
      return `${p} is world-writable (mode ${(info.mode & 0o777).toString(8)}); the agents' user could have replaced scro before setup`
    }
    if ((info.mode & 0o020) !== 0 && (info.gid === undefined || targetGids.has(info.gid))) {
      return `${p} is writable by group ${info.gid ?? targetUser.gid} (a group of the agents' user); the agents' user could have replaced scro before setup`
    }
    if (isFinal && info.isFile === false) {
      return `${p} is not a regular file`
    }
    return undefined
  })
}

const formatStoreDirError = (storeDir: string, info: StatInfo, expectedOwner: FileOwner): string | undefined => {
  if (info.isSymbolicLink === true) {
    return `${storeDir} is a symlink; expected a private directory`
  }
  if (info.isDirectory === false) {
    return `${storeDir} is not a real directory`
  }
  if (info.uid !== expectedOwner.uid) {
    return `${storeDir} is owned by uid ${info.uid}, not forwarder uid ${expectedOwner.uid}`
  }
  if (info.gid !== undefined && info.gid !== expectedOwner.gid) {
    return `${storeDir} is owned by gid ${info.gid}, not forwarder gid ${expectedOwner.gid}`
  }
  if ((info.mode & 0o7777) !== 0o700) {
    return `${storeDir} has mode ${(info.mode & 0o7777).toString(8)}; expected 0700`
  }
  return undefined
}

/**
 * Verifies `storeDir` itself (without following links) is a mode-0700 directory
 * owned by `expectedOwner`.
 */
export const checkStoreDirEntry = async (
  storeDir: string,
  expectedOwner: FileOwner,
  ops?: PathCheckOps,
): Promise<string | undefined> => {
  if (ops !== undefined) {
    let info: StatInfo
    try {
      info = await ops.lstat(storeDir)
    } catch (error) {
      if (errorCodeOf(error) === "ENOENT") return `no token store at ${storeDir}`
      return `${storeDir} cannot be inspected: ${error instanceof Error ? error.message : String(error)}`
    }
    return formatStoreDirError(storeDir, info, expectedOwner)
  }
  let handle: Awaited<ReturnType<typeof open>>
  try {
    handle = await open(storeDir, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_DIRECTORY)
  } catch (error) {
    const code = errorCodeOf(error)
    if (code === "ENOENT") return `no token store at ${storeDir}`
    if (code === "ELOOP") return `${storeDir} is a symlink; expected a private directory`
    if (code === "ENOTDIR") {
      // Linux can report ENOTDIR rather than ELOOP when O_DIRECTORY and O_NOFOLLOW are both set on a symlink.
      const isLink = await lstat(storeDir).then((s) => s.isSymbolicLink(), () => false)
      return isLink ? `${storeDir} is a symlink; expected a private directory` : `${storeDir} is not a real directory`
    }
    return `${storeDir} cannot be opened: ${error instanceof Error ? error.message : String(error)}`
  }
  try {
    const st = await handle.stat()
    return formatStoreDirError(
      storeDir,
      {
        uid: st.uid,
        gid: st.gid,
        mode: st.mode,
        isSymbolicLink: false,
        isDirectory: st.isDirectory(),
        isFile: st.isFile(),
      },
      expectedOwner,
    )
  } finally {
    await handle.close()
  }
}

/**
 * Verifies the protected token store before privileged reads: every ancestor
 * above `storeDir` is root-owned with no group/other write permissions, and
 * `storeDir` itself is a non-symlink mode-0700 directory owned by `expectedOwner`.
 */
export const checkProtectedStoreDir = async (
  storeDir: string,
  expectedOwner: FileOwner,
  ops?: PathCheckOps,
): Promise<string | undefined> => {
  const parentErr = await checkRootOwnedPath(dirname(resolve(storeDir)), ops, { requireRegularFile: false })
  if (parentErr !== undefined) return parentErr
  return checkStoreDirEntry(storeDir, expectedOwner, ops)
}

export interface PrivateAgentRecordEntry {
  readonly record: AgentTokenRecord
  readonly mode: 0o600 | 0o400
}

const knownAgentRecordKeys: ReadonlySet<string> = new Set([
  "agent_id",
  "proxy_host",
  "proxy_port",
  "token",
  "ca_pem",
  "secret_sha256",
  "user",
  "key_tier",
  "key_file",
  "public_key",
  "token_id",
])

/**
 * Opens one private agent record inside `storeDir` without following links,
 * verifies the opened fd's file type, owner (`expectedOwner`) and permissions
 * (exact mode `0600` or `0400`), decodes the JSON (refusing unsupported fields
 * so a rewrite cannot drop unknown keys), and binds the filename stem to
 * `record.agent_id` and `record.user`.
 */
export const readPrivateAgentRecord = (
  storeDir: string,
  fileName: string,
  expectedOwner: FileOwner,
): Effect.Effect<PrivateAgentRecordEntry, string> =>
  Effect.tryPromise({
    try: async () => {
      if (!fileName.endsWith(".json") || fileName === "_config.json" || fileName.includes("/") || fileName.includes("\\")) {
        throw new Error(`unexpected private record filename ${JSON.stringify(fileName)}`)
      }
      const stem = fileName.slice(0, -".json".length)
      if (!agentIdShape.test(stem)) {
        throw new Error(`invalid private record filename ${JSON.stringify(fileName)}`)
      }
      const fullPath = join(storeDir, fileName)
      let handle: Awaited<ReturnType<typeof open>>
      try {
        handle = await open(fullPath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
      } catch (error) {
        if (errorCodeOf(error) === "ELOOP") {
          throw new Error(`${fullPath} is a symlink; refusing to read`)
        }
        throw error
      }
      let raw: string
      let mode: 0o600 | 0o400
      try {
        const st = await handle.stat()
        if (!st.isFile()) {
          throw new Error(`${fullPath} is not a regular file`)
        }
        if (st.uid !== expectedOwner.uid) {
          throw new Error(`${fullPath} is owned by uid ${st.uid}, not forwarder uid ${expectedOwner.uid}`)
        }
        if (st.gid !== expectedOwner.gid) {
          throw new Error(`${fullPath} is owned by gid ${st.gid}, not forwarder gid ${expectedOwner.gid}`)
        }
        const perm = st.mode & 0o7777
        if (perm !== 0o600 && perm !== 0o400) {
          throw new Error(`${fullPath} has mode ${perm.toString(8)}; expected 0600 or 0400`)
        }
        mode = perm === 0o400 ? 0o400 : 0o600
        if (st.size > maxPrivateRecordBytes) {
          throw new Error(`${fullPath} exceeds maximum private record size`)
        }
        raw = await handle.readFile("utf8")
      } finally {
        await handle.close()
      }
      let json: unknown
      try {
        json = JSON.parse(raw)
      } catch {
        throw new Error(`corrupt agent record at ${fullPath}`)
      }
      if (typeof json !== "object" || json === null || Array.isArray(json)) {
        throw new Error(`corrupt agent record at ${fullPath}`)
      }
      for (const key of Object.keys(json)) {
        if (!knownAgentRecordKeys.has(key)) {
          throw new Error(`agent record at ${fullPath} has an unsupported field`)
        }
      }
      const parsed = Schema.decodeUnknownOption(AgentTokenRecordSchema)(json)
      if (Option.isNone(parsed)) {
        throw new Error(`corrupt agent record at ${fullPath}`)
      }
      const record = parsed.value
      if (!agentIdShape.test(record.agent_id) || record.agent_id !== stem) {
        throw new Error(`agent record at ${fullPath} has a mismatched agent_id (expected ${stem})`)
      }
      if (!osUserShape.test(record.user)) {
        throw new Error(`agent record at ${fullPath} has an invalid user field`)
      }
      if (!isValidProxyHost(record.proxy_host) || !Number.isInteger(record.proxy_port) || record.proxy_port < 1 || record.proxy_port > 65535) {
        throw new Error(`agent record at ${fullPath} has invalid proxy endpoint`)
      }
      return { record, mode }
    },
    catch: (error) => (error instanceof Error ? error.message : String(error)),
  })

/**
 * Lists and strictly validates every private agent record in `storeDir` without
 * following symlinks, failing closed on any unreadable, wrongly owned/mode,
 * mismatched, unsupported-field or corrupt `.json` record file.
 */
export const listPrivateAgentRecords = (
  storeDir: string,
  expectedOwner: FileOwner,
): Effect.Effect<ReadonlyArray<PrivateAgentRecordEntry>, string> =>
  Effect.gen(function* () {
    const entries = yield* Effect.tryPromise({
      try: () => readdir(storeDir),
      catch: (error) => (error instanceof Error ? error.message : String(error)),
    })
    const names = entries.filter((n) => n.endsWith(".json") && n !== "_config.json").sort()
    const records: Array<PrivateAgentRecordEntry> = []
    for (const name of names) {
      records.push(yield* readPrivateAgentRecord(storeDir, name, expectedOwner))
    }
    return records
  })
