/**
 * `sudo scro setup laptop` (`docs/design/laptop-mode.md` §2.2, §4–§6):
 * installs, upgrades, and removes the `scro-proxy` and `scro-gate` system
 * services sharing the dedicated `_scro` (macOS) / `scro` (Linux) OS user.
 */
import { createHash, createPrivateKey, randomBytes, X509Certificate } from "node:crypto"
import { lookup as dnsLookup } from "node:dns/promises"
import { constants as fsConstants } from "node:fs"
import { chmod, chown, copyFile, cp, lstat, mkdir, mkdtemp, open, readdir, readFile, readlink, rename, rm, rmdir, symlink } from "node:fs/promises"
import http from "node:http"
import https from "node:https"
import net from "node:net"
import { homedir } from "node:os"
import { basename, dirname, join } from "node:path"
import { rootCertificates } from "node:tls"
import { Context, Effect, Layer } from "effect"
import {
  copyBinarySafely,
  darwinAdminGid,
  deleteSystemUser,
  ensureRootDirSafely,
  ensureSystemUser,
  fileSha256,
  lookupSystemUser,
  type OsUserInfo,
  runCommand,
} from "../forwarder/setup"
import {
  checkRootOwnedAncestors,
  checkRootOwnedPath,
  checkSourceBinarySafe,
  defaultForwarderPaths,
  type FileOwner,
  type ForwarderPaths,
  osUserShape,
  writeJsonAtomically,
  writeTextAtomically,
} from "../forwarder/store"
import type { CommandResult } from "../gateway/setup"
import { UsageError } from "../operations"
import { detectActiveConfinedSession } from "../run"
import { outputOf, runOrFail, startSystemdUnit, stopSystemdUnits, unloadLaunchdJob } from "../service-manager"
import { canBindIPv6Loopback } from "../socket-activation"
import {
  acquireSystemLock,
  defaultLaptopPaths,
  hasForwarderServicesInstalled,
  type LaptopPaths,
  pathExists,
} from "../system-services"
import {
  defaultLaptopProxyPort,
  defaultLaptopUiPort,
  defaultLaptopVaultPort,
  type LaptopConfig,
  type LaptopLaunchConfig,
  type LaptopMode,
  magicDnsUiHost,
  readLaptopConfig,
  readLaptopLaunchConfig,
  validateLaptopPorts,
  validateMagicDnsUiOrigin,
  validateMagicDnsVaultOrigin,
  validateTailnetIp,
  validateUiOrigin,
  validateVaultOrigin,
} from "./store"
import {
  renderLaptopGateLaunchDaemon,
  renderLaptopGateService,
  renderLaptopGateSockets,
  renderLaptopProxyLaunchDaemon,
  renderLaptopProxyService,
  renderLaptopProxySockets,
  renderLaptopTmpfiles,
} from "./units"

export const laptopRootCustodyWarning =
  "Warning: on a laptop deployment, root on this machine can read scro's data directory, seam secret, and vault key during an unlock window. Only install from your own terminal, never from an agent."

/** Legacy bundles without `release-manifest.json` default to supporting state.json up to v5. */
export const defaultBundleMaxStateVersion = 5

const certRenewalWindowDays = 30
const readinessDefaultTimeoutMs = 15_000
const readinessPollIntervalMs = 200

const isJsonObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const readRegularNoFollowSafely = async (path: string): Promise<string> => {
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
  try {
    const st = await handle.stat()
    if (!st.isFile()) {
      throw new Error(`${path} is not a regular file`)
    }
    return await handle.readFile("utf8")
  } finally {
    await handle.close()
  }
}

const inspectPrivateFileSafely = async (
  path: string,
  expectedOwner: FileOwner,
  expectedMode: number,
): Promise<string | undefined> => {
  let handle: Awaited<ReturnType<typeof open>>
  try {
    handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return undefined
    if (error instanceof Error && "code" in error && error.code === "ELOOP") {
      throw new Error(`${path} is a symlink; refusing to read`)
    }
    throw error
  }
  try {
    const st = await handle.stat()
    if (!st.isFile()) {
      throw new Error(`${path} is not a regular file`)
    }
    if (st.uid !== expectedOwner.uid || st.gid !== expectedOwner.gid) {
      throw new Error(`${path} is owned by ${st.uid}:${st.gid}, expected ${expectedOwner.uid}:${expectedOwner.gid}`)
    }
    const mode = st.mode & 0o7777
    if (mode !== expectedMode) {
      throw new Error(`${path} has mode ${mode.toString(8)}, expected ${expectedMode.toString(8)}`)
    }
    return await handle.readFile("utf8")
  } finally {
    await handle.close()
  }
}

const copyAssetSafely = async (src: string, dest: string, targetUser: OsUserInfo, mode: number): Promise<boolean> => {
  await ensureRootDirSafely(dirname(dest))
  const targetGids = new Set<number>([targetUser.gid, ...(targetUser.gids ?? [])])
  const srcHandle = await open(src, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
  let bytes: Buffer
  try {
    const srcStat = await srcHandle.stat()
    if (!srcStat.isFile()) throw new Error(`${src} is not a regular file`)
    if (srcStat.uid === targetUser.uid) {
      throw new Error(`${src} is owned by uid ${targetUser.uid} (the agents' user)`)
    }
    if ((srcStat.mode & 0o002) !== 0) {
      throw new Error(`${src} is world-writable (mode ${(srcStat.mode & 0o777).toString(8)})`)
    }
    if ((srcStat.mode & 0o020) !== 0 && targetGids.has(srcStat.gid)) {
      throw new Error(`${src} is writable by group ${srcStat.gid} (a group of the agents' user)`)
    }
    bytes = await srcHandle.readFile()
  } finally {
    await srcHandle.close()
  }

  const destRootErr = await checkRootOwnedPath(dest)
  if (destRootErr === undefined) {
    const existingBytes = await readFile(dest).catch(() => undefined)
    if (existingBytes !== undefined) {
      const srcHash = createHash("sha256").update(bytes).digest("hex")
      const dstHash = createHash("sha256").update(existingBytes).digest("hex")
      if (srcHash === dstHash) {
        await chmod(dest, mode)
        return false
      }
    }
  }

  const temp = `${dest}.new.${randomBytes(6).toString("hex")}`
  const dstHandle = await open(temp, "wx", 0o600)
  try {
    await dstHandle.writeFile(bytes)
    await dstHandle.chown(0, 0)
    await dstHandle.chmod(mode)
    await dstHandle.sync()
  } catch (error) {
    await dstHandle.close().catch(() => undefined)
    await rm(temp, { force: true }).catch(() => undefined)
    throw error
  }
  await dstHandle.close()
  try {
    await rename(temp, dest)
  } catch (error) {
    await rm(temp, { force: true }).catch(() => undefined)
    throw error
  }
  return true
}

const verifyOwnedPrivateDir = async (dirPath: string, expectedOwner: FileOwner): Promise<void> => {
  const ancestorErr = await checkRootOwnedAncestors(dirname(dirPath))
  if (ancestorErr !== undefined) throw new Error(ancestorErr)
  let handle: Awaited<ReturnType<typeof open>>
  try {
    handle = await open(dirPath, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW)
  } catch (error) {
    const code = error instanceof Error && "code" in error ? error.code : undefined
    if (code === "ELOOP") throw new Error(`${dirPath} is a symlink; expected a private directory`)
    if (code === "ENOTDIR") {
      const isLink = await lstat(dirPath).then((s) => s.isSymbolicLink(), () => false)
      throw new Error(isLink ? `${dirPath} is a symlink; expected a private directory` : `${dirPath} is not a real directory`)
    }
    throw error
  }
  try {
    const st = await handle.stat()
    if (!st.isDirectory()) throw new Error(`${dirPath} is not a real directory`)
    if (st.uid !== expectedOwner.uid || st.gid !== expectedOwner.gid) {
      throw new Error(`${dirPath} is owned by ${st.uid}:${st.gid}, expected ${expectedOwner.uid}:${expectedOwner.gid}`)
    }
    const mode = st.mode & 0o7777
    if (mode !== 0o700) {
      throw new Error(`${dirPath} has mode ${mode.toString(8).padStart(4, "0")}, expected 0700`)
    }
  } finally {
    await handle.close()
  }
}

const writeTempBytesSynced = async (
  destPath: string,
  bytes: Uint8Array,
  mode: number,
  owner: FileOwner,
  verifyDir: (dirPath: string, expectedOwner: FileOwner) => Promise<void>,
): Promise<string> => {
  await verifyDir(dirname(destPath), owner)
  const temp = `${destPath}.new.${randomBytes(6).toString("hex")}`
  const handle = await open(temp, "wx", 0o600)
  try {
    await handle.writeFile(bytes)
    await handle.chown(owner.uid, owner.gid)
    await handle.chmod(mode)
    await handle.sync()
  } catch (error) {
    await handle.close().catch(() => undefined)
    await rm(temp, { force: true }).catch(() => undefined)
    throw error
  }
  await handle.close()
  return temp
}

const writeOwnedBytesAtomically = async (
  destPath: string,
  bytes: Uint8Array,
  mode: number,
  owner: FileOwner,
): Promise<void> => {
  const verifyDir =
    owner.uid === 0 && owner.gid === 0
      ? async (d: string) => ensureRootDirSafely(d)
      : verifyOwnedPrivateDir
  const temp = await writeTempBytesSynced(destPath, bytes, mode, owner, verifyDir)
  try {
    await rename(temp, destPath)
  } catch (error) {
    await rm(temp, { force: true }).catch(() => undefined)
    throw error
  }
}

export interface TlsPairActivationResult {
  readonly currentLinkPath: string
  readonly stagedDir: string
  readonly previousTarget?: string | undefined
}

const isSafeSingleSegment = (value: string): boolean =>
  value.length > 0 && !value.includes("/") && !value.includes("\\") && value !== "." && value !== ".."

const fsyncDirBestEffort = async (dirPath: string): Promise<void> => {
  try {
    const handle = await open(dirPath, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY)
    try {
      await handle.sync()
    } finally {
      await handle.close()
    }
  } catch {
    // Some filesystems or platforms reject fsync on directories; best-effort only.
  }
}

/**
 * Writes an immutable versioned directory (`<surface>-v<id>/{cert.pem,key.pem}`)
 * inside `owner`'s `0700` TLS directory, fsyncs both files and the directory,
 * and activates `<surface>-current` with ONE atomic POSIX symlink `rename(2)`.
 * A concurrent reader never observes a split `(new cert, old key)` pair.
 */
export const writeTlsPairAtomically = async (input: {
  readonly certPath: string
  readonly keyPath: string
  readonly certPem: string
  readonly keyPem: string
  readonly owner: FileOwner
  readonly keepPrevious?: boolean | undefined
  readonly verifyDir?: ((dirPath: string, expectedOwner: FileOwner) => Promise<void>) | undefined
  readonly renameFn?: ((oldPath: string, newPath: string) => Promise<void>) | undefined
  readonly onBeforeActivate?: (() => Promise<void>) | undefined
}): Promise<TlsPairActivationResult> => {
  const verifyDir = input.verifyDir ?? verifyOwnedPrivateDir
  const renameFn = input.renameFn ?? rename
  const currentLinkPath = dirname(input.certPath)
  if (dirname(input.keyPath) !== currentLinkPath) {
    throw new Error(`TLS cert and key paths must share a surface directory (${input.certPath} vs ${input.keyPath})`)
  }
  const parentDir = dirname(currentLinkPath)
  const linkName = basename(currentLinkPath)
  const certName = basename(input.certPath)
  const keyName = basename(input.keyPath)
  const surfacePrefix = linkName.endsWith("-current") ? linkName.slice(0, -"-current".length) : linkName

  await verifyDir(parentDir, input.owner)

  const versionDirName = `${surfacePrefix}-v${Date.now()}-${randomBytes(6).toString("hex")}`
  const stagedDir = join(parentDir, versionDirName)
  const tempLink = join(parentDir, `.${linkName}.new.${randomBytes(6).toString("hex")}`)

  let previousTarget: string | undefined
  try {
    const existingStat = await lstat(currentLinkPath)
    if (!existingStat.isSymbolicLink()) {
      throw new Error(`${currentLinkPath} exists and is not a symlink; refusing to replace`)
    }
    previousTarget = await readlink(currentLinkPath)
  } catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) {
      throw error
    }
  }

  let activated = false
  try {
    await mkdir(stagedDir, { mode: 0o700 })
    const dirHandle = await open(stagedDir, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW)
    try {
      await dirHandle.chown(input.owner.uid, input.owner.gid)
      await dirHandle.chmod(0o700)
    } finally {
      await dirHandle.close()
    }

    const writeInsideStaged = async (fileName: string, content: string, mode: number) => {
      const target = join(stagedDir, fileName)
      const handle = await open(target, "wx", 0o600)
      try {
        await handle.writeFile(Buffer.from(content, "utf8"))
        await handle.chown(input.owner.uid, input.owner.gid)
        await handle.chmod(mode)
        await handle.sync()
      } finally {
        await handle.close()
      }
    }

    await writeInsideStaged(certName, input.certPem, 0o644)
    await writeInsideStaged(keyName, input.keyPem, 0o600)
    await fsyncDirBestEffort(stagedDir)

    await symlink(versionDirName, tempLink)
    if (input.onBeforeActivate !== undefined) {
      await input.onBeforeActivate()
    }
    await renameFn(tempLink, currentLinkPath)
    activated = true
    await fsyncDirBestEffort(parentDir)
  } catch (error) {
    await rm(tempLink, { force: true }).catch(() => undefined)
    if (!activated) {
      await rm(stagedDir, { recursive: true, force: true }).catch(() => undefined)
    }
    throw error
  }

  if (input.keepPrevious !== true && previousTarget !== undefined && isSafeSingleSegment(previousTarget)) {
    await rm(join(parentDir, previousTarget), { recursive: true, force: true }).catch(() => undefined)
  }

  return {
    currentLinkPath,
    stagedDir,
    ...(input.keepPrevious === true && previousTarget !== undefined ? { previousTarget } : {}),
  }
}

/**
 * Atomically flips `<surface>-current` back to `activation.previousTarget` (or
 * removes it on fresh install rollback) and optionally deletes `activation.stagedDir`.
 */
export const restoreTlsPairSymlink = async (
  activation: TlsPairActivationResult,
  options?: { readonly keepStaged?: boolean | undefined },
): Promise<void> => {
  const parentDir = dirname(activation.currentLinkPath)
  const linkName = basename(activation.currentLinkPath)
  if (activation.previousTarget !== undefined) {
    const tempLink = join(parentDir, `.${linkName}.rollback.${randomBytes(6).toString("hex")}`)
    await symlink(activation.previousTarget, tempLink)
    try {
      await rename(tempLink, activation.currentLinkPath)
    } catch (error) {
      await rm(tempLink, { force: true }).catch(() => undefined)
      throw error
    }
    await fsyncDirBestEffort(parentDir)
  } else {
    await rm(activation.currentLinkPath, { force: true })
  }
  if (options?.keepStaged !== true) {
    await rm(activation.stagedDir, { recursive: true, force: true }).catch(() => undefined)
  }
}

/** Prunes a superseded TLS version directory after readiness passes. */
export const prunePreviousTlsTarget = async (activation: TlsPairActivationResult): Promise<void> => {
  if (activation.previousTarget === undefined || !isSafeSingleSegment(activation.previousTarget)) return
  const parentDir = dirname(activation.currentLinkPath)
  await rm(join(parentDir, activation.previousTarget), { recursive: true, force: true }).catch(() => undefined)
}

export type GateTreeSwapState = "idle" | "staged" | "backed_up" | "activated" | "rolled_back" | "committed"

/**
 * Single-owner transactional state machine for staging, swapping, rolling back,
 * and committing the `installDir/gate` asset tree.
 */
export class GateTreeSwap {
  readonly liveDir: string
  readonly nextDir: string
  readonly prevDir: string
  private _state: GateTreeSwapState = "idle"
  private _backedUpPrevious = false

  constructor(installDir: string, suffix: string = randomBytes(6).toString("hex")) {
    this.liveDir = join(installDir, "gate")
    this.nextDir = join(installDir, `.gate.new.${suffix}`)
    this.prevDir = join(installDir, `.gate.prev.${suffix}`)
  }

  get state(): GateTreeSwapState {
    return this._state
  }

  markStaged(): void {
    this._state = "staged"
  }

  async backupExisting(
    isUpgrade: boolean,
    renameFn: (oldPath: string, newPath: string) => Promise<void>,
  ): Promise<void> {
    const hadPrevious = await pathExists(this.liveDir)
    if (!hadPrevious) return
    if (isUpgrade) {
      await renameFn(this.liveDir, this.prevDir)
      this._backedUpPrevious = true
      this._state = "backed_up"
    } else {
      await rm(this.liveDir, { recursive: true, force: true })
    }
  }

  async activate(renameFn: (oldPath: string, newPath: string) => Promise<void>): Promise<void> {
    await renameFn(this.nextDir, this.liveDir)
    this._state = "activated"
  }

  async rollback(
    renameFn: (oldPath: string, newPath: string) => Promise<void>,
    options?: { readonly keepBackup?: boolean | undefined },
  ): Promise<void> {
    if (this._state === "idle" || this._state === "rolled_back" || this._state === "committed") return
    const prior = this._state
    this._state = "rolled_back"
    const keepBackup = options?.keepBackup === true
    const restorePrevToLive = async (removeExistingLive: boolean) => {
      if (!this._backedUpPrevious) {
        if (removeExistingLive) {
          await rm(this.liveDir, { recursive: true, force: true })
        }
        return
      }
      if (!(await pathExists(this.prevDir))) {
        throw new Error(`previous gate tree backup at ${this.prevDir} is missing`)
      }
      if (keepBackup) {
        const tempRestore = `${this.liveDir}.restore.${randomBytes(6).toString("hex")}`
        try {
          await cp(this.prevDir, tempRestore, { recursive: true, verbatimSymlinks: true })
          if (removeExistingLive) {
            await rm(this.liveDir, { recursive: true, force: true })
          }
          await renameFn(tempRestore, this.liveDir)
        } catch (error) {
          await rm(tempRestore, { recursive: true, force: true }).catch(() => undefined)
          throw error
        }
      } else {
        if (removeExistingLive) {
          await rm(this.liveDir, { recursive: true, force: true })
        }
        await renameFn(this.prevDir, this.liveDir)
      }
    }
    if (!keepBackup) {
      await rm(this.nextDir, { recursive: true, force: true }).catch(() => undefined)
    }
    if (prior === "activated") {
      await restorePrevToLive(true)
    } else if (prior === "backed_up") {
      await restorePrevToLive(false)
    }
  }

  async cleanupSnapshots(): Promise<void> {
    await rm(this.nextDir, { recursive: true, force: true }).catch(() => undefined)
    await rm(this.prevDir, { recursive: true, force: true }).catch(() => undefined)
  }

  async commit(): Promise<void> {
    if (this._state === "committed") return
    this._state = "committed"
    await this.cleanupSnapshots()
  }
}

const mkdirOwnedSafely = async (dirPath: string, mode: number, owner: FileOwner): Promise<void> => {
  const ancestorErr = await checkRootOwnedAncestors(dirname(dirPath))
  if (ancestorErr !== undefined) throw new Error(ancestorErr)
  let exists = false
  try {
    const info = await lstat(dirPath)
    if (info.isSymbolicLink() || !info.isDirectory()) {
      throw new Error(`${dirPath} is a symlink or not a real directory`)
    }
    exists = true
  } catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error
  }
  if (!exists) {
    await mkdir(dirPath, { recursive: true, mode })
  }
  const handle = await open(dirPath, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW)
  try {
    const st = await handle.stat()
    if (!st.isDirectory()) throw new Error(`${dirPath} is not a real directory`)
    await handle.chown(owner.uid, owner.gid)
    await handle.chmod(mode)
  } finally {
    await handle.close()
  }
}

const isLoopbackAddress = (address: string): boolean => address === "::1" || address.startsWith("127.")

export interface ServiceReadinessInput {
  readonly mode: LaptopMode
  readonly proxyPort: number
  readonly uiPort: number
  readonly uiHost: string
  readonly gateSeamSocketPath: string
  readonly seamSecret: string
  readonly uiTlsCertPem?: string | undefined
  readonly timeoutMs?: number | undefined
}

export type ServiceReadinessResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string; readonly logs?: string | undefined }

const tcpConnectOk = (host: string, port: number, timeoutMs = 1_000): Promise<boolean> =>
  new Promise((resolve) => {
    const socket = net.createConnection({ host, port })
    let settled = false
    const finish = (ok: boolean) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(ok)
    }
    socket.setTimeout(timeoutMs)
    socket.once("connect", () => finish(true))
    socket.once("timeout", () => finish(false))
    socket.once("error", () => finish(false))
  })

const httpGetStatus = (
  options: http.RequestOptions | https.RequestOptions,
  useHttps: boolean,
): Promise<{ readonly status: number; readonly body: string }> =>
  new Promise((resolve, reject) => {
    const req = (useHttps ? https.request : http.request)({ ...options, agent: false, method: "GET", timeout: 1_500 }, (res) => {
      const chunks: Array<Buffer> = []
      res.on("error", reject)
      res.on("data", (chunk: Buffer) => chunks.push(chunk))
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }))
    })
    req.on("timeout", () => req.destroy(new Error("request timed out")))
    req.on("error", reject)
    req.end()
  })

const tailFile = async (filePath: string | undefined, maxLines = 20): Promise<string> => {
  if (filePath === undefined) return ""
  try {
    const content = await readFile(filePath, "utf8")
    const lines = content.trimEnd().split("\n")
    return lines.slice(-maxLines).join("\n")
  } catch {
    return ""
  }
}

export const parseSystemdShowExit = (
  stdout: string,
): { readonly activeState: string; readonly subState: string; readonly execMainStatus: number } => {
  let activeState = ""
  let subState = ""
  let execMainStatus = 0
  for (const line of stdout.split("\n")) {
    const eq = line.indexOf("=")
    if (eq <= 0) continue
    const key = line.slice(0, eq).trim()
    const val = line.slice(eq + 1).trim()
    if (key === "ActiveState") activeState = val
    if (key === "SubState") subState = val
    if (key === "ExecMainStatus") {
      const parsed = Number(val)
      if (Number.isInteger(parsed)) execMainStatus = parsed
    }
  }
  return { activeState, subState, execMainStatus }
}

export const parseLaunchctlPrint = (
  stdout: string,
): { readonly state: string; readonly lastExitCode: number | undefined } => {
  const stateMatch = /^\s*state\s*=\s*(\S+)/m.exec(stdout)
  const exitMatch = /^\s*last exit code\s*=\s*(-?\d+)/m.exec(stdout)
  const lastExitCode = exitMatch !== null ? Number(exitMatch[1]) : undefined
  return {
    state: stateMatch?.[1] ?? "",
    lastExitCode: lastExitCode !== undefined && Number.isInteger(lastExitCode) ? lastExitCode : undefined,
  }
}

const collectServiceLogs = async (
  platform: string,
  paths: LaptopPaths,
  run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>,
): Promise<string | undefined> => {
  if (platform === "darwin") {
    const parts: Array<string> = []
    const gateTail = await tailFile(paths.gateLogPath)
    if (gateTail !== "") parts.push(`gate log:\n${gateTail}`)
    const proxyTail = await tailFile(paths.proxyLogPath)
    if (proxyTail !== "") parts.push(`proxy log:\n${proxyTail}`)
    return parts.length > 0 ? parts.join("\n") : undefined
  }
  const res = await Effect.runPromise(
    run(["journalctl", "-u", "scro-gate.service", "-u", "scro-proxy.service", "-n", "20", "--no-pager"]),
  )
  const text = outputOf(res).trim()
  return text === "" ? undefined : text
}

export const checkServicesReadyReal = async (
  platform: string,
  paths: LaptopPaths,
  run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>,
  input: ServiceReadinessInput,
): Promise<ServiceReadinessResult> => {
  const deadline = Date.now() + (input.timeoutMs ?? readinessDefaultTimeoutMs)
  let lastReason = "services did not become ready in time"

  poll: while (Date.now() < deadline) {
    // 1. Check service manager liveness and fail fast on exited/failed/crash-looping units (e.g. exit 78).
    if (platform === "linux") {
      for (const unit of ["scro-gate.service", "scro-proxy.service"]) {
        const res = await Effect.runPromise(
          run(["systemctl", "show", "-p", "ActiveState", "-p", "SubState", "-p", "ExecMainStatus", unit]),
        )
        if (res.code !== 0) {
          lastReason = `systemctl show ${unit} exited ${res.code}`
          await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
          continue poll
        }
        const { activeState, subState, execMainStatus } = parseSystemdShowExit(res.stdout)
        if (
          activeState === "failed" ||
          (subState === "auto-restart" && execMainStatus !== 0) ||
          (activeState !== "active" && activeState !== "activating" && execMainStatus !== 0)
        ) {
          const logs = await collectServiceLogs(platform, paths, run)
          return {
            ok: false,
            reason: `${unit} entered state ${activeState || "unknown"}${subState ? `/${subState}` : ""} (exit status ${execMainStatus})`,
            logs,
          }
        }
        if (activeState !== "active") {
          lastReason = `${unit} is ${activeState || "not active"}`
          await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
          continue poll
        }
      }
    } else if (platform === "darwin") {
      for (const label of ["system/dev.scro.gate", "system/dev.scro.proxy"]) {
        const res = await Effect.runPromise(run(["launchctl", "print", label]))
        if (res.code !== 0) {
          lastReason = `launchctl print ${label} exited ${res.code}`
          await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
          continue poll
        }
        const { state, lastExitCode } = parseLaunchctlPrint(res.stdout)
        if (state !== "running" && lastExitCode !== undefined && lastExitCode !== 0) {
          const logs = await collectServiceLogs(platform, paths, run)
          return {
            ok: false,
            reason: `${label} exited with code ${lastExitCode} (state ${state || "unknown"})`,
            logs,
          }
        }
        if (state !== "running") {
          lastReason = `${label} is ${state || "not running"}`
          await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
          continue poll
        }
      }
    }

    // 2. TCP liveness on proxy loopback port.
    const proxyTcpOk = await tcpConnectOk("127.0.0.1", input.proxyPort)
    if (!proxyTcpOk) {
      lastReason = `scro-proxy is not accepting TCP connections on 127.0.0.1:${input.proxyPort}`
      await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
      continue
    }

    // 3. Cold-start UDS seam health on scro-gate (`GET /v1/status`).
    try {
      const seamRes = await httpGetStatus(
        {
          socketPath: input.gateSeamSocketPath,
          path: "/v1/status",
          headers: { Authorization: `Bearer ${input.seamSecret}` },
        },
        false,
      )
      if (seamRes.status !== 200) {
        lastReason = `gate seam GET /v1/status returned HTTP ${seamRes.status}`
        await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
        continue
      }
    } catch (error) {
      lastReason = `gate seam GET /v1/status failed: ${error instanceof Error ? error.message : String(error)}`
      await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
      continue
    }

    // 4. Cold-start gate -> proxy UDS seam readiness via `GET /api/session`.
    try {
      const useHttps = input.mode === "two-domain"
      const sessionRes = await httpGetStatus(
        useHttps
          ? {
              host: "127.0.0.1",
              port: input.uiPort,
              servername: input.uiHost,
              ca: input.uiTlsCertPem !== undefined ? [input.uiTlsCertPem, ...rootCertificates] : undefined,
              path: "/api/session",
              headers: { Host: `${input.uiHost}:${input.uiPort}` },
            }
          : {
              host: "127.0.0.1",
              port: input.uiPort,
              path: "/api/session",
              headers: { Host: `${input.uiHost}:${input.uiPort}` },
            },
        useHttps,
      )
      if (sessionRes.status !== 200) {
        lastReason = `gate UI GET /api/session returned HTTP ${sessionRes.status}`
        await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
        continue
      }
      const parsed: unknown = JSON.parse(sessionRes.body)
      if (!isJsonObject(parsed) || typeof parsed["vault"] !== "string" || parsed["vault"] === "") {
        lastReason = "gate UI GET /api/session did not report a vault state (gate -> proxy seam not ready)"
        await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
        continue
      }
    } catch (error) {
      lastReason = `gate UI GET /api/session failed: ${error instanceof Error ? error.message : String(error)}`
      await new Promise((r) => setTimeout(r, readinessPollIntervalMs))
      continue
    }

    return { ok: true }
  }

  const logs = await collectServiceLogs(platform, paths, run)
  return { ok: false, reason: lastReason, logs }
}

/** Injectable host operations for `scro setup laptop`. */
export class LaptopSystem extends Context.Service<
  LaptopSystem,
  {
    readonly platform: string
    readonly paths: LaptopPaths
    readonly forwarderPaths: ForwarderPaths
    readonly euid: () => number
    readonly env: () => Readonly<Record<string, string | undefined>>
    readonly detectConfined?: (machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }) => Promise<boolean>
    readonly execPath: () => string
    readonly run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>
    readonly lookupUser: (name: string) => Effect.Effect<OsUserInfo | undefined>
    readonly checkSourceBinary: (srcPath: string, targetUser: OsUserInfo) => Effect.Effect<string | undefined>
    readonly checkRootPath?: ((targetPath: string) => Effect.Effect<string | undefined>) | undefined
    readonly readRegularNoFollow: (path: string) => Effect.Effect<string, string>
    readonly inspectPrivateFile: (
      path: string,
      expectedOwner: FileOwner,
      expectedMode: number,
    ) => Effect.Effect<string | undefined, string>
    readonly ensureRootDir: (dirPath: string) => Effect.Effect<void, string>
    readonly copyBinary: (src: string, dest: string, targetUser: OsUserInfo) => Effect.Effect<boolean, string>
    readonly copyAsset: (src: string, dest: string, targetUser: OsUserInfo, mode: number) => Effect.Effect<boolean, string>
    readonly writeOwnedFile: (path: string, content: string, mode: number, owner: FileOwner) => Effect.Effect<void, string>
    readonly writeOwnedBytes: (path: string, bytes: Uint8Array, mode: number, owner: FileOwner) => Effect.Effect<void, string>
    readonly writeOwnedJson: (path: string, value: unknown, mode: number, owner: FileOwner) => Effect.Effect<void, string>
    readonly writeTlsPair: (input: {
      readonly certPath: string
      readonly keyPath: string
      readonly certPem: string
      readonly keyPem: string
      readonly owner: FileOwner
      readonly keepPrevious?: boolean | undefined
    }) => Effect.Effect<TlsPairActivationResult, string>
    readonly restoreTlsPair?:
      | ((
          activation: TlsPairActivationResult,
          options?: { readonly keepStaged?: boolean | undefined },
        ) => Effect.Effect<void, string>)
      | undefined
    readonly renamePath?: ((oldPath: string, newPath: string) => Effect.Effect<void, string>) | undefined
    readonly probeNodeRuntime?: ((runtimePath: string) => Effect.Effect<{ readonly major: number; readonly version: string } | undefined>) | undefined
    readonly writeRootFile: (path: string, content: string, mode: number) => Effect.Effect<void, string>
    readonly readTextFile: (path: string) => Effect.Effect<string | undefined>
    readonly fileSha256: (path: string) => Effect.Effect<string | undefined>
    readonly chown: (path: string, uid: number, gid: number) => Effect.Effect<void, string>
    readonly chmod: (path: string, mode: number) => Effect.Effect<void, string>
    readonly mkdirOwned: (dirPath: string, mode: number, owner: FileOwner) => Effect.Effect<void, string>
    readonly canBindIPv6: () => Effect.Effect<boolean>
    readonly issueTailscaleCert: (host: string) => Effect.Effect<{ readonly certPem: string; readonly keyPem: string }, string>
    readonly awaitServicesReady: (input: ServiceReadinessInput) => Effect.Effect<ServiceReadinessResult>
    readonly resolvesLoopback: (host: string) => Effect.Effect<boolean>
    readonly nowIso: () => string
  }
>()("@scro/cli/laptop/LaptopSystem") {
  static readonly layer = Layer.sync(LaptopSystem, () => {
    const platform = process.platform
    const paths = defaultLaptopPaths(platform)
    const forwarderPaths = defaultForwarderPaths(platform)
    return LaptopSystem.of({
      platform,
      paths,
      forwarderPaths,
      euid: () => (typeof process.geteuid === "function" ? process.geteuid() : -1),
      env: () => process.env,
      execPath: () => process.execPath,
      run: runCommand,
      lookupUser: (name) => lookupSystemUser(platform, name),
      checkSourceBinary: (srcPath, targetUser) =>
        Effect.promise(() =>
          checkSourceBinarySafe(srcPath, {
            uid: targetUser.uid,
            gid: targetUser.gid,
            ...(targetUser.gids !== undefined ? { gids: targetUser.gids } : {}),
          }),
        ),
      checkRootPath: (targetPath) => Effect.promise(() => checkRootOwnedPath(targetPath)),
      readRegularNoFollow: (path) =>
        Effect.tryPromise({
          try: () => readRegularNoFollowSafely(path),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      inspectPrivateFile: (path, expectedOwner, expectedMode) =>
        Effect.tryPromise({
          try: () => inspectPrivateFileSafely(path, expectedOwner, expectedMode),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      ensureRootDir: (dirPath) =>
        Effect.tryPromise({
          try: () => ensureRootDirSafely(dirPath),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      copyBinary: (src, dest, targetUser) =>
        Effect.tryPromise({
          try: () => copyBinarySafely(src, dest, targetUser),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      copyAsset: (src, dest, targetUser, mode) =>
        Effect.tryPromise({
          try: () => copyAssetSafely(src, dest, targetUser, mode),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      writeOwnedFile: (path, content, mode, owner) => writeTextAtomically(path, content, mode, owner),
      writeOwnedBytes: (path, bytes, mode, owner) =>
        Effect.tryPromise({
          try: () => writeOwnedBytesAtomically(path, bytes, mode, owner),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      writeOwnedJson: (path, value, mode, owner) => writeJsonAtomically(path, value, mode, owner),
      writeTlsPair: (input) =>
        Effect.tryPromise({
          try: () => writeTlsPairAtomically(input),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      restoreTlsPair: (activation, options) =>
        Effect.tryPromise({
          try: () => restoreTlsPairSymlink(activation, options),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      renamePath: (oldPath, newPath) =>
        Effect.tryPromise({
          try: () => rename(oldPath, newPath),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      probeNodeRuntime: (runtimePath) =>
        Effect.promise(async () => {
          if (!(await pathExists(runtimePath))) return undefined
          const res = await Effect.runPromise(runCommand([runtimePath, "--version"]))
          if (res.code !== 0) return undefined
          const trimmed = res.stdout.trim()
          const match = /^v(\d+)\.\d+\.\d+/m.exec(trimmed)
          if (match === null) return undefined
          const major = Number(match[1])
          if (!Number.isSafeInteger(major)) return undefined
          return { major, version: trimmed.split("\n")[0] ?? trimmed }
        }),
      writeRootFile: (path, content, mode) => writeTextAtomically(path, content, mode, { uid: 0, gid: 0 }),
      readTextFile: (path) => Effect.promise(() => readFile(path, "utf8").catch(() => undefined)),
      fileSha256,
      chown: (path, uid, gid) =>
        Effect.tryPromise({
          try: () => chown(path, uid, gid),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      chmod: (path, mode) =>
        Effect.tryPromise({
          try: () => chmod(path, mode),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      mkdirOwned: (dirPath, mode, owner) =>
        Effect.tryPromise({
          try: () => mkdirOwnedSafely(dirPath, mode, owner),
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      canBindIPv6: () => Effect.promise(() => canBindIPv6Loopback()),
      issueTailscaleCert: (host) =>
        Effect.tryPromise({
          try: async () => {
            await ensureRootDirSafely(paths.baseDir)
            const tailscaleCandidates =
              platform === "darwin"
                ? [
                    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
                    "/usr/local/bin/tailscale",
                    "/usr/bin/tailscale",
                  ]
                : ["/usr/bin/tailscale", "/usr/sbin/tailscale", "/usr/local/bin/tailscale"]
            let tailscaleBin = "tailscale"
            for (const candidate of tailscaleCandidates) {
              if ((await pathExists(candidate)) && (await checkRootOwnedPath(candidate)) === undefined) {
                tailscaleBin = candidate
                break
              }
            }
            const tempDir = await mkdtemp(join(paths.baseDir, ".scro-ts-cert-"))
            try {
              await chmod(tempDir, 0o700)
              const certFile = join(tempDir, "vault.crt")
              const keyFile = join(tempDir, "vault.key")
              const res = await Effect.runPromise(
                runCommand(tailscaleCertArgv({ bin: tailscaleBin, certFile, keyFile, host })),
              )
              if (res.code !== 0) {
                throw new Error(`tailscale cert failed (${res.code}): ${outputOf(res)}`)
              }
              const certPem = await readRegularNoFollowSafely(certFile)
              const keyPem = await readRegularNoFollowSafely(keyFile)
              return { certPem, keyPem }
            } finally {
              await rm(tempDir, { recursive: true, force: true }).catch(() => undefined)
            }
          },
          catch: (error) => (error instanceof Error ? error.message : String(error)),
        }),
      awaitServicesReady: (input) =>
        Effect.promise(() => checkServicesReadyReal(platform, paths, runCommand, input)),
      resolvesLoopback: (host) =>
        Effect.promise(async () => {
          try {
            const records = await dnsLookup(host, { all: true })
            return records.length > 0 && records.every((r) => isLoopbackAddress(r.address))
          } catch {
            return false
          }
        }),
      nowIso: () => new Date().toISOString(),
    })
  })
}

export interface LaptopSetupInput {
  readonly user?: string | undefined
  readonly bundle?: string | undefined
  readonly magicDns?: boolean | undefined
  readonly renewCert?: boolean | undefined
  readonly vaultOrigin?: string | undefined
  readonly uiOrigin?: string | undefined
  readonly proxyPort?: number | undefined
  readonly vaultPort?: number | undefined
  readonly uiPort?: number | undefined
  readonly tailnetIp?: string | undefined
  readonly vaultTlsCert?: string | undefined
  readonly vaultTlsKey?: string | undefined
  readonly uiTlsCert?: string | undefined
  readonly uiTlsKey?: string | undefined
  readonly caPath?: string | undefined
  readonly gateRuntime?: string | undefined
  readonly upgrade: boolean
  readonly remove: boolean
  readonly purgeData: boolean
}

export interface LaptopSetupResult {
  readonly action: "installed" | "upgraded" | "removed"
  readonly user?: string | undefined
  readonly warnings: ReadonlyArray<string>
  readonly lines: ReadonlyArray<string>
}

interface ResolvedBundle {
  readonly proxySrc: string
  readonly gateKind: "binary" | "entry"
  readonly gateSrc: string
  readonly gateRootDir?: string | undefined
  readonly maxStateVersion: number
  readonly version?: string | undefined
}

/** The `tailscale cert` command line. `--` ends the flags, so no host is ever read as one. */
export const tailscaleCertArgv = (input: {
  readonly bin: string
  readonly certFile: string
  readonly keyFile: string
  readonly host: string
}): Array<string> => [input.bin, "cert", "--cert-file", input.certFile, "--key-file", input.keyFile, "--", input.host]

const bundleVersionPattern = /^v\d+\.\d+\.\d+(-rc\.[1-9]\d*)?$/

const resolveBundle = async (
  bundleDir: string,
  verifyManifest: (manifestPath: string) => Promise<string | undefined>,
): Promise<ResolvedBundle | string> => {
  const proxySrc = join(bundleDir, "scro-proxy")
  if (!(await pathExists(proxySrc))) {
    return `bundle at ${bundleDir} is missing scro-proxy`
  }

  let maxStateVersion = defaultBundleMaxStateVersion
  let bundleVersion: string | undefined
  const manifestPath = join(bundleDir, "release-manifest.json")
  if (await pathExists(manifestPath)) {
    const manifestSafetyErr = await verifyManifest(manifestPath)
    if (manifestSafetyErr !== undefined) {
      return `refused release-manifest.json: ${manifestSafetyErr}`
    }
    let rawManifest: string
    try {
      rawManifest = await readRegularNoFollowSafely(manifestPath)
    } catch (error) {
      return `could not read release-manifest.json at ${manifestPath}: ${error instanceof Error ? error.message : String(error)}`
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(rawManifest)
    } catch {
      return `release-manifest.json at ${manifestPath} is not valid JSON`
    }
    if (!isJsonObject(parsed)) {
      return `release-manifest.json at ${manifestPath} must be a JSON object`
    }
    const rawMax = parsed["max_state_version"]
    if (rawMax !== undefined) {
      if (typeof rawMax !== "number" || !Number.isSafeInteger(rawMax) || rawMax < 1) {
        return `release-manifest.json at ${manifestPath} has invalid max_state_version`
      }
      maxStateVersion = rawMax
    }
    const rawVersion = parsed["version"]
    if (rawVersion !== undefined) {
      if (typeof rawVersion !== "string" || !bundleVersionPattern.test(rawVersion)) {
        return `release-manifest.json at ${manifestPath} has invalid version`
      }
      bundleVersion = rawVersion
    }
  }

  const gateBin = join(bundleDir, "scro-gate")
  if (await pathExists(gateBin)) {
    return {
      proxySrc,
      gateKind: "binary",
      gateSrc: gateBin,
      maxStateVersion,
      ...(bundleVersion === undefined ? {} : { version: bundleVersion }),
    }
  }
  const gateEntry = join(bundleDir, "gate", "dist", "server", "server.js")
  if (await pathExists(gateEntry)) {
    return {
      proxySrc,
      gateKind: "entry",
      gateSrc: gateEntry,
      gateRootDir: join(bundleDir, "gate"),
      maxStateVersion,
      ...(bundleVersion === undefined ? {} : { version: bundleVersion }),
    }
  }
  return `bundle at ${bundleDir} is missing scro-gate (or gate/dist/server/server.js)`
}

/** Stages all regular files inside `srcDir` into `dstDir` as root-owned assets (0644, or 0755 if executable). */
const stageAssetTree = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  srcDir: string,
  dstDir: string,
  targetUser: OsUserInfo,
): Effect.Effect<void, UsageError> =>
  Effect.gen(function* () {
    const dirStat = yield* Effect.tryPromise({
      try: () => lstat(srcDir),
      catch: (error) =>
        new UsageError({ message: `could not stat ${srcDir}: ${error instanceof Error ? error.message : String(error)}` }),
    })
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return yield* new UsageError({ message: `refused: bundle directory ${srcDir} is a symlink or not a directory` })
    }
    const entries = yield* Effect.tryPromise({
      try: () => readdir(srcDir, { withFileTypes: true }),
      catch: (error) =>
        new UsageError({ message: `could not read ${srcDir}: ${error instanceof Error ? error.message : String(error)}` }),
    })
    yield* sys.ensureRootDir(dstDir).pipe(Effect.mapError((m) => new UsageError({ message: m })))
    for (const entry of entries) {
      const src = join(srcDir, entry.name)
      const dst = join(dstDir, entry.name)
      if (entry.isSymbolicLink()) {
        return yield* new UsageError({ message: `refused: bundle contains symlink ${src}` })
      }
      if (entry.isDirectory()) {
        yield* stageAssetTree(sys, src, dst, targetUser)
      } else if (entry.isFile()) {
        const srcErr = yield* sys.checkSourceBinary(src, targetUser)
        if (srcErr !== undefined) return yield* new UsageError({ message: `refused: ${srcErr}` })
        const st = yield* Effect.tryPromise({
          try: () => lstat(src),
          catch: (error) =>
            new UsageError({ message: `could not stat ${src}: ${error instanceof Error ? error.message : String(error)}` }),
        })
        const mode = (st.mode & 0o100) !== 0 ? 0o755 : 0o644
        yield* sys.copyAsset(src, dst, targetUser, mode).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not stage ${dst}: ${m}` })),
        )
      } else {
        return yield* new UsageError({ message: `refused: bundle contains unsupported non-regular entry ${src}` })
      }
    }
  })

export const validateTlsPairPem = (certPem: string, keyPem: string, label: string): string | undefined => {
  if (certPem.trim() === "") return `${label} TLS certificate is empty`
  if (keyPem.trim() === "") return `${label} TLS private key is empty`
  if (!certPem.includes("-----BEGIN CERTIFICATE-----") || !certPem.includes("-----END CERTIFICATE-----")) {
    return `${label} TLS certificate is not a valid PEM certificate`
  }
  if (!/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(keyPem) || !/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(keyPem)) {
    return `${label} TLS private key is not a valid PEM private key`
  }
  let parsedCert: X509Certificate
  try {
    parsedCert = new X509Certificate(certPem)
  } catch (error) {
    return `${label} TLS certificate is invalid: ${error instanceof Error ? error.message : String(error)}`
  }
  try {
    const privateKey = createPrivateKey(keyPem)
    if (!parsedCert.checkPrivateKey(privateKey)) {
      return `${label} TLS private key does not match certificate`
    }
  } catch (error) {
    return `${label} TLS private key is invalid: ${error instanceof Error ? error.message : String(error)}`
  }
  return undefined
}

const isCertExpiringSoon = (certPem: string, nowMs: number, withinDays = certRenewalWindowDays): boolean => {
  try {
    const cert = new X509Certificate(certPem)
    const validToMs = Date.parse(cert.validTo)
    if (!Number.isFinite(validToMs)) return false
    return validToMs - nowMs <= withinDays * 24 * 60 * 60 * 1000
  } catch {
    return false
  }
}

interface TlsPairContent {
  readonly certPem: string
  readonly keyPem: string
}

const readAndValidateTlsPairFiles = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  certSrcPath: string,
  keySrcPath: string,
  targetUser: OsUserInfo,
  label: string,
): Effect.Effect<TlsPairContent, UsageError> =>
  Effect.gen(function* () {
    const certErr = yield* sys.checkSourceBinary(certSrcPath, targetUser)
    if (certErr !== undefined) {
      return yield* new UsageError({ message: `refused ${label} TLS certificate: ${certErr}` })
    }
    const keyErr = yield* sys.checkSourceBinary(keySrcPath, targetUser)
    if (keyErr !== undefined) {
      return yield* new UsageError({ message: `refused ${label} TLS private key: ${keyErr}` })
    }
    const certPem = yield* sys.readRegularNoFollow(certSrcPath).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not read ${label} TLS certificate at ${certSrcPath}: ${m}` })),
    )
    const keyPem = yield* sys.readRegularNoFollow(keySrcPath).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not read ${label} TLS private key at ${keySrcPath}: ${m}` })),
    )
    const pairErr = validateTlsPairPem(certPem, keyPem, label)
    if (pairErr !== undefined) return yield* new UsageError({ message: `refused ${pairErr}` })
    return { certPem, keyPem }
  })

const terminalSystemdStopStates: ReadonlySet<string> = new Set(["inactive", "failed", "not-found"])

const stopAndVerifySystemdUnits = (
  run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>,
  units: ReadonlyArray<string>,
  context: string,
): Effect.Effect<void, UsageError> =>
  Effect.gen(function* () {
    if (units.length === 0) return
    const stopRes = yield* run(["systemctl", "stop", ...units])
    const activeRes = yield* run(["systemctl", "is-active", ...units])
    const trimmed = activeRes.stdout.trim()
    const states = trimmed === "" ? [] : trimmed.split("\n").map((s) => s.trim())
    const allTerminal =
      states.length === units.length && states.every((state) => terminalSystemdStopStates.has(state))
    if (!allTerminal) {
      const stateSummary =
        states.length === 0
          ? "empty/indeterminate status"
          : units.map((unit, i) => `${unit}=${states[i] ?? "missing"}`).join(", ")
      const stopDetail = stopRes.code !== 0 ? ` (stop exited ${stopRes.code}: ${outputOf(stopRes).trim()})` : ""
      return yield* new UsageError({
        message: `could not confirm terminal stopped state ${context}: ${stateSummary}${stopDetail}`,
      })
    }
  })

type StateVersionRead =
  | { readonly status: "missing"; readonly statePath: string }
  | { readonly status: "ok"; readonly version: number; readonly statePath: string }
  | { readonly status: "invalid"; readonly reason: string; readonly statePath: string }

const readStateJsonVersion = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
): Effect.Effect<StateVersionRead> =>
  Effect.gen(function* () {
    const statePath = join(sys.paths.proxyDataDir, "state.json")
    const statRes = yield* Effect.result(
      Effect.tryPromise({
        try: async () => {
          try {
            return await lstat(statePath)
          } catch (error) {
            if (error instanceof Error && "code" in error && error.code === "ENOENT") {
              return undefined
            }
            throw error
          }
        },
        catch: (error) => (error instanceof Error ? error.message : String(error)),
      }),
    )
    if (statRes._tag === "Failure") {
      return {
        status: "invalid",
        statePath,
        reason: `could not inspect existing vault state at ${statePath}: ${statRes.failure}`,
      }
    }
    const st = statRes.success
    if (st === undefined) {
      return { status: "missing", statePath }
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      return {
        status: "invalid",
        statePath,
        reason: `existing vault state at ${statePath} is not a regular file`,
      }
    }
    const rawRes = yield* Effect.result(sys.readRegularNoFollow(statePath))
    if (rawRes._tag === "Failure") {
      return {
        status: "invalid",
        statePath,
        reason: `could not inspect existing vault state at ${statePath}: ${rawRes.failure}`,
      }
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(rawRes.success)
    } catch {
      return {
        status: "invalid",
        statePath,
        reason: `existing vault state at ${statePath} is not valid JSON`,
      }
    }
    const version = isJsonObject(parsed) ? parsed["version"] : undefined
    if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
      return {
        status: "invalid",
        statePath,
        reason: `existing vault state at ${statePath} has invalid version`,
      }
    }
    return { status: "ok", version, statePath }
  })

const checkStateVersionPreflight = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  maxStateVersion: number,
): Effect.Effect<void, UsageError> =>
  Effect.gen(function* () {
    const state = yield* readStateJsonVersion(sys)
    if (state.status === "missing") return
    if (state.status === "invalid") {
      return yield* new UsageError({ message: `refused: ${state.reason}` })
    }
    if (state.version > maxStateVersion) {
      return yield* new UsageError({
        message: `refused: existing vault state at ${state.statePath} is version ${state.version}, but incoming bundle supports up to version ${maxStateVersion}; upgrade to a newer bundle instead of downgrading`,
      })
    }
  })

const prepareDarwinLog = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  logPath: string | undefined,
  serviceUser: OsUserInfo,
) =>
  Effect.gen(function* () {
    if (logPath === undefined) return
    const logErr = (m: string) => new UsageError({ message: `${logPath} could not be prepared: ${m}` })
    yield* sys.ensureRootDir(dirname(logPath)).pipe(Effect.mapError(logErr))
    const exists = yield* Effect.promise(() => pathExists(logPath))
    if (!exists) {
      yield* sys.writeRootFile(logPath, "", 0o640).pipe(Effect.mapError(logErr))
    }
    yield* sys.chown(logPath, serviceUser.uid, darwinAdminGid).pipe(Effect.mapError(logErr))
    yield* sys.chmod(logPath, 0o640).pipe(Effect.mapError(logErr))
  })

interface BackupEntry {
  readonly path: string
  readonly existed: boolean
  readonly backupFile?: string | undefined
  readonly backupDir?: string | undefined
  readonly mode: number
  readonly owner: FileOwner
}

const formatReadinessFailure = (result: Extract<ServiceReadinessResult, { readonly ok: false }>): string =>
  result.logs !== undefined && result.logs.trim() !== ""
    ? `${result.reason}\n${result.logs.trim()}`
    : result.reason

const minGateNodeMajor = 24

const probeNodeDefault = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  runtimePath: string,
): Effect.Effect<{ readonly major: number; readonly version: string } | undefined> =>
  sys.probeNodeRuntime !== undefined
    ? sys.probeNodeRuntime(runtimePath)
    : Effect.succeed(undefined)

const checkRuntimeRootOwned = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  runtimePath: string,
  targetUser: OsUserInfo,
): Effect.Effect<string | undefined> =>
  sys.checkRootPath !== undefined
    ? sys.checkRootPath(runtimePath)
    : sys.checkSourceBinary(runtimePath, targetUser)

/**
 * Resolves a safe root-owned Node 24+ binary when `--gate-runtime` is omitted
 * for a `gate/dist/server/server.js` bundle. Always validates root ownership via
 * `checkRootPath` BEFORE executing any candidate binary.
 */
const autoDetectGateRuntime = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  targetUser: OsUserInfo,
): Effect.Effect<string, UsageError> =>
  Effect.gen(function* () {
    const execPath = sys.execPath()
    const candidates = Array.from(
      new Set([
        ...(/^node(?:\d+)?$/.test(basename(execPath)) ? [execPath] : []),
        "/usr/local/bin/node",
        "/opt/homebrew/bin/node",
        "/usr/bin/node",
      ]),
    )
    const rejected: Array<string> = []
    for (const candidate of candidates) {
      const safetyErr = yield* checkRuntimeRootOwned(sys, candidate, targetUser)
      if (safetyErr !== undefined) {
        if (!/ENOENT|no such file|cannot be inspected/i.test(safetyErr)) {
          rejected.push(`${candidate} (${safetyErr})`)
        }
        continue
      }
      const probed = yield* probeNodeDefault(sys, candidate)
      if (probed === undefined) {
        continue
      }
      if (probed.major < minGateNodeMajor) {
        rejected.push(`${candidate} (Node ${probed.version}, requires Node ${minGateNodeMajor}+)`)
        continue
      }
      return candidate
    }
    const detail = rejected.length > 0 ? ` Rejected candidates: ${rejected.join("; ")}.` : ""
    const rootGroup = sys.platform === "darwin" ? "wheel" : "root"
    return yield* new UsageError({
      message: `could not find a root-owned Node ${minGateNodeMajor}+ runtime for gate/dist/server/server.js.${detail} Stage a root-owned Node ${minGateNodeMajor}+ binary (for example: sudo install -d -o root -g ${rootGroup} -m 0755 /usr/local/lib/scro-runtime && sudo install -o root -g ${rootGroup} -m 0755 "$(which node)" /usr/local/lib/scro-runtime/node) and pass --gate-runtime /usr/local/lib/scro-runtime/node`,
    })
  })

/** `sudo scro setup laptop` install, `--upgrade`, and `--remove`. */
export const setupLaptop = (input: LaptopSetupInput) =>
  Effect.gen(function* () {
    const sys = yield* LaptopSystem
    const rawEnv = sys.env()
    const envRecord: Record<string, string> = {}
    for (const [k, v] of Object.entries(rawEnv)) {
      if (v !== undefined) envRecord[k] = v
    }
    const detectConfined = sys.detectConfined ?? detectActiveConfinedSession
    const confined = yield* Effect.promise(() =>
      detectConfined({ home: envRecord["HOME"] ?? homedir(), env: envRecord }).catch(() => true),
    )
    if (confined) {
      return yield* new UsageError({
        message: "refused: scro setup laptop cannot run inside a confined agent session",
      })
    }
    if (sys.platform !== "darwin" && sys.platform !== "linux") {
      return yield* new UsageError({ message: `scro setup laptop supports macOS and Linux; got ${sys.platform}` })
    }
    if (sys.euid() !== 0) {
      return yield* new UsageError({
        message: "scro setup laptop must run as root. Run sudo scro setup laptop from your own terminal",
      })
    }
    if (input.upgrade && input.remove) {
      return yield* new UsageError({ message: "--upgrade and --remove are mutually exclusive" })
    }
    if (input.purgeData && !input.remove) {
      return yield* new UsageError({ message: "--purge-data can only be used with --remove" })
    }

    const warnings: Array<string> = []

    if (input.remove) {
      yield* acquireSystemLock(sys.paths.baseDir, sys.ensureRootDir, "laptop deployment setup")
      const lines: Array<string> = []
      if (sys.platform === "darwin") {
        yield* unloadLaunchdJob(sys.run, "system/dev.scro.proxy")
        yield* unloadLaunchdJob(sys.run, "system/dev.scro.gate")
        yield* Effect.promise(() => rm(sys.paths.proxyServicePath, { force: true }))
        yield* Effect.promise(() => rm(sys.paths.gateServicePath, { force: true }))
        for (const logPath of [sys.paths.proxyLogPath, sys.paths.gateLogPath]) {
          if (logPath !== undefined) {
            yield* Effect.promise(() => rm(logPath, { force: true }))
          }
        }
        if (sys.paths.logDir !== undefined) {
          const dir = sys.paths.logDir
          yield* Effect.promise(() => rmdir(dir).catch(() => undefined))
        }
      } else {
        const units = [
          "scro-proxy-proxy.socket",
          "scro-proxy-vault.socket",
          "scro-proxy-fetch.socket",
          "scro-proxy.service",
          "scro-gate-ui.socket",
          "scro-gate-seam.socket",
          "scro-gate.service",
        ]
        yield* stopSystemdUnits(sys.run, ["systemctl"], units)
        for (const unitPath of [
          sys.paths.proxyProxySocketUnitPath,
          sys.paths.proxyVaultSocketUnitPath,
          sys.paths.proxyFetchSocketUnitPath,
          sys.paths.proxyServicePath,
          sys.paths.gateUiSocketUnitPath,
          sys.paths.gateSeamSocketUnitPath,
          sys.paths.gateServicePath,
          sys.paths.tmpfilesPath,
        ]) {
          if (unitPath !== undefined) {
            yield* Effect.promise(() => rm(unitPath, { force: true }))
          }
        }
        yield* runOrFail(sys.run, ["systemctl", "daemon-reload"])
      }

      const forwarderInstalled = yield* Effect.promise(() => hasForwarderServicesInstalled(sys.forwarderPaths))
      const keepUserReasons: Array<string> = []
      if (forwarderInstalled) keepUserReasons.push("the token forwarder is still installed")
      if (!input.purgeData) keepUserReasons.push("vault and gate data directories are kept")
      if (keepUserReasons.length === 0) {
        yield* deleteSystemUser({
          platform: sys.platform,
          user: sys.paths.user,
          run: sys.run,
          lookupUser: sys.lookupUser,
        })
      }

      yield* Effect.promise(() => rm(sys.paths.installDir, { recursive: true, force: true }))
      yield* Effect.promise(() => rm(sys.paths.runDir, { recursive: true, force: true }))
      yield* Effect.promise(() => rm(sys.paths.tlsDir, { recursive: true, force: true }))
      yield* Effect.promise(() => rm(sys.paths.configPath, { force: true }))
      yield* Effect.promise(() => rm(sys.paths.launchConfigPath, { force: true }))
      yield* Effect.promise(() => rm(sys.paths.seamSecretPath, { force: true }))

      if (input.purgeData) {
        yield* Effect.promise(() => rm(sys.paths.proxyDataDir, { recursive: true, force: true }))
        yield* Effect.promise(() => rm(sys.paths.gateDataDir, { recursive: true, force: true }))
        lines.push("Purged laptop vault and gate data directories.")
      } else {
        lines.push(
          `Kept vault data (${sys.paths.proxyDataDir}) and gate database (${sys.paths.gateDataDir}). Pass --purge-data to delete them.`,
        )
      }
      lines.unshift(
        keepUserReasons.length > 0
          ? `Removed laptop deployment services. Kept OS user ${sys.paths.user} and ${sys.paths.baseDir} because ${keepUserReasons.join(" and ")}.`
          : `Removed laptop deployment services and OS user ${sys.paths.user}.`,
      )
      return { action: "removed", warnings, lines } satisfies LaptopSetupResult
    }

    // Install / --upgrade
    warnings.push(laptopRootCustodyWarning)

    const existingConfig = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
    const existingLaunchConfig = yield* Effect.promise(() => readLaptopLaunchConfig(sys.paths.launchConfigPath))
    const mode: LaptopMode =
      input.magicDns === true ? "magicdns" : input.upgrade ? (existingConfig?.mode ?? "two-domain") : "two-domain"

    if (input.renewCert === true && mode !== "magicdns") {
      return yield* new UsageError({
        message: "--renew-cert is only supported in --magicdns mode; pass --vault-tls-cert and --vault-tls-key to replace certificates in two-domain mode",
      })
    }
    if (mode === "magicdns" && (input.uiTlsCert !== undefined || input.uiTlsKey !== undefined)) {
      return yield* new UsageError({
        message: "--ui-tls-cert and --ui-tls-key cannot be used with --magicdns (the loopback UI serves plain HTTP with cookie-free sessions)",
      })
    }
    if ((input.vaultTlsCert !== undefined) !== (input.vaultTlsKey !== undefined)) {
      return yield* new UsageError({
        message: "--vault-tls-cert and --vault-tls-key must be passed together",
      })
    }
    if ((input.uiTlsCert !== undefined) !== (input.uiTlsKey !== undefined)) {
      return yield* new UsageError({
        message: "--ui-tls-cert and --ui-tls-key must be passed together",
      })
    }

    const targetUserName = input.user ?? (input.upgrade ? existingConfig?.user : undefined)
    if (targetUserName === undefined) {
      return yield* new UsageError({ message: "--user is required for scro setup laptop" })
    }
    if (!osUserShape.test(targetUserName)) {
      return yield* new UsageError({ message: `--user takes an OS user name; got ${JSON.stringify(targetUserName)}` })
    }
    if (targetUserName === "root") {
      return yield* new UsageError({
        message: "refused: --user cannot be root for laptop deployment",
      })
    }
    if (targetUserName === sys.paths.user) {
      return yield* new UsageError({
        message: `refused: --user cannot be ${sys.paths.user} (the service account)`,
      })
    }

    const targetUser = yield* sys.lookupUser(targetUserName)
    if (targetUser === undefined) {
      return yield* new UsageError({ message: `could not find OS user ${targetUserName} and its groups on this machine` })
    }
    if (targetUser.uid === 0) {
      return yield* new UsageError({
        message: `refused: ${targetUserName} has uid 0 (root)`,
      })
    }

    const proxyPort = input.proxyPort ?? existingConfig?.proxy_port ?? defaultLaptopProxyPort
    const vaultPort = input.vaultPort ?? existingConfig?.vault_port ?? defaultLaptopVaultPort
    const uiPort = input.uiPort ?? existingConfig?.ui_port ?? defaultLaptopUiPort
    const portsCheck = validateLaptopPorts({ proxyPort, vaultPort, uiPort })
    if (!portsCheck.ok) return yield* new UsageError({ message: portsCheck.error })

    const rawVaultOrigin = input.vaultOrigin ?? (input.upgrade ? existingConfig?.vault_origin : undefined)
    if (rawVaultOrigin === undefined) {
      return yield* new UsageError({
        message: "--vault-origin is required (or run --upgrade against an existing laptop.json)",
      })
    }
    const vaultOriginCheck =
      mode === "magicdns" ? validateMagicDnsVaultOrigin(rawVaultOrigin) : validateVaultOrigin(rawVaultOrigin)
    if (!vaultOriginCheck.ok) return yield* new UsageError({ message: vaultOriginCheck.error })

    const rawUiOrigin =
      input.uiOrigin ??
      (input.upgrade ? existingConfig?.ui_origin : undefined) ??
      (mode === "magicdns" ? `http://${magicDnsUiHost}:${uiPort}` : undefined)
    if (rawUiOrigin === undefined) {
      return yield* new UsageError({
        message: "--ui-origin is required (or pass --magicdns, or run --upgrade against an existing laptop.json)",
      })
    }
    const uiOriginCheck =
      mode === "magicdns"
        ? validateMagicDnsUiOrigin(rawUiOrigin, uiPort)
        : validateUiOrigin(rawUiOrigin, vaultOriginCheck.host)
    if (!uiOriginCheck.ok) return yield* new UsageError({ message: uiOriginCheck.error })

    if (vaultOriginCheck.port !== vaultPort) {
      warnings.push(
        `Vault origin port (${vaultOriginCheck.port}) differs from --vault-port (${vaultPort}); ensure your routing forwards ${vaultOriginCheck.origin} to port ${vaultPort}.`,
      )
    }
    if (uiOriginCheck.port !== uiPort) {
      warnings.push(
        `UI origin port (${uiOriginCheck.port}) differs from --ui-port (${uiPort}); ensure your routing forwards ${uiOriginCheck.origin} to port ${uiPort}.`,
      )
    }

    const rawTailnetIp = input.tailnetIp ?? existingConfig?.tailnet_ip
    let tailnetIp: string | undefined
    if (rawTailnetIp !== undefined) {
      const checked = validateTailnetIp(rawTailnetIp)
      if (!checked.ok) return yield* new UsageError({ message: checked.error })
      tailnetIp = checked.ip
    }

    if (sys.platform === "darwin" && (vaultPort === 443 || uiPort === 443 || tailnetIp !== undefined)) {
      return yield* new UsageError({
        message: "macOS laptop deployment does not yet support port 443 or --tailnet-ip binding (use unprivileged ports >= 1024 and loopback until launchd multi-socket activation is wired)",
      })
    }

    if (input.bundle === undefined || input.bundle.trim() === "") {
      return yield* new UsageError({ message: "--bundle <dir> is required (containing scro-proxy and scro-gate)" })
    }
    const resolvedBundle = yield* Effect.promise(() =>
      resolveBundle(input.bundle ?? "", (manifestPath) =>
        Effect.runPromise(sys.checkSourceBinary(manifestPath, targetUser)),
      ),
    )
    if (typeof resolvedBundle === "string") {
      return yield* new UsageError({ message: `refused: ${resolvedBundle}` })
    }

    const proxySrcErr = yield* sys.checkSourceBinary(resolvedBundle.proxySrc, targetUser)
    if (proxySrcErr !== undefined) return yield* new UsageError({ message: `refused: ${proxySrcErr}` })
    const gateSrcErr = yield* sys.checkSourceBinary(resolvedBundle.gateSrc, targetUser)
    if (gateSrcErr !== undefined) return yield* new UsageError({ message: `refused: ${gateSrcErr}` })

    let gateRuntimePath: string | undefined
    if (resolvedBundle.gateKind === "entry") {
      const explicitRuntime =
        input.gateRuntime !== undefined && input.gateRuntime.trim() !== ""
          ? input.gateRuntime.trim()
          : input.upgrade && existingConfig?.gate_runtime !== undefined && existingConfig.gate_runtime.trim() !== ""
            ? existingConfig.gate_runtime.trim()
            : undefined
      if (explicitRuntime !== undefined) {
        const runtimeErr = yield* checkRuntimeRootOwned(sys, explicitRuntime, targetUser)
        if (runtimeErr !== undefined) return yield* new UsageError({ message: `refused: ${runtimeErr}` })
        if (sys.probeNodeRuntime !== undefined) {
          const probed = yield* sys.probeNodeRuntime(explicitRuntime)
          if (probed === undefined) {
            return yield* new UsageError({
              message: `refused: --gate-runtime ${explicitRuntime} did not report a Node ${minGateNodeMajor}+ version`,
            })
          }
          if (probed.major < minGateNodeMajor) {
            return yield* new UsageError({
              message: `refused: --gate-runtime ${explicitRuntime} is Node ${probed.version}; Node ${minGateNodeMajor}+ is required`,
            })
          }
        }
        gateRuntimePath = explicitRuntime
      } else {
        gateRuntimePath = yield* autoDetectGateRuntime(sys, targetUser)
      }
    }

    // State-version preflight: refuse downgrade BEFORE creating users, writing files, or touching running services.
    yield* checkStateVersionPreflight(sys, resolvedBundle.maxStateVersion)

    // Pre-read and validate BOTH TLS pairs (and run Tailscale cert issuance) BEFORE touching any destination file or service.
    const nowMs = Date.parse(sys.nowIso())
    const effectiveNowMs = Number.isFinite(nowMs) ? nowMs : Date.now()
    const legacyVaultCertPath = join(sys.paths.tlsDir, "vault.crt")
    const legacyVaultKeyPath = join(sys.paths.tlsDir, "vault.key")
    const legacyUiCertPath = join(sys.paths.tlsDir, "ui.crt")
    const legacyUiKeyPath = join(sys.paths.tlsDir, "ui.key")
    const migratedLegacyTlsFiles: Array<string> = []

    let pendingVaultTls: TlsPairContent | undefined
    const hasVaultCertFlag = input.vaultTlsCert !== undefined && input.vaultTlsKey !== undefined
    if (hasVaultCertFlag) {
      pendingVaultTls = yield* readAndValidateTlsPairFiles(
        sys,
        input.vaultTlsCert ?? "",
        input.vaultTlsKey ?? "",
        targetUser,
        "vault",
      )
    } else {
      const haveCurrentVaultCert = yield* Effect.promise(() => pathExists(sys.paths.vaultTlsCertPath))
      const haveCurrentVaultKey = yield* Effect.promise(() => pathExists(sys.paths.vaultTlsKeyPath))
      const haveLegacyVaultCert =
        !haveCurrentVaultCert && input.upgrade && (yield* Effect.promise(() => pathExists(legacyVaultCertPath)))
      const haveLegacyVaultKey =
        !haveCurrentVaultKey && input.upgrade && (yield* Effect.promise(() => pathExists(legacyVaultKeyPath)))
      const haveVaultCert = haveCurrentVaultCert || haveLegacyVaultCert
      const haveVaultKey = haveCurrentVaultKey || haveLegacyVaultKey
      const activeVaultCertPath = haveCurrentVaultCert ? sys.paths.vaultTlsCertPath : legacyVaultCertPath
      const activeVaultKeyPath = haveCurrentVaultKey ? sys.paths.vaultTlsKeyPath : legacyVaultKeyPath
      let existingCertExpiring = false
      if (haveVaultCert && haveVaultKey && mode === "magicdns") {
        const existingCertPem = yield* sys.readTextFile(activeVaultCertPath)
        if (existingCertPem !== undefined) {
          existingCertExpiring = isCertExpiringSoon(existingCertPem, effectiveNowMs)
        }
      }
      const needsMagicDnsIssue =
        mode === "magicdns" &&
        (!haveVaultCert || !haveVaultKey || input.renewCert === true || input.upgrade === true || existingCertExpiring)
      if (needsMagicDnsIssue) {
        const issued = yield* sys
          .issueTailscaleCert(vaultOriginCheck.host)
          .pipe(Effect.mapError((m) => new UsageError({ message: `could not issue Tailscale TLS cert for ${vaultOriginCheck.host}: ${m}` })))
        const pairErr = validateTlsPairPem(issued.certPem, issued.keyPem, "vault")
        if (pairErr !== undefined) return yield* new UsageError({ message: `refused ${pairErr}` })
        pendingVaultTls = issued
      } else if (!haveVaultCert || !haveVaultKey) {
        return yield* new UsageError({
          message: `missing vault TLS certificate or key: pass --vault-tls-cert and --vault-tls-key or stage ${sys.paths.vaultTlsCertPath} and ${sys.paths.vaultTlsKeyPath} first`,
        })
      } else if (haveLegacyVaultCert && haveLegacyVaultKey) {
        // Seamlessly migrate legacy flat tls/vault.{crt,key} into versioned tls/vault-current/{cert,key}.pem.
        const certPem = yield* sys.readRegularNoFollow(activeVaultCertPath).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not read existing vault TLS certificate at ${activeVaultCertPath}: ${m}` })),
        )
        const keyPem = yield* sys.readRegularNoFollow(activeVaultKeyPath).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not read existing vault TLS private key at ${activeVaultKeyPath}: ${m}` })),
        )
        const pairErr = validateTlsPairPem(certPem, keyPem, "vault")
        if (pairErr !== undefined) return yield* new UsageError({ message: `refused existing ${pairErr}` })
        pendingVaultTls = { certPem, keyPem }
        migratedLegacyTlsFiles.push(activeVaultCertPath, activeVaultKeyPath)
      }
    }

    let pendingUiTls: TlsPairContent | undefined
    let uiTlsCertForReadiness: string | undefined
    if (mode === "two-domain") {
      if (input.uiTlsCert !== undefined && input.uiTlsKey !== undefined) {
        pendingUiTls = yield* readAndValidateTlsPairFiles(sys, input.uiTlsCert, input.uiTlsKey, targetUser, "UI")
        uiTlsCertForReadiness = pendingUiTls.certPem
      } else {
        const haveCurrentUiCert = yield* Effect.promise(() => pathExists(sys.paths.uiTlsCertPath))
        const haveCurrentUiKey = yield* Effect.promise(() => pathExists(sys.paths.uiTlsKeyPath))
        const haveLegacyUiCert =
          !haveCurrentUiCert && input.upgrade && (yield* Effect.promise(() => pathExists(legacyUiCertPath)))
        const haveLegacyUiKey =
          !haveCurrentUiKey && input.upgrade && (yield* Effect.promise(() => pathExists(legacyUiKeyPath)))
        if (haveCurrentUiCert && haveCurrentUiKey) {
          uiTlsCertForReadiness = yield* sys.readTextFile(sys.paths.uiTlsCertPath)
        } else if (haveLegacyUiCert && haveLegacyUiKey) {
          const certPem = yield* sys.readRegularNoFollow(legacyUiCertPath).pipe(
            Effect.mapError((m) => new UsageError({ message: `could not read existing UI TLS certificate at ${legacyUiCertPath}: ${m}` })),
          )
          const keyPem = yield* sys.readRegularNoFollow(legacyUiKeyPath).pipe(
            Effect.mapError((m) => new UsageError({ message: `could not read existing UI TLS private key at ${legacyUiKeyPath}: ${m}` })),
          )
          const pairErr = validateTlsPairPem(certPem, keyPem, "UI")
          if (pairErr !== undefined) return yield* new UsageError({ message: `refused existing ${pairErr}` })
          pendingUiTls = { certPem, keyPem }
          uiTlsCertForReadiness = certPem
          migratedLegacyTlsFiles.push(legacyUiCertPath, legacyUiKeyPath)
        } else {
          return yield* new UsageError({
            message: `missing UI TLS certificate or key: pass --ui-tls-cert and --ui-tls-key or stage ${sys.paths.uiTlsCertPath} and ${sys.paths.uiTlsKeyPath} first`,
          })
        }
      }
    }

    yield* acquireSystemLock(sys.paths.baseDir, sys.ensureRootDir, "laptop deployment setup")

    const serviceUser = yield* ensureSystemUser({
      platform: sys.platform,
      user: sys.paths.user,
      run: sys.run,
      lookupUser: sys.lookupUser,
    })
    if (targetUser.uid === serviceUser.uid) {
      return yield* new UsageError({
        message: `refused: ${targetUserName} shares uid ${targetUser.uid} with the service user ${sys.paths.user}`,
      })
    }
    const owner: FileOwner = { uid: serviceUser.uid, gid: serviceUser.gid }
    const rootOwner: FileOwner = { uid: 0, gid: 0 }

    // Create 0700 _scro/scro-owned directories before inspecting seam secret or staging TLS.
    for (const dir of [sys.paths.proxyDataDir, sys.paths.gateDataDir, sys.paths.runDir, sys.paths.tlsDir]) {
      yield* sys.mkdirOwned(dir, 0o700, owner).pipe(Effect.mapError((m) => new UsageError({ message: m })))
    }

    // Validate & preserve existing seam secret on --upgrade; generate fresh on install.
    let seamSecretValue: string
    let seamSecretNeedsWrite = false
    if (input.upgrade) {
      const existingSecret = yield* sys
        .inspectPrivateFile(sys.paths.seamSecretPath, owner, 0o600)
        .pipe(Effect.mapError((m) => new UsageError({ message: `refused existing seam secret: ${m}` })))
      if (existingSecret === undefined || existingSecret.trim().length < 32) {
        seamSecretValue = randomBytes(32).toString("hex")
        seamSecretNeedsWrite = true
      } else {
        seamSecretValue = existingSecret.trim()
      }
    } else {
      seamSecretValue = randomBytes(32).toString("hex")
      seamSecretNeedsWrite = true
    }

    // Prepare root-owned backup dir and single-owner transactional handles for rollback.
    // Re-read laptop.json under the system lock so proxy_sha256 and
    // max_proxy_state_version reflect the authoritative locked installation.
    const lockedExistingConfig = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
    const effectiveExistingConfig = lockedExistingConfig ?? existingConfig
    const sha256Hex = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex")
    let backupDir: string | undefined
    let backupProxySha256: string | undefined
    let backupProxyMaxStateVersion = defaultBundleMaxStateVersion
    const fileBackups: Array<BackupEntry> = []
    const tlsActivations: Array<TlsPairActivationResult> = []
    let gateTreeSwap: GateTreeSwap | undefined
    const renameFn = async (oldPath: string, newPath: string): Promise<void> => {
      if (sys.renamePath !== undefined) {
        await Effect.runPromise(
          sys.renamePath(oldPath, newPath).pipe(Effect.mapError((m) => new Error(m))),
        )
      } else {
        await rename(oldPath, newPath)
      }
    }

    if (input.upgrade) {
      yield* sys.ensureRootDir(sys.paths.baseDir).pipe(
        Effect.mapError((m) => new UsageError({ message: `could not create upgrade backup directory: ${m}` })),
      )
      backupDir = yield* Effect.tryPromise({
        try: async () => {
          const dir = await mkdtemp(join(sys.paths.baseDir, ".upgrade-backup-"))
          await chmod(dir, 0o700)
          return dir
        },
        catch: (error) =>
          new UsageError({ message: `could not create upgrade backup directory: ${error instanceof Error ? error.message : String(error)}` }),
      })

      const snapshotFile = async (filePath: string, mode: number, fileOwner: FileOwner): Promise<BackupEntry> => {
        if (backupDir === undefined) {
          const entry: BackupEntry = { path: filePath, existed: false, mode, owner: fileOwner }
          fileBackups.push(entry)
          return entry
        }
        const existed = await pathExists(filePath)
        if (!existed) {
          const entry: BackupEntry = { path: filePath, existed: false, mode, owner: fileOwner }
          fileBackups.push(entry)
          return entry
        }
        const backupFile = join(backupDir, `bak-${randomBytes(6).toString("hex")}`)
        await copyFile(filePath, backupFile)
        await chmod(backupFile, 0o600)
        const entry: BackupEntry = { path: filePath, existed: true, backupFile, mode, owner: fileOwner }
        fileBackups.push(entry)
        return entry
      }

      backupProxySha256 = yield* Effect.tryPromise({
        try: async () => {
          const proxyEntry = await snapshotFile(sys.paths.proxyBinaryPath, 0o755, rootOwner)
          const archivedProxySha =
            proxyEntry.existed && proxyEntry.backupFile !== undefined
              ? sha256Hex(await readFile(proxyEntry.backupFile))
              : undefined
          await snapshotFile(sys.paths.gateBinaryPath, 0o755, rootOwner)
          const unitPaths = [
            sys.paths.proxyServicePath,
            sys.paths.gateServicePath,
            sys.paths.proxyProxySocketUnitPath,
            sys.paths.proxyVaultSocketUnitPath,
            sys.paths.proxyFetchSocketUnitPath,
            sys.paths.gateUiSocketUnitPath,
            sys.paths.gateSeamSocketUnitPath,
            sys.paths.tmpfilesPath,
          ]
          for (const unitPath of unitPaths) {
            if (unitPath !== undefined) await snapshotFile(unitPath, 0o644, rootOwner)
          }
          return archivedProxySha
        },
        catch: (error) =>
          new UsageError({ message: `could not snapshot existing laptop deployment: ${error instanceof Error ? error.message : String(error)}` }),
      })

      const recordedProxySha = effectiveExistingConfig?.proxy_sha256
      const recordedMaxState = effectiveExistingConfig?.max_proxy_state_version
      const proxyDigestVerified =
        recordedProxySha !== undefined &&
        backupProxySha256 !== undefined &&
        backupProxySha256 === recordedProxySha
      backupProxyMaxStateVersion =
        proxyDigestVerified && recordedMaxState !== undefined
          ? recordedMaxState
          : recordedMaxState !== undefined
            ? Math.min(recordedMaxState, defaultBundleMaxStateVersion)
            : defaultBundleMaxStateVersion

      yield* sys
        .writeOwnedJson(
          join(backupDir, "backup-meta.json"),
          {
            version: 1,
            max_proxy_state_version: backupProxyMaxStateVersion,
            ...(backupProxySha256 === undefined ? {} : { proxy_sha256: backupProxySha256 }),
            ...(recordedProxySha === undefined ? {} : { recorded_proxy_sha256: recordedProxySha }),
            proxy_sha256_verified: proxyDigestVerified,
            incoming_max_state_version: resolvedBundle.maxStateVersion,
            created_at: sys.nowIso(),
          },
          0o600,
          rootOwner,
        )
        .pipe(Effect.mapError((m) => new UsageError({ message: `could not write upgrade backup metadata: ${m}` })))
    }

    const cleanupBackup = (committed: boolean) =>
      Effect.promise(async () => {
        if (committed) {
          if (gateTreeSwap !== undefined) {
            await gateTreeSwap.commit().catch(() => undefined)
          }
          for (const activation of tlsActivations) {
            await prunePreviousTlsTarget(activation).catch(() => undefined)
          }
          for (const legacyFile of migratedLegacyTlsFiles) {
            await rm(legacyFile, { force: true }).catch(() => undefined)
          }
        } else {
          if (gateTreeSwap !== undefined) {
            await gateTreeSwap.cleanupSnapshots().catch(() => undefined)
          }
          for (const activation of tlsActivations) {
            await rm(activation.stagedDir, { recursive: true, force: true }).catch(() => undefined)
          }
        }
        if (backupDir !== undefined) {
          await rm(backupDir, { recursive: true, force: true }).catch(() => undefined)
        }
      })

    const allLinuxUnits = [
      "scro-proxy-proxy.socket",
      "scro-proxy-vault.socket",
      "scro-proxy-fetch.socket",
      "scro-proxy.service",
      "scro-gate-ui.socket",
      "scro-gate-seam.socket",
      "scro-gate.service",
    ] as const

    const quiesceAllServices = (context: string): Effect.Effect<ReadonlyArray<string>> =>
      Effect.gen(function* () {
        const failures: Array<string> = []
        if (sys.platform === "darwin") {
          for (const label of ["system/dev.scro.proxy", "system/dev.scro.gate"]) {
            const unloadRes = yield* Effect.result(unloadLaunchdJob(sys.run, label))
            if (unloadRes._tag === "Failure") {
              failures.push(`unload ${label} failed: ${unloadRes.failure.message}`)
            }
          }
        } else {
          const stopRes = yield* Effect.result(stopAndVerifySystemdUnits(sys.run, allLinuxUnits, context))
          if (stopRes._tag === "Failure") {
            failures.push(stopRes.failure.message)
          }
        }
        return failures
      })

    const restoreTlsPairs = (options?: { readonly keepStaged?: boolean | undefined }) =>
      Effect.gen(function* () {
        const failures: Array<string> = []
        for (const activation of [...tlsActivations].reverse()) {
          const res = yield* Effect.result(
            sys.restoreTlsPair !== undefined
              ? sys.restoreTlsPair(activation, options)
              : Effect.tryPromise({
                  try: () => restoreTlsPairSymlink(activation, options),
                  catch: (error) => (error instanceof Error ? error.message : String(error)),
                }),
          )
          if (res._tag === "Failure") {
            failures.push(`TLS symlink rollback for ${activation.currentLinkPath} failed: ${res.failure}`)
          }
        }
        return failures
      })

    type VerifiedBackupCeiling =
      | {
          readonly ok: true
          readonly maxStateVersion: number
          readonly expectedProxySha256?: string | undefined
          readonly unverifiedReason?: string | undefined
        }
      | { readonly ok: false; readonly reason: string }

    const verifyBackupProxyCeiling = (): Effect.Effect<VerifiedBackupCeiling> =>
      Effect.gen(function* () {
        if (backupDir === undefined) {
          return { ok: false, reason: "upgrade backup directory is missing" }
        }
        const metaPath = join(backupDir, "backup-meta.json")
        const metaRawRes = yield* Effect.result(
          Effect.tryPromise({
            try: () => readRegularNoFollowSafely(metaPath),
            catch: (error) => (error instanceof Error ? error.message : String(error)),
          }),
        )
        if (metaRawRes._tag === "Failure") {
          return { ok: false, reason: `could not read backup metadata at ${metaPath}: ${metaRawRes.failure}` }
        }
        let parsedMeta: unknown
        try {
          parsedMeta = JSON.parse(metaRawRes.success)
        } catch {
          return { ok: false, reason: `backup metadata at ${metaPath} is not valid JSON` }
        }
        if (!isJsonObject(parsedMeta)) {
          return { ok: false, reason: `backup metadata at ${metaPath} must be a JSON object` }
        }
        const rawMetaMax = parsedMeta["max_proxy_state_version"]
        if (typeof rawMetaMax !== "number" || !Number.isSafeInteger(rawMetaMax) || rawMetaMax < 1) {
          return { ok: false, reason: `backup metadata at ${metaPath} has invalid max_proxy_state_version` }
        }
        const rawMetaSha = parsedMeta["proxy_sha256"]
        if (rawMetaSha !== undefined && typeof rawMetaSha !== "string") {
          return { ok: false, reason: `backup metadata at ${metaPath} has invalid proxy_sha256` }
        }

        const proxyEntry = fileBackups.find((e) => e.path === sys.paths.proxyBinaryPath)
        let actualBackupSha: string | undefined
        if (proxyEntry?.existed === true) {
          if (proxyEntry.backupFile === undefined) {
            return { ok: false, reason: "archived scro-proxy backup file path is missing" }
          }
          const backupFile = proxyEntry.backupFile
          const bytesRes = yield* Effect.result(
            Effect.tryPromise({
              try: () => readFile(backupFile),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (bytesRes._tag === "Failure") {
            return { ok: false, reason: `could not read archived scro-proxy binary at ${backupFile}: ${bytesRes.failure}` }
          }
          actualBackupSha = sha256Hex(bytesRes.success)
          if (rawMetaSha === undefined || actualBackupSha !== rawMetaSha) {
            return {
              ok: false,
              reason: `archived scro-proxy binary SHA-256 (${actualBackupSha}) does not match backup-meta.json proxy_sha256 (${rawMetaSha ?? "missing"})`,
            }
          }
        }

        const currentConfig = yield* Effect.promise(() => readLaptopConfig(sys.paths.configPath))
        const configProxySha = currentConfig?.proxy_sha256
        const configMaxState = currentConfig?.max_proxy_state_version
        if (
          actualBackupSha !== undefined &&
          configProxySha !== undefined &&
          actualBackupSha === configProxySha &&
          configMaxState !== undefined
        ) {
          return {
            ok: true,
            maxStateVersion: Math.min(rawMetaMax, configMaxState),
            expectedProxySha256: actualBackupSha,
          }
        }

        const unverifiedReason =
          actualBackupSha === undefined
            ? "no archived scro-proxy binary"
            : configProxySha === undefined
              ? "laptop.json lacks proxy_sha256"
              : `archived scro-proxy SHA-256 (${actualBackupSha}) disagrees with laptop.json proxy_sha256 (${configProxySha})`
        return {
          ok: true,
          maxStateVersion: Math.min(rawMetaMax, defaultBundleMaxStateVersion),
          ...(actualBackupSha === undefined ? {} : { expectedProxySha256: actualBackupSha }),
          unverifiedReason,
        }
      })

    const restoreUpgradeBackup = (expectedProxySha256?: string | undefined): Effect.Effect<ReadonlyArray<string>> =>
      Effect.gen(function* () {
        if (!input.upgrade) return []
        const rollbackFailures: Array<string> = []
        if (gateTreeSwap !== undefined) {
          const swap = gateTreeSwap
          const swapRes = yield* Effect.result(
            Effect.tryPromise({
              try: () => swap.rollback(renameFn, { keepBackup: true }),
              catch: (error) => (error instanceof Error ? error.message : String(error)),
            }),
          )
          if (swapRes._tag === "Failure") {
            rollbackFailures.push(`gate tree rollback failed: ${swapRes.failure}`)
          }
        }
        rollbackFailures.push(...(yield* restoreTlsPairs({ keepStaged: true })))
        for (const entry of fileBackups) {
          if (!entry.existed) {
            const rmRes = yield* Effect.result(
              Effect.tryPromise({
                try: () => rm(entry.path, { force: true }),
                catch: (error) => (error instanceof Error ? error.message : String(error)),
              }),
            )
            if (rmRes._tag === "Failure") {
              rollbackFailures.push(`remove ${entry.path} failed: ${rmRes.failure}`)
            }
          } else if (entry.backupFile === undefined) {
            rollbackFailures.push(`restore ${entry.path} failed: backup file path is missing`)
          } else {
            const backupFile = entry.backupFile
            const readRes = yield* Effect.result(
              Effect.tryPromise({
                try: () => readFile(backupFile),
                catch: (error) => (error instanceof Error ? error.message : String(error)),
              }),
            )
            if (readRes._tag === "Failure") {
              rollbackFailures.push(`read backup for ${entry.path} failed: ${readRes.failure}`)
              continue
            }
            if (
              entry.path === sys.paths.proxyBinaryPath &&
              expectedProxySha256 !== undefined &&
              sha256Hex(readRes.success) !== expectedProxySha256
            ) {
              rollbackFailures.push(
                `restore ${entry.path} failed: archived binary SHA-256 changed before restore`,
              )
              continue
            }
            const writeRes = yield* Effect.result(sys.writeOwnedBytes(entry.path, readRes.success, entry.mode, entry.owner))
            if (writeRes._tag === "Failure") {
              rollbackFailures.push(`restore ${entry.path} failed: ${writeRes.failure}`)
            }
          }
        }
        // Do not start or restart any service when file, gate-tree, or TLS
        // restoration did not complete cleanly; keep all backups intact.
        if (rollbackFailures.length > 0) {
          return rollbackFailures
        }
        const checkRollbackCmd = (argv: ReadonlyArray<string>) =>
          Effect.map(sys.run(argv), (res) => {
            if (res.code !== 0) {
              const detail = outputOf(res).trim()
              rollbackFailures.push(
                `${argv.join(" ")} exited ${res.code}${detail === "" ? "" : `: ${detail}`}`,
              )
            }
          })
        if (sys.platform === "darwin") {
          yield* checkRollbackCmd(["launchctl", "bootstrap", "system", sys.paths.gateServicePath])
          if (rollbackFailures.length === 0) {
            yield* checkRollbackCmd(["launchctl", "bootstrap", "system", sys.paths.proxyServicePath])
          }
          if (rollbackFailures.length > 0) {
            rollbackFailures.push(...(yield* quiesceAllServices("after failed rollback service restart")))
          }
        } else {
          yield* checkRollbackCmd(["systemctl", "daemon-reload"])
          if (rollbackFailures.length > 0) return rollbackFailures
          for (const socketUnit of [
            "scro-proxy-proxy.socket",
            "scro-proxy-vault.socket",
            "scro-proxy-fetch.socket",
            "scro-gate-ui.socket",
            "scro-gate-seam.socket",
          ]) {
            yield* checkRollbackCmd(["systemctl", "start", socketUnit])
            if (rollbackFailures.length > 0) {
              rollbackFailures.push(...(yield* quiesceAllServices("after failed rollback socket restore")))
              return rollbackFailures
            }
          }
          yield* checkRollbackCmd(["systemctl", "restart", "scro-gate.service"])
          if (rollbackFailures.length === 0) {
            yield* checkRollbackCmd(["systemctl", "restart", "scro-proxy.service"])
          }
          if (rollbackFailures.length > 0) {
            rollbackFailures.push(...(yield* quiesceAllServices("after failed rollback service restart")))
          }
        }
        return rollbackFailures
      })

    const teardownFreshInstall = (): Effect.Effect<ReadonlyArray<string>> =>
      Effect.gen(function* () {
        const stopFailures = yield* quiesceAllServices("during fresh-install teardown")
        if (stopFailures.length > 0) {
          return stopFailures
        }
        if (sys.platform === "darwin") {
          for (const p of [sys.paths.proxyServicePath, sys.paths.gateServicePath, sys.paths.proxyLogPath, sys.paths.gateLogPath]) {
            if (p !== undefined) yield* Effect.promise(() => rm(p, { force: true }).catch(() => undefined))
          }
        } else {
          yield* sys.run(["systemctl", "disable", ...allLinuxUnits])
          for (const unitPath of [
            sys.paths.proxyProxySocketUnitPath,
            sys.paths.proxyVaultSocketUnitPath,
            sys.paths.proxyFetchSocketUnitPath,
            sys.paths.proxyServicePath,
            sys.paths.gateUiSocketUnitPath,
            sys.paths.gateSeamSocketUnitPath,
            sys.paths.gateServicePath,
            sys.paths.tmpfilesPath,
          ]) {
            if (unitPath !== undefined) {
              yield* Effect.promise(() => rm(unitPath, { force: true }).catch(() => undefined))
            }
          }
          yield* sys.run(["systemctl", "daemon-reload"])
        }
        if (gateTreeSwap !== undefined) {
          const swap = gateTreeSwap
          yield* Effect.promise(() => swap.rollback(renameFn).catch(() => undefined))
        }
        yield* restoreTlsPairs()
        return []
      })

    let stoppedProxyForUpgrade = false
    let proxyBinaryReplaced = false
    let incomingProxyStarted = false

    // Stage binaries, seam secret, TLS pairs, and units inside one rollback-protected block.
    const commitUpgrade = Effect.gen(function* () {
      // On --upgrade, stop scro-proxy (and its triggering systemd sockets on Linux)
      // first under the system lock and re-verify state.json while quiescent so a
      // concurrent schema migration can never activate or start an older binary.
      if (input.upgrade) {
        if (sys.platform === "darwin") {
          yield* unloadLaunchdJob(sys.run, "system/dev.scro.proxy")
        } else {
          const proxyUnits = [
            "scro-proxy-proxy.socket",
            "scro-proxy-vault.socket",
            "scro-proxy-fetch.socket",
            "scro-proxy.service",
          ]
          yield* stopAndVerifySystemdUnits(sys.run, proxyUnits, "before upgrade")
        }
        stoppedProxyForUpgrade = true
        yield* checkStateVersionPreflight(sys, resolvedBundle.maxStateVersion)
      }

      yield* sys.ensureRootDir(sys.paths.installDir).pipe(Effect.mapError((m) => new UsageError({ message: m })))
      proxyBinaryReplaced = true
      yield* sys.copyBinary(resolvedBundle.proxySrc, sys.paths.proxyBinaryPath, targetUser).pipe(
        Effect.mapError((m) => new UsageError({ message: `could not install ${sys.paths.proxyBinaryPath}: ${m}` })),
      )

      let gateBinaryPath: string
      let gateArgs: ReadonlyArray<string> | undefined
      let gateEntryShaTarget: string
      if (resolvedBundle.gateKind === "binary") {
        yield* sys.copyBinary(resolvedBundle.gateSrc, sys.paths.gateBinaryPath, targetUser).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not install ${sys.paths.gateBinaryPath}: ${m}` })),
        )
        gateBinaryPath = sys.paths.gateBinaryPath
        gateEntryShaTarget = sys.paths.gateBinaryPath
      } else {
        const swap = new GateTreeSwap(sys.paths.installDir)
        gateTreeSwap = swap
        if (resolvedBundle.gateRootDir !== undefined) {
          swap.markStaged()
          yield* stageAssetTree(sys, resolvedBundle.gateRootDir, swap.nextDir, targetUser)
          yield* Effect.tryPromise({
            try: () => swap.backupExisting(input.upgrade, renameFn),
            catch: (error) =>
              new UsageError({
                message: `could not move previous gate tree to backup: ${error instanceof Error ? error.message : String(error)}`,
              }),
          })
          yield* Effect.tryPromise({
            try: () => swap.activate(renameFn),
            catch: (error) =>
              new UsageError({
                message: `could not activate staged gate tree: ${error instanceof Error ? error.message : String(error)}`,
              }),
          })
        }
        const stagedEntry = join(swap.liveDir, "dist", "server", "server.js")
        if (gateRuntimePath === undefined) {
          return yield* new UsageError({ message: "--gate-runtime is required for gate/dist/server/server.js bundles" })
        }
        gateBinaryPath = gateRuntimePath
        gateArgs = [stagedEntry]
        gateEntryShaTarget = stagedEntry
      }

      const proxySha = yield* sys.fileSha256(sys.paths.proxyBinaryPath)
      const gateSha = yield* sys.fileSha256(gateEntryShaTarget)
      if (proxySha === undefined || gateSha === undefined) {
        return yield* new UsageError({ message: "could not hash staged laptop deployment binaries" })
      }

      if (seamSecretNeedsWrite) {
        yield* sys.writeOwnedFile(sys.paths.seamSecretPath, `${seamSecretValue}\n`, 0o600, owner).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not write seam secret: ${m}` })),
        )
      }

      // Atomically activate validated TLS pairs via single-reference symlink flip.
      // Always keep the prior version directory until cold-start readiness passes so
      // both upgrade rollback and fresh-install teardown can flip back without dangling links.
      if (pendingVaultTls !== undefined) {
        const activation = yield* sys
          .writeTlsPair({
            certPath: sys.paths.vaultTlsCertPath,
            keyPath: sys.paths.vaultTlsKeyPath,
            certPem: pendingVaultTls.certPem,
            keyPem: pendingVaultTls.keyPem,
            owner,
            keepPrevious: true,
          })
          .pipe(Effect.mapError((m) => new UsageError({ message: `could not stage vault TLS pair: ${m}` })))
        tlsActivations.push(activation)
      }
      if (pendingUiTls !== undefined) {
        const activation = yield* sys
          .writeTlsPair({
            certPath: sys.paths.uiTlsCertPath,
            keyPath: sys.paths.uiTlsKeyPath,
            certPem: pendingUiTls.certPem,
            keyPem: pendingUiTls.keyPem,
            owner,
            keepPrevious: true,
          })
          .pipe(Effect.mapError((m) => new UsageError({ message: `could not stage UI TLS pair: ${m}` })))
        tlsActivations.push(activation)
      }

      if (mode === "magicdns") {
        const loopbackOk = yield* sys.resolvesLoopback(magicDnsUiHost)
        if (!loopbackOk) {
          warnings.push(
            `${magicDnsUiHost} does not resolve to loopback on this host. Add this line to /etc/hosts: 127.0.0.1 ${magicDnsUiHost}`,
          )
        }
      }

      // Best-effort Time Machine exclusion on macOS data dirs (laptop-mode.md §5).
      if (sys.platform === "darwin") {
        for (const dir of [sys.paths.proxyDataDir, sys.paths.gateDataDir]) {
          const tmRes = yield* sys.run(["tmutil", "addexclusion", dir])
          if (tmRes.code !== 0) {
            warnings.push(`Could not exclude ${dir} from Time Machine (tmutil exited ${tmRes.code}).`)
          }
        }
      }

      const proxyServiceInput = {
        user: serviceUser.name,
        group: serviceUser.group,
        proxyBinaryPath: sys.paths.proxyBinaryPath,
        proxyDataDir: sys.paths.proxyDataDir,
        runDir: sys.paths.runDir,
        gateSeamSocketPath: sys.paths.gateSeamSocketPath,
        proxyFetchSocketPath: sys.paths.proxyFetchSocketPath,
        seamSecretPath: sys.paths.seamSecretPath,
        vaultTlsCertPath: sys.paths.vaultTlsCertPath,
        vaultTlsKeyPath: sys.paths.vaultTlsKeyPath,
        vaultOrigin: vaultOriginCheck.origin,
        uiOrigin: uiOriginCheck.origin,
        proxyPort,
        vaultPort,
        uiPort,
        tailnetIp,
        logPath: sys.paths.proxyLogPath,
      }
      const gateServiceInput = {
        user: serviceUser.name,
        group: serviceUser.group,
        gateBinaryPath,
        ...(gateArgs === undefined ? {} : { gateArgs }),
        gateDataDir: sys.paths.gateDataDir,
        runDir: sys.paths.runDir,
        gateSeamSocketPath: sys.paths.gateSeamSocketPath,
        proxyFetchSocketPath: sys.paths.proxyFetchSocketPath,
        seamSecretPath: sys.paths.seamSecretPath,
        uiTlsCertPath: sys.paths.uiTlsCertPath,
        uiTlsKeyPath: sys.paths.uiTlsKeyPath,
        vaultOrigin: vaultOriginCheck.origin,
        uiOrigin: uiOriginCheck.origin,
        uiPort,
        mode,
        ...(resolvedBundle.version === undefined ? {} : { version: resolvedBundle.version }),
        logPath: sys.paths.gateLogPath,
      }

      // Write systemd/tmpfiles/launchd units and start/restart services cleanly.
      if (sys.platform === "darwin") {
        yield* prepareDarwinLog(sys, sys.paths.proxyLogPath, serviceUser)
        yield* prepareDarwinLog(sys, sys.paths.gateLogPath, serviceUser)
        yield* sys.ensureRootDir(dirname(sys.paths.proxyServicePath)).pipe(Effect.mapError((m) => new UsageError({ message: m })))
        yield* sys.writeRootFile(sys.paths.proxyServicePath, renderLaptopProxyLaunchDaemon(proxyServiceInput), 0o644).pipe(
          Effect.mapError((m) => new UsageError({ message: `${sys.paths.proxyServicePath} could not be written: ${m}` })),
        )
        yield* sys.writeRootFile(sys.paths.gateServicePath, renderLaptopGateLaunchDaemon(gateServiceInput), 0o644).pipe(
          Effect.mapError((m) => new UsageError({ message: `${sys.paths.gateServicePath} could not be written: ${m}` })),
        )
        yield* unloadLaunchdJob(sys.run, "system/dev.scro.proxy")
        yield* unloadLaunchdJob(sys.run, "system/dev.scro.gate")
        yield* runOrFail(sys.run, ["launchctl", "bootstrap", "system", sys.paths.gateServicePath])
        incomingProxyStarted = true
        yield* runOrFail(sys.run, ["launchctl", "bootstrap", "system", sys.paths.proxyServicePath])
      } else {
        const ipv6 = yield* sys.canBindIPv6()
        const proxySockets = renderLaptopProxySockets({
          user: serviceUser.name,
          group: serviceUser.group,
          proxyPort,
          vaultPort,
          fetchSocketPath: sys.paths.proxyFetchSocketPath,
          tailnetIp,
          ipv6,
        })
        const gateSockets = renderLaptopGateSockets({
          user: serviceUser.name,
          group: serviceUser.group,
          uiPort,
          seamSocketPath: sys.paths.gateSeamSocketPath,
          mode,
          tailnetIp,
          ipv6,
        })
        const tmpfilesPath = sys.paths.tmpfilesPath
        if (tmpfilesPath !== undefined) {
          yield* sys.ensureRootDir(dirname(tmpfilesPath)).pipe(Effect.mapError((m) => new UsageError({ message: m })))
          yield* sys
            .writeRootFile(
              tmpfilesPath,
              renderLaptopTmpfiles({ runDir: sys.paths.runDir, user: serviceUser.name, group: serviceUser.group }),
              0o644,
            )
            .pipe(Effect.mapError((m) => new UsageError({ message: `${tmpfilesPath} could not be written: ${m}` })))
          const tmpRes = yield* sys.run(["systemd-tmpfiles", "--create", tmpfilesPath])
          if (tmpRes.code !== 0) {
            warnings.push(`Could not run systemd-tmpfiles --create ${tmpfilesPath} (${tmpRes.code}): ${outputOf(tmpRes)}`)
          }
        }

        const unitWrites: ReadonlyArray<readonly [string | undefined, string]> = [
          [sys.paths.proxyProxySocketUnitPath, proxySockets.proxy.content],
          [sys.paths.proxyVaultSocketUnitPath, proxySockets.vault.content],
          [sys.paths.proxyFetchSocketUnitPath, proxySockets.fetch.content],
          [sys.paths.proxyServicePath, renderLaptopProxyService(proxyServiceInput)],
          [sys.paths.gateUiSocketUnitPath, gateSockets.ui.content],
          [sys.paths.gateSeamSocketUnitPath, gateSockets.seam.content],
          [sys.paths.gateServicePath, renderLaptopGateService(gateServiceInput)],
        ]
        const socketChanged: Array<string> = []
        const socketPairs: ReadonlyArray<readonly [string | undefined, RenderedUnitRef]> = [
          [sys.paths.proxyProxySocketUnitPath, proxySockets.proxy],
          [sys.paths.proxyVaultSocketUnitPath, proxySockets.vault],
          [sys.paths.proxyFetchSocketUnitPath, proxySockets.fetch],
          [sys.paths.gateUiSocketUnitPath, gateSockets.ui],
          [sys.paths.gateSeamSocketUnitPath, gateSockets.seam],
        ]
        for (const [path, unit] of socketPairs) {
          if (path === undefined) continue
          const existing = yield* sys.readTextFile(path)
          if (existing !== unit.content) socketChanged.push(unit.filename)
        }
        for (const [path, content] of unitWrites) {
          if (path === undefined) continue
          yield* sys.ensureRootDir(dirname(path)).pipe(Effect.mapError((m) => new UsageError({ message: m })))
          yield* sys.writeRootFile(path, content, 0o644).pipe(
            Effect.mapError((m) => new UsageError({ message: `${path} could not be written: ${m}` })),
          )
        }
        yield* runOrFail(sys.run, ["systemctl", "daemon-reload"])
        const socketUnits = [
          proxySockets.proxy.filename,
          proxySockets.vault.filename,
          proxySockets.fetch.filename,
          gateSockets.ui.filename,
          gateSockets.seam.filename,
        ]
        if (input.upgrade || socketChanged.length > 0) {
          yield* stopAndVerifySystemdUnits(
            sys.run,
            ["scro-proxy.service", "scro-gate.service", ...socketChanged],
            "before restarting services",
          )
        }
        // Starting any proxy activation socket can socket-activate the newly
        // staged scro-proxy binary immediately, so mark incomingProxyStarted
        // before enabling/starting sockets.
        incomingProxyStarted = true
        for (const socketUnit of socketUnits) {
          yield* startSystemdUnit(sys.run, ["systemctl"], socketUnit)
        }
        yield* runOrFail(sys.run, ["systemctl", "enable", "scro-gate.service"])
        yield* runOrFail(sys.run, ["systemctl", "restart", "scro-gate.service"])
        yield* runOrFail(sys.run, ["systemctl", "enable", "scro-proxy.service"])
        yield* runOrFail(sys.run, ["systemctl", "restart", "scro-proxy.service"])
      }

      const readiness = yield* sys.awaitServicesReady({
        mode,
        proxyPort,
        uiPort,
        uiHost: uiOriginCheck.host,
        gateSeamSocketPath: sys.paths.gateSeamSocketPath,
        seamSecret: seamSecretValue,
        ...(uiTlsCertForReadiness === undefined ? {} : { uiTlsCertPem: uiTlsCertForReadiness }),
      })
      if (!readiness.ok) {
        return yield* new UsageError({
          message: `laptop deployment services failed cold-start readiness: ${formatReadinessFailure(readiness)}`,
        })
      }

      return { proxySha, gateSha }
    })

    const { proxySha, gateSha } = yield* commitUpgrade.pipe(
      Effect.catch((err) =>
        Effect.gen(function* () {
          if (!input.upgrade) {
            const teardownFailures = yield* teardownFreshInstall()
            if (teardownFailures.length > 0) {
              return yield* new UsageError({
                message: `${err.message}; fresh-install teardown could not stop services (${teardownFailures.join("; ")})`,
              })
            }
            yield* cleanupBackup(false)
            return yield* err
          }
          if (!stoppedProxyForUpgrade) {
            yield* cleanupBackup(false)
            return yield* err
          }

          // Quiesce services and activation sockets BEFORE inspecting final
          // state.json or restoring TLS symlinks, gate assets, binaries, or units.
          const quiesceFailures = yield* quiesceAllServices("before upgrade rollback")
          const retainedPath = backupDir ?? sys.paths.baseDir
          if (quiesceFailures.length > 0) {
            return yield* new UsageError({
              message: `${err.message}; could not quiesce services before rollback (${quiesceFailures.join("; ")}); backup snapshots retained at ${retainedPath}`,
            })
          }

          let expectedProxySha256: string | undefined
          if (proxyBinaryReplaced || incomingProxyStarted) {
            const verifiedBackup = yield* verifyBackupProxyCeiling()
            if (!verifiedBackup.ok) {
              return yield* new UsageError({
                message: `${err.message}; could not verify backup proxy binary before rollback (${verifiedBackup.reason}); refused to restore or start services. Kept all backup snapshots at ${retainedPath}`,
              })
            }
            expectedProxySha256 = verifiedBackup.expectedProxySha256

            const postState = yield* readStateJsonVersion(sys)
            if (postState.status === "ok" && postState.version > verifiedBackup.maxStateVersion) {
              const digestDetail =
                verifiedBackup.unverifiedReason === undefined ? "" : ` (${verifiedBackup.unverifiedReason})`
              return yield* new UsageError({
                message: `${err.message}; vault state at ${postState.statePath} is version ${postState.version}, which exceeds the backup proxy max_proxy_state_version (${verifiedBackup.maxStateVersion})${digestDetail}; refused to restore or start the incompatible older proxy binary. Retained the state-compatible proxy binary with services stopped and kept all backup snapshots at ${retainedPath}`,
              })
            }
            if (postState.status === "invalid") {
              return yield* new UsageError({
                message: `${err.message}; could not verify vault state compatibility before rollback (${postState.reason}); refused to restore or start the older proxy binary. Left services stopped and kept all backup snapshots at ${retainedPath}`,
              })
            }
          }

          const rollbackFailures = yield* restoreUpgradeBackup(expectedProxySha256)
          if (rollbackFailures.length > 0) {
            return yield* new UsageError({
              message: `${err.message}; rollback also encountered errors: ${rollbackFailures.join("; ")}; backup snapshots retained at ${retainedPath}`,
            })
          }

          const restoredMode: LaptopMode = effectiveExistingConfig?.mode ?? mode
          const restoredProxyPort = effectiveExistingConfig?.proxy_port ?? proxyPort
          const restoredUiPort = effectiveExistingConfig?.ui_port ?? uiPort
          let restoredUiHost = uiOriginCheck.host
          if (effectiveExistingConfig?.ui_origin !== undefined) {
            try {
              restoredUiHost = new URL(effectiveExistingConfig.ui_origin).hostname
            } catch {
              restoredUiHost = uiOriginCheck.host
            }
          }
          const restoredUiTlsCertPem =
            restoredMode === "two-domain"
              ? yield* sys.readTextFile(sys.paths.uiTlsCertPath)
              : undefined
          const recoveryReadiness = yield* sys.awaitServicesReady({
            mode: restoredMode,
            proxyPort: restoredProxyPort,
            uiPort: restoredUiPort,
            uiHost: restoredUiHost,
            gateSeamSocketPath: sys.paths.gateSeamSocketPath,
            seamSecret: seamSecretValue,
            ...(restoredUiTlsCertPem === undefined ? {} : { uiTlsCertPem: restoredUiTlsCertPem }),
          })
          if (!recoveryReadiness.ok) {
            return yield* new UsageError({
              message: `${err.message}; restored services failed readiness after rollback: ${formatReadinessFailure(recoveryReadiness)}; backup snapshots retained at ${retainedPath}`,
            })
          }

          yield* cleanupBackup(false)
          return yield* err
        }),
      ),
    )

    yield* cleanupBackup(true)

    // Persist laptop.json / laptop-launch.json ONLY after services pass cold-start readiness.
    const config: LaptopConfig = {
      version: 1,
      mode,
      user: targetUserName,
      ui_origin: uiOriginCheck.origin,
      vault_origin: vaultOriginCheck.origin,
      proxy_port: proxyPort,
      vault_port: vaultPort,
      ui_port: uiPort,
      ...(tailnetIp === undefined ? {} : { tailnet_ip: tailnetIp }),
      ...(gateRuntimePath === undefined ? {} : { gate_runtime: gateRuntimePath }),
      max_proxy_state_version: resolvedBundle.maxStateVersion,
      proxy_sha256: proxySha,
      proxy_binary_sha256: proxySha,
      gate_entry_sha256: gateSha,
      installed_at: sys.nowIso(),
    }
    const legacyDefaultCaPath = join(sys.paths.baseDir, "ca.pem")
    const canonicalDefaultCaPath = join(sys.paths.proxyDataDir, "ca.pem")
    const migratedExistingCaPath =
      existingLaunchConfig?.ca_path === legacyDefaultCaPath
        ? canonicalDefaultCaPath
        : existingLaunchConfig?.ca_path
    const caPath =
      input.caPath ??
      (input.upgrade ? migratedExistingCaPath : undefined) ??
      canonicalDefaultCaPath
    const launchConfig: LaptopLaunchConfig = {
      version: 1,
      mode,
      proxy_url_base: `https://localhost:${proxyPort}`,
      agent_host: "scro.agent",
      ca_path: caPath,
      ui_origin: uiOriginCheck.origin,
      vault_origin: vaultOriginCheck.origin,
      proxy_port: proxyPort,
    }
    yield* sys.writeOwnedJson(sys.paths.configPath, config, 0o600, rootOwner).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not write ${sys.paths.configPath}: ${m}` })),
    )
    yield* sys.writeOwnedJson(sys.paths.launchConfigPath, launchConfig, 0o644, rootOwner).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not write ${sys.paths.launchConfigPath}: ${m}` })),
    )

    const action = input.upgrade ? "upgraded" : "installed"
    const verb = input.upgrade ? "Upgraded" : "Installed"
    return {
      action,
      user: targetUserName,
      warnings,
      lines: [
        `${verb} scro laptop deployment services under OS user ${serviceUser.name} (mode: ${mode}).`,
        `UI origin: ${uiOriginCheck.origin} (port ${uiPort})`,
        `Vault origin: ${vaultOriginCheck.origin} (port ${vaultPort})`,
        `Proxy listener: localhost:${proxyPort}`,
        `Config: ${sys.paths.configPath} (0600, root-owned)`,
        `Launch config: ${sys.paths.launchConfigPath} (0644, root-owned)`,
      ],
    } satisfies LaptopSetupResult
  }).pipe(Effect.scoped)

interface RenderedUnitRef {
  readonly filename: string
  readonly content: string
}
