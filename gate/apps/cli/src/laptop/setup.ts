/**
 * `sudo scro setup laptop` (`docs/design/laptop-mode.md` §2.2, §4–§6):
 * installs, upgrades, and removes the `scro-proxy` and `scro-gate` system
 * services sharing the dedicated `_scro` (macOS) / `scro` (Linux) OS user.
 */
import { createHash, randomBytes } from "node:crypto"
import { lookup as dnsLookup } from "node:dns/promises"
import { constants as fsConstants } from "node:fs"
import { chmod, chown, lstat, mkdir, mkdtemp, open, readdir, readFile, rename, rm, rmdir } from "node:fs/promises"
import { dirname, join } from "node:path"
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

/** Injectable host operations for `scro setup laptop`. */
export class LaptopSystem extends Context.Service<
  LaptopSystem,
  {
    readonly platform: string
    readonly paths: LaptopPaths
    readonly forwarderPaths: ForwarderPaths
    readonly euid: () => number
    readonly env: () => Readonly<Record<string, string | undefined>>
    readonly execPath: () => string
    readonly run: (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>
    readonly lookupUser: (name: string) => Effect.Effect<OsUserInfo | undefined>
    readonly checkSourceBinary: (srcPath: string, targetUser: OsUserInfo) => Effect.Effect<string | undefined>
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
    readonly writeOwnedJson: (path: string, value: unknown, mode: number, owner: FileOwner) => Effect.Effect<void, string>
    readonly writeRootFile: (path: string, content: string, mode: number) => Effect.Effect<void, string>
    readonly readTextFile: (path: string) => Effect.Effect<string | undefined>
    readonly fileSha256: (path: string) => Effect.Effect<string | undefined>
    readonly chown: (path: string, uid: number, gid: number) => Effect.Effect<void, string>
    readonly chmod: (path: string, mode: number) => Effect.Effect<void, string>
    readonly mkdirOwned: (dirPath: string, mode: number, owner: FileOwner) => Effect.Effect<void, string>
    readonly canBindIPv6: () => Effect.Effect<boolean>
    readonly issueTailscaleCert: (host: string) => Effect.Effect<{ readonly certPem: string; readonly keyPem: string }, string>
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
      writeOwnedJson: (path, value, mode, owner) => writeJsonAtomically(path, value, mode, owner),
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
                runCommand([tailscaleBin, "cert", "--cert-file", certFile, "--key-file", keyFile, host]),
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
  readonly gateDistDir?: string | undefined
}

const resolveBundle = async (bundleDir: string): Promise<ResolvedBundle | string> => {
  const proxySrc = join(bundleDir, "scro-proxy")
  if (!(await pathExists(proxySrc))) {
    return `bundle at ${bundleDir} is missing scro-proxy`
  }
  const gateBin = join(bundleDir, "scro-gate")
  if (await pathExists(gateBin)) {
    return { proxySrc, gateKind: "binary", gateSrc: gateBin }
  }
  const gateEntry = join(bundleDir, "gate", "dist", "server", "server.js")
  if (await pathExists(gateEntry)) {
    return { proxySrc, gateKind: "entry", gateSrc: gateEntry, gateDistDir: join(bundleDir, "gate", "dist") }
  }
  return `bundle at ${bundleDir} is missing scro-gate (or gate/dist/server/server.js)`
}

/** Stages all regular files inside `srcDir` into `dstDir` as root-owned mode `0644` assets. */
const stageAssetTree = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  srcDir: string,
  dstDir: string,
  targetUser: OsUserInfo,
): Effect.Effect<void, UsageError> =>
  Effect.gen(function* () {
    const entries = yield* Effect.tryPromise({
      try: () => readdir(srcDir, { withFileTypes: true }),
      catch: (error) => new UsageError({ message: `could not read ${srcDir}: ${error instanceof Error ? error.message : String(error)}` }),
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
        yield* sys.copyAsset(src, dst, targetUser, 0o644).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not stage ${dst}: ${m}` })),
        )
      }
    }
  })

const stageTlsAsset = (
  sys: Context.Service.Shape<typeof LaptopSystem>,
  srcPath: string,
  dstPath: string,
  mode: number,
  owner: FileOwner,
  targetUser: OsUserInfo,
  label: string,
) =>
  Effect.gen(function* () {
    const srcErr = yield* sys.checkSourceBinary(srcPath, targetUser)
    if (srcErr !== undefined) {
      return yield* new UsageError({ message: `refused ${label}: ${srcErr}` })
    }
    const content = yield* sys.readRegularNoFollow(srcPath).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not read ${label} at ${srcPath}: ${m}` })),
    )
    if (content.trim() === "") {
      return yield* new UsageError({ message: `${label} at ${srcPath} is empty` })
    }
    yield* sys.writeOwnedFile(dstPath, content, mode, owner).pipe(
      Effect.mapError((m) => new UsageError({ message: `could not write ${label} at ${dstPath}: ${m}` })),
    )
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

/** `sudo scro setup laptop` install, `--upgrade`, and `--remove`. */
export const setupLaptop = (input: LaptopSetupInput) =>
  Effect.gen(function* () {
    const sys = yield* LaptopSystem
    if (sys.env()["SCRO_CONFINEMENT_ACTIVE"] === "1") {
      return yield* new UsageError({
        message: "refused: scro setup laptop cannot run inside a confined agent session (SCRO_CONFINEMENT_ACTIVE=1)",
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
    const resolvedBundle = yield* Effect.promise(() => resolveBundle(input.bundle ?? ""))
    if (typeof resolvedBundle === "string") {
      return yield* new UsageError({ message: `refused: ${resolvedBundle}` })
    }

    const proxySrcErr = yield* sys.checkSourceBinary(resolvedBundle.proxySrc, targetUser)
    if (proxySrcErr !== undefined) return yield* new UsageError({ message: `refused: ${proxySrcErr}` })
    const gateSrcErr = yield* sys.checkSourceBinary(resolvedBundle.gateSrc, targetUser)
    if (gateSrcErr !== undefined) return yield* new UsageError({ message: `refused: ${gateSrcErr}` })

    let gateRuntimePath: string | undefined
    if (resolvedBundle.gateKind === "entry") {
      if (input.gateRuntime === undefined || input.gateRuntime.trim() === "") {
        return yield* new UsageError({
          message: "--gate-runtime <node-or-bun-path> is required when --bundle provides gate/dist/server/server.js",
        })
      }
      gateRuntimePath = input.gateRuntime.trim()
      const runtimeErr = yield* sys.checkSourceBinary(gateRuntimePath, targetUser)
      if (runtimeErr !== undefined) return yield* new UsageError({ message: `refused: ${runtimeErr}` })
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

    // Stage binaries root-owned (0755) into installDir.
    yield* sys.ensureRootDir(sys.paths.installDir).pipe(Effect.mapError((m) => new UsageError({ message: m })))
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
      const stagedDistDir = join(sys.paths.installDir, "gate", "dist")
      const nextDistDir = join(sys.paths.installDir, "gate", `.dist.new.${randomBytes(6).toString("hex")}`)
      if (resolvedBundle.gateDistDir !== undefined) {
        yield* stageAssetTree(sys, resolvedBundle.gateDistDir, nextDistDir, targetUser)
        yield* Effect.promise(() => rm(stagedDistDir, { recursive: true, force: true }))
        yield* Effect.tryPromise({
          try: () => rename(nextDistDir, stagedDistDir),
          catch: (error) =>
            new UsageError({ message: `could not activate staged gate dist: ${error instanceof Error ? error.message : String(error)}` }),
        }).pipe(
          Effect.tapError(() => Effect.promise(() => rm(nextDistDir, { recursive: true, force: true }).catch(() => undefined))),
        )
      }
      const stagedEntry = join(stagedDistDir, "server", "server.js")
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

    // Create 0700 _scro/scro-owned directories.
    for (const dir of [sys.paths.proxyDataDir, sys.paths.gateDataDir, sys.paths.runDir, sys.paths.tlsDir]) {
      yield* sys.mkdirOwned(dir, 0o700, owner).pipe(Effect.mapError((m) => new UsageError({ message: m })))
    }

    // Validate & preserve existing seam secret on --upgrade; generate fresh on install.
    if (input.upgrade) {
      const existingSecret = yield* sys
        .inspectPrivateFile(sys.paths.seamSecretPath, owner, 0o600)
        .pipe(Effect.mapError((m) => new UsageError({ message: `refused existing seam secret: ${m}` })))
      if (existingSecret === undefined || existingSecret.trim().length < 32) {
        const fresh = randomBytes(32).toString("hex")
        yield* sys.writeOwnedFile(sys.paths.seamSecretPath, `${fresh}\n`, 0o600, owner).pipe(
          Effect.mapError((m) => new UsageError({ message: `could not write seam secret: ${m}` })),
        )
      }
    } else {
      const fresh = randomBytes(32).toString("hex")
      yield* sys.writeOwnedFile(sys.paths.seamSecretPath, `${fresh}\n`, 0o600, owner).pipe(
        Effect.mapError((m) => new UsageError({ message: `could not write seam secret: ${m}` })),
      )
    }

    // Stage vault TLS cert/key (from flags, existing files on upgrade, or `tailscale cert` in magicdns mode).
    const hasVaultCertFlag = input.vaultTlsCert !== undefined && input.vaultTlsKey !== undefined
    if (hasVaultCertFlag) {
      yield* stageTlsAsset(sys, input.vaultTlsCert ?? "", sys.paths.vaultTlsCertPath, 0o644, owner, targetUser, "vault TLS certificate")
      yield* stageTlsAsset(sys, input.vaultTlsKey ?? "", sys.paths.vaultTlsKeyPath, 0o600, owner, targetUser, "vault TLS private key")
    } else {
      const haveVaultCert = yield* Effect.promise(() => pathExists(sys.paths.vaultTlsCertPath))
      const haveVaultKey = yield* Effect.promise(() => pathExists(sys.paths.vaultTlsKeyPath))
      if (!haveVaultCert || !haveVaultKey) {
        if (mode === "magicdns") {
          const issued = yield* sys
            .issueTailscaleCert(vaultOriginCheck.host)
            .pipe(Effect.mapError((m) => new UsageError({ message: `could not issue Tailscale TLS cert for ${vaultOriginCheck.host}: ${m}` })))
          yield* sys.writeOwnedFile(sys.paths.vaultTlsCertPath, issued.certPem, 0o644, owner).pipe(
            Effect.mapError((m) => new UsageError({ message: `could not write vault TLS certificate: ${m}` })),
          )
          yield* sys.writeOwnedFile(sys.paths.vaultTlsKeyPath, issued.keyPem, 0o600, owner).pipe(
            Effect.mapError((m) => new UsageError({ message: `could not write vault TLS private key: ${m}` })),
          )
        } else {
          return yield* new UsageError({
            message: `missing vault TLS certificate or key: pass --vault-tls-cert and --vault-tls-key or stage ${sys.paths.vaultTlsCertPath} and ${sys.paths.vaultTlsKeyPath} first`,
          })
        }
      }
    }

    // Stage UI TLS cert/key in two-domain mode (omitted in magicdns mode).
    if (mode === "two-domain") {
      if (input.uiTlsCert !== undefined && input.uiTlsKey !== undefined) {
        yield* stageTlsAsset(sys, input.uiTlsCert, sys.paths.uiTlsCertPath, 0o644, owner, targetUser, "UI TLS certificate")
        yield* stageTlsAsset(sys, input.uiTlsKey, sys.paths.uiTlsKeyPath, 0o600, owner, targetUser, "UI TLS private key")
      } else {
        const haveUiCert = yield* Effect.promise(() => pathExists(sys.paths.uiTlsCertPath))
        const haveUiKey = yield* Effect.promise(() => pathExists(sys.paths.uiTlsKeyPath))
        if (!haveUiCert || !haveUiKey) {
          return yield* new UsageError({
            message: `missing UI TLS certificate or key: pass --ui-tls-cert and --ui-tls-key or stage ${sys.paths.uiTlsCertPath} and ${sys.paths.uiTlsKeyPath} first`,
          })
        }
      }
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
        yield* sys.run(["systemctl", "stop", "scro-proxy.service", "scro-gate.service", ...socketChanged])
      }
      for (const socketUnit of socketUnits) {
        yield* startSystemdUnit(sys.run, ["systemctl"], socketUnit)
      }
      yield* runOrFail(sys.run, ["systemctl", "enable", "scro-gate.service"])
      yield* runOrFail(sys.run, ["systemctl", "restart", "scro-gate.service"])
      yield* runOrFail(sys.run, ["systemctl", "enable", "scro-proxy.service"])
      yield* runOrFail(sys.run, ["systemctl", "restart", "scro-proxy.service"])
    }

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
      proxy_binary_sha256: proxySha,
      gate_entry_sha256: gateSha,
      installed_at: sys.nowIso(),
    }
    const caPath = input.caPath ?? (input.upgrade ? existingLaunchConfig?.ca_path : undefined) ?? join(sys.paths.baseDir, "ca.pem")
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
    const rootOwner: FileOwner = { uid: 0, gid: 0 }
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
