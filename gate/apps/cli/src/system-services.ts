/**
 * Shared OS-user lifecycle helpers, canonical paths, presence checks, and lock
 * coordination for system services that share `_scro` (macOS) or `scro` (Linux):
 * the token forwarder and the laptop deployment services (`scro-proxy`, `scro-gate`).
 */
import { lstat, mkdir, rmdir } from "node:fs/promises"
import { join } from "node:path"
import { Effect } from "effect"
import type { ForwarderPaths } from "./forwarder/store"
import { UsageError } from "./operations"

export interface LaptopPaths {
  readonly user: string
  readonly baseDir: string
  readonly installDir: string
  readonly proxyBinaryPath: string
  readonly gateBinaryPath: string
  readonly proxyDataDir: string
  readonly gateDataDir: string
  readonly runDir: string
  readonly gateSeamSocketPath: string
  readonly proxyFetchSocketPath: string
  readonly configPath: string
  readonly launchConfigPath: string
  readonly seamSecretPath: string
  readonly tlsDir: string
  readonly vaultTlsCertPath: string
  readonly vaultTlsKeyPath: string
  readonly uiTlsCertPath: string
  readonly uiTlsKeyPath: string
  readonly logDir?: string
  readonly proxyLogPath?: string
  readonly gateLogPath?: string
  readonly proxyServicePath: string
  readonly gateServicePath: string
  readonly proxyProxySocketUnitPath?: string
  readonly proxyVaultSocketUnitPath?: string
  readonly proxyFetchSocketUnitPath?: string
  readonly gateUiSocketUnitPath?: string
  readonly gateSeamSocketUnitPath?: string
  readonly tmpfilesPath?: string
}

/** Canonical platform paths for laptop deployment services sharing `_scro` / `scro`. */
export const defaultLaptopPaths = (platform: string): LaptopPaths => {
  if (platform === "darwin") {
    const baseDir = "/Library/Application Support/scro"
    const installDir = `${baseDir}/laptop`
    const runDir = `${baseDir}/run`
    const tlsDir = `${baseDir}/tls`
    const logDir = "/Library/Logs/scro"
    return {
      user: "_scro",
      baseDir,
      installDir,
      proxyBinaryPath: `${installDir}/scro-proxy`,
      gateBinaryPath: `${installDir}/scro-gate`,
      proxyDataDir: `${baseDir}/proxy`,
      gateDataDir: `${baseDir}/gate`,
      runDir,
      gateSeamSocketPath: `${runDir}/gate.sock`,
      proxyFetchSocketPath: `${runDir}/fetch.sock`,
      configPath: `${baseDir}/laptop.json`,
      launchConfigPath: `${baseDir}/laptop-launch.json`,
      seamSecretPath: `${baseDir}/laptop-seam.secret`,
      tlsDir,
      vaultTlsCertPath: `${tlsDir}/vault-current/cert.pem`,
      vaultTlsKeyPath: `${tlsDir}/vault-current/key.pem`,
      uiTlsCertPath: `${tlsDir}/ui-current/cert.pem`,
      uiTlsKeyPath: `${tlsDir}/ui-current/key.pem`,
      logDir,
      proxyLogPath: `${logDir}/proxy.log`,
      gateLogPath: `${logDir}/gate.log`,
      proxyServicePath: "/Library/LaunchDaemons/dev.scro.proxy.plist",
      gateServicePath: "/Library/LaunchDaemons/dev.scro.gate.plist",
    }
  }
  const baseDir = "/var/lib/scro"
  const installDir = "/opt/scro/laptop"
  const runDir = "/run/scro"
  const tlsDir = `${baseDir}/tls`
  return {
    user: "scro",
    baseDir,
    installDir,
    proxyBinaryPath: `${installDir}/scro-proxy`,
    gateBinaryPath: `${installDir}/scro-gate`,
    proxyDataDir: `${baseDir}/proxy`,
    gateDataDir: `${baseDir}/gate`,
    runDir,
    gateSeamSocketPath: `${runDir}/gate.sock`,
    proxyFetchSocketPath: `${runDir}/fetch.sock`,
    configPath: `${baseDir}/laptop.json`,
    launchConfigPath: `${baseDir}/laptop-launch.json`,
    seamSecretPath: `${baseDir}/laptop-seam.secret`,
    tlsDir,
    vaultTlsCertPath: `${tlsDir}/vault-current/cert.pem`,
    vaultTlsKeyPath: `${tlsDir}/vault-current/key.pem`,
    uiTlsCertPath: `${tlsDir}/ui-current/cert.pem`,
    uiTlsKeyPath: `${tlsDir}/ui-current/key.pem`,
    proxyServicePath: "/etc/systemd/system/scro-proxy.service",
    gateServicePath: "/etc/systemd/system/scro-gate.service",
    proxyProxySocketUnitPath: "/etc/systemd/system/scro-proxy-proxy.socket",
    proxyVaultSocketUnitPath: "/etc/systemd/system/scro-proxy-vault.socket",
    proxyFetchSocketUnitPath: "/etc/systemd/system/scro-proxy-fetch.socket",
    gateUiSocketUnitPath: "/etc/systemd/system/scro-gate-ui.socket",
    gateSeamSocketUnitPath: "/etc/systemd/system/scro-gate-seam.socket",
    tmpfilesPath: "/etc/tmpfiles.d/scro.conf",
  }
}

/** True when `path` exists as any directory entry (including a symlink or directory). */
export const pathExists = (path: string): Promise<boolean> =>
  lstat(path).then(
    () => true,
    () => false,
  )

/** True when any laptop deployment config, service unit, or data directory is present. */
export const hasLaptopServicesInstalled = async (paths: LaptopPaths): Promise<boolean> => {
  const candidates = [
    paths.configPath,
    paths.proxyServicePath,
    paths.gateServicePath,
    paths.proxyDataDir,
    paths.gateDataDir,
  ]
  for (const path of candidates) {
    if (await pathExists(path)) return true
  }
  return false
}

/** True when the token forwarder's service unit or token store directory is present. */
export const hasForwarderServicesInstalled = async (paths: ForwarderPaths): Promise<boolean> => {
  if (await pathExists(paths.servicePath)) return true
  if (await pathExists(paths.storeDir)) return true
  return false
}

/** Shared lock path coordinating teardown/setup across forwarder and laptop services. */
export const systemLockPath = (baseDir: string): string => join(baseDir, ".system-lock")

/** Acquires an exclusive directory lock for the duration of the enclosing Effect scope. */
export const acquireDirLock = (lockPath: string, label: string) =>
  Effect.acquireRelease(
    Effect.tryPromise({
      try: () => mkdir(lockPath, { mode: 0o700 }),
      catch: (error) =>
        new UsageError({
          message:
            error instanceof Error && "code" in error && error.code === "EEXIST"
              ? `Another ${label} may be running. If none is running, remove ${lockPath} and retry`
              : `Could not lock ${label} at ${lockPath}: ${error instanceof Error ? error.message : String(error)}`,
        }),
    }),
    () => Effect.promise(() => rmdir(lockPath).catch(() => undefined)),
  )

/** Ensures `baseDir` is root-owned and acquires `<baseDir>/.system-lock` for the enclosing scope. */
export const acquireSystemLock = (
  baseDir: string,
  ensureRootDir: (dirPath: string) => Effect.Effect<void, string>,
  label = "system service setup",
) =>
  Effect.gen(function* () {
    yield* ensureRootDir(baseDir).pipe(Effect.mapError((message) => new UsageError({ message })))
    yield* acquireDirLock(systemLockPath(baseDir), label)
  })
