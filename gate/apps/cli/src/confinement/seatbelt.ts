/**
 * macOS Seatbelt (SBPL) profile generator for opt-in local confinement.
 *
 * Uses `(version 1) (allow default)` with:
 * - individual `(deny network-outbound (remote ip "localhost:<port>"))` rules
 *   for the forwarder management port, every sibling lease pool port, and any
 *   other forwarder port configured in `~/.config/scro/env*`,
 * - canonicalized `realpath` file denials on `~/.config/scro` (and the
 *   forwarder token store), keeping only public CA files and scro's
 *   SSH configs readable, and no connection to the machine's SSH agent,
 * - write denials on high-value persistence targets and `<gitHooksDir>`.
 */
import { lstat, readdir, readFile, realpath } from "node:fs/promises"
import { basename, dirname, join } from "node:path"
import { proxyUrlsOf } from "../keys/env-file"
import { parseForwarderProxyUrl } from "../forwarder/session-client"
import { resolveGitLayout } from "./git-layout"

export const SEATBELT_BINARY = "/usr/bin/sandbox-exec"
export const DARWIN_TOKENS_DIR = "/Library/Application Support/scro/tokens"

export interface SeatbeltLeaseInfo {
  readonly port: number
  readonly pool_start: number
  readonly pool_end: number
  readonly management_port: number
}

export interface SeatbeltProfileInput {
  readonly home: string
  readonly cwd: string
  readonly lease: SeatbeltLeaseInfo
  readonly extraDeniedPorts?: ReadonlyArray<number>
  readonly tokensDir?: string
}

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

/** Rejects NUL, CR, LF, and ASCII control characters before embedding a path in SBPL. */
export const assertSafeSbplPath = (path: string): string => {
  if (hasControlChar(path)) {
    throw new Error(`scro: refusing to embed path with control characters in Seatbelt profile`)
  }
  return path
}

/** Escapes backslashes and double quotes for an SBPL string literal after rejecting control chars. */
export const escapeSbplString = (path: string): string =>
  assertSafeSbplPath(path).replaceAll("\\", "\\\\").replaceAll('"', '\\"')

const canonicalIfExists = async (path: string): Promise<{ readonly path: string; readonly isDir: boolean } | undefined> => {
  const real = await realpath(path).catch(() => undefined)
  if (real === undefined) return undefined
  const st = await lstat(real).catch(() => undefined)
  if (st === undefined) return undefined
  return { path: real, isDir: st.isDirectory() }
}

/** Collects forwarder ports referenced by any `~/.config/scro/env*` file. */
export const discoverOtherForwarderPorts = async (home: string): Promise<ReadonlyArray<number>> => {
  const scroDir = join(home, ".config", "scro")
  const entries: ReadonlyArray<string> = await readdir(scroDir).catch(() => [])
  const ports = new Set<number>()
  for (const name of entries) {
    if (name !== "env" && !name.startsWith("env.")) continue
    const text = await readFile(join(scroDir, name), "utf8").catch(() => undefined)
    if (text === undefined) continue
    for (const url of proxyUrlsOf(text)) {
      const parsed = parseForwarderProxyUrl(url)
      if (parsed !== undefined) ports.add(parsed.port)
    }
  }
  return [...ports].sort((a, b) => a - b)
}

/**
 * Generates a Seatbelt SBPL profile string for one leased Darwin session.
 * All paths are validated against control characters, canonicalized via
 * `realpath`, and escaped before interpolation.
 */
export const buildSeatbeltProfile = async (input: SeatbeltProfileInput): Promise<string> => {
  const realHome = (await realpath(input.home).catch(() => undefined)) ?? input.home
  const realCwd = (await realpath(input.cwd).catch(() => undefined)) ?? input.cwd
  const scroDirPath = join(realHome, ".config", "scro")
  const realScroDir = (await realpath(scroDirPath).catch(() => undefined)) ?? scroDirPath
  const rawTokensDir = input.tokensDir ?? DARWIN_TOKENS_DIR
  const realTokensDir = await realpath(rawTokensDir).catch(() => undefined)

  const extraPorts = input.extraDeniedPorts ?? (await discoverOtherForwarderPorts(input.home))
  const deniedPorts = new Set<number>()
  if (input.lease.management_port !== input.lease.port) {
    deniedPorts.add(input.lease.management_port)
  }
  for (let p = input.lease.pool_start; p <= input.lease.pool_end; p++) {
    if (p !== input.lease.port) deniedPorts.add(p)
  }
  for (const p of extraPorts) {
    if (p >= 1 && p <= 65535 && p !== input.lease.port) deniedPorts.add(p)
  }

  const lines: Array<string> = ["(version 1)", "(allow default)"]

  for (const port of [...deniedPorts].sort((a, b) => a - b)) {
    lines.push(`(deny network-outbound (remote ip "localhost:${port}"))`)
  }

  // Hide ~/.config/scro (contents and writes), re-allowing metadata on the dir and read* on public CA artifacts.
  const escapedScroDir = escapeSbplString(realScroDir)
  lines.push(`(deny file-read* file-write* (subpath "${escapedScroDir}"))`)
  lines.push(`(allow file-read-metadata (literal "${escapedScroDir}"))`)

  const caPem = await canonicalIfExists(join(scroDirPath, "ca.pem"))
  if (caPem !== undefined) {
    lines.push(`(allow file-read* (literal "${escapeSbplString(caPem.path)}"))`)
  }
  const caBundle = await canonicalIfExists(join(scroDirPath, "ca-bundle.pem"))
  if (caBundle !== undefined) {
    lines.push(`(allow file-read* (literal "${escapeSbplString(caBundle.path)}"))`)
  }
  for (const name of ["ssh_config", "ssh_lifeline_config"]) {
    const sshConfig = await canonicalIfExists(join(scroDirPath, name))
    if (sshConfig !== undefined) {
      lines.push(`(allow file-read* (literal "${escapeSbplString(sshConfig.path)}"))`)
    }
  }
  // The machine's SSH agent uses the machine's credentials, which may be more than the session's.
  lines.push(`(deny network-outbound (remote unix-socket (subpath "${escapeSbplString(join(realScroDir, "ssh"))}")))`)
  const certsEntryPath = join(scroDirPath, "certs")
  const certsLinkStat = await lstat(certsEntryPath).catch(() => undefined)
  if (certsLinkStat !== undefined) {
    lines.push(`(allow file-read* (literal "${escapeSbplString(join(realScroDir, "certs"))}"))`)
  }
  const certsDir = await canonicalIfExists(certsEntryPath)
  if (certsDir !== undefined && certsDir.isDir) {
    lines.push(`(allow file-read* (subpath "${escapeSbplString(certsDir.path)}"))`)
  }

  if (realTokensDir !== undefined) {
    lines.push(`(deny file-read* file-write* (subpath "${escapeSbplString(realTokensDir)}"))`)
  }

  // Protect high-value persistence files and directories from writes, creation, and symlink retargeting.
  const writeProtectedFiles = [".zshrc", ".zshenv", ".bashrc", ".bash_profile", ".profile", ".gitconfig"]
  const deniedWriteFiles = new Set<string>()
  for (const rel of writeProtectedFiles) {
    const rawPath = join(realHome, rel)
    deniedWriteFiles.add(rawPath)
    const entry = await canonicalIfExists(rawPath)
    if (entry !== undefined && entry.path !== rawPath) {
      deniedWriteFiles.add(entry.path)
    }
  }
  for (const filePath of deniedWriteFiles) {
    lines.push(`(deny file-write* (literal "${escapeSbplString(filePath)}"))`)
  }
  const writeProtectedDirs = [join(realHome, ".ssh"), join(realHome, "Library", "LaunchAgents")]
  const deniedWriteDirs = new Set<string>()
  const deniedWriteDirLiterals = new Set<string>()
  for (const dir of writeProtectedDirs) {
    deniedWriteDirs.add(dir)
    const entry = await canonicalIfExists(dir)
    if (entry !== undefined && entry.path !== dir) {
      if (entry.isDir) deniedWriteDirs.add(entry.path)
      else deniedWriteDirLiterals.add(entry.path)
    }
  }
  for (const dirPath of deniedWriteDirs) {
    lines.push(`(deny file-write* (subpath "${escapeSbplString(dirPath)}"))`)
  }
  for (const litPath of deniedWriteDirLiterals) {
    lines.push(`(deny file-write* (literal "${escapeSbplString(litPath)}"))`)
  }

  const gitLayout = await resolveGitLayout(realCwd, realHome)
  const deniedHookDirs = new Set<string>()
  if (gitLayout.defaultHooksDir !== undefined) {
    const commonReal = gitLayout.commonGitDir === undefined ? undefined : await realpath(gitLayout.commonGitDir).catch(() => undefined)
    if (commonReal !== undefined) {
      deniedHookDirs.add(join(commonReal, "hooks"))
    }
  }
  if (gitLayout.hooksDir !== undefined) {
    const hooksEntry = await canonicalIfExists(gitLayout.hooksDir)
    if (hooksEntry !== undefined) {
      lines.push(`(deny file-write* (${hooksEntry.isDir ? "subpath" : "literal"} "${escapeSbplString(hooksEntry.path)}"))`)
      if (hooksEntry.isDir) deniedHookDirs.delete(hooksEntry.path)
    } else {
      const parentReal = await realpath(dirname(gitLayout.hooksDir)).catch(() => undefined)
      if (parentReal !== undefined) {
        deniedHookDirs.add(join(parentReal, basename(gitLayout.hooksDir)))
      }
    }
  }
  for (const hooksPath of deniedHookDirs) {
    lines.push(`(deny file-write* (subpath "${escapeSbplString(hooksPath)}"))`)
  }
  const deniedConfigFiles = new Set<string>()
  for (const cfgFile of gitLayout.configFiles) {
    const entry = await canonicalIfExists(cfgFile)
    if (entry !== undefined) {
      deniedConfigFiles.add(entry.path)
    } else {
      const parentReal = await realpath(dirname(cfgFile)).catch(() => undefined)
      if (parentReal !== undefined) {
        deniedConfigFiles.add(join(parentReal, basename(cfgFile)))
      }
    }
  }
  for (const cfgPath of deniedConfigFiles) {
    lines.push(`(deny file-write* (literal "${escapeSbplString(cfgPath)}"))`)
  }

  return `${lines.join("\n")}\n`
}

/** Builds argv for spawning `/usr/bin/sandbox-exec` directly without a shell wrapper. */
export const buildSeatbeltArgs = (profile: string, command: ReadonlyArray<string>): ReadonlyArray<string> => [
  "-p",
  profile,
  "--",
  ...command,
]
