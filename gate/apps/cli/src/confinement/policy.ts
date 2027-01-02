/**
 * Unified canonical `ConfinementPolicy` IR and pure shared evaluators for
 * macOS Seatbelt and Linux `bwrap` confinement.
 *
 * `buildSeatbeltProfile`, `buildBwrapArgs`, and `scro forwarder confinement why`
 * all derive their path and loopback-port decisions from this single IR so
 * runtime enforcement and operator diagnostics never drift apart.
 */
import { lstat, readdir, readFile, realpath } from "node:fs/promises"
import { basename, dirname, isAbsolute, join, normalize, resolve } from "node:path"
import { parseForwarderProxyUrl } from "../forwarder/session-client"
import { proxyUrlsOf } from "../keys/env-file"
import { resolveGitLayout, type GitLayout } from "./git-layout"

export type ConfinementBackend = "darwin-seatbelt" | "linux-bwrap" | "unsupported"
export type ConfinementProfile = "command" | "whole-agent"
export type ConfinementNetworkBoundary =
  | "per-port-seatbelt"
  | "shared-loopback"
  | "isolated-uds-bridge"
  | "deny-default-single-port"
  | "unsupported"

export const DARWIN_TOKENS_DIR = "/Library/Application Support/scro/tokens"
export const WHOLE_AGENT_BRIDGE_MOUNT_DIR = "/run/scro-bridge"
/** The files `/etc/ssh/ssh_config` includes. In a user namespace nobody known owns them, and OpenSSH then refuses to run. */
export const SYSTEM_SSH_CONFIG_DIR = "/etc/ssh/ssh_config.d"
export const defaultDarwinLeasePoolStart = 49_100
export const defaultDarwinLeasePoolEnd = 49_199

export const WHOLE_AGENT_WORKSPACE_PERSISTENCE_FILES: ReadonlyArray<string> = [
  ".envrc",
]

export const WHOLE_AGENT_WORKSPACE_PERSISTENCE_DIRS: ReadonlyArray<string> = [
  ".vscode",
  ".claude",
  ".gemini",
]

export const WHOLE_AGENT_WORKSPACE_PERSISTENCE_ENTRIES: ReadonlyArray<string> = [
  ...WHOLE_AGENT_WORKSPACE_PERSISTENCE_FILES,
  ...WHOLE_AGENT_WORKSPACE_PERSISTENCE_DIRS,
]

export const WHOLE_AGENT_FORBIDDEN_HOME_SUBPATHS: ReadonlyArray<string> = [
  ".ssh",
  ".gnupg",
  ".aws",
  ".kube",
  ".docker",
  ".local/share/keyrings",
  "Library/Keychains",
  "Library/LaunchAgents",
  "Library/Application Support/scro",
  ".config/scro",
  ".config/gh",
  ".config/gcloud",
  ".config/op",
  ".claude",
  ".codex",
]

export const WHOLE_AGENT_FORBIDDEN_SYSTEM_PATHS: ReadonlyArray<string> = [
  "/run",
  "/etc/shadow",
  "/Library/Application Support/scro",
]

export const DARWIN_WHOLE_AGENT_SYSTEM_EXEC_ROOTS: ReadonlyArray<string> = [
  "/System",
  "/usr",
  "/bin",
  "/sbin",
  "/Library/Frameworks",
  "/Library/Developer",
  "/Library/Apple",
  "/Applications/Xcode.app",
  "/opt/homebrew",
  "/usr/local",
]

export const DARWIN_WHOLE_AGENT_SYSTEM_DATA_ROOTS: ReadonlyArray<string> = [
  "/Library/Preferences",
  "/private/etc",
  "/private/var/db",
  "/private/var/select",
]

export const DARWIN_WHOLE_AGENT_SYSTEM_RO_ROOTS: ReadonlyArray<string> = [
  ...DARWIN_WHOLE_AGENT_SYSTEM_EXEC_ROOTS,
  ...DARWIN_WHOLE_AGENT_SYSTEM_DATA_ROOTS,
]

export const DARWIN_WHOLE_AGENT_SAFE_DEV_RW_LITERALS: ReadonlyArray<string> = [
  "/dev/null",
  "/dev/zero",
  "/dev/tty",
  "/dev/dtracehelper",
]

export const DARWIN_WHOLE_AGENT_SAFE_DEV_RO_LITERALS: ReadonlyArray<string> = [
  "/dev/random",
  "/dev/urandom",
]

export const DARWIN_WHOLE_AGENT_DENIED_SYSTEM_PATHS: ReadonlyArray<{
  readonly path: string
  readonly isDir: boolean
}> = [
  { path: "/private/etc/master.passwd", isDir: false },
  { path: "/private/etc/sudoers", isDir: false },
  { path: "/private/etc/sudoers.d", isDir: true },
]

export const DARWIN_WHOLE_AGENT_DENIED_HOME_SUBPATHS: ReadonlyArray<string> = [
  ".ssh",
  ".gnupg",
  ".aws",
  ".kube",
  ".docker",
  "Library/Keychains",
  "Library/LaunchAgents",
  "Library/Application Support/scro",
  ".config/gh",
  ".config/gcloud",
  ".config/op",
  ".local/share/keyrings",
  ".claude",
  ".codex",
]

/**
 * Validates that a whole-agent read-only bind target does not expose host HOME
 * itself, scro config/secrets, credential/agent directories, `/run`, or
 * `/etc/shadow`. Throws a `scro:` error when unsafe.
 */
export const assertSafeWholeAgentRoBind = (
  roBind: string,
  realHome: string,
  realScroDir: string,
): void => {
  if (roBind === "" || !isAbsolute(roBind) || roBind.split("/").includes("..")) {
    throw new Error(`scro: refusing unsafe extraRoBind (${roBind})`)
  }
  const normalized = normalize(roBind).replace(/\/+$/, "") || "/"
  if (normalized === "/" || normalized === realHome) {
    throw new Error(`scro: refusing unsafe extraRoBind (${roBind})`)
  }
  if (isWithin(normalized, realScroDir) || isWithin(realScroDir, normalized)) {
    throw new Error(`scro: refusing extraRoBind overlapping scro config (${roBind})`)
  }
  for (const rel of WHOLE_AGENT_FORBIDDEN_HOME_SUBPATHS) {
    const forbidden = join(realHome, rel)
    if (isWithin(normalized, forbidden) || isWithin(forbidden, normalized)) {
      throw new Error(`scro: refusing extraRoBind overlapping protected path ~/${rel} (${roBind})`)
    }
  }
  for (const sysPath of WHOLE_AGENT_FORBIDDEN_SYSTEM_PATHS) {
    if (isWithin(normalized, sysPath) || isWithin(sysPath, normalized)) {
      throw new Error(`scro: refusing extraRoBind overlapping protected system path ${sysPath} (${roBind})`)
    }
  }
}

export const detectConfinementBackend = (platform: string = process.platform): ConfinementBackend =>
  platform === "darwin" ? "darwin-seatbelt" : platform === "linux" ? "linux-bwrap" : "unsupported"

export const detectNetworkBoundary = (
  backend: ConfinementBackend,
  profile: ConfinementProfile = "command",
): ConfinementNetworkBoundary => {
  if (backend === "unsupported") return "unsupported"
  if (backend === "darwin-seatbelt") {
    return profile === "whole-agent" ? "deny-default-single-port" : "per-port-seatbelt"
  }
  return profile === "whole-agent" ? "isolated-uds-bridge" : "shared-loopback"
}

export type PolicyRuleAction = "allow" | "deny"
export type PolicyPathMatch = "literal" | "subpath"
export type PolicyFsOp = "read" | "write"

export type ConfinementPolicyCategory =
  | "workspace"
  | "git-config"
  | "git-hooks"
  | "workspace-persistence"
  | "persistence-dotfile"
  | "persistence-dir"
  | "host-home-secret"
  | "runtime-ipc"
  | "bridge-socket"
  | "scro-secrets"
  | "scro-ca"
  | "ssh-config"
  | "tokens-store"
  | "system-ro"
  | "tmp"
  | "home-ro"
  | "other"
  | "management-port"
  | "lease-pool-port"
  | "other-forwarder-port"
  | "leased-endpoint"
  | "loopback-port"
  | "external-host"

export interface PolicyFsRule {
  readonly path: string
  readonly match: PolicyPathMatch
  readonly read: PolicyRuleAction
  readonly write: PolicyRuleAction
  readonly category: ConfinementPolicyCategory
  readonly reason: string
  readonly sourcePath?: string
  readonly exists?: boolean
  readonly isDir?: boolean
  readonly executable?: boolean
  readonly parentInWorkspace?: boolean
}

export interface PolicyDeniedPort {
  readonly port: number
  readonly category: "management-port" | "lease-pool-port" | "other-forwarder-port"
  readonly reason: string
}

export interface ConfinementNetworkPolicy {
  readonly defaultAction: PolicyRuleAction
  readonly allowedEndpoint?: string
  readonly allowedPort?: number
  readonly bridgeSocketPath?: string
  readonly deniedPorts: ReadonlyArray<PolicyDeniedPort>
}

export interface PolicyCertsLink {
  readonly entryPath: string
  readonly target: string
  readonly realPath: string
}

export interface ConfinementPolicy {
  readonly backend: ConfinementBackend
  readonly profile: ConfinementProfile
  readonly networkBoundary: ConfinementNetworkBoundary
  readonly realHome: string
  readonly realCwd: string
  readonly realScroDir: string
  readonly gitLayout: GitLayout
  readonly writableRoots: ReadonlyArray<string>
  readonly filesystem: ReadonlyArray<PolicyFsRule>
  readonly network: ConfinementNetworkPolicy
  readonly sandboxTempDir?: string
  readonly tokensDir?: string
  readonly tokensDirExists?: boolean
  readonly certsLink?: PolicyCertsLink
  readonly certsIsDir?: boolean
}

export interface PolicyLeaseInfo {
  readonly port: number
  readonly pool_start: number
  readonly pool_end: number
  readonly management_port: number
}

export interface BuildConfinementPolicyInput {
  readonly home: string
  readonly cwd: string
  readonly backend?: ConfinementBackend
  readonly profile?: ConfinementProfile
  readonly lease?: PolicyLeaseInfo
  readonly managementPort?: number
  readonly bridgePort?: number
  readonly bridgeSocketPath?: string
  readonly sandboxTempDir?: string
  readonly extraRoBinds?: ReadonlyArray<string>
  /** The session has an SSH agent, so the Linux whole-agent HOME holds an SSH config for it. */
  readonly sessionSsh?: boolean
  readonly leasePool?: { readonly start: number; readonly end: number }
  readonly extraDeniedPorts?: ReadonlyArray<number>
  readonly tokensDir?: string
  readonly realpathFn?: (path: string) => Promise<string>
  readonly refuseUnsafeCwd?: boolean
}

export type PolicyContext = "active-session" | "prospective"
export type PolicyNamespace = "host" | "sandbox"

export interface PolicyEvaluationResult {
  readonly allowed: boolean
  readonly kind: "path" | "host"
  readonly profile?: ConfinementProfile
  readonly target: string
  readonly resolved: string
  readonly op?: PolicyFsOp
  readonly namespace?: PolicyNamespace
  readonly context?: PolicyContext
  readonly backend: ConfinementBackend
  readonly network_boundary: ConfinementNetworkBoundary
  readonly category: ConfinementPolicyCategory
  readonly reason: string
}

export const isWithin = (child: string, parent: string): boolean =>
  parent === "/" ? child.startsWith("/") : child === parent || child.startsWith(`${parent}/`)

const PERSISTENCE_DOTFILES: ReadonlyArray<string> = [
  ".zshrc",
  ".zshenv",
  ".bashrc",
  ".bash_profile",
  ".profile",
  ".gitconfig",
]

const persistenceDirsForBackend = (backend: ConfinementBackend, realHome: string): ReadonlyArray<string> =>
  backend === "darwin-seatbelt"
    ? [join(realHome, ".ssh"), join(realHome, "Library", "LaunchAgents")]
    : [join(realHome, ".ssh"), join(realHome, ".config", "systemd")]

const canonicalIfExists = async (
  path: string,
  realpathFn: (path: string) => Promise<string>,
): Promise<{ readonly path: string; readonly isDir: boolean } | undefined> => {
  const real = await realpathFn(path).catch(() => undefined)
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

const resolveScroDir = async (
  home: string,
  realHome: string,
  realpathFn: (path: string) => Promise<string>,
): Promise<string> => {
  const candidate = join(home, ".config", "scro")
  const direct = await realpathFn(candidate).catch(() => undefined)
  if (direct !== undefined) return direct
  const configDir = join(realHome, ".config")
  const realConfig = (await realpathFn(configDir).catch(() => undefined)) ?? configDir
  return join(realConfig, "scro")
}

const buildNetworkPolicy = (
  backend: ConfinementBackend,
  profile: ConfinementProfile,
  input: BuildConfinementPolicyInput,
  extraPorts: ReadonlyArray<number>,
): ConfinementNetworkPolicy => {
  const allowedPort =
    (backend === "linux-bwrap" || backend === "darwin-seatbelt") && profile === "whole-agent"
      ? (input.lease?.port ?? input.bridgePort)
      : input.lease?.port
  const allowedEndpoint = allowedPort === undefined ? undefined : `localhost:${allowedPort}`
  if (backend === "linux-bwrap" && profile === "whole-agent") {
    return {
      defaultAction: "deny",
      ...(allowedEndpoint === undefined ? {} : { allowedEndpoint }),
      ...(allowedPort === undefined ? {} : { allowedPort }),
      ...(input.bridgeSocketPath === undefined ? {} : { bridgeSocketPath: input.bridgeSocketPath }),
      deniedPorts: [],
    }
  }
  if (backend === "darwin-seatbelt" && profile === "whole-agent") {
    return {
      defaultAction: "deny",
      ...(allowedEndpoint === undefined ? {} : { allowedEndpoint }),
      ...(allowedPort === undefined ? {} : { allowedPort }),
      deniedPorts: [],
    }
  }
  if (backend !== "darwin-seatbelt") {
    return {
      defaultAction: backend === "unsupported" ? "deny" : "allow",
      ...(allowedEndpoint === undefined ? {} : { allowedEndpoint }),
      ...(allowedPort === undefined ? {} : { allowedPort }),
      deniedPorts: [],
    }
  }
  const byPort = new Map<number, PolicyDeniedPort>()
  const addPort = (port: number, category: PolicyDeniedPort["category"], reason: string) => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) return
    if (allowedPort !== undefined && port === allowedPort) return
    if (!byPort.has(port)) byPort.set(port, { port, category, reason })
  }
  const managementPort = input.lease?.management_port ?? input.managementPort
  if (managementPort !== undefined) {
    addPort(
      managementPort,
      "management-port",
      "forwarder management port is denied inside macOS Seatbelt confinement",
    )
  }
  const poolStart = input.lease?.pool_start ?? input.leasePool?.start
  const poolEnd = input.lease?.pool_end ?? input.leasePool?.end
  if (poolStart !== undefined && poolEnd !== undefined && poolStart <= poolEnd) {
    for (let p = poolStart; p <= poolEnd; p++) {
      addPort(
        p,
        "lease-pool-port",
        "sibling forwarder lease pool port is denied inside macOS Seatbelt confinement",
      )
    }
  }
  for (const p of extraPorts) {
    addPort(
      p,
      "other-forwarder-port",
      "another configured forwarder port is denied inside macOS Seatbelt confinement",
    )
  }
  const deniedPorts = [...byPort.values()].sort((a, b) => a.port - b.port)
  return {
    defaultAction: "allow",
    ...(allowedEndpoint === undefined ? {} : { allowedEndpoint }),
    ...(allowedPort === undefined ? {} : { allowedPort }),
    deniedPorts,
  }
}

/**
 * Canonicalizes `rawPath`: expands `~`, resolves relative paths against
 * `realCwd`, calls `realpath` on the deepest existing ancestor, and re-attaches
 * any nonexistent trailing path segments.
 */
export const canonicalizeTargetPath = async (
  rawPath: string,
  realHome: string,
  realCwd: string,
  realpathFn: (path: string) => Promise<string> = realpath,
): Promise<string> => {
  const expanded =
    rawPath === "~" ? realHome : rawPath.startsWith("~/") ? join(realHome, rawPath.slice(2)) : rawPath
  const abs = normalize(isAbsolute(expanded) ? expanded : resolve(realCwd, expanded))
  const suffix: Array<string> = []
  let cursor = abs
  while (true) {
    const resolved = await realpathFn(cursor).catch(() => undefined)
    if (resolved !== undefined) {
      return suffix.length === 0 ? resolved : join(resolved, ...suffix.reverse())
    }
    const parent = dirname(cursor)
    if (parent === cursor) {
      return abs
    }
    suffix.push(basename(cursor))
    cursor = parent
  }
}

const isBwrapWritableTarget = (
  targetPath: string,
  bwrapWorkspaceRoots: ReadonlyArray<string>,
  realHome: string,
): boolean => {
  if (bwrapWorkspaceRoots.some((root) => isWithin(targetPath, root))) return true
  if (isWithin(targetPath, "/tmp")) {
    if (realHome.startsWith("/tmp/") && isWithin(targetPath, realHome)) return false
    return true
  }
  return false
}

/**
 * Builds the canonical `ConfinementPolicy` IR for one confined run or
 * diagnostic query.
 */
export const buildConfinementPolicy = async (
  input: BuildConfinementPolicyInput,
): Promise<ConfinementPolicy> => {
  const backend = input.backend ?? detectConfinementBackend(process.platform)
  const profile: ConfinementProfile = input.profile ?? "command"
  const isWholeAgentLinux = backend === "linux-bwrap" && profile === "whole-agent"
  const isWholeAgentDarwin = backend === "darwin-seatbelt" && profile === "whole-agent"
  const isWholeAgent = isWholeAgentLinux || isWholeAgentDarwin
  const networkBoundary = detectNetworkBoundary(backend, profile)
  const realpathFn = input.realpathFn ?? realpath

  const realSandboxTempDir =
    input.sandboxTempDir === undefined || input.sandboxTempDir === ""
      ? undefined
      : (await realpathFn(input.sandboxTempDir).catch(() => undefined)) ?? input.sandboxTempDir

  const realHome =
    input.refuseUnsafeCwd === true
      ? await realpathFn(input.home).catch((error: unknown) => {
          throw new Error(
            `scro: cannot resolve HOME (${input.home}): ${error instanceof Error ? error.message : String(error)}`,
          )
        })
      : (await realpathFn(input.home).catch(() => undefined)) ?? input.home

  const realCwd =
    input.refuseUnsafeCwd === true
      ? await realpathFn(input.cwd).catch((error: unknown) => {
          throw new Error(
            `scro: cannot resolve working directory (${input.cwd}): ${error instanceof Error ? error.message : String(error)}`,
          )
        })
      : (await realpathFn(input.cwd).catch(() => undefined)) ?? input.cwd

  const scroDirPath = join(realHome, ".config", "scro")
  const realScroDir =
    input.refuseUnsafeCwd === true
      ? await resolveScroDir(input.home, realHome, realpathFn)
      : (await realpathFn(scroDirPath).catch(() => undefined)) ?? scroDirPath

  if (input.refuseUnsafeCwd === true) {
    if (realCwd === "/") {
      throw new Error("scro: refusing to start confined run with working directory '/'")
    }
    if (isWithin(realCwd, realScroDir)) {
      throw new Error("scro: refusing to start confined run inside ~/.config/scro")
    }
    if (isWholeAgent) {
      if (realCwd === realHome) {
        throw new Error("scro: refusing to start whole-agent confined run with working directory equal to HOME")
      }
      if (isWithin(realScroDir, realCwd)) {
        throw new Error("scro: refusing to start whole-agent confined run with working directory containing ~/.config/scro")
      }
      for (const rel of WHOLE_AGENT_FORBIDDEN_HOME_SUBPATHS) {
        if (isWithin(realCwd, join(realHome, rel))) {
          throw new Error(`scro: refusing to start whole-agent confined run inside protected path ~/${rel}`)
        }
      }
    }
  }

  let isRelocatedSandboxHome = false
  if (isWholeAgentDarwin && realSandboxTempDir !== undefined) {
    const normalizedTmp = normalize(realSandboxTempDir).replace(/\/+$/, "") || "/"
    isRelocatedSandboxHome =
      input.refuseUnsafeCwd !== true && realHome === join(normalizedTmp, "home")
    if (normalizedTmp === "/" || normalizedTmp === realHome || normalizedTmp.split("/").includes("..")) {
      throw new Error(`scro: refusing unsafe sandboxTempDir (${realSandboxTempDir})`)
    }
    if (!isRelocatedSandboxHome) {
      if (isWithin(normalizedTmp, realScroDir) || isWithin(realScroDir, normalizedTmp)) {
        throw new Error(`scro: refusing sandboxTempDir overlapping ~/.config/scro (${realSandboxTempDir})`)
      }
      for (const rel of WHOLE_AGENT_FORBIDDEN_HOME_SUBPATHS) {
        const forbidden = join(realHome, rel)
        if (isWithin(normalizedTmp, forbidden) || isWithin(forbidden, normalizedTmp)) {
          throw new Error(`scro: refusing sandboxTempDir overlapping protected path ~/${rel} (${realSandboxTempDir})`)
        }
      }
    }
    for (const sysPath of WHOLE_AGENT_FORBIDDEN_SYSTEM_PATHS) {
      if (isWithin(normalizedTmp, sysPath) || isWithin(sysPath, normalizedTmp)) {
        throw new Error(`scro: refusing sandboxTempDir overlapping protected system path ${sysPath} (${realSandboxTempDir})`)
      }
    }
  }

  const gitLayout = await resolveGitLayout(realCwd, realHome)
  const checkoutRoot = gitLayout.checkoutRoot

  if (isWholeAgent && input.refuseUnsafeCwd === true) {
    if (checkoutRoot === "/" || checkoutRoot === realHome) {
      throw new Error(`scro: refusing to bind unsafe checkout root (${checkoutRoot}) writable in whole-agent confinement`)
    }
    if (isWithin(realScroDir, checkoutRoot) || isWithin(checkoutRoot, realScroDir)) {
      throw new Error(`scro: refusing to bind checkout root overlapping ~/.config/scro (${checkoutRoot}) writable in whole-agent confinement`)
    }
  }

  // Workspace writable roots (never realHome or / on either backend; never overlapping realScroDir in whole-agent).
  const bwrapWorkspaceRoots: Array<string> = []
  const overlapsScroInWholeAgent = (root: string): boolean =>
    isWholeAgent && (isWithin(realScroDir, root) || isWithin(root, realScroDir))
  if (checkoutRoot !== realHome && checkoutRoot !== "/" && !overlapsScroInWholeAgent(checkoutRoot)) {
    bwrapWorkspaceRoots.push(checkoutRoot)
  }
  for (const extraGitDir of [gitLayout.commonGitDir, gitLayout.gitDir]) {
    if (extraGitDir === undefined || extraGitDir === "/" || extraGitDir === realHome) continue
    if (overlapsScroInWholeAgent(extraGitDir)) {
      if (input.refuseUnsafeCwd === true) {
        throw new Error(`scro: refusing to bind git directory overlapping ~/.config/scro (${extraGitDir}) writable in whole-agent confinement`)
      }
      continue
    }
    if (
      !bwrapWorkspaceRoots.some((root) => isWithin(extraGitDir, root)) &&
      !isWithin(realScroDir, extraGitDir)
    ) {
      bwrapWorkspaceRoots.push(extraGitDir)
    }
  }

  // Canonical writable roots for PATH sanitization (never realHome or /).
  const writableRootSet = new Set<string>(bwrapWorkspaceRoots)
  if (backend === "darwin-seatbelt" && !isWholeAgentDarwin) {
    if (checkoutRoot !== realHome && checkoutRoot !== "/") {
      writableRootSet.add(checkoutRoot)
    }
    for (const extraGitDir of [gitLayout.commonGitDir, gitLayout.gitDir]) {
      if (
        extraGitDir !== undefined &&
        extraGitDir !== "/" &&
        extraGitDir !== realHome &&
        !isWithin(realScroDir, extraGitDir)
      ) {
        writableRootSet.add(extraGitDir)
      }
    }
  }
  if (realSandboxTempDir !== undefined && realSandboxTempDir !== "/" && realSandboxTempDir !== realHome) {
    writableRootSet.add(realSandboxTempDir)
  }
  writableRootSet.add("/tmp")
  const realTmp = await realpathFn("/tmp").catch(() => undefined)
  if (realTmp !== undefined) writableRootSet.add(realTmp)
  const writableRoots = [...writableRootSet]

  const extraPorts =
    backend === "darwin-seatbelt" && !isWholeAgentDarwin
      ? (input.extraDeniedPorts ?? (await discoverOtherForwarderPorts(input.home)))
      : []
  const network = buildNetworkPolicy(backend, profile, input, extraPorts)

  const filesystem: Array<PolicyFsRule> = []

  // Helper for appending validated whole-agent extraRoBinds entries.
  const pushExtraRoBinds = async (dirReason: string, fileReason: string) => {
    for (const roBind of input.extraRoBinds ?? []) {
      if (roBind === "") continue
      assertSafeWholeAgentRoBind(roBind, realHome, realScroDir)
      const entry = await canonicalIfExists(roBind, realpathFn)
      if (entry !== undefined) {
        assertSafeWholeAgentRoBind(entry.path, realHome, realScroDir)
        filesystem.push({
          path: entry.path,
          sourcePath: roBind,
          match: entry.isDir ? "subpath" : "literal",
          read: "allow",
          write: "deny",
          category: "system-ro",
          reason: entry.isDir ? dirReason : fileReason,
          exists: true,
          isDir: entry.isDir,
        })
        continue
      }
      filesystem.push({
        path: roBind,
        sourcePath: roBind,
        match: "literal",
        read: "allow",
        write: "deny",
        category: "system-ro",
        reason: fileReason,
        exists: false,
        isDir: false,
      })
    }
  }

  // 1. Default / base layer (lowest precedence).
  if (isWholeAgentDarwin) {
    filesystem.push({
      path: "/",
      match: "subpath",
      read: "deny",
      write: "deny",
      category: "other",
      reason: "macOS whole-agent Seatbelt profile defaults to deny outside explicit allow rules",
      exists: true,
      isDir: true,
    })
    for (const root of DARWIN_WHOLE_AGENT_SYSTEM_EXEC_ROOTS) {
      filesystem.push({
        path: root,
        match: "subpath",
        read: "allow",
        write: "deny",
        category: "system-ro",
        reason: "macOS system executable root is readable (read-only) in whole-agent Seatbelt confinement",
        exists: true,
        isDir: true,
        executable: true,
      })
    }
    for (const root of DARWIN_WHOLE_AGENT_SYSTEM_DATA_ROOTS) {
      filesystem.push({
        path: root,
        match: "subpath",
        read: "allow",
        write: "deny",
        category: "system-ro",
        reason: "macOS system data root is readable (read-only, non-executable) in whole-agent Seatbelt confinement",
        exists: true,
        isDir: true,
        executable: false,
      })
    }
    for (const devPath of DARWIN_WHOLE_AGENT_SAFE_DEV_RW_LITERALS) {
      filesystem.push({
        path: devPath,
        match: "literal",
        read: "allow",
        write: "allow",
        category: "system-ro",
        reason: "safe character device node is allowed in macOS whole-agent Seatbelt confinement",
        exists: true,
        isDir: false,
        executable: false,
      })
    }
    for (const devPath of DARWIN_WHOLE_AGENT_SAFE_DEV_RO_LITERALS) {
      filesystem.push({
        path: devPath,
        match: "literal",
        read: "allow",
        write: "deny",
        category: "system-ro",
        reason: "safe entropy device node is readable (read-only) in macOS whole-agent Seatbelt confinement",
        exists: true,
        isDir: false,
        executable: false,
      })
    }
    filesystem.push({
      path: "/dev/fd",
      match: "subpath",
      read: "allow",
      write: "allow",
      category: "system-ro",
      reason: "process file descriptor directory is allowed in macOS whole-agent Seatbelt confinement",
      exists: true,
      isDir: true,
      executable: false,
    })
    for (const deniedSys of DARWIN_WHOLE_AGENT_DENIED_SYSTEM_PATHS) {
      filesystem.push({
        path: deniedSys.path,
        match: deniedSys.isDir ? "subpath" : "literal",
        read: "deny",
        write: "deny",
        category: "system-ro",
        reason: "sensitive system auth file is denied in macOS whole-agent Seatbelt confinement",
        exists: true,
        isDir: deniedSys.isDir,
      })
    }
    filesystem.push({
      path: realHome,
      match: "subpath",
      read: "deny",
      write: "deny",
      category: "host-home-secret",
      reason: "host HOME is denied by default in macOS whole-agent Seatbelt confinement",
      exists: true,
      isDir: true,
    })
    await pushExtraRoBinds(
      "verified script package directory is readable (read-only) inside denied host HOME",
      "executable file is readable (read-only) inside denied host HOME",
    )
    if (realSandboxTempDir !== undefined) {
      filesystem.push({
        path: realSandboxTempDir,
        ...(input.sandboxTempDir === undefined ? {} : { sourcePath: input.sandboxTempDir }),
        match: "subpath",
        read: "allow",
        write: "allow",
        category: "tmp",
        reason: "private per-run sandbox temp directory (ephemeral HOME and TMPDIR) is writable",
        exists: true,
        isDir: true,
      })
    }
    for (const root of bwrapWorkspaceRoots) {
      filesystem.push({
        path: root,
        match: "subpath",
        read: "allow",
        write: "allow",
        category: "workspace",
        reason: "workspace checkout or linked git directory is writable in whole-agent Seatbelt confinement",
        exists: true,
        isDir: true,
      })
    }
  } else if (backend === "darwin-seatbelt") {
    filesystem.push({
      path: "/",
      match: "subpath",
      read: "allow",
      write: "allow",
      category: "other",
      reason: "macOS Seatbelt defaults to allow outside explicit deny rules",
      exists: true,
      isDir: true,
    })
  } else if (backend === "linux-bwrap") {
    filesystem.push({
      path: "/",
      match: "subpath",
      read: "allow",
      write: "deny",
      category: "system-ro",
      reason: "Linux bwrap mounts / read-only (--ro-bind / /)",
      exists: true,
      isDir: true,
    })
    filesystem.push({
      path: "/tmp",
      match: "subpath",
      read: "allow",
      write: "allow",
      category: "tmp",
      reason: "Linux bwrap mounts a private writable tmpfs at /tmp",
      exists: true,
      isDir: true,
    })
    if (isWholeAgentLinux) {
      filesystem.push({
        path: "/tmp/.X11-unix",
        match: "subpath",
        read: "deny",
        write: "deny",
        category: "runtime-ipc",
        reason: "host X11 sockets are hidden by private --tmpfs /tmp in whole-agent confinement",
        exists: true,
        isDir: true,
      })
      if (realTmp !== undefined && realTmp !== "/tmp") {
        filesystem.push({
          path: join(realTmp, ".X11-unix"),
          match: "subpath",
          read: "deny",
          write: "deny",
          category: "runtime-ipc",
          reason: "host X11 sockets are hidden by private --tmpfs /tmp in whole-agent confinement",
          exists: true,
          isDir: true,
        })
      }
      filesystem.push({
        path: "/dev/shm",
        match: "subpath",
        read: "allow",
        write: "allow",
        category: "tmp",
        reason: "Linux whole-agent bwrap mounts a private writable tmpfs at /dev/shm",
        exists: true,
        isDir: true,
      })
      filesystem.push({
        path: "/run",
        match: "subpath",
        read: "deny",
        write: "deny",
        category: "runtime-ipc",
        reason: "host /run (including /run/dbus and /run/user/$UID) is hidden by private --tmpfs /run",
        exists: true,
        isDir: true,
      })
      filesystem.push({
        path: "/run/dbus",
        match: "subpath",
        read: "deny",
        write: "deny",
        category: "runtime-ipc",
        reason: "host D-Bus socket directory is hidden by private --tmpfs /run",
        exists: true,
        isDir: true,
      })
      filesystem.push({
        path: "/run/user",
        match: "subpath",
        read: "deny",
        write: "deny",
        category: "runtime-ipc",
        reason: "host /run/user/$UID IPC sockets (keyring, bus, wayland, pipewire) are hidden by private --tmpfs /run",
        exists: true,
        isDir: true,
      })
      filesystem.push({
        path: WHOLE_AGENT_BRIDGE_MOUNT_DIR,
        match: "subpath",
        read: "allow",
        write: "deny",
        category: "bridge-socket",
        reason: "read-only proxy bridge socket mount allows connecting without unlinking or replacing",
        exists: true,
        isDir: true,
      })
      filesystem.push({
        path: realHome,
        match: "subpath",
        read: "deny",
        write: "deny",
        category: "host-home-secret",
        reason: "host HOME is hidden behind an empty ephemeral tmpfs in whole-agent confinement",
        exists: true,
        isDir: true,
      })
      for (const secretRel of [
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".Xauthority",
        ".local/share/keyrings",
        ".config/systemd",
        ".config/gh",
        ".config/gcloud",
        ".config/op",
        ".claude",
        ".codex",
      ]) {
        filesystem.push({
          path: join(realHome, secretRel),
          match: secretRel === ".Xauthority" ? "literal" : "subpath",
          read: "deny",
          write: "deny",
          category: "host-home-secret",
          reason: `host ~/${secretRel} is hidden behind the empty ephemeral sandbox HOME tmpfs`,
          exists: true,
          isDir: secretRel !== ".Xauthority",
        })
      }
      await pushExtraRoBinds(
        "verified script package directory is re-bound read-only inside isolated HOME",
        "executable file is re-bound read-only inside isolated HOME",
      )
      if (input.sessionSsh === true) {
        filesystem.push({
          path: join(realHome, ".ssh", "config"),
          match: "literal",
          read: "allow",
          write: "deny",
          category: "ssh-config",
          reason: "the session's own SSH config, which names its SSH agent and scro ssh dial, is mounted read-only",
          exists: true,
          isDir: false,
        })
        filesystem.push({
          path: SYSTEM_SSH_CONFIG_DIR,
          match: "subpath",
          read: "deny",
          write: "deny",
          category: "ssh-config",
          reason: "system SSH config snippets are hidden, because OpenSSH refuses their owner inside a user namespace",
          exists: true,
          isDir: true,
        })
      }
    } else if (realHome.startsWith("/tmp/")) {
      filesystem.push({
        path: realHome,
        match: "subpath",
        read: "allow",
        write: "deny",
        category: "home-ro",
        reason: "Linux bwrap re-binds temp HOME read-only after --tmpfs /tmp",
        exists: true,
        isDir: true,
      })
    }
    for (const root of bwrapWorkspaceRoots) {
      filesystem.push({
        path: root,
        match: "subpath",
        read: "allow",
        write: "allow",
        category: "workspace",
        reason: "workspace checkout or linked git directory is bound writable",
        exists: true,
        isDir: true,
      })
    }
  } else {
    filesystem.push({
      path: "/",
      match: "subpath",
      read: "deny",
      write: "deny",
      category: "other",
      reason: "local confinement is not supported on this platform",
      exists: true,
      isDir: true,
    })
  }

  // 2. Protected git config files (plus linked-worktree .git pointer file on whole-agent Darwin).
  const isIsolatedHomeLeak = (p: string): boolean =>
    isWholeAgent &&
    isWithin(p, realHome) &&
    !bwrapWorkspaceRoots.some((root) => isWithin(p, root))
  const inWorkspaceRoots = (p: string): boolean =>
    bwrapWorkspaceRoots.some((root) => isWithin(p, root))
  const resolveDanglingSymlinkTarget = async (rawPath: string): Promise<string | undefined> => {
    const linkTarget = await readlinkSafe(rawPath)
    if (linkTarget === undefined || linkTarget === "") return undefined
    const expanded = linkTarget.startsWith("~/")
      ? join(realHome, linkTarget.slice(2))
      : isAbsolute(linkTarget)
        ? linkTarget
        : resolve(dirname(rawPath), linkTarget)
    return canonicalizeTargetPath(expanded, realHome, realCwd, realpathFn)
  }
  const seenConfigPaths = new Set<string>()
  const pushConfigRule = (
    rulePath: string,
    sourcePath: string,
    read: PolicyRuleAction,
    exists: boolean,
    isDir: boolean,
    reason: string,
    parentInWorkspace?: boolean,
  ) => {
    if (seenConfigPaths.has(rulePath)) return
    seenConfigPaths.add(rulePath)
    filesystem.push({
      path: rulePath,
      sourcePath,
      match: "literal",
      read,
      write: "deny",
      category: "git-config",
      reason,
      exists,
      isDir,
      ...(parentInWorkspace === undefined ? {} : { parentInWorkspace }),
    })
  }
  if (backend === "darwin-seatbelt" && checkoutRoot !== "/" && checkoutRoot !== realHome) {
    const dotGitPath = join(checkoutRoot, ".git")
    const dotGitStat = await lstat(dotGitPath).catch(() => undefined)
    if (dotGitStat?.isFile() === true) {
      const realDotGit = (await realpathFn(dotGitPath).catch(() => undefined)) ?? dotGitPath
      pushConfigRule(
        realDotGit,
        dotGitPath,
        "allow",
        true,
        false,
        "linked-worktree .git pointer file is write-protected against gitdir redirection",
      )
    } else if (dotGitStat?.isSymbolicLink() === true) {
      const entry = await canonicalIfExists(dotGitPath, realpathFn)
      if (isWholeAgentDarwin) {
        if (entry === undefined) {
          pushConfigRule(dotGitPath, dotGitPath, "deny", true, false, "dangling .git symlink is write-protected without exposing its target")
          const dangling = await resolveDanglingSymlinkTarget(dotGitPath)
          if (dangling !== undefined && inWorkspaceRoots(dangling) && !isWithin(realScroDir, dangling)) {
            pushConfigRule(dangling, dotGitPath, "allow", false, false, "target of dangling .git symlink inside workspace is write-protected")
          }
        } else if (!inWorkspaceRoots(entry.path) || isWithin(realScroDir, entry.path)) {
          pushConfigRule(dotGitPath, dotGitPath, "deny", true, false, ".git symlink pointing outside workspace roots is denied without exposing its target")
        } else {
          pushConfigRule(dotGitPath, dotGitPath, "allow", true, false, ".git symlink is write-protected")
          pushConfigRule(entry.path, dotGitPath, "allow", true, entry.isDir, "target of .git symlink is write-protected")
        }
      } else {
        pushConfigRule(dotGitPath, dotGitPath, "allow", true, false, ".git symlink is write-protected against gitdir redirection")
        if (entry === undefined) {
          const dangling = await resolveDanglingSymlinkTarget(dotGitPath)
          if (
            dangling !== undefined &&
            dangling !== "/" &&
            dangling !== realHome &&
            !isWithin(realScroDir, dangling) &&
            !isWithin(dangling, realScroDir)
          ) {
            pushConfigRule(dangling, dotGitPath, "allow", false, false, "target of dangling .git symlink is write-protected")
          }
        } else if (
          entry.path !== "/" &&
          entry.path !== realHome &&
          !isWithin(realScroDir, entry.path) &&
          !isWithin(entry.path, realScroDir)
        ) {
          pushConfigRule(entry.path, dotGitPath, "allow", true, entry.isDir, "target of .git symlink is write-protected")
        }
      }
    }
  }
  for (const cfgFile of gitLayout.configFiles) {
    if (isWholeAgentDarwin) {
      const linkStat = await lstat(cfgFile).catch(() => undefined)
      if (linkStat?.isSymbolicLink() === true) {
        const entry = await canonicalIfExists(cfgFile, realpathFn)
        if (entry === undefined) {
          if (inWorkspaceRoots(cfgFile)) {
            pushConfigRule(cfgFile, cfgFile, "deny", true, false, "dangling git config symlink is denied without exposing its target")
          }
          const dangling = await resolveDanglingSymlinkTarget(cfgFile)
          if (dangling !== undefined && inWorkspaceRoots(dangling) && !isWithin(realScroDir, dangling)) {
            pushConfigRule(dangling, cfgFile, "allow", false, false, "target of dangling git config symlink inside workspace is write-protected")
          }
          continue
        }
        if (entry.path === "/" || isWithin(entry.path, realScroDir) || isIsolatedHomeLeak(entry.path) || !inWorkspaceRoots(entry.path)) {
          if (inWorkspaceRoots(cfgFile)) {
            pushConfigRule(cfgFile, cfgFile, "deny", true, false, "git config symlink pointing outside workspace roots is denied without exposing its target")
          }
          continue
        }
        pushConfigRule(cfgFile, cfgFile, "allow", true, false, "git config symlink is write-protected")
        pushConfigRule(entry.path, cfgFile, "allow", true, entry.isDir, "git config is write-protected to prevent hooksPath or credential-helper tampering")
        continue
      }
    }
    const entry = await canonicalIfExists(cfgFile, realpathFn)
    if (entry !== undefined) {
      if (
        (backend === "linux-bwrap" || isWholeAgentDarwin) &&
        (entry.path === "/" || isWithin(entry.path, realScroDir) || isIsolatedHomeLeak(entry.path))
      ) {
        continue
      }
      pushConfigRule(
        entry.path,
        cfgFile,
        "allow",
        true,
        entry.isDir,
        "git config is write-protected to prevent hooksPath or credential-helper tampering",
      )
      continue
    }
    const absentPath = await canonicalizeTargetPath(cfgFile, realHome, realCwd, realpathFn)
    const parentPath = dirname(absentPath)
    if ((backend === "linux-bwrap" || isWholeAgentDarwin) && (isWithin(parentPath, realScroDir) || isIsolatedHomeLeak(absentPath))) continue
    const parentInWorkspace = isBwrapWritableTarget(parentPath, bwrapWorkspaceRoots, realHome)
    pushConfigRule(
      absentPath,
      cfgFile,
      "allow",
      false,
      false,
      "git config is write-protected even when absent to prevent hooksPath injection",
      parentInWorkspace,
    )
  }

  // 3. Protected git hooks directories / hooksPath (using deepest existing ancestor for multi-level absent paths).
  const seenHookPaths = new Set<string>()
  const pushHookRule = (
    path: string,
    sourcePath: string,
    match: PolicyPathMatch,
    exists: boolean,
    isDir: boolean,
    parentInWorkspace: boolean,
    read: PolicyRuleAction = "allow",
    reason = "git hooks directory is write-protected against code execution on host git commands",
  ) => {
    if (seenHookPaths.has(path)) return
    seenHookPaths.add(path)
    filesystem.push({
      path,
      sourcePath,
      match,
      read,
      write: "deny",
      category: "git-hooks",
      reason,
      exists,
      isDir,
      parentInWorkspace,
    })
  }
  if (backend === "darwin-seatbelt") {
    const absentHookDirs = new Set<string>()
    if (gitLayout.defaultHooksDir !== undefined) {
      const commonReal =
        gitLayout.commonGitDir === undefined
          ? undefined
          : await realpathFn(gitLayout.commonGitDir).catch(() => undefined)
      if (commonReal !== undefined) {
        absentHookDirs.add(join(commonReal, "hooks"))
      }
    }
    const checkDarwinHookCandidate = async (candidate: string): Promise<boolean> => {
      if (!isWholeAgentDarwin) return false
      const linkStat = await lstat(candidate).catch(() => undefined)
      if (linkStat?.isSymbolicLink() !== true) return false
      const hooksEntry = await canonicalIfExists(candidate, realpathFn)
      if (hooksEntry === undefined) {
        if (inWorkspaceRoots(candidate)) {
          pushHookRule(
            candidate,
            candidate,
            "literal",
            true,
            false,
            false,
            "deny",
            "dangling git hooks symlink is denied without exposing its target",
          )
        }
        const dangling = await resolveDanglingSymlinkTarget(candidate)
        if (dangling !== undefined && inWorkspaceRoots(dangling) && !isWithin(realScroDir, dangling)) {
          pushHookRule(
            dangling,
            candidate,
            "subpath",
            false,
            true,
            false,
            "allow",
            "target of dangling git hooks symlink inside workspace is write-protected",
          )
        }
        return true
      }
      if (!inWorkspaceRoots(hooksEntry.path) || isWithin(realScroDir, hooksEntry.path)) {
        if (inWorkspaceRoots(candidate)) {
          pushHookRule(
            candidate,
            candidate,
            "literal",
            true,
            false,
            false,
            "deny",
            "git hooks symlink pointing outside workspace roots is denied without exposing its target",
          )
        }
        return true
      }
      pushHookRule(candidate, candidate, "literal", true, false, false, "allow", "git hooks symlink is write-protected")
      pushHookRule(
        hooksEntry.path,
        candidate,
        hooksEntry.isDir ? "subpath" : "literal",
        true,
        hooksEntry.isDir,
        false,
      )
      if (hooksEntry.isDir) absentHookDirs.delete(hooksEntry.path)
      return true
    }
    if (gitLayout.hooksDir !== undefined && !(await checkDarwinHookCandidate(gitLayout.hooksDir))) {
      const hooksEntry = await canonicalIfExists(gitLayout.hooksDir, realpathFn)
      if (hooksEntry !== undefined) {
        if (!isWholeAgentDarwin || (!isIsolatedHomeLeak(hooksEntry.path) && !isWithin(realScroDir, hooksEntry.path))) {
          pushHookRule(
            hooksEntry.path,
            gitLayout.hooksDir,
            hooksEntry.isDir ? "subpath" : "literal",
            true,
            hooksEntry.isDir,
            false,
          )
        }
        if (hooksEntry.isDir) absentHookDirs.delete(hooksEntry.path)
      } else {
        const canonicalAbsent = await canonicalizeTargetPath(
          gitLayout.hooksDir,
          realHome,
          realCwd,
          realpathFn,
        )
        if (!isWholeAgentDarwin || (!isIsolatedHomeLeak(canonicalAbsent) && !isWithin(realScroDir, canonicalAbsent))) {
          absentHookDirs.add(canonicalAbsent)
        }
      }
    }
    for (const hooksPath of absentHookDirs) {
      if (await checkDarwinHookCandidate(hooksPath)) continue
      const hooksEntry = await canonicalIfExists(hooksPath, realpathFn)
      const resolvedHooks = hooksEntry?.path ?? hooksPath
      if (isWholeAgentDarwin && (isIsolatedHomeLeak(resolvedHooks) || isWithin(realScroDir, resolvedHooks))) continue
      pushHookRule(
        resolvedHooks,
        hooksPath,
        hooksEntry === undefined || hooksEntry.isDir ? "subpath" : "literal",
        hooksEntry !== undefined,
        hooksEntry?.isDir ?? true,
        false,
      )
    }
  } else {
    for (const hooksCandidate of [gitLayout.defaultHooksDir, gitLayout.hooksDir]) {
      if (hooksCandidate === undefined) continue
      const hooksEntry = await canonicalIfExists(hooksCandidate, realpathFn)
      if (hooksEntry !== undefined) {
        if (hooksEntry.path !== "/" && !isWithin(realScroDir, hooksEntry.path) && !isIsolatedHomeLeak(hooksEntry.path)) {
          pushHookRule(
            hooksEntry.path,
            hooksCandidate,
            hooksEntry.isDir ? "subpath" : "literal",
            true,
            hooksEntry.isDir,
            true,
          )
        }
        continue
      }
      const absentHooks = await canonicalizeTargetPath(hooksCandidate, realHome, realCwd, realpathFn)
      const parentPath = dirname(absentHooks)
      if (!isWithin(realScroDir, absentHooks) && !isIsolatedHomeLeak(absentHooks)) {
        const parentInWorkspace = isBwrapWritableTarget(parentPath, bwrapWorkspaceRoots, realHome)
        pushHookRule(absentHooks, hooksCandidate, "subpath", false, true, parentInWorkspace)
      }
    }
  }

  // 3b. Whole-agent workspace persistence targets.
  // On Linux, only existing top-level entries are emitted so clean host repos are never
  // polluted with mountpoint files/dirs. On macOS Seatbelt, absent entries can also be
  // write-denied without creating any files on host.
  if (isWholeAgent && checkoutRoot !== "/" && checkoutRoot !== realHome) {
    const seenWp = new Set<string>()
    const addWorkspacePersistenceRule = (
      rulePath: string,
      sourcePath: string,
      isDir: boolean,
      exists: boolean,
      reason: string,
      read: PolicyRuleAction = "allow",
    ) => {
      if (
        rulePath === "/" ||
        isWithin(rulePath, realScroDir) ||
        isIsolatedHomeLeak(rulePath) ||
        seenWp.has(rulePath)
      ) {
        return
      }
      seenWp.add(rulePath)
      filesystem.push({
        path: rulePath,
        sourcePath,
        match: isDir ? "subpath" : "literal",
        read,
        write: "deny",
        category: "workspace-persistence",
        reason,
        exists,
        isDir,
        parentInWorkspace: isBwrapWritableTarget(dirname(rulePath), bwrapWorkspaceRoots, realHome),
      })
    }
    for (const rel of WHOLE_AGENT_WORKSPACE_PERSISTENCE_ENTRIES) {
      const defaultIsDir = WHOLE_AGENT_WORKSPACE_PERSISTENCE_DIRS.includes(rel)
      const rawPath = join(checkoutRoot, rel)
      const linkStat = await lstat(rawPath).catch(() => undefined)
      if (linkStat === undefined) {
        if (isWholeAgentDarwin) {
          addWorkspacePersistenceRule(
            rawPath,
            rawPath,
            defaultIsDir,
            false,
            defaultIsDir
              ? "workspace persistence directory is write-protected even when absent in macOS whole-agent confinement"
              : "workspace persistence file is write-protected even when absent in macOS whole-agent confinement",
          )
        }
        continue
      }
      const entry = await canonicalIfExists(rawPath, realpathFn)
      if (entry === undefined) {
        // Dangling symlink: keep link path denied on Darwin without exposing target,
        // and write-protect the resolved target when it lies inside writable workspace roots.
        if (isWholeAgentDarwin) {
          addWorkspacePersistenceRule(
            rawPath,
            rawPath,
            false,
            true,
            "workspace persistence symlink is write-protected without exposing its target",
            "deny",
          )
          const dangling = await resolveDanglingSymlinkTarget(rawPath)
          if (dangling !== undefined && inWorkspaceRoots(dangling) && !isWithin(realScroDir, dangling)) {
            addWorkspacePersistenceRule(
              dangling,
              rawPath,
              defaultIsDir,
              false,
              "target of dangling workspace persistence symlink inside workspace is write-protected",
            )
          }
        }
        continue
      }
      // Never expose a symlink target outside writable workspace roots.
      if (!bwrapWorkspaceRoots.some((root) => isWithin(entry.path, root)) || isWithin(realScroDir, entry.path)) {
        if (isWholeAgentDarwin && linkStat.isSymbolicLink()) {
          addWorkspacePersistenceRule(
            rawPath,
            rawPath,
            false,
            true,
            "workspace persistence symlink pointing outside workspace roots is write-protected without exposing its target",
            "deny",
          )
        }
        continue
      }
      if (isWholeAgentDarwin && linkStat.isSymbolicLink()) {
        addWorkspacePersistenceRule(
          rawPath,
          rawPath,
          false,
          true,
          "workspace persistence symlink is write-protected in macOS whole-agent confinement",
        )
      }
      const reason = entry.isDir
        ? "existing workspace persistence directory is write-protected at the top level in whole-agent confinement"
        : "existing workspace persistence file is write-protected in whole-agent confinement"
      addWorkspacePersistenceRule(entry.path, rawPath, entry.isDir, true, reason)
    }
  }

  // 4. Persistence dotfiles (command profile only; whole-agent isolates/denies HOME).
  const seenDotfiles = new Set<string>()
  for (const rel of isWholeAgent ? [] : PERSISTENCE_DOTFILES) {
    const rawPath = join(realHome, rel)
    const entry = await canonicalIfExists(rawPath, realpathFn)
    if (backend === "darwin-seatbelt") {
      if (!seenDotfiles.has(rawPath)) {
        seenDotfiles.add(rawPath)
        filesystem.push({
          path: rawPath,
          sourcePath: rawPath,
          match: "literal",
          read: "allow",
          write: "deny",
          category: "persistence-dotfile",
          reason: "shell and git dotfiles are write-protected against persistence",
          exists: entry !== undefined && entry.path === rawPath,
          isDir: false,
        })
      }
      if (entry !== undefined && entry.path !== rawPath && !seenDotfiles.has(entry.path)) {
        seenDotfiles.add(entry.path)
        filesystem.push({
          path: entry.path,
          sourcePath: rawPath,
          match: "literal",
          read: "allow",
          write: "deny",
          category: "persistence-dotfile",
          reason: "target of write-protected shell or git dotfile is write-protected against persistence",
          exists: true,
          isDir: entry.isDir,
        })
      }
    } else if (entry !== undefined && entry.path !== "/" && !isWithin(entry.path, realScroDir)) {
      if (!seenDotfiles.has(entry.path)) {
        seenDotfiles.add(entry.path)
        filesystem.push({
          path: entry.path,
          sourcePath: rawPath,
          match: "literal",
          read: "allow",
          write: "deny",
          category: "persistence-dotfile",
          reason: "shell and git dotfiles are write-protected against persistence",
          exists: true,
          isDir: entry.isDir,
        })
      }
    }
  }

  // 5. Persistence directories (.ssh, LaunchAgents on Darwin / systemd on Linux).
  // Skipped in whole-agent because isolated/denied HOME already blocks them.
  const seenPersistenceDirs = new Set<string>()
  for (const dir of isWholeAgent ? [] : persistenceDirsForBackend(backend, realHome)) {
    const entry = await canonicalIfExists(dir, realpathFn)
    if (backend === "darwin-seatbelt") {
      if (!seenPersistenceDirs.has(dir)) {
        seenPersistenceDirs.add(dir)
        filesystem.push({
          path: dir,
          sourcePath: dir,
          match: "subpath",
          read: "allow",
          write: "deny",
          category: "persistence-dir",
          reason: "persistence directory (.ssh or Library/LaunchAgents) is write-protected",
          exists: entry !== undefined && entry.path === dir,
          isDir: true,
        })
      }
      if (entry !== undefined && entry.path !== dir && !seenPersistenceDirs.has(entry.path)) {
        seenPersistenceDirs.add(entry.path)
        filesystem.push({
          path: entry.path,
          sourcePath: dir,
          match: entry.isDir ? "subpath" : "literal",
          read: "allow",
          write: "deny",
          category: "persistence-dir",
          reason: "target of write-protected persistence directory is write-protected",
          exists: true,
          isDir: entry.isDir,
        })
      }
    } else if (entry !== undefined && entry.path !== "/" && !isWithin(entry.path, realScroDir)) {
      if (!seenPersistenceDirs.has(entry.path)) {
        seenPersistenceDirs.add(entry.path)
        filesystem.push({
          path: entry.path,
          sourcePath: dir,
          match: entry.isDir ? "subpath" : "literal",
          read: "allow",
          write: "deny",
          category: "persistence-dir",
          reason: "persistence directory (.ssh or ~/.config/systemd) is write-protected",
          exists: true,
          isDir: entry.isDir,
        })
      }
    }
  }

  // 5b. Explicit trailing host HOME secret denials on macOS whole-agent so these
  // stay denied regardless of workspace or extraRoBinds ordering.
  if (isWholeAgentDarwin && !isRelocatedSandboxHome) {
    const seenDenied = new Set<string>()
    for (const rel of DARWIN_WHOLE_AGENT_DENIED_HOME_SUBPATHS) {
      const target = join(realHome, rel)
      if (!seenDenied.has(target)) {
        seenDenied.add(target)
        filesystem.push({
          path: target,
          sourcePath: target,
          match: "subpath",
          read: "deny",
          write: "deny",
          category: "host-home-secret",
          reason: `host ~/${rel} is denied in macOS whole-agent Seatbelt confinement`,
          exists: true,
          isDir: true,
        })
      }
      const realTarget = await realpathFn(target).catch(() => undefined)
      if (realTarget !== undefined && realTarget !== target && !seenDenied.has(realTarget)) {
        seenDenied.add(realTarget)
        filesystem.push({
          path: realTarget,
          sourcePath: target,
          match: "subpath",
          read: "deny",
          write: "deny",
          category: "host-home-secret",
          reason: `canonical target of host ~/${rel} is denied in macOS whole-agent Seatbelt confinement`,
          exists: true,
          isDir: true,
        })
      }
    }
  }

  // 6. Darwin forwarder token store (hidden read+write unconditionally).
  let tokensDir: string | undefined
  let tokensDirExists: boolean | undefined
  if (backend === "darwin-seatbelt") {
    const rawTokensDir = input.tokensDir ?? DARWIN_TOKENS_DIR
    const realTokensDir = await realpathFn(rawTokensDir).catch(() => undefined)
    tokensDir = realTokensDir ?? rawTokensDir
    tokensDirExists = realTokensDir !== undefined
    filesystem.push({
      path: tokensDir,
      sourcePath: rawTokensDir,
      match: "subpath",
      read: "deny",
      write: "deny",
      category: "tokens-store",
      reason: "forwarder token store is hidden from confined processes on macOS",
      exists: tokensDirExists,
      isDir: true,
    })
  }

  // 7. Trailing ~/.config/scro secrets mask.
  filesystem.push({
    path: realScroDir,
    sourcePath: scroDirPath,
    match: "subpath",
    read: "deny",
    write: "deny",
    category: "scro-secrets",
    reason: "~/.config/scro secrets and config are hidden from confined processes",
    exists: true,
    isDir: true,
  })

  // 8. Public CA read-only exceptions inside ~/.config/scro.
  const caBaseDir = backend === "darwin-seatbelt" ? scroDirPath : realScroDir
  for (const name of ["ca.pem", "ca-bundle.pem"]) {
    const entryPath = join(caBaseDir, name)
    const caEntry = await canonicalIfExists(entryPath, realpathFn)
    if (caEntry !== undefined) {
      filesystem.push({
        path: caEntry.path,
        sourcePath: join(realScroDir, name),
        match: "literal",
        read: "allow",
        write: "deny",
        category: "scro-ca",
        reason: "public proxy CA artifact remains readable (read-only) inside the sandbox",
        exists: true,
        isDir: caEntry.isDir,
      })
    }
  }

  // 8b. scro's SSH configs, which name sockets and commands and hold no secret. A whole-agent sandbox has its own.
  for (const name of isWholeAgent ? [] : ["ssh_config", "ssh_lifeline_config"]) {
    const entry = await canonicalIfExists(join(caBaseDir, name), realpathFn)
    if (entry === undefined) continue
    filesystem.push({
      path: entry.path,
      sourcePath: join(realScroDir, name),
      match: "literal",
      read: "allow",
      write: "deny",
      category: "ssh-config",
      reason: "scro's SSH config remains readable (read-only) inside the sandbox",
      exists: true,
      isDir: entry.isDir,
    })
  }

  let certsLink: PolicyCertsLink | undefined
  let certsIsDir: boolean | undefined
  const certsEntryPath = join(caBaseDir, "certs")
  const certsDestPath = join(realScroDir, "certs")
  const certsLinkStat = await lstat(certsEntryPath).catch(() => undefined)
  if (certsLinkStat !== undefined) {
    if (backend === "darwin-seatbelt") {
      filesystem.push({
        path: certsDestPath,
        sourcePath: certsDestPath,
        match: "literal",
        read: "allow",
        write: "deny",
        category: "scro-ca",
        reason: "public proxy CA certs directory entry remains readable (read-only) inside the sandbox",
        exists: true,
        isDir: certsLinkStat.isDirectory(),
      })
    }
    const certsReal = await canonicalIfExists(certsEntryPath, realpathFn)
    if (certsLinkStat.isSymbolicLink() && certsReal !== undefined) {
      const linkTarget = await readlinkSafe(certsEntryPath)
      if (linkTarget !== undefined) {
        certsLink = { entryPath: certsDestPath, target: linkTarget, realPath: certsReal.path }
      }
    } else if (certsLinkStat.isDirectory()) {
      certsIsDir = true
    }
    if (certsReal !== undefined && certsReal.isDir) {
      filesystem.push({
        path: certsReal.path,
        sourcePath: certsDestPath,
        match: "subpath",
        read: "allow",
        write: "deny",
        category: "scro-ca",
        reason: "public proxy CA certs directory remains readable (read-only) inside the sandbox",
        exists: true,
        isDir: true,
      })
    }
  }

  return {
    backend,
    profile,
    networkBoundary,
    realHome,
    realCwd,
    realScroDir,
    gitLayout,
    writableRoots,
    filesystem,
    network,
    ...(realSandboxTempDir === undefined ? {} : { sandboxTempDir: realSandboxTempDir }),
    ...(tokensDir === undefined ? {} : { tokensDir }),
    ...(tokensDirExists === undefined ? {} : { tokensDirExists }),
    ...(certsLink === undefined ? {} : { certsLink }),
    ...(certsIsDir === undefined ? {} : { certsIsDir }),
  }
}

const readlinkSafe = async (path: string): Promise<string | undefined> => {
  const { readlink } = await import("node:fs/promises")
  return readlink(path).catch(() => undefined)
}

/**
 * Pure shared evaluator for filesystem access against a `ConfinementPolicy`.
 * Matches rules in order (last match wins, matching Seatbelt SBPL and bwrap
 * mount precedence).
 */
export const evaluatePolicyPath = async (
  policy: ConfinementPolicy,
  rawPath: string,
  op: PolicyFsOp = "read",
  realpathFn: (path: string) => Promise<string> = realpath,
): Promise<PolicyEvaluationResult> => {
  const resolved = await canonicalizeTargetPath(rawPath, policy.realHome, policy.realCwd, realpathFn)
  let matched: PolicyFsRule | undefined
  for (const rule of policy.filesystem) {
    const hit = rule.match === "literal" ? resolved === rule.path : isWithin(resolved, rule.path)
    if (hit) matched = rule
  }
  if (matched === undefined) {
    return {
      allowed: false,
      kind: "path",
      target: rawPath,
      resolved,
      op,
      backend: policy.backend,
      network_boundary: policy.networkBoundary,
      category: "other",
      reason: "no confinement policy rule matched this path (fail-closed)",
    }
  }
  const allowed = op === "read" ? matched.read === "allow" : matched.write === "allow"
  return {
    allowed,
    kind: "path",
    target: rawPath,
    resolved,
    op,
    backend: policy.backend,
    network_boundary: policy.networkBoundary,
    category: matched.category,
    reason: matched.reason,
  }
}

const canonicalizeIpv6Host = (host: string): string | undefined => {
  const parsed = URL.parse(`http://[${host}]/`)
  if (parsed === null || parsed.hostname === "") return undefined
  return parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase()
}

const isLoopbackHost = (host: string): boolean => {
  const lower = host.toLowerCase().replace(/\.+$/, "")
  if (lower === "localhost" || lower.endsWith(".localhost")) return true
  if (lower === "::1" || lower === "::ffff:127.0.0.1") return true
  if (lower.includes(":")) {
    const canonical = canonicalizeIpv6Host(lower)
    if (canonical === "::1") return true
    if (canonical !== undefined && canonical.startsWith("::ffff:")) {
      const rest = canonical.slice("::ffff:".length)
      if (/^7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(rest)) return true
      if (/^127(?:\.\d{1,3}){3}$/.test(rest)) {
        return rest.split(".").every((octet) => Number(octet) <= 255)
      }
    }
  }
  if (/^127(?:\.\d{1,3}){3}$/.test(lower)) {
    return lower.split(".").every((octet) => Number(octet) <= 255)
  }
  return false
}

const parsePort = (rawPort: string): number | undefined => {
  if (!/^\d{1,5}$/.test(rawPort)) return undefined
  const num = Number(rawPort)
  return Number.isInteger(num) && num >= 1 && num <= 65535 ? num : undefined
}

interface ParsedHostTarget {
  readonly host: string
  readonly port?: number
  readonly resolved: string
}

const parseHostTarget = (rawTarget: string): ParsedHostTarget | undefined => {
  const trimmed = rawTarget.trim()
  if (trimmed === "") return undefined

  if (/^https?:\/\//i.test(trimmed)) {
    const parsed = URL.parse(trimmed)
    if (parsed === null || parsed.hostname === "") return undefined
    const rawHost = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase()
    const host = rawHost.includes(":") ? (canonicalizeIpv6Host(rawHost) ?? rawHost) : rawHost
    const explicitPort = parsed.port === "" ? undefined : parsePort(parsed.port)
    if (parsed.port !== "" && explicitPort === undefined) return undefined
    const port = explicitPort ?? (parsed.protocol === "https:" ? 443 : 80)
    const displayHost = host.includes(":") ? `[${host}]` : host
    return { host, port, resolved: `${displayHost}:${port}` }
  }

  // Bracketed IPv6 literal: [::1] or [0:0:0:0:0:0:0:1]:49050
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]")
    if (closeIdx <= 1) return undefined
    const rawHost = trimmed.slice(1, closeIdx).toLowerCase()
    const host = canonicalizeIpv6Host(rawHost)
    if (host === undefined) return undefined
    const rest = trimmed.slice(closeIdx + 1)
    if (rest === "") return { host, resolved: `[${host}]` }
    if (!rest.startsWith(":")) return undefined
    const port = parsePort(rest.slice(1))
    if (port === undefined) return undefined
    return { host, port, resolved: `[${host}]:${port}` }
  }

  // Unbracketed IPv6 literal (multiple colons, e.g. ::1 or 0:0:0:0:0:0:0:1 or ::ffff:127.0.0.1)
  const firstColon = trimmed.indexOf(":")
  const lastColon = trimmed.lastIndexOf(":")
  if (firstColon !== -1 && firstColon !== lastColon) {
    const rawHost = trimmed.toLowerCase()
    if (!/^[0-9a-f:.]+$/i.test(rawHost)) return undefined
    const host = canonicalizeIpv6Host(rawHost)
    if (host === undefined) return undefined
    return { host, resolved: `[${host}]` }
  }

  // host or host:port
  if (lastColon !== -1) {
    const host = trimmed.slice(0, lastColon).toLowerCase()
    const port = parsePort(trimmed.slice(lastColon + 1))
    if (host === "" || port === undefined || /\s/.test(host) || host.includes("/")) return undefined
    return { host, port, resolved: `${host}:${port}` }
  }

  if (/\s/.test(trimmed) || trimmed.includes("/")) return undefined
  const host = trimmed.toLowerCase()
  return { host, resolved: host }
}

export interface EvaluatePolicyHostOptions {
  readonly namespace?: PolicyNamespace
}

/**
 * Pure shared evaluator for host / endpoint / URL network reachability against
 * a `ConfinementPolicy`.
 */
export const evaluatePolicyHost = (
  policy: ConfinementPolicy,
  rawTarget: string,
  options?: EvaluatePolicyHostOptions,
): PolicyEvaluationResult => {
  const parsed = parseHostTarget(rawTarget)
  if (parsed === undefined) {
    return {
      allowed: false,
      kind: "host",
      target: rawTarget,
      resolved: rawTarget.trim(),
      backend: policy.backend,
      network_boundary: policy.networkBoundary,
      category: "external-host",
      reason: "invalid host or URL target",
    }
  }

  if (policy.backend === "unsupported") {
    return {
      allowed: false,
      kind: "host",
      target: rawTarget,
      resolved: parsed.resolved,
      backend: policy.backend,
      network_boundary: policy.networkBoundary,
      category: "external-host",
      reason: "local confinement is not supported on this platform",
    }
  }

  if (policy.networkBoundary === "isolated-uds-bridge" || policy.networkBoundary === "deny-default-single-port") {
    const isDarwin = policy.networkBoundary === "deny-default-single-port"
    if (isLoopbackHost(parsed.host)) {
      if (!isDarwin) {
        const namespace: PolicyNamespace = options?.namespace ?? "host"
        if (namespace === "sandbox") {
          if (
            parsed.port !== undefined &&
            policy.network.allowedPort !== undefined &&
            parsed.port === policy.network.allowedPort
          ) {
            return {
              allowed: true,
              kind: "host",
              target: rawTarget,
              resolved: parsed.resolved,
              namespace: "sandbox",
              backend: policy.backend,
              network_boundary: policy.networkBoundary,
              category: "leased-endpoint",
              reason:
                "this is the active in-sandbox proxy bridge listener forwarding to /run/scro-bridge/proxy.sock",
            }
          }
          return {
            allowed: true,
            kind: "host",
            target: rawTarget,
            resolved: parsed.resolved,
            namespace: "sandbox",
            backend: policy.backend,
            network_boundary: policy.networkBoundary,
            category: "loopback-port",
            reason:
              "Linux whole-agent confinement gives the sandbox its own isolated network namespace (--unshare-net); in-namespace loopback ports for local dev servers are allowed and unreachable from the host",
          }
        }
        if (
          parsed.port !== undefined &&
          policy.network.allowedPort !== undefined &&
          parsed.port === policy.network.allowedPort
        ) {
          return {
            allowed: false,
            kind: "host",
            target: rawTarget,
            resolved: parsed.resolved,
            namespace: "host",
            backend: policy.backend,
            network_boundary: policy.networkBoundary,
            category: "loopback-port",
            reason:
              `Linux whole-agent confinement isolates the network namespace (--unshare-net); host loopback port ${parsed.port} is not directly reachable from the sandbox (the active proxy bridge listens on port ${parsed.port} inside the sandbox namespace via /run/scro-bridge/proxy.sock; pass --namespace sandbox to inspect in-namespace loopback)`,
          }
        }
        return {
          allowed: false,
          kind: "host",
          target: rawTarget,
          resolved: parsed.resolved,
          namespace: "host",
          backend: policy.backend,
          network_boundary: policy.networkBoundary,
          category: "loopback-port",
          reason:
            "Linux whole-agent confinement isolates the network namespace (--unshare-net); host loopback ports are unreachable from the sandbox, whereas in-namespace loopback dev servers are allowed (pass --namespace sandbox to inspect in-namespace loopback)",
        }
      }
      if (
        parsed.port !== undefined &&
        policy.network.allowedPort !== undefined &&
        parsed.port === policy.network.allowedPort
      ) {
        return {
          allowed: true,
          kind: "host",
          target: rawTarget,
          resolved: parsed.resolved,
          backend: policy.backend,
          network_boundary: policy.networkBoundary,
          category: "leased-endpoint",
          reason:
            "this is the active leased forwarder session endpoint allowed by the deny-default Seatbelt profile",
        }
      }
      return {
        allowed: false,
        kind: "host",
        target: rawTarget,
        resolved: parsed.resolved,
        backend: policy.backend,
        network_boundary: policy.networkBoundary,
        category: "loopback-port",
        reason:
          "macOS whole-agent confinement uses a deny-default Seatbelt profile; only the leased forwarder port is allowed",
      }
    }
    return {
      allowed: false,
      kind: "host",
      target: rawTarget,
      resolved: parsed.resolved,
      backend: policy.backend,
      network_boundary: policy.networkBoundary,
      category: "external-host",
      reason: isDarwin
        ? "macOS whole-agent confinement uses a deny-default Seatbelt profile; direct external network access is denied"
        : "Linux whole-agent confinement isolates the network namespace (--unshare-net); direct external network access is denied",
    }
  }

  if (isLoopbackHost(parsed.host)) {
    if (parsed.port !== undefined) {
      const denied = policy.network.deniedPorts.find((d) => d.port === parsed.port)
      if (denied !== undefined) {
        return {
          allowed: false,
          kind: "host",
          target: rawTarget,
          resolved: parsed.resolved,
          backend: policy.backend,
          network_boundary: policy.networkBoundary,
          category: denied.category,
          reason: denied.reason,
        }
      }
      if (policy.network.allowedPort !== undefined && parsed.port === policy.network.allowedPort) {
        return {
          allowed: true,
          kind: "host",
          target: rawTarget,
          resolved: parsed.resolved,
          backend: policy.backend,
          network_boundary: policy.networkBoundary,
          category: "leased-endpoint",
          reason: "this is the active leased forwarder session endpoint",
        }
      }
    }
    return {
      allowed: true,
      kind: "host",
      target: rawTarget,
      resolved: parsed.resolved,
      backend: policy.backend,
      network_boundary: policy.networkBoundary,
      category: "loopback-port",
      reason:
        policy.networkBoundary === "shared-loopback"
          ? "Linux bwrap uses shared loopback without per-port firewalling"
          : "macOS Seatbelt allows loopback destinations outside the denied management, lease-pool, and forwarder port list",
    }
  }

  return {
    allowed: policy.network.defaultAction === "allow",
    kind: "host",
    target: rawTarget,
    resolved: parsed.resolved,
    backend: policy.backend,
    network_boundary: policy.networkBoundary,
    category: "external-host",
    reason:
      policy.networkBoundary === "shared-loopback"
        ? "outbound network is allowed under shared-loopback confinement"
        : "outbound network to non-loopback hosts is allowed outside denied loopback ports",
  }
}
