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
  | "unsupported"

export const DARWIN_TOKENS_DIR = "/Library/Application Support/scro/tokens"
export const WHOLE_AGENT_BRIDGE_MOUNT_DIR = "/run/scro-bridge"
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
  if (backend === "darwin-seatbelt") return "per-port-seatbelt"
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
  readonly extraRoBinds?: ReadonlyArray<string>
  readonly leasePool?: { readonly start: number; readonly end: number }
  readonly extraDeniedPorts?: ReadonlyArray<number>
  readonly tokensDir?: string
  readonly realpathFn?: (path: string) => Promise<string>
  readonly refuseUnsafeCwd?: boolean
}

export interface PolicyEvaluationResult {
  readonly allowed: boolean
  readonly kind: "path" | "host"
  readonly target: string
  readonly resolved: string
  readonly op?: PolicyFsOp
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
  const allowedPort = backend === "linux-bwrap" && profile === "whole-agent"
    ? (input.bridgePort ?? input.lease?.port)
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
  const networkBoundary = detectNetworkBoundary(backend, profile)
  const realpathFn = input.realpathFn ?? realpath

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
    if (isWholeAgentLinux) {
      if (realCwd === realHome) {
        throw new Error("scro: refusing to start whole-agent confined run with working directory equal to HOME")
      }
      if (isWithin(realScroDir, realCwd)) {
        throw new Error("scro: refusing to start whole-agent confined run with working directory containing ~/.config/scro")
      }
    }
  }

  const gitLayout = await resolveGitLayout(realCwd, realHome)
  const checkoutRoot = gitLayout.checkoutRoot

  if (isWholeAgentLinux && input.refuseUnsafeCwd === true) {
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
    isWholeAgentLinux && (isWithin(realScroDir, root) || isWithin(root, realScroDir))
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
  if (backend === "darwin-seatbelt") {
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
  writableRootSet.add("/tmp")
  const realTmp = await realpathFn("/tmp").catch(() => undefined)
  if (realTmp !== undefined) writableRootSet.add(realTmp)
  const writableRoots = [...writableRootSet]

  const extraPorts =
    backend === "darwin-seatbelt"
      ? (input.extraDeniedPorts ?? (await discoverOtherForwarderPorts(input.home)))
      : []
  const network = buildNetworkPolicy(backend, profile, input, extraPorts)

  const filesystem: Array<PolicyFsRule> = []

  // 1. Default / base layer (lowest precedence).
  if (backend === "darwin-seatbelt") {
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
            reason: entry.isDir
              ? "verified script package directory is re-bound read-only inside isolated HOME"
              : "executable file is re-bound read-only inside isolated HOME",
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
          reason: "executable file is re-bound read-only inside isolated HOME",
          exists: false,
          isDir: false,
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

  // 2. Protected git config files.
  const isIsolatedHomeLeak = (p: string): boolean =>
    isWholeAgentLinux &&
    isWithin(p, realHome) &&
    !bwrapWorkspaceRoots.some((root) => isWithin(p, root))
  const seenConfigPaths = new Set<string>()
  for (const cfgFile of gitLayout.configFiles) {
    const entry = await canonicalIfExists(cfgFile, realpathFn)
    if (entry !== undefined) {
      if (
        backend === "linux-bwrap" &&
        (entry.path === "/" || isWithin(entry.path, realScroDir) || isIsolatedHomeLeak(entry.path))
      ) {
        continue
      }
      if (!seenConfigPaths.has(entry.path)) {
        seenConfigPaths.add(entry.path)
        filesystem.push({
          path: entry.path,
          sourcePath: cfgFile,
          match: "literal",
          read: "allow",
          write: "deny",
          category: "git-config",
          reason: "git config is write-protected to prevent hooksPath or credential-helper tampering",
          exists: true,
          isDir: entry.isDir,
        })
      }
      continue
    }
    const absentPath = await canonicalizeTargetPath(cfgFile, realHome, realCwd, realpathFn)
    const parentPath = dirname(absentPath)
    if (backend === "linux-bwrap" && (isWithin(parentPath, realScroDir) || isIsolatedHomeLeak(absentPath))) continue
    if (!seenConfigPaths.has(absentPath)) {
      seenConfigPaths.add(absentPath)
      const parentInWorkspace = isBwrapWritableTarget(parentPath, bwrapWorkspaceRoots, realHome)
      filesystem.push({
        path: absentPath,
        sourcePath: cfgFile,
        match: "literal",
        read: "allow",
        write: "deny",
        category: "git-config",
        reason: "git config is write-protected even when absent to prevent hooksPath injection",
        exists: false,
        isDir: false,
        parentInWorkspace,
      })
    }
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
  ) => {
    if (seenHookPaths.has(path)) return
    seenHookPaths.add(path)
    filesystem.push({
      path,
      sourcePath,
      match,
      read: "allow",
      write: "deny",
      category: "git-hooks",
      reason: "git hooks directory is write-protected against code execution on host git commands",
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
    if (gitLayout.hooksDir !== undefined) {
      const hooksEntry = await canonicalIfExists(gitLayout.hooksDir, realpathFn)
      if (hooksEntry !== undefined) {
        pushHookRule(
          hooksEntry.path,
          gitLayout.hooksDir,
          hooksEntry.isDir ? "subpath" : "literal",
          true,
          hooksEntry.isDir,
          false,
        )
        if (hooksEntry.isDir) absentHookDirs.delete(hooksEntry.path)
      } else {
        const canonicalAbsent = await canonicalizeTargetPath(
          gitLayout.hooksDir,
          realHome,
          realCwd,
          realpathFn,
        )
        absentHookDirs.add(canonicalAbsent)
      }
    }
    for (const hooksPath of absentHookDirs) {
      const hooksEntry = await canonicalIfExists(hooksPath, realpathFn)
      pushHookRule(
        hooksEntry?.path ?? hooksPath,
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

  // 3b. Whole-agent Linux workspace persistence targets (existing top-level entries only).
  // Absent entries are intentionally omitted so clean host repos are never polluted with
  // 0-byte mountpoint files or empty directories; policy.ts and bwrap.ts stay in strict parity.
  if (isWholeAgentLinux && checkoutRoot !== "/" && checkoutRoot !== realHome) {
    const seenWp = new Set<string>()
    const addWorkspacePersistenceRule = (
      rulePath: string,
      sourcePath: string,
      isDir: boolean,
      exists: boolean,
      reason: string,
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
        read: "allow",
        write: "deny",
        category: "workspace-persistence",
        reason,
        exists,
        isDir,
        parentInWorkspace: isBwrapWritableTarget(dirname(rulePath), bwrapWorkspaceRoots, realHome),
      })
    }
    for (const rel of WHOLE_AGENT_WORKSPACE_PERSISTENCE_ENTRIES) {
      const rawPath = join(checkoutRoot, rel)
      const linkStat = await lstat(rawPath).catch(() => undefined)
      if (linkStat === undefined) continue
      const entry = await canonicalIfExists(rawPath, realpathFn)
      if (entry === undefined) continue
      // Never emit an unresolved symlink path or a target outside writable workspace roots:
      // `bwrap --ro-bind <symlink> <symlink>` follows symlinks on both host and sandbox sides
      // and could mount host secrets inside the isolated HOME.
      if (!bwrapWorkspaceRoots.some((root) => isWithin(entry.path, root))) continue
      if (isWithin(realScroDir, entry.path)) continue
      const reason = entry.isDir
        ? "existing workspace persistence directory is write-protected at the top level in whole-agent confinement"
        : "existing workspace persistence file is write-protected in whole-agent confinement"
      addWorkspacePersistenceRule(entry.path, rawPath, entry.isDir, true, reason)
    }
  }

  // 4. Persistence dotfiles (command profile only; whole-agent isolates HOME behind tmpfs).
  const seenDotfiles = new Set<string>()
  for (const rel of isWholeAgentLinux ? [] : PERSISTENCE_DOTFILES) {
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
  // Skipped in whole-agent Linux because isolated HOME tmpfs hides host ~/.ssh and ~/.config/systemd.
  const seenPersistenceDirs = new Set<string>()
  for (const dir of isWholeAgentLinux ? [] : persistenceDirsForBackend(backend, realHome)) {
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
const darwinWholeAgentSuffix = (policy: ConfinementPolicy): string =>
  policy.backend === "darwin-seatbelt" && policy.profile === "whole-agent"
    ? " (macOS whole-agent Seatbelt profile is not yet qualified)"
    : ""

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
  const suffix = darwinWholeAgentSuffix(policy)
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
      reason: `no confinement policy rule matched this path (fail-closed)${suffix}`,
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
    reason: `${matched.reason}${suffix}`,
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

/**
 * Pure shared evaluator for host / endpoint / URL network reachability against
 * a `ConfinementPolicy`.
 */
export const evaluatePolicyHost = (
  policy: ConfinementPolicy,
  rawTarget: string,
): PolicyEvaluationResult => {
  const suffix = darwinWholeAgentSuffix(policy)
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
      reason: `invalid host or URL target${suffix}`,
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

  if (policy.networkBoundary === "isolated-uds-bridge") {
    if (isLoopbackHost(parsed.host)) {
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
          reason: "this is the bridged proxy endpoint reachable via /run/scro-bridge/proxy.sock",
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
        reason: "Linux whole-agent confinement isolates the network namespace (--unshare-net); non-bridge loopback ports are denied",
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
      reason: "Linux whole-agent confinement isolates the network namespace (--unshare-net); direct external network access is denied",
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
          reason: `${denied.reason}${suffix}`,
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
          reason: `this is the active leased forwarder session endpoint${suffix}`,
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
          : `macOS Seatbelt allows loopback destinations outside the denied management, lease-pool, and forwarder port list${suffix}`,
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
        : `outbound network to non-loopback hosts is allowed outside denied loopback ports${suffix}`,
  }
}
