/**
 * macOS Seatbelt (SBPL) profile generator for opt-in local confinement.
 *
 * Derives all path and loopback-port rules from the canonical
 * `ConfinementPolicy` IR (`policy.ts`). Uses `(version 1) (allow default)` with:
 * - individual `(deny network-outbound (remote ip "localhost:<port>"))` rules
 *   for the forwarder management port, every sibling lease pool port, and any
 *   other forwarder port configured in `~/.config/scro/env*`,
 * - canonicalized `realpath` file denials on `~/.config/scro` (and the
 *   forwarder token store), keeping only public CA files and scro's SSH configs
 *   readable (read-only), and no connection to the machine's SSH agent,
 * - write denials on high-value persistence targets, `.git/config*`, and
 *   `<gitHooksDir>`.
 */
import { dirname } from "node:path"
import {
  buildConfinementPolicy,
  type ConfinementPolicy,
  type ConfinementPolicyCategory,
  type ConfinementProfile,
  DARWIN_TOKENS_DIR,
  discoverOtherForwarderPorts,
  isWithin,
  type PolicyLeaseInfo,
} from "./policy"

export { DARWIN_TOKENS_DIR, discoverOtherForwarderPorts }

export const SEATBELT_BINARY = "/usr/bin/sandbox-exec"

export type SeatbeltLeaseInfo = PolicyLeaseInfo

export interface SeatbeltProfileInput {
  readonly home: string
  readonly cwd: string
  readonly lease: SeatbeltLeaseInfo
  readonly profile?: ConfinementProfile
  readonly sandboxTempDir?: string
  readonly extraRoBinds?: ReadonlyArray<string>
  readonly extraDeniedPorts?: ReadonlyArray<number>
  readonly tokensDir?: string
  readonly policy?: ConfinementPolicy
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

const collectSafeAncestorMetadataPaths = (policy: ConfinementPolicy): ReadonlyArray<string> => {
  const ancestors = new Set<string>(["/", "/Users", "/private", "/private/tmp", "/private/var", "/System/Volumes/Data"])
  const addAncestors = (target: string) => {
    let cursor = dirname(target)
    while (true) {
      ancestors.add(cursor)
      const parent = dirname(cursor)
      if (parent === cursor) break
      cursor = parent
    }
  }
  for (const rule of policy.filesystem) {
    if (
      rule.category === "workspace" ||
      rule.category === "tmp" ||
      rule.category === "scro-ca" ||
      rule.category === "scro-secrets" ||
      (rule.category === "system-ro" && rule.read === "allow")
    ) {
      addAncestors(rule.path)
    }
  }
  if (policy.sandboxTempDir !== undefined) addAncestors(policy.sandboxTempDir)
  return [...ancestors].sort()
}

const COMMAND_MODE_PROTECTED_CATEGORIES: ReadonlySet<ConfinementPolicyCategory> = new Set([
  "git-config",
  "git-hooks",
  "workspace-persistence",
  "scro-secrets",
  "tokens-store",
  "persistence-dotfile",
  "persistence-dir",
])

const WHOLE_AGENT_PROTECTED_CATEGORIES: ReadonlySet<ConfinementPolicyCategory> = new Set([
  "git-config",
  "git-hooks",
  "workspace-persistence",
])

const collectProtectedWorkspaceAncestors = (policy: ConfinementPolicy): ReadonlyArray<string> => {
  const ancestors = new Set<string>()
  const addAncestorsToRoot = (start: string) => {
    let cursor = dirname(start)
    while (cursor !== "/") {
      ancestors.add(cursor)
      const parent = dirname(cursor)
      if (parent === cursor) break
      cursor = parent
    }
  }

  // Under command mode's `(allow default)`, every parent directory above
  // checkoutRoot is writable, so walk every write-denied target's ancestors all
  // the way up to (excluding) `/` to prevent rename-swapping `repo`,
  // linked-worktree `commonGitDir`, external `hooksPath` parents, `$HOME/.git`,
  // or secret/persistence parents. `(literal "<dir>")` still allows creating,
  // editing, and renaming entries inside `<dir>`.
  if (policy.profile !== "whole-agent") {
    for (const rule of policy.filesystem) {
      if (rule.write !== "deny" || !COMMAND_MODE_PROTECTED_CATEGORIES.has(rule.category)) {
        continue
      }
      addAncestorsToRoot(rule.path)
    }
    return [...ancestors].sort()
  }

  const workspaceRoots = policy.filesystem
    .filter((r) => r.category === "workspace")
    .map((r) => r.path)
  for (const rule of policy.filesystem) {
    if (rule.write !== "deny" || !WHOLE_AGENT_PROTECTED_CATEGORIES.has(rule.category)) {
      continue
    }
    let cursor = dirname(rule.path)
    while (workspaceRoots.some((root) => cursor !== root && isWithin(cursor, root))) {
      ancestors.add(cursor)
      const parent = dirname(cursor)
      if (parent === cursor) break
      cursor = parent
    }
  }
  // Protect external linked-worktree git dirs (`commonGitDir` / `gitDir`)
  // themselves so a whole-agent run cannot rename `commonGitDir` away.
  for (const candidate of [policy.gitLayout.commonGitDir, policy.gitLayout.gitDir]) {
    if (
      candidate !== undefined &&
      candidate !== "/" &&
      candidate !== policy.realHome &&
      candidate !== policy.gitLayout.checkoutRoot &&
      !isWithin(policy.realScroDir, candidate) &&
      !isWithin(candidate, policy.realScroDir)
    ) {
      ancestors.add(candidate)
    }
  }
  return [...ancestors].sort()
}

// Prevent rename()/rmdir() of protected ancestor directories (and external
// linked-worktree git dirs in whole-agent mode) while keeping sibling files
// and subdirectories such as `.git/index` and `.git/objects` writable.
const appendProtectedWorkspaceAncestorDenies = (lines: Array<string>, policy: ConfinementPolicy): void => {
  for (const dir of collectProtectedWorkspaceAncestors(policy)) {
    lines.push(`(deny file-write-unlink (literal "${escapeSbplString(dir)}"))`)
  }
}

/**
 * Renders a deny-default Seatbelt SBPL profile for macOS whole-agent confinement.
 * Never emits a blanket `(allow mach-lookup)`.
 */
export const renderWholeAgentSeatbeltProfile = (policy: ConfinementPolicy): string => {
  const lines: Array<string> = [
    "(version 1)",
    "(deny default)",
    '(import "system.sb")',
    "(allow process-fork)",
    "(allow process-exec)",
    '(deny process-exec (literal "/usr/bin/sudo"))',
    '(deny process-exec (literal "/usr/bin/su"))',
    "(allow signal (target same-sandbox))",
    "(allow process-info* (target same-sandbox))",
    "(allow sysctl-read)",
    // Override system.sb's syslog socket rule and /cores/ core-dump write rule.
    "(deny network-outbound)",
    '(deny file-write* (subpath "/cores"))',
  ]

  // Network isolation: ONLY the leased loopback port and Unix sockets inside sandboxTempDir.
  if (policy.network.allowedPort !== undefined) {
    lines.push(`(allow network-outbound (remote ip "localhost:${policy.network.allowedPort}"))`)
  }
  if (policy.sandboxTempDir !== undefined && policy.sandboxTempDir !== "") {
    const escapedTmp = escapeSbplString(policy.sandboxTempDir)
    lines.push(`(allow network-bind (local unix-socket (subpath "${escapedTmp}")))`)
    lines.push(`(allow network-inbound (local unix-socket (subpath "${escapedTmp}")))`)
    lines.push(`(allow network-outbound (remote unix-socket (subpath "${escapedTmp}")))`)
  }

  // Allow file-read-metadata on safe ancestor literals so realpath traversal works
  // without exposing stat on sibling host secrets; buildConfinementPolicy ensures
  // allowed paths are disjoint from denied host-home secret subpaths.
  for (const ancestor of collectSafeAncestorMetadataPaths(policy)) {
    lines.push(`(allow file-read-metadata (literal "${escapeSbplString(ancestor)}"))`)
  }

  // Filesystem rules emitted in exact IR evaluation order (last match wins).
  for (const rule of policy.filesystem) {
    const escaped = escapeSbplString(rule.path)
    if (rule.category === "other") {
      continue
    }
    if (rule.category === "scro-secrets") {
      lines.push(`(deny file-read* file-write* (subpath "${escaped}"))`)
      lines.push(`(allow file-read-metadata (literal "${escaped}"))`)
      continue
    }
    if (rule.category === "scro-ca") {
      lines.push(`(allow file-read* (${rule.match} "${escaped}"))`)
      lines.push(`(deny file-write* (${rule.match} "${escaped}"))`)
      continue
    }
    if (rule.category === "tokens-store" || rule.category === "host-home-secret") {
      lines.push(`(deny file-read* file-write* (${rule.match} "${escaped}"))`)
      continue
    }
    if (rule.read === "deny" && rule.write === "deny") {
      lines.push(`(deny file-read* file-write* (${rule.match} "${escaped}"))`)
      continue
    }
    if (rule.read === "allow" && rule.write === "allow") {
      lines.push(`(allow file-read* file-write* (${rule.match} "${escaped}"))`)
      if (rule.path === "/dev/tty" || rule.path === "/dev/dtracehelper") {
        lines.push(`(allow file-ioctl (${rule.match} "${escaped}"))`)
      }
      if (rule.executable !== false) {
        lines.push(`(allow file-map-executable (${rule.match} "${escaped}"))`)
      }
      continue
    }
    if (rule.category === "system-ro" && rule.read === "allow" && rule.write === "deny") {
      lines.push(`(allow file-read* (${rule.match} "${escaped}"))`)
      if (rule.executable !== false) {
        lines.push(`(allow file-map-executable (${rule.match} "${escaped}"))`)
      }
      continue
    }
    if (rule.write === "deny" && rule.read === "allow") {
      lines.push(`(deny file-write* (${rule.match} "${escaped}"))`)
    }
  }

  appendProtectedWorkspaceAncestorDenies(lines, policy)

  return `${lines.join("\n")}\n`
}

/** Renders a Seatbelt SBPL profile string from an already-built `ConfinementPolicy`. */
export const renderSeatbeltProfile = (policy: ConfinementPolicy): string => {
  if (policy.profile === "whole-agent") {
    return renderWholeAgentSeatbeltProfile(policy)
  }
  const lines: Array<string> = ["(version 1)", "(allow default)"]

  for (const denied of policy.network.deniedPorts) {
    lines.push(`(deny network-outbound (remote ip "localhost:${denied.port}"))`)
  }

  for (const rule of policy.filesystem) {
    if (rule.category === "other") continue
    const escaped = escapeSbplString(rule.path)
    if (rule.category === "scro-secrets") {
      lines.push(`(deny file-read* file-write* (subpath "${escaped}"))`)
      lines.push(`(allow file-read-metadata (literal "${escaped}"))`)
      // The machine's SSH agent uses the machine's credentials, which may be more than the session's.
      lines.push(`(deny network-outbound (remote unix-socket (subpath "${escaped}/ssh")))`)
      continue
    }
    if (rule.category === "scro-ca" || rule.category === "ssh-config") {
      lines.push(`(allow file-read* (${rule.match} "${escaped}"))`)
      lines.push(`(deny file-write* (${rule.match} "${escaped}"))`)
      continue
    }
    if (rule.category === "tokens-store") {
      // Always deny unconditionally so creating/populating the store later stays blocked.
      lines.push(`(deny file-read* file-write* (subpath "${escaped}"))`)
      continue
    }
    if (rule.write === "deny" && rule.read === "allow") {
      lines.push(`(deny file-write* (${rule.match} "${escaped}"))`)
    }
  }

  appendProtectedWorkspaceAncestorDenies(lines, policy)

  return `${lines.join("\n")}\n`
}

/**
 * Generates a Seatbelt SBPL profile string for one leased Darwin session.
 * All paths are validated against control characters, canonicalized via
 * `realpath`, and escaped before interpolation.
 */
export const buildSeatbeltProfile = async (input: SeatbeltProfileInput): Promise<string> => {
  const policy =
    input.policy ??
    (await buildConfinementPolicy({
      home: input.home,
      cwd: input.cwd,
      backend: "darwin-seatbelt",
      profile: input.profile ?? "command",
      lease: input.lease,
      ...(input.sandboxTempDir === undefined ? {} : { sandboxTempDir: input.sandboxTempDir }),
      ...(input.extraRoBinds === undefined ? {} : { extraRoBinds: input.extraRoBinds }),
      ...(input.extraDeniedPorts === undefined ? {} : { extraDeniedPorts: input.extraDeniedPorts }),
      ...(input.tokensDir === undefined ? {} : { tokensDir: input.tokensDir }),
    }))
  return renderSeatbeltProfile(policy)
}

/** Builds argv for spawning `/usr/bin/sandbox-exec` directly without a shell wrapper. */
export const buildSeatbeltArgs = (profile: string, command: ReadonlyArray<string>): ReadonlyArray<string> => [
  "-p",
  profile,
  "--",
  ...command,
]
