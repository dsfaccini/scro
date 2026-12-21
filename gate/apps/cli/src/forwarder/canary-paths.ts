/**
 * Hardcoded disqualified-path guard and CSPRNG inactive lure-path picker for
 * opt-in local breach canaries.
 *
 * Refuses every active credential file, shell startup file, scro config,
 * harness MCP config, cloud-sync directory, `doctorPlaces` active path, and
 * any path residing inside a `.git` tree.
 */
import { randomBytes } from "node:crypto"
import { existsSync } from "node:fs"
import { basename, dirname, join, relative, resolve, sep } from "node:path"

const shellStartupNames = new Set([
  ".zshenv",
  ".zshrc",
  ".zprofile",
  ".zlogin",
  ".bashrc",
  ".bash_profile",
  ".profile",
])

const cloudSyncDirs = new Set([
  "Desktop",
  "Documents",
  "Dropbox",
  "OneDrive",
  "Google Drive",
])

const forbiddenExactRelative = new Set([
  join(".config", "gh", "hosts.yml"),
  join(".aws", "credentials"),
  join(".aws", "config"),
  ".netrc",
  ".git-credentials",
  ".npmrc",
  ".mcp.json",
  "mcp.json",
  join(".config", "git", "credentials"),
  join(".config", "git", "config"),
  ".gitconfig",
])

const forbiddenTopDirs = new Set([
  join(".config", "scro"),
  join(".config", "gh"),
  ".aws",
  ".claude",
  ".cursor",
  ".codex",
  join("Library", "Mobile Documents"),
])

const hasGitAncestor = (absPath: string): boolean => {
  let cur = dirname(absPath)
  while (true) {
    if (existsSync(join(cur, ".git"))) return true
    const parent = dirname(cur)
    if (parent === cur) return false
    cur = parent
  }
}

/**
 * Returns `true` when `candidatePath` is disqualified from holding a breach
 * canary because an honest CLI, shell, scanner, sync agent, or `scro doctor`
 * reads or indexes it.
 */
export const isDisqualifiedCanaryPath = (
  candidatePath: string,
  home: string,
  xdgConfigHome?: string,
): boolean => {
  const absHome = resolve(home)
  const absCandidate = resolve(candidatePath)
  const rel = relative(absHome, absCandidate)
  if (rel === "" || rel.startsWith("..") || rel.startsWith(sep)) {
    return true
  }

  const base = basename(absCandidate)
  if (shellStartupNames.has(base)) return true
  if (base === "env" || base.startsWith("env.") || base === ".env" || base.startsWith(".env.")) return true
  if (base === "mcp.json" || base === ".mcp.json") return true
  if (base.endsWith(".bak")) return true

  const parts = rel.split(sep)
  if (parts.some((p) => p === ".git")) return true
  const top = parts[0] ?? ""
  if (cloudSyncDirs.has(top)) return true

  if (forbiddenExactRelative.has(rel)) return true
  for (const dir of forbiddenTopDirs) {
    if (rel === dir || rel.startsWith(`${dir}${sep}`)) return true
  }

  if (xdgConfigHome !== undefined && xdgConfigHome.trim() !== "") {
    const absXdg = resolve(xdgConfigHome)
    const gitCreds = join(absXdg, "git", "credentials")
    const scroDir = join(absXdg, "scro")
    if (absCandidate === gitCreds || absCandidate === scroDir || absCandidate.startsWith(`${scroDir}${sep}`)) {
      return true
    }
  }

  if (hasGitAncestor(absCandidate)) return true
  return false
}

const envPrefixes = ["staging", "runner", "preview", "ci", "ops", "edge"] as const
const roleSuffixes = ["relay", "agent", "proxy", "cache", "auth"] as const
const fileLeaves = ["credentials.ini", "session.conf", "upstream.cfg", "endpoint.env", "profile.toml"] as const

const randomIndex = (length: number): number => {
  const buf = randomBytes(4)
  const value = buf.readUInt32BE(0)
  return value % length
}

/**
 * Draws `count` distinct CSPRNG-randomized inactive lure paths under
 * `$HOME/.config/<plausible-subdir>/<plausible-file>`, verified against
 * `isDisqualifiedCanaryPath`.
 */
export const pickInactiveCanaryPaths = (
  home: string,
  count = 2,
  xdgConfigHome?: string,
): ReadonlyArray<string> => {
  const configRoot = xdgConfigHome !== undefined && xdgConfigHome.trim() !== ""
    ? resolve(xdgConfigHome)
    : join(resolve(home), ".config")
  const picked: Array<string> = []
  const used = new Set<string>()
  for (let attempt = 0; attempt < 64 && picked.length < count; attempt++) {
    const prefix = envPrefixes[randomIndex(envPrefixes.length)] ?? "staging"
    const suffix = roleSuffixes[randomIndex(roleSuffixes.length)] ?? "relay"
    const leaf = fileLeaves[randomIndex(fileLeaves.length)] ?? "session.conf"
    const candidate = join(configRoot, `${prefix}-${suffix}`, leaf)
    if (used.has(candidate)) continue
    if (isDisqualifiedCanaryPath(candidate, home, xdgConfigHome)) continue
    if (existsSync(candidate)) continue
    used.add(candidate)
    picked.push(candidate)
  }
  return picked
}
