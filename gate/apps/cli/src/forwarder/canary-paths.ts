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
  ".pypirc",
  ".terraformrc",
  ".claude.json",
  ".mcp.json",
  "mcp.json",
  "opencode.json",
  "opencode.jsonc",
  join(".docker", "config.json"),
  join(".ssh", "config"),
  join(".railway", "config.json"),
  join(".config", "git", "credentials"),
  join(".config", "git", "config"),
  join(".config", "gcloud", "application_default_credentials.json"),
  join(".config", "pydantic-ai-pax", "mcp.json"),
  join(".config", "opencode", "opencode.json"),
  join(".config", "opencode", "opencode.jsonc"),
  join(".config", "zed", "settings.json"),
  join(".config", "amp", "settings.json"),
  join(".config", "amp", "settings.jsonc"),
  join(".config", "goose", "config.yaml"),
  join(".config", "goose", "secrets.yaml"),
  join(".config", "antigravity", "mcp-oauth-tokens-v2.json"),
  join(".config", "Claude", "claude_desktop_config.json"),
  join(".config", "Code", "User", "mcp.json"),
  join(".config", "Code - Insiders", "User", "mcp.json"),
  join("Library", "Application Support", "Claude", "claude_desktop_config.json"),
  join("Library", "Application Support", "Code", "User", "mcp.json"),
  join("Library", "Application Support", "Code - Insiders", "User", "mcp.json"),
  join("Library", "Application Support", "ampcode", "managed-settings.json"),
  join(".cache", "huggingface", "token"),
  ".gitconfig",
])

const forbiddenTopDirs = new Set([
  join(".config", "scro"),
  join(".config", "gh"),
  join(".config", "gcloud"),
  join(".config", "gws"),
  join(".config", "gogcli"),
  join(".local", "share", "gogcli"),
  join("Library", "Application Support", "gws"),
  join("Library", "Application Support", "gogcli"),
  join(".config", ".wrangler"),
  join(".config", "cloudflare"),
  join(".config", "opencode"),
  join(".config", "pydantic-ai-pax"),
  join(".config", "antigravity"),
  join(".config", "zed"),
  join(".config", "amp"),
  join(".config", "goose"),
  join(".config", "Claude"),
  join(".config", "Code"),
  join(".config", "Code - Insiders"),
  ".aws",
  ".docker",
  ".cargo",
  ".terraform.d",
  ".ssh",
  ".huggingface",
  join(".cache", "huggingface"),
  ".wrangler",
  ".cloudflared",
  ".cloudflare-warp",
  "cloudflare-warp",
  ".railway",
  ".fly",
  ".claude",
  ".cursor",
  ".codex",
  ".vscode",
  ".copilot",
  ".factory",
  ".pi",
  ".codeium",
  ".gemini",
  ".agents",
  ".pax",
  ".zed",
  ".cline",
  ".roo",
  ".amp",
  ".continue",
  join("Library", "Mobile Documents"),
  join("Library", "Application Support", "Claude"),
  join("Library", "Application Support", "Code"),
  join("Library", "Application Support", "Code - Insiders"),
  join("Library", "Application Support", "ampcode"),
])

const forbiddenBasenames = new Set([
  "mcp.json",
  ".mcp.json",
  "mcp-config.json",
  "mcp_config.json",
  "mcp_servers.json",
  "mcp_settings.json",
  "cline_mcp_settings.json",
  "claude_desktop_config.json",
  "opencode.json",
  "opencode.jsonc",
  ".claude.json",
  ".credentials.json",
  "mcp-oauth-tokens-v2.json",
  "hosts.yml",
  "cert.pem",
])

const forbiddenXdgSubdirs: ReadonlyArray<string> = [
  "scro",
  "gh",
  "gcloud",
  "gws",
  "gogcli",
  ".wrangler",
  "cloudflare",
  "opencode",
  "pydantic-ai-pax",
  "antigravity",
  "zed",
  "amp",
  "goose",
  "Claude",
  "Code",
  "Code - Insiders",
]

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
  if (forbiddenBasenames.has(base)) return true
  if (base === "env" || base.startsWith("env.") || base === ".env" || base.startsWith(".env.")) return true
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
    const gitDir = join(absXdg, "git")
    if (absCandidate === join(gitDir, "credentials") || absCandidate === join(gitDir, "config")) {
      return true
    }
    for (const sub of forbiddenXdgSubdirs) {
      const blockedDir = join(absXdg, sub)
      if (absCandidate === blockedDir || absCandidate.startsWith(`${blockedDir}${sep}`)) {
        return true
      }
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
