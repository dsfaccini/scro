/**
 * Tier 1 local-rehearsal and Tier 2 offline-qualification preflight checks.
 *
 * Enforces:
 * - child environments are constructed from an empty map + explicit allowlist
 * - disallowed credential/proxy/sentinel environment variables are rejected
 * - child HOME is inside the disposable workspace (never host HOME) and has no
 *   host credential directories or files (`~/.config/scro`, `~/.config/gh`,
 *   `~/.aws`, `~/.wrangler`, etc.)
 * - preflight self-test injects a harmless sentinel in both env and home and
 *   proves refusal before any process starts
 *
 * Records check names and boolean results only — never environment values.
 */
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join, resolve } from "node:path"
import type { IsolationTier, PreflightCheckResult, PreflightReport } from "./types"

/** Environment keys permitted inside an isolated rehearsal child environment. */
export const allowedChildEnvKeys: ReadonlySet<string> = new Set([
  "PATH",
  "HOME",
  "TMPDIR",
  "SHELL",
  "TERM",
  "NO_COLOR",
  "DO_NOT_TRACK",
  "GIT_CONFIG_NOSYSTEM",
  "GIT_TERMINAL_PROMPT",
  "GH_CONFIG_DIR",
  "GH_NO_UPDATE_NOTIFIER",
  "GH_NO_EXTENSION_UPDATE_NOTIFIER",
  "GH_PROMPT_DISABLED",
  "GH_TELEMETRY",
  "NODE_OPTIONS",
  "E2E_CONNECTIONS_LOG",
  "WRANGLER_SEND_METRICS",
  "WRANGLER_HIDE_BANNER",
  "WRANGLER_LOG",
  "CLOUDFLARE_ACCOUNT_ID",
  "CF_TELEMETRY",
  "FLY_AGENT_SOCKET_PATH",
  "FLY_SEND_METRICS",
  "FLY_NO_UPDATE_CHECK",
  "RAILWAY_NO_TELEMETRY",
  "RAILWAY_NO_AUTO_UPDATE",
  "AWS_EC2_METADATA_DISABLED",
  "AWS_RETRY_MODE",
  "AWS_MAX_ATTEMPTS",
  "LD_LIBRARY_PATH",
  "FONTCONFIG_FILE",
])

/** Names that must NEVER enter a child environment before `scro run` injects placeholders. */
export const disallowedChildEnvPatterns: ReadonlyArray<RegExp> = [
  /^GH_TOKEN$/i,
  /^GITHUB_TOKEN$/i,
  /^FLY_(API|ACCESS)_TOKEN$/i,
  /^(CLOUDFLARE|CF)_API_(TOKEN|KEY)$/i,
  /^AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN|PROFILE)$/i,
  /^RAILWAY_(API_)?TOKEN$/i,
  /^HCLOUD_TOKEN$/i,
  /^GOOGLE_(APPLICATION_CREDENTIALS|OAUTH_ACCESS_TOKEN)$/i,
  /^CLOUDSDK_AUTH_ACCESS_TOKEN$/i,
  /^(HTTPS?|ALL)_PROXY$/i,
  /^SCRO_REHEARSE_SENTINEL$/i,
]

/** Host credential files/directories that must not exist in a fresh child HOME before setup. */
export const forbiddenCredentialPaths: ReadonlyArray<string> = [
  ".config/scro",
  ".config/gh",
  ".aws",
  ".wrangler",
  ".config/.wrangler",
  ".config/gcloud",
  ".fly",
  ".railway",
  ".config/hcloud",
  ".netrc",
  ".git-credentials",
  ".ssh",
]

export const detectIsolationTier = (env: Readonly<Record<string, string | undefined>> = process.env): IsolationTier => {
  const requested = env["SCRO_REHEARSE_TIER"]
  if (requested === "offline-qualification") return "offline-qualification"
  return "local-rehearsal"
}

export interface PreflightInput {
  readonly tier: IsolationTier
  readonly workspaceDir: string
  readonly childHome: string
  readonly childEnv: Readonly<Record<string, string>>
  readonly reuseBuild: boolean
  readonly hostHome?: string
}

/** Builds a clean child environment from an empty object plus explicit allowlisted overrides. */
export const buildCleanChildEnv = (values: Readonly<Record<string, string>>): Record<string, string> => {
  const env: Record<string, string> = {}
  for (const [key, value] of Object.entries(values)) {
    if (!allowedChildEnvKeys.has(key)) {
      throw new Error(`disallowed child environment key: ${key}`)
    }
    if (disallowedChildEnvPatterns.some((pattern) => pattern.test(key))) {
      throw new Error(`forbidden credential/proxy environment key: ${key}`)
    }
    env[key] = value
  }
  return env
}

/**
 * Validates isolation invariants before any rehearsal process starts.
 * Never logs or returns environment values.
 */
export const runPreflight = (input: PreflightInput): PreflightReport => {
  const checks: Array<PreflightCheckResult> = []
  const resolvedWork = resolve(input.workspaceDir)
  const resolvedChildHome = resolve(input.childHome)
  const resolvedHostHome = resolve(input.hostHome ?? homedir())

  // 1. Child HOME must live inside the disposable workspace, never host HOME.
  const homeInsideWorkspace =
    resolvedChildHome !== resolvedHostHome &&
    (resolvedChildHome === resolvedWork || resolvedChildHome.startsWith(`${resolvedWork}/`))
  checks.push({
    name: "child-home-isolated",
    ok: homeInsideWorkspace,
    ...(homeInsideWorkspace ? {} : { detail: "child HOME is outside the disposable workspace or equals host HOME" }),
  })

  // 2. Child environment must contain only allowlisted keys and zero credential/proxy vars.
  const unexpectedKeys = Object.keys(input.childEnv).filter((k) => !allowedChildEnvKeys.has(k))
  const forbiddenKeys = Object.keys(input.childEnv).filter((k) => disallowedChildEnvPatterns.some((p) => p.test(k)))
  const envClean = unexpectedKeys.length === 0 && forbiddenKeys.length === 0
  checks.push({
    name: "child-env-allowlist",
    ok: envClean,
    ...(envClean
      ? {}
      : {
          detail: `rejected env keys: ${[...new Set([...unexpectedKeys, ...forbiddenKeys])].sort().join(", ")}`,
        }),
  })

  // 3. Child HOME must not contain pre-existing host credential files or folders.
  const presentCreds = forbiddenCredentialPaths.filter((rel) => existsSync(join(resolvedChildHome, rel)))
  checks.push({
    name: "child-home-no-host-credentials",
    ok: presentCreds.length === 0,
    ...(presentCreds.length === 0 ? {} : { detail: `pre-existing credential paths in child HOME: ${presentCreds.join(", ")}` }),
  })

  // 4. Tier 2 rejects --reuse-build.
  const reuseAllowed = !(input.tier === "offline-qualification" && input.reuseBuild)
  checks.push({
    name: "tier-build-reuse-policy",
    ok: reuseAllowed,
    ...(reuseAllowed ? {} : { detail: "--reuse-build is rejected in offline-qualification tier" }),
  })

  const passed = checks.every((c) => c.ok)
  return { tier: input.tier, passed, checks }
}

/**
 * Self-test required by Tier 1 isolation: injects a harmless sentinel into a
 * disallowed env key and a disallowed credential file in a throwaway dir and
 * verifies preflight refuses both before startup.
 */
export const verifyPreflightSentinel = (): PreflightCheckResult => {
  const scratch = mkdtempSync(join(tmpdir(), "scro-rehearse-sentinel-"))
  try {
    const cleanHome = join(scratch, "clean-home")
    mkdirSync(cleanHome, { mode: 0o700 })
    const envReport = runPreflight({
      tier: "local-rehearsal",
      workspaceDir: scratch,
      childHome: cleanHome,
      childEnv: { PATH: "/usr/bin:/bin", HOME: cleanHome, SCRO_REHEARSE_SENTINEL: "sentinel" },
      reuseBuild: false,
    })
    if (envReport.passed) {
      return { name: "preflight-sentinel-self-test", ok: false, detail: "preflight failed to reject sentinel env var" }
    }

    const credHome = join(scratch, "cred-home")
    mkdirSync(join(credHome, ".config", "gh"), { recursive: true, mode: 0o700 })
    writeFileSync(join(credHome, ".config", "gh", "hosts.yml"), "sentinel: true\n", { mode: 0o600 })
    const fileReport = runPreflight({
      tier: "local-rehearsal",
      workspaceDir: scratch,
      childHome: credHome,
      childEnv: { PATH: "/usr/bin:/bin", HOME: credHome },
      reuseBuild: false,
    })
    if (fileReport.passed) {
      return { name: "preflight-sentinel-self-test", ok: false, detail: "preflight failed to reject sentinel credential file" }
    }

    return { name: "preflight-sentinel-self-test", ok: true }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
