/**
 * Shared helpers for autonomous rehearsal scenarios:
 * - extracting the fresh setup code from `proxy.log`
 * - running isolated `scro` CLI commands with strict env allowlist
 * - verifying proxy tunnel logs contain only expected upstream hosts
 * - checking logs and outputs for zero leaked secrets
 */
import { existsSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { Schema } from "effect"
import { repoRoot, scroBinary, toolPath } from "../paths"
import { run, type RunResult, waitFor } from "../processes"
import { buildCleanChildEnv, runPreflight } from "./preflight"
import { expectCondition, expectEqual, RehearsalAssertionError, type ScenarioRunContext } from "./types"

const ProxyLogLine = Schema.Struct({
  msg: Schema.optionalKey(Schema.String),
  host: Schema.optionalKey(Schema.String),
  decision: Schema.optionalKey(Schema.String),
})

const decodeProxyLogLine = Schema.decodeUnknownOption(Schema.fromJsonString(ProxyLogLine))

/** Reads the fresh setup code logged by `scro-proxy-test serve` on clean startup. */
export const readSetupCode = (proxyLogPath: string): string => {
  const text = readFileSync(proxyLogPath, "utf8")
  const match = /"setup_code":"([A-Z2-7]{26})"|setup_code=([A-Z2-7]{26})/.exec(text)
  const code = match?.[1] ?? match?.[2]
  if (code === undefined) {
    throw new RehearsalAssertionError("fresh setup_code missing from proxy.log", "26-char base32 setup_code", "not found")
  }
  return code
}

/** The first approval id in a command's output. An id can end in `-`, where `\b` does not match. */
export const approvalIdIn = (output: string): string | undefined => /\bapr_[A-Za-z0-9_-]+/.exec(output)?.[0]

/** Opens the running gate process's database. A write waits up to 5 s for the gate's own, instead of failing with "database is locked". */
export const openGateDatabase = (workDir: string): DatabaseSync => {
  const db = new DatabaseSync(join(workDir, "scro.db"))
  db.exec("PRAGMA busy_timeout = 5000")
  return db
}

/** Builds a verified, isolated child environment for an agent machine home. */
export const createIsolatedAgentEnv = (input: {
  readonly ctx: ScenarioRunContext
  readonly workspaceDir: string
  readonly agentHome: string
  readonly extraTools?: ReadonlyArray<string>
  readonly extraEnv?: Readonly<Record<string, string>>
}): Record<string, string> => {
  const cliDir = dirname(scroBinary)
  const basePath = toolPath("curl", "git", "gh", "node", "bun", ...(input.extraTools ?? []))
  const env = buildCleanChildEnv({
    PATH: `${cliDir}:${basePath}`,
    HOME: input.agentHome,
    TMPDIR: join(input.workspaceDir, "tmp"),
    SHELL: "/bin/bash",
    NO_COLOR: "1",
    DO_NOT_TRACK: "1",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GH_CONFIG_DIR: join(input.agentHome, "gh"),
    GH_NO_UPDATE_NOTIFIER: "1",
    GH_NO_EXTENSION_UPDATE_NOTIFIER: "1",
    GH_PROMPT_DISABLED: "1",
    GH_TELEMETRY: "false",
    ...input.extraEnv,
  })
  const report = runPreflight({
    tier: input.ctx.options.tier,
    workspaceDir: input.workspaceDir,
    childHome: input.agentHome,
    childEnv: env,
    reuseBuild: input.ctx.options.reuseBuild,
  })
  if (!report.passed) {
    const failed = report.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail ?? "failed"}`)
    throw new RehearsalAssertionError("agent preflight failed", "all preflight checks pass", failed.join("; "))
  }
  return env
}

/** Runs `scro` inside an isolated agent environment. */
export const runScro = (
  env: Readonly<Record<string, string>>,
  args: ReadonlyArray<string>,
  options?: { readonly cwd?: string; readonly stdin?: string; readonly timeoutMs?: number; readonly allowFailure?: boolean; readonly signal?: AbortSignal },
): Promise<RunResult> => {
  const cwd = options?.cwd ?? env["HOME"]
  return run(scroBinary, args, {
    env,
    ...(cwd === undefined ? {} : { cwd }),
    ...(options?.stdin === undefined ? {} : { stdin: options.stdin }),
    timeoutMs: options?.timeoutMs ?? 120_000,
    allowFailure: options?.allowFailure ?? true,
    ...(options?.signal === undefined ? {} : { signal: options.signal }),
  })
}

/** Connects an isolated agent home via `scro setup env --connect --stdin` and checks permissions. */
export const connectAgentMachine = async (input: {
  readonly env: Readonly<Record<string, string>>
  readonly setupLine: string
  readonly expectedAgentId: string
  readonly ctx: ScenarioRunContext
}): Promise<void> => {
  const connect = await runScro(input.env, ["setup", "env", "--connect", "--stdin"], {
    stdin: `${input.setupLine}\n`,
  })
  expectEqual(connect.code, 0, `scro setup env --connect exit (${input.ctx.redact(connect.stderr)})`)

  // Wait for whole-second clock alignment with gate startup signature check.
  await new Promise((resolve) => setTimeout(resolve, 1000 - (Date.now() % 1000) + 50))
  const whoami = await waitFor("scro whoami after connect", 15_000, async () => {
    const res = await runScro(input.env, ["run", "--", "scro", "whoami", "--json"])
    return res.code === 0 ? res : undefined
  })
  const WhoamiShape = Schema.Struct({
    agent_id: Schema.optionalKey(Schema.String),
    agentId: Schema.optionalKey(Schema.String),
  })
  const parsed = Schema.decodeUnknownSync(Schema.fromJsonString(WhoamiShape))(whoami.stdout)
  expectEqual(parsed.agent_id ?? parsed.agentId, input.expectedAgentId, "scro whoami agent_id")
}

/**
 * Inspects `proxy.log` to confirm every tunneled host belongs to `allowedHosts`
 * (always allowing `scro.agent`).
 */
export const assertProxyTunnelHosts = (proxyLogPath: string, allowedHosts: ReadonlySet<string>): ReadonlyArray<string> => {
  if (!existsSync(proxyLogPath)) return []
  const hosts = new Set<string>()
  const unexpected: Array<string> = []
  for (const line of readFileSync(proxyLogPath, "utf8").split("\n")) {
    const trimmed = line.trim()
    if (trimmed === "") continue
    const parsed = decodeProxyLogLine(trimmed)
    if (parsed._tag === "None") continue
    if (parsed.value.decision === "deny") continue
    const host = parsed.value.host
    if (host === undefined || host === "") continue
    const bare = host.split(":")[0]?.toLowerCase() ?? ""
    if (bare === "") continue
    hosts.add(bare)
    if (bare !== "scro.agent" && !allowedHosts.has(bare)) {
      unexpected.push(host)
    }
  }
  expectCondition(
    unexpected.length === 0,
    "proxy tunnel host allowlist",
    `only hosts in [${[...allowedHosts, "scro.agent"].join(", ")}]`,
    `unexpected hosts: ${unexpected.join(", ")}`,
  )
  return [...hosts].toSorted()
}

/** Asserts that none of `secrets` appear raw in any of the given strings or file paths. */
export const assertNoRawSecretLeaks = (
  secrets: ReadonlyArray<string>,
  surfaces: ReadonlyArray<{ readonly label: string; readonly content: string }>,
): void => {
  for (const surface of surfaces) {
    for (const secret of secrets) {
      if (secret.length >= 6 && surface.content.includes(secret)) {
        throw new RehearsalAssertionError(
          `raw secret leaked into ${surface.label}`,
          `zero raw secrets in ${surface.label}`,
          `found secret substring in ${surface.label}`,
        )
      }
    }
  }
}

export const connectionsPreloadPath = join(repoRoot, "e2e", "src", "connections.js")
