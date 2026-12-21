/**
 * CLI entrypoint for `bun run rehearse <scenario> [flags]`.
 *
 * Supported flags:
 *   --list          List available scenarios
 *   --seed <n>      Deterministic integer seed (default: 17)
 *   --reuse-build   Reuse content-hashed binaries (rejected in Tier 2)
 *   --keep          Retain scrubbed diagnostics only (verdict JSON, redacted logs,
 *                   scrubbed screenshots); still destroys credentials, browser
 *                   profiles, SQLite DBs, and processes
 *   --real-time     Opt into slow real-clock hold checks (e.g. 50s Cloudflare hold)
 *
 * Has NO live mode. All runs target local fakes only.
 */
import { detectIsolationTier } from "./preflight"
import { runScenario } from "./runner"
import { approvalsScenario } from "./scenarios/approvals"
import { cloudflareDashboardScenario } from "./scenarios/cloudflare-dashboard"
import { flyFirstSignScenario } from "./scenarios/fly-first-sign"
import { losingAllowScenario } from "./scenarios/losing-allow"
import { policyMatrixScenario } from "./scenarios/policy-matrix"
import type { RehearsalScenario } from "./types"
import { formatVerdictSummary } from "./verdict"

export const scenarios: ReadonlyArray<RehearsalScenario> = [
  flyFirstSignScenario,
  policyMatrixScenario,
  losingAllowScenario,
  approvalsScenario,
  cloudflareDashboardScenario,
]

export interface ParsedArgs {
  readonly list: boolean
  readonly scenario: string | undefined
  readonly seed: number
  readonly reuseBuild: boolean
  readonly keep: boolean
  readonly realTime: boolean
}

export const parseCliArgs = (argv: ReadonlyArray<string>): ParsedArgs => {
  let list = false
  let scenario: string | undefined
  let seed = 17
  let reuseBuild = false
  let keep = false
  let realTime = false

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === undefined) continue
    if (arg === "--list" || arg === "-l") {
      list = true
    } else if (arg === "--reuse-build") {
      reuseBuild = true
    } else if (arg === "--keep") {
      keep = true
    } else if (arg === "--real-time") {
      realTime = true
    } else if (arg === "--seed") {
      const next = argv[++i]
      if (next === undefined || !/^\d+$/.test(next)) {
        throw new Error("--seed requires a non-negative integer")
      }
      seed = Number(next)
    } else if (arg.startsWith("--seed=")) {
      const raw = arg.slice("--seed=".length)
      if (!/^\d+$/.test(raw)) {
        throw new Error("--seed requires a non-negative integer")
      }
      seed = Number(raw)
    } else if (arg === "--help" || arg === "-h") {
      list = true
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown flag: ${arg}`)
    } else if (scenario === undefined) {
      scenario = arg
    } else {
      throw new Error(`unexpected positional argument: ${arg}`)
    }
  }

  return { list, scenario, seed, reuseBuild, keep, realTime }
}

const usage = (): string => {
  const lines = [
    "Usage: bun run rehearse <scenario> [--seed <n>] [--reuse-build] [--keep] [--real-time]",
    "       bun run rehearse --list",
    "",
    "Scenarios:",
    ...scenarios.map((s) => `  ${s.name.padEnd(22)} ${s.summary}`),
  ]
  return lines.join("\n")
}

const main = async () => {
  let parsed: ParsedArgs
  try {
    parsed = parseCliArgs(process.argv.slice(2))
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error))
    console.error(usage())
    process.exitCode = 2
    return
  }

  if (parsed.list || parsed.scenario === undefined) {
    console.log(usage())
    if (!parsed.list) process.exitCode = 2
    return
  }

  const selected = scenarios.find((s) => s.name === parsed.scenario)
  if (selected === undefined) {
    console.error(`Unknown scenario: ${parsed.scenario}`)
    console.error(usage())
    process.exitCode = 2
    return
  }

  const verdict = await runScenario(selected, {
    seed: parsed.seed,
    reuseBuild: parsed.reuseBuild,
    keep: parsed.keep,
    realTime: parsed.realTime,
    tier: detectIsolationTier(),
  })

  console.log(formatVerdictSummary(verdict))
  if (!verdict.passed) {
    process.exitCode = 1
  }
}

if (import.meta.main) {
  void main()
}
