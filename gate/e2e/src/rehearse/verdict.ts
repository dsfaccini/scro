/**
 * Actionable verdict emission and scrubbed diagnostics retention.
 *
 * Under `--keep` or on failure, writes ONLY scrubbed diagnostics (verdict JSON,
 * redacted process logs, scrubbed failure screenshot) to a fresh diagnostics
 * directory while the caller still destroys the workspace, credentials,
 * browser profile, SQLite database, and processes.
 */
import { mkdirSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { SecretRedactor } from "./redact"
import type { DiagnosticsPaths, RehearsalVerdict } from "./types"

export const formatRerunCommand = (input: {
  readonly scenario: string
  readonly seed: number
  readonly realTime: boolean
  readonly keep?: boolean
}): string => {
  const parts = ["bun run rehearse", input.scenario, "--seed", String(input.seed)]
  if (input.realTime) parts.push("--real-time")
  if (input.keep === true) parts.push("--keep")
  return parts.join(" ")
}

export interface PersistDiagnosticsInput {
  readonly scenario: string
  readonly seed: number
  readonly redactor: SecretRedactor
  readonly logs: ReadonlyArray<{ readonly label: string; readonly content: string }>
  readonly screenshot?: Buffer
  readonly verdict: RehearsalVerdict
}

/**
 * Writes scrubbed diagnostics only: verdict JSON, redacted logs, and optional
 * failure screenshot. Never copies credentials, browser profiles, or SQLite DBs.
 */
export const persistScrubbedDiagnostics = (input: PersistDiagnosticsInput): DiagnosticsPaths => {
  const stamp = new Date().toISOString().replaceAll(":", "").replaceAll(".", "").replaceAll("-", "")
  const dir = join(tmpdir(), `scro-rehearse-diag-${input.scenario}-${input.seed}-${stamp}`)
  mkdirSync(dir, { recursive: true, mode: 0o700 })

  const logPath = join(dir, "redacted.log")
  const combinedLogs = input.logs
    .map((entry) => `=== ${entry.label} ===\n${input.redactor.scrub(entry.content)}`)
    .join("\n\n")
  writeFileSync(logPath, `${combinedLogs}\n`, { mode: 0o600 })

  let screenshotPath: string | null = null
  if (input.screenshot !== undefined) {
    screenshotPath = join(dir, "failure-scrubbed.png")
    writeFileSync(screenshotPath, input.screenshot, { mode: 0o600 })
  }

  const verdictPath = join(dir, "verdict.json")
  const finalVerdict: RehearsalVerdict = {
    ...input.verdict,
    diagnostics: { dir, verdictPath, logPath, screenshotPath },
  }
  const serialized = input.redactor.scrub(JSON.stringify(finalVerdict, null, 2))
  if (input.redactor.containsRawSecret(serialized)) {
    throw new Error("internal error: raw secret remained in verdict JSON after redaction")
  }
  writeFileSync(verdictPath, `${serialized}\n`, { mode: 0o600 })
  return { dir, verdictPath, logPath, screenshotPath }
}

/** Prints a concise, self-diagnosing summary so an agent can act immediately on a failure. */
export const formatVerdictSummary = (verdict: RehearsalVerdict): string => {
  const lines: Array<string> = []
  if (verdict.passed) {
    lines.push(`PASS ${verdict.scenario} [tier=${verdict.tier}, seed=${verdict.seed}, ${verdict.durationMs}ms, build=${verdict.buildDigest.slice(0, 12)}${verdict.buildReused ? " reused" : ""}]`)
    for (const s of verdict.stages) {
      lines.push(`  ok  ${s.name} (${s.durationMs}ms)`)
    }
    if (verdict.diagnostics.dir !== null) {
      lines.push(`  diagnostics (scrubbed only): ${verdict.diagnostics.dir}`)
      if (verdict.diagnostics.verdictPath !== null) lines.push(`  verdict: ${verdict.diagnostics.verdictPath}`)
      if (verdict.diagnostics.logPath !== null) lines.push(`  redacted log: ${verdict.diagnostics.logPath}`)
    }
    return lines.join("\n")
  }

  lines.push(`FAIL ${verdict.scenario} [tier=${verdict.tier}, seed=${verdict.seed}, ${verdict.durationMs}ms]`)
  if (verdict.failingStage !== null) lines.push(`  failing stage: ${verdict.failingStage}`)
  if (verdict.expected !== null) lines.push(`  expected:      ${verdict.expected}`)
  if (verdict.actual !== null) lines.push(`  actual:        ${verdict.actual}`)
  if (verdict.diagnostics.logPath !== null) lines.push(`  redacted log:  ${verdict.diagnostics.logPath}`)
  if (verdict.diagnostics.screenshotPath !== null) lines.push(`  screenshot:    ${verdict.diagnostics.screenshotPath}`)
  if (verdict.diagnostics.verdictPath !== null) lines.push(`  verdict json:  ${verdict.diagnostics.verdictPath}`)
  lines.push(`  rerun:         ${verdict.rerunCommand}`)
  return lines.join("\n")
}
