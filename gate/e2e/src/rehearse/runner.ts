/**
 * Scenario execution engine for `bun run rehearse`:
 * - runs Tier 1 / Tier 2 preflight + sentinel self-test before building/starting
 * - builds or reuses content-addressed binaries (`--reuse-build`)
 * - runs the requested scenario and tracks stage timings and results
 * - on failure or `--keep`, persists ONLY scrubbed diagnostics (verdict JSON,
 *   redacted logs, scrubbed screenshot) while always destroying credentials,
 *   browser profiles, SQLite databases, and processes
 * - guarantees cleanup on SIGINT/SIGTERM
 */
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { buildArtifacts } from "../topology"
import { buildCleanChildEnv, runPreflight, verifyPreflightSentinel } from "./preflight"
import { SecretRedactor } from "./redact"
import {
  type DiagnosticsPaths,
  RehearsalAssertionError,
  type RehearsalOptions,
  type RehearsalScenario,
  type RehearsalVerdict,
  SeededRng,
  type StageRecord,
} from "./types"
import { formatRerunCommand, persistScrubbedDiagnostics } from "./verdict"

export const runScenario = async (scenario: RehearsalScenario, options: RehearsalOptions): Promise<RehearsalVerdict> => {
  const startedAt = Date.now()
  const redactor = new SecretRedactor()
  const stages: Array<StageRecord> = []
  const logSources: Array<{ readonly label: string; readonly read: () => string }> = []
  const failureHooks: Array<() => Promise<void>> = []

  let failingStage: string | null = null
  let expected: string | null = null
  let actual: string | null = null
  let failureScreenshot: Buffer | undefined

  // Step 1: Preflight + sentinel self-test before any build or process launch.
  const preflightWorkspace = mkdtempSync(join(tmpdir(), "scro-rehearse-preflight-"))
  let preflightReport: ReturnType<typeof runPreflight>
  try {
    const cleanHome = join(preflightWorkspace, "home")
    const baseEnv = buildCleanChildEnv({ PATH: "/usr/bin:/bin", HOME: cleanHome })
    const basePreflight = runPreflight({
      tier: options.tier,
      workspaceDir: preflightWorkspace,
      childHome: cleanHome,
      childEnv: baseEnv,
      reuseBuild: options.reuseBuild,
    })
    const sentinel = verifyPreflightSentinel()
    const checks = [...basePreflight.checks, sentinel]
    preflightReport = {
      tier: options.tier,
      passed: checks.every((c) => c.ok),
      checks,
    }
  } finally {
    rmSync(preflightWorkspace, { recursive: true, force: true })
  }

  const emptyDiag: DiagnosticsPaths = { dir: null, verdictPath: null, logPath: null, screenshotPath: null }
  const rerunCommand = formatRerunCommand({
    scenario: scenario.name,
    seed: options.seed,
    realTime: options.realTime,
    keep: true,
  })

  if (!preflightReport.passed) {
    const failed = preflightReport.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail ?? "failed"}`)
    const verdict: RehearsalVerdict = {
      schemaVersion: 1,
      tier: options.tier,
      scenario: scenario.name,
      passed: false,
      seed: options.seed,
      realTime: options.realTime,
      buildDigest: "not-built",
      buildReused: false,
      durationMs: Date.now() - startedAt,
      preflight: preflightReport,
      stages,
      failingStage: "preflight",
      expected: "all isolation preflight checks pass",
      actual: failed.join("; "),
      diagnostics: emptyDiag,
      rerunCommand,
    }
    const diag = persistScrubbedDiagnostics({
      scenario: scenario.name,
      seed: options.seed,
      redactor,
      logs: [{ label: "preflight", content: JSON.stringify(preflightReport, null, 2) }],
      verdict,
    })
    return { ...verdict, diagnostics: diag }
  }

  // Step 2: Build or reuse content-addressed artifacts.
  const buildStart = Date.now()
  let built: Awaited<ReturnType<typeof buildArtifacts>> | undefined
  try {
    built = await buildArtifacts({
      reuseBuild: options.reuseBuild,
      offlineQualification: options.tier === "offline-qualification",
    })
    stages.push({
      name: built.reused ? "reuse content-hashed binaries" : "build binaries",
      ok: true,
      durationMs: Date.now() - buildStart,
      detail: { digest: built.digest.slice(0, 12), reused: built.reused },
    })
  } catch (error) {
    const msg = redactor.scrub(error instanceof Error ? error.message : String(error))
    stages.push({ name: "build binaries", ok: false, durationMs: Date.now() - buildStart })
    const verdict: RehearsalVerdict = {
      schemaVersion: 1,
      tier: options.tier,
      scenario: scenario.name,
      passed: false,
      seed: options.seed,
      realTime: options.realTime,
      buildDigest: "build-failed",
      buildReused: false,
      durationMs: Date.now() - startedAt,
      preflight: preflightReport,
      stages,
      failingStage: "build binaries",
      expected: "binaries build cleanly",
      actual: msg,
      diagnostics: emptyDiag,
      rerunCommand,
    }
    const diag = persistScrubbedDiagnostics({
      scenario: scenario.name,
      seed: options.seed,
      redactor,
      logs: [{ label: "build-error", content: msg }],
      verdict,
    })
    return { ...verdict, diagnostics: diag }
  }

  // Step 3: Execute the scenario inside a disposable workspace owned by the runner.
  const workDir = mkdtempSync(join(tmpdir(), `scro-rehearse-${scenario.name}-`))
  const rng = new SeededRng(options.seed)
  const cleanups: Array<() => Promise<void>> = []
  let passed = false
  let currentStage = "init"

  const runCleanups = async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()
      if (fn !== undefined) await fn().catch(() => undefined)
    }
    rmSync(workDir, { recursive: true, force: true })
  }

  const onSignal = () => {
    void runCleanups().finally(() => {
      built?.cleanup()
      process.exit(130)
    })
  }
  process.once("SIGINT", onSignal)
  process.once("SIGTERM", onSignal)

  try {
    await scenario.run({
      options,
      workDir,
      builtBin: built.binDir,
      buildDigest: built.digest,
      buildReused: built.reused,
      rng,
      stage: async (name, fn, detailFn) => {
        currentStage = name
        const t0 = Date.now()
        try {
          const result = await fn()
          const detail = detailFn?.(result)
          stages.push({ name, ok: true, durationMs: Date.now() - t0, ...(detail === undefined ? {} : { detail }) })
          return result
        } catch (error) {
          stages.push({ name, ok: false, durationMs: Date.now() - t0 })
          throw error
        }
      },
      registerSecret: (secret) => redactor.add(secret),
      redact: (text) => redactor.scrub(text),
      recordFailureContext: (input) => {
        if (expected === null) expected = redactor.scrub(input.expected)
        if (actual === null) actual = redactor.scrub(input.actual)
        if (input.screenshot !== undefined && failureScreenshot === undefined) {
          failureScreenshot = input.screenshot
        }
        if (input.extraLog !== undefined) {
          logSources.push({ label: "extra", read: () => input.extraLog ?? "" })
        }
      },
      registerLogSource: (label, read) => logSources.push({ label, read }),
      registerFailureHook: (hook) => failureHooks.push(hook),
      registerCleanup: (cleanup) => cleanups.push(cleanup),
    })
    passed = true
  } catch (error) {
    failingStage = currentStage
    if (error instanceof RehearsalAssertionError) {
      expected = redactor.scrub(error.expected)
      actual = redactor.scrub(error.actual)
    } else {
      expected = "stage succeeds"
      actual = redactor.scrub(error instanceof Error ? error.message : String(error))
    }
    for (const hook of failureHooks) {
      await hook().catch(() => undefined)
    }
  }

  // Collect redacted logs while workDir still exists, then destroy everything.
  const collectedLogs = logSources.map((src) => {
    let content = ""
    try {
      content = src.read()
    } catch {
      content = "(unavailable)"
    }
    return { label: src.label, content }
  })

  process.removeListener("SIGINT", onSignal)
  process.removeListener("SIGTERM", onSignal)
  await runCleanups()
  built.cleanup()

  const baseVerdict: RehearsalVerdict = {
    schemaVersion: 1,
    tier: options.tier,
    scenario: scenario.name,
    passed,
    seed: options.seed,
    realTime: options.realTime,
    buildDigest: built.digest,
    buildReused: built.reused,
    durationMs: Date.now() - startedAt,
    preflight: preflightReport,
    stages,
    failingStage,
    expected,
    actual,
    diagnostics: emptyDiag,
    rerunCommand,
  }

  if (!passed || options.keep) {
    const diag = persistScrubbedDiagnostics({
      scenario: scenario.name,
      seed: options.seed,
      redactor,
      logs: collectedLogs,
      ...(failureScreenshot === undefined ? {} : { screenshot: failureScreenshot }),
      verdict: baseVerdict,
    })
    return { ...baseVerdict, diagnostics: diag }
  }

  return baseVerdict
}
