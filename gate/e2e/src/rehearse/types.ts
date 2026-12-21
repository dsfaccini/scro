/**
 * Core types and deterministic seeded PRNG for the autonomous rehearsal runtime.
 * Designed so public scenarios in `dsfaccini/scro` and external wrappers share
 * one Vitest-free contract with zero live mode.
 */

export type IsolationTier = "local-rehearsal" | "offline-qualification"

export interface PreflightCheckResult {
  readonly name: string
  readonly ok: boolean
  readonly detail?: string
}

export interface PreflightReport {
  readonly tier: IsolationTier
  readonly passed: boolean
  readonly checks: ReadonlyArray<PreflightCheckResult>
}

export interface StageRecord {
  readonly name: string
  readonly ok: boolean
  readonly durationMs: number
  readonly detail?: Readonly<Record<string, unknown>>
}

export interface DiagnosticsPaths {
  readonly dir: string | null
  readonly verdictPath: string | null
  readonly logPath: string | null
  readonly screenshotPath: string | null
}

export interface RehearsalVerdict {
  readonly schemaVersion: 1
  readonly tier: IsolationTier
  readonly scenario: string
  readonly passed: boolean
  readonly seed: number
  readonly realTime: boolean
  readonly buildDigest: string
  readonly buildReused: boolean
  readonly durationMs: number
  readonly preflight: PreflightReport
  readonly stages: ReadonlyArray<StageRecord>
  readonly failingStage: string | null
  readonly expected: string | null
  readonly actual: string | null
  readonly diagnostics: DiagnosticsPaths
  readonly rerunCommand: string
}

export interface RehearsalOptions {
  readonly seed: number
  readonly reuseBuild: boolean
  readonly keep: boolean
  readonly realTime: boolean
  readonly tier: IsolationTier
}

export interface RehearsalScenario {
  readonly name: string
  readonly summary: string
  readonly run: (ctx: ScenarioRunContext) => Promise<void>
}

export interface ScenarioRunContext {
  readonly options: RehearsalOptions
  readonly workDir: string
  readonly builtBin: string
  readonly buildDigest: string
  readonly buildReused: boolean
  readonly rng: SeededRng
  readonly stage: <A>(name: string, fn: () => Promise<A>, detail?: (result: A) => Readonly<Record<string, unknown>> | undefined) => Promise<A>
  readonly registerSecret: (secret: string) => void
  readonly redact: (text: string) => string
  readonly recordFailureContext: (input: { readonly expected: string; readonly actual: string; readonly screenshot?: Buffer; readonly extraLog?: string }) => void
  readonly registerLogSource: (label: string, read: () => string) => void
  readonly registerFailureHook: (hook: () => Promise<void>) => void
  readonly registerCleanup: (cleanup: () => Promise<void>) => void
}

/** Deterministic PRNG (mulberry32) so `--seed <n>` reproduces fixture IDs and orderings. */
export class SeededRng {
  #state: number

  constructor(seed: number) {
    this.#state = seed >>> 0
  }

  /** Next unsigned 32-bit integer. */
  nextUint32(): number {
    this.#state = (this.#state + 0x6d2b79f5) >>> 0
    let t = Math.imul(this.#state ^ (this.#state >>> 15), 1 | this.#state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return (t ^ (t >>> 14)) >>> 0
  }

  /** Deterministic lowercase hex string of `bytes` bytes (length `bytes * 2`). */
  hex(bytes: number): string {
    let out = ""
    while (out.length < bytes * 2) {
      out += this.nextUint32().toString(16).padStart(8, "0")
    }
    return out.slice(0, bytes * 2)
  }

  /** Deterministic lowercase alphanumeric suffix of `len` characters. */
  slug(len: number): string {
    const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    let out = ""
    for (let i = 0; i < len; i++) {
      out += alphabet[this.nextUint32() % alphabet.length] ?? "a"
    }
    return out
  }
}

/** Error that carries explicit expected vs actual comparison for actionable verdicts. */
export class RehearsalAssertionError extends Error {
  readonly expected: string
  readonly actual: string

  constructor(message: string, expected: string, actual: string) {
    super(message)
    this.name = "RehearsalAssertionError"
    this.expected = expected
    this.actual = actual
  }
}

export const expectEqual = <T>(actual: T, expected: T, label: string): void => {
  if (actual !== expected) {
    throw new RehearsalAssertionError(
      `${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
      `${label} === ${JSON.stringify(expected)}`,
      `${label} === ${JSON.stringify(actual)}`,
    )
  }
}

export const expectCondition = (condition: boolean, label: string, expected: string, actual: string): void => {
  if (!condition) {
    throw new RehearsalAssertionError(`${label}: expected ${expected}, got ${actual}`, `${label}: ${expected}`, actual)
  }
}
