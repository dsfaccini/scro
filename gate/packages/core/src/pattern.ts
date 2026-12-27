/**
 * The pattern language for rule fields: a rule's scope and conditions, and
 * the names a gate module's policy matches.
 *
 * A pattern is `*` (any value), `prefix*` (any value starting with `prefix`), or
 * an exact value. There is no other wildcard. Two patterns that both match a
 * value are then always nested (one prefix extends the other), which keeps
 * specificity a plain number and lets the proposal diff enumerate every case.
 *
 * A pattern holds printable characters only: no control, format, surrogate,
 * private-use or unassigned code point (`\p{C}`, noncharacters included), no
 * line or paragraph separator, and no whitespace at either end. A rule names
 * what a person can read on the policy page.
 */
import { Schema } from "effect"
import { fold } from "./fold"

export const Glob = Schema.String.check(
  Schema.isPattern(/^(?:\*|(?!\s)[^*~\p{C}\p{Zl}\p{Zp}][^*\p{C}\p{Zl}\p{Zp}]*\*?)(?<!\s)$/u, {
    message:
      "expected `*`, `prefix*` or an exact value of printable characters without spaces at either end; `~` starts a token",
  }),
)
export type Glob = typeof Glob.Type

export const globMatches = (pattern: string, value: string): boolean =>
  pattern.endsWith("*") ? value.startsWith(pattern.slice(0, -1)) : value === pattern

/**
 * `globMatches` with both sides folded (`fold.ts`), for names the service
 * matches ignoring case. The pattern's trailing `*` stays the wildcard
 * whatever its text folds to.
 */
export const globMatchesFolded = (pattern: string, value: string): boolean =>
  pattern.endsWith("*") ? fold(value).startsWith(fold(pattern.slice(0, -1))) : fold(value) === fold(pattern)

/**
 * How narrow a glob is: an exact value ranks highest, then longer prefixes. For
 * two globs that both match one value, the higher rank matches a subset.
 */
export const globRank = (pattern: string): number =>
  pattern.endsWith("*") ? pattern.length - 1 : Number.POSITIVE_INFINITY

/**
 * Characters a distinguishing sample may append. `~` comes first because `Glob`
 * forbids a leading `~`, so the unmatched `(other)` sample (`prefix === ""`)
 * never matches any valid `Glob` pattern while still avoiding explicit `~*`
 * patterns via the next-character check. Every character here is invariant
 * under `toLowerCase()` and `fold()`, so case-folded sampling keeps cells apart.
 */
export const globSampleChars: ReadonlyArray<string> = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz/"]

export interface SampleGlobOptions {
  /** Fold patterns and distinguishing characters for case-insensitive dimensions such as `when.agent`. */
  readonly caseFold?: boolean
  /** Label for the unmatched `(other)` cell; defaults to `"(other)"`. */
  readonly otherLabel?: string
  /** Candidate distinguishing characters; defaults to `globSampleChars`. */
  readonly chars?: ReadonlyArray<string>
}

export interface GlobSampleCell {
  readonly label: string
  readonly value: string
  /** True on the unmatched `(other)` cell that stands for values no pattern names. */
  readonly isOther?: true
}

const foldForSampling = (text: string, caseFold: boolean): string => (caseFold ? text.toLowerCase() : text)

/**
 * A value that starts with `prefix` and matches no pattern in `patterns` that
 * does not match every such value: no exact value and no longer prefix.
 * Returns `undefined` when every candidate character is taken, so callers can
 * fail closed (`tooLargeToCompare`).
 */
export const distinguishingGlobValue = (
  prefix: string,
  patterns: ReadonlyArray<string>,
  options: Pick<SampleGlobOptions, "caseFold" | "chars"> = {},
): string | undefined => {
  const caseFold = options.caseFold === true
  const chars = options.chars ?? globSampleChars
  const f = (text: string) => foldForSampling(text, caseFold)
  const head = f(prefix)
  const exact = new Set(patterns.filter((p) => !p.endsWith("*")).map(f))
  const next = new Set(
    patterns.flatMap((p) => {
      const text = f(p.endsWith("*") ? p.slice(0, -1) : p)
      return text.length > head.length && text.startsWith(head) ? [text.charAt(head.length)] : []
    }),
  )
  const c = chars.find((ch) => {
    const folded = f(ch)
    return folded.length === 1 && !next.has(folded) && !exact.has(f(prefix + ch))
  })
  return c === undefined ? undefined : prefix + c
}

/**
 * Sample cells for a glob dimension: one cell per exact value, one
 * distinguishing cell per `prefix*` pattern, and one unmatched `(other)` cell.
 * Returns `undefined` when patterns exhaust the distinguishing alphabet so
 * callers can fail closed (`tooLargeToCompare`).
 */
export const sampleGlobCells = (
  patterns: ReadonlyArray<string>,
  options: SampleGlobOptions = {},
): ReadonlyArray<GlobSampleCell> | undefined => {
  const caseFold = options.caseFold === true
  const otherLabel = options.otherLabel ?? "(other)"
  const normalize = (p: string): string => {
    if (!caseFold) return p
    return p.endsWith("*") ? `${p.slice(0, -1).toLowerCase()}*` : p.toLowerCase()
  }
  const named: Array<string> = []
  const seen = new Set<string>()
  for (const raw of patterns) {
    if (raw === "*") continue
    const p = normalize(raw)
    if (seen.has(p)) continue
    seen.add(p)
    named.push(p)
  }
  const cells: Array<GlobSampleCell> = []
  for (const p of named) {
    if (!p.endsWith("*")) {
      cells.push({ label: p, value: p })
      continue
    }
    const value = distinguishingGlobValue(p.slice(0, -1), named, options)
    if (value === undefined) return undefined
    cells.push({ label: p, value })
  }
  const rest = distinguishingGlobValue("", named, options)
  if (rest === undefined) return undefined
  return [...cells, { label: otherLabel, value: rest, isOther: true }]
}
