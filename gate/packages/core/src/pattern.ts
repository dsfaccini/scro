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
