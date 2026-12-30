/** Path matching as the proxy process's allowlist matches an ask rule. */
import { fold } from "../fold"

/** Whether `segment` matches a rule's literal: in any case, and before a `.` or `:` suffix. */
export const matchesLiteral = (literal: string, segment: string): boolean => {
  const folded = fold(segment)
  return folded === literal || folded.startsWith(`${literal}.`) || folded.startsWith(`${literal}:`)
}

/** The segment `*` takes in `pattern` when `segments` match it whole. */
export const resourceIn = (pattern: string, segments: ReadonlyArray<string>): string | undefined => {
  const parts = pattern.split("/")
  if (parts.length !== segments.length || !parts.every((p, i) => p === "*" || matchesLiteral(p, segments[i] ?? ""))) return undefined
  return segments[parts.indexOf("*")]
}
