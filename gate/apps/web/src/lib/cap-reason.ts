import type { GrantLimit } from "@scro/core"
import { spanWords } from "./duration"

const hasCapLimit = /\b\d+\s*(?:h(?:ours?)?(?:\s+\d+\s*min(?:utes?)?)?|min(?:utes?)?)\s+and\s+[\d,]+\s+uses?\b/i
const capLimitPattern = /\b\d+\s*(?:h(?:ours?)?(?:\s+\d+\s*min(?:utes?)?)?|min(?:utes?)?)\s+and\s+[\d,]+\s+uses?\b/gi

/** Format a grant use count with grouping separators (`1,000`, `50,000`). */
export const formatCount = (n: number): string => n.toLocaleString("en-US")

/** Formats a grant cap as plain prose: `1 h and 20 uses`, `4 h and 10,000 uses`, `15 min and 1 use`. */
export const formatCapLimit = (cap: GrantLimit): string =>
  `${spanWords(cap.minutes)} and ${cap.uses === 1 ? "1 use" : `${formatCount(cap.uses)} uses`}`

/** Rewrites an action's base `capReason` to match `cap`, dropping static multi-width clauses that could contradict it. */
export const formatCapReason = (raw: string, cap: GrantLimit): string => {
  if (cap.minutes <= 0 || cap.uses <= 0) return raw
  const limitText = formatCapLimit(cap)
  if (!hasCapLimit.test(raw)) {
    return `${/[.!?]$/.test(raw) ? raw : `${raw}.`} Capped at ${limitText}.`
  }
  return raw
    .replace(/\s*\((?:tighter when widened[^)]*|\d+\s*(?:min(?:utes?)?|h(?:ours?)?)\s+and\s+[\d,]+\s+uses[^)]*)\)/gi, "")
    .replace(/\s+for a model or vendor family,\s+and\s+\d+\s*(?:min(?:utes?)?|h(?:ours?)?)\s+and\s+[\d,]+\s+uses\s+across any model/gi, "")
    .replace(/;\s*anyWorkflow ends when its pull request closes and allows up to\s+\d+\s*(?:min(?:utes?)?|h(?:ours?)?)\s+and\s+[\d,]+\s+uses/gi, "")
    .replace(/,\s*and name-prefix grants cap at\s+\d+\s*(?:min(?:utes?)?|h(?:ours?)?)\s+and\s+[\d,]+\s+uses/gi, "")
    .replace(capLimitPattern, limitText)
}
