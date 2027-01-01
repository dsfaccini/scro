/**
 * Deterministic 4-bucket ScopeDelta diff for replacement grant bundles
 * (`--replaces <id[,id...]>` / `replacesApprovalIds`).
 *
 * Compares the stored immutable `intent` of every replaced approval against
 * every member scope of the proposed or requested bundle, sorting every item
 * into one of four buckets:
 *
 * 1. `coveredExact` — original action + targets covered exactly without widening
 * 2. `widenedScope` — original action covered by a wider/wildcard scope or dropped constraint
 * 3. `addedAction` — new action/scope in the bundle not matching any replaced approval
 * 4. `uncoveredOriginal` — replaced approval action NOT covered by any bundle member
 *
 * When `widenedScope` or `addedAction` is non-empty, `requiresEscalationConfirm`
 * is `true` and decision UIs MUST strip `"Replaces N requests"` framing and
 * require `confirm_escalation: true`.
 */
import { Schema } from "effect"

export const ScopeDeltaBucket = Schema.Literals([
  "COVERED_EXACT",
  "WIDENED_SCOPE",
  "ADDED_ACTION",
  "UNCOVERED_ORIGINAL",
])
export type ScopeDeltaBucket = typeof ScopeDeltaBucket.Type

export const ScopeDeltaEntry = Schema.Struct({
  bucket: ScopeDeltaBucket,
  approvalId: Schema.optionalKey(Schema.String),
  memberKey: Schema.optionalKey(Schema.String),
  gate: Schema.String,
  action: Schema.String,
  summary: Schema.String,
  reasons: Schema.Array(Schema.String),
})
export type ScopeDeltaEntry = typeof ScopeDeltaEntry.Type

export const ScopeDelta = Schema.Struct({
  coveredExact: Schema.Array(ScopeDeltaEntry),
  widenedScope: Schema.Array(ScopeDeltaEntry),
  addedAction: Schema.Array(ScopeDeltaEntry),
  uncoveredOriginal: Schema.Array(ScopeDeltaEntry),
  requiresEscalationConfirm: Schema.Boolean,
  showReplacesFraming: Schema.Boolean,
  replacedCount: Schema.Int,
})
export type ScopeDelta = typeof ScopeDelta.Type

export interface ReplacedApprovalInput {
  readonly id: string
  readonly gate: string
  readonly intent: unknown
  readonly summary?: string
}

export interface BundleScopeInput {
  readonly memberKey: string
  readonly gate: string
  readonly action: string
  readonly scope: Readonly<Record<string, unknown>>
}

interface ExtractedAction {
  readonly approvalId: string
  readonly gate: string
  readonly action: string
  readonly targets: Readonly<Record<string, unknown>>
  readonly summary: string
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/** Keys where adding `false` on a bundle scope narrows/excludes rather than widening. */
const safeExclusionKeys = new Set(["fork", "sensitive", "forced", "tagRun"])

/** Scalar fields treated as target constraints when present on a bundle member scope. */
const scopeTopTargetKeys = ["repo", "owner", "account", "zone", "project", "app", "org", "server", "database", "bucket", "namespace", "service", "resource"] as const

const normalizeScalar = (v: unknown): string => {
  if (typeof v === "string") return v
  if (typeof v === "number" || typeof v === "boolean") return String(v)
  return JSON.stringify(v)
}

const matchesGlob = (pattern: string, value: string): boolean => {
  if (pattern === "*") return true
  if (!pattern.includes("*")) return pattern === value
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")
  return new RegExp(`^${escaped}$`).test(value)
}

const isWildcardString = (v: unknown): boolean => typeof v === "string" && v.includes("*")

const formatTargetsSummary = (targets: Readonly<Record<string, unknown>>): string => {
  const parts: Array<string> = []
  for (const k of Object.keys(targets).toSorted()) {
    const val = targets[k]
    if (val === undefined || val === null) continue
    parts.push(`${k}=${normalizeScalar(val)}`)
  }
  return parts.length === 0 ? "" : ` (${parts.join(", ")})`
}

const extractAskedActions = (input: ReplacedApprovalInput): ReadonlyArray<ExtractedAction> => {
  if (!isRecord(input.intent) || !Array.isArray(input.intent["actions"])) return []
  const rawActions = input.intent["actions"]
  const asked: Array<ExtractedAction> = []
  const fallback: Array<ExtractedAction> = []
  for (const entry of rawActions) {
    if (!isRecord(entry) || typeof entry["action"] !== "string") continue
    const action = entry["action"]
    const rawTargets = isRecord(entry["targets"]) ? entry["targets"] : {}
    const targets: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(rawTargets)) {
      if (v !== undefined && v !== null) targets[k] = v
    }
    const item: ExtractedAction = {
      approvalId: input.id,
      gate: input.gate,
      action,
      targets,
      summary: input.summary ?? `${input.gate} ${action}${formatTargetsSummary(targets)}`,
    }
    fallback.push(item)
    if (entry["mode"] === "ask") asked.push(item)
  }
  return asked.length > 0 ? asked : fallback
}

interface MatchResult {
  readonly matched: boolean
  readonly reasons: ReadonlyArray<string>
}

const memberTargetsOf = (scope: Readonly<Record<string, unknown>>): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  const nested = scope["targets"]
  if (isRecord(nested)) {
    for (const [k, v] of Object.entries(nested)) {
      if (v !== undefined && v !== null) out[k] = v
    }
  }
  for (const key of scopeTopTargetKeys) {
    const val = scope[key]
    if (val !== undefined && val !== null && !(key in out)) {
      out[key] = val
    }
  }
  return out
}

const scopeActionPatternMatches = (memberAction: string, origAction: string): { readonly matched: boolean; readonly widened: boolean } => {
  if (memberAction === origAction) return { matched: true, widened: false }
  if (memberAction.includes("*") && matchesGlob(memberAction, origAction)) return { matched: true, widened: true }
  return { matched: false, widened: false }
}

const compareMemberToOriginal = (member: BundleScopeInput, orig: ExtractedAction): MatchResult => {
  if (member.gate !== orig.gate) return { matched: false, reasons: [] }
  const actionMatch = scopeActionPatternMatches(member.action, orig.action)
  if (!actionMatch.matched) return { matched: false, reasons: [] }

  const reasons: Array<string> = []
  if (actionMatch.widened) {
    reasons.push(`Action pattern "${member.action}" is wider than "${orig.action}"`)
  }

  const memberTargets = memberTargetsOf(member.scope)
  const widenerFlags: ReadonlyArray<readonly [string, string]> = [
    ["wholeRepo", "Covers the entire repo instead of one target"],
    ["anyWorkflow", "Covers any workflow instead of one workflow"],
    ["anyRef", "Covers any git ref instead of one ref"],
    ["anyCommit", "Covers any commit SHA instead of the pinned commit"],
    ["anyResource", "Covers any resource instead of one resource"],
  ]
  for (const [flag, message] of widenerFlags) {
    if (member.scope[flag] === true) {
      reasons.push(message)
    }
  }
  const width = member.scope["width"]
  if (width === "anyOperation" || width === "anyResource" || width === "teardown") {
    reasons.push(`Scope width "${width}" widens beyond a single request`)
  }

  // Check every target constraint pinned by the bundle member against the original.
  for (const [k, mVal] of Object.entries(memberTargets)) {
    if (safeExclusionKeys.has(k) && mVal === false) {
      // Bundle excludes a dangerous flag (e.g. fork: false, sensitive: false).
      // Only mismatch if original explicitly required `true`.
      if (orig.targets[k] === true) return { matched: false, reasons: [] }
      continue
    }
    const oVal = orig.targets[k]
    if (oVal === undefined) {
      if (isWildcardString(mVal)) {
        reasons.push(`Wildcard "${k}=${String(mVal)}" covers unpinned targets`)
        continue
      }
      // If the bundle constrains a field the original did not carry, treat as mismatch unless it's a boolean exclusion.
      if (!safeExclusionKeys.has(k)) {
        return { matched: false, reasons: [] }
      }
      continue
    }
    if (typeof mVal === "string" && typeof oVal === "string") {
      if (mVal === oVal) continue
      if (mVal.includes("*") && matchesGlob(mVal, oVal)) {
        reasons.push(`Wildcard "${k}=${mVal}" widens beyond "${oVal}"`)
        continue
      }
      return { matched: false, reasons: [] }
    }
    if (normalizeScalar(mVal) !== normalizeScalar(oVal)) {
      return { matched: false, reasons: [] }
    }
  }

  // Check every original pinned target that the bundle member omitted.
  for (const [k, oVal] of Object.entries(orig.targets)) {
    if (k in memberTargets) continue
    if (safeExclusionKeys.has(k) && oVal === false) continue
    if (safeExclusionKeys.has(k) && oVal === true) {
      reasons.push(`Drops "${k}=true" constraint from original request`)
      continue
    }
    reasons.push(`Drops "${k}=${normalizeScalar(oVal)}" constraint from original request`)
  }

  // Also detect any dropped optional exclusion on the bundle scope for sensitive flags.
  if (orig.targets["sensitive"] === undefined && member.scope["targets"] !== undefined) {
    const t = member.scope["targets"]
    if (isRecord(t) && t["sensitive"] === true) {
      reasons.push("Allows sensitive files")
    }
  }

  return { matched: true, reasons }
}

const formatMemberSummary = (member: BundleScopeInput): string => {
  const targets = memberTargetsOf(member.scope)
  const flags: Array<string> = []
  for (const flag of ["wholeRepo", "anyWorkflow", "anyRef", "anyCommit", "anyResource"] as const) {
    if (member.scope[flag] === true) flags.push(flag)
  }
  const width = member.scope["width"]
  if (typeof width === "string" && width !== "") flags.push(width)
  const suffix = flags.length > 0 ? ` [${flags.join(", ")}]` : ""
  return `${member.gate} ${member.action}${formatTargetsSummary(targets)}${suffix}`
}

/**
 * Computes the deterministic 4-bucket `ScopeDelta` between replaced approvals
 * and a proposed or requested grant bundle.
 */
export const computeScopeDelta = (
  replacedApprovals: ReadonlyArray<ReplacedApprovalInput>,
  bundleMembers: ReadonlyArray<BundleScopeInput>,
): ScopeDelta => {
  const extracted = replacedApprovals.flatMap(extractAskedActions)
  const matchedMemberKeys = new Set<string>()
  const coveredExact: Array<ScopeDeltaEntry> = []
  const widenedScope: Array<ScopeDeltaEntry> = []
  const uncoveredOriginal: Array<ScopeDeltaEntry> = []

  const sortedOrig = extracted.toSorted((a, b) =>
    a.approvalId.localeCompare(b.approvalId) || a.gate.localeCompare(b.gate) || a.action.localeCompare(b.action),
  )
  const sortedMembers = bundleMembers.toSorted((a, b) => a.memberKey.localeCompare(b.memberKey))

  for (const orig of sortedOrig) {
    let bestExact: { readonly member: BundleScopeInput } | null = null
    let bestWidened: { readonly member: BundleScopeInput; readonly reasons: ReadonlyArray<string> } | null = null
    for (const member of sortedMembers) {
      const cmp = compareMemberToOriginal(member, orig)
      if (!cmp.matched) continue
      matchedMemberKeys.add(member.memberKey)
      if (cmp.reasons.length === 0) {
        if (bestExact === null) bestExact = { member }
      } else {
        if (bestWidened === null) bestWidened = { member, reasons: cmp.reasons }
      }
    }
    if (bestExact !== null) {
      coveredExact.push({
        bucket: "COVERED_EXACT",
        approvalId: orig.approvalId,
        memberKey: bestExact.member.memberKey,
        gate: orig.gate,
        action: orig.action,
        summary: orig.summary,
        reasons: [],
      })
    } else if (bestWidened !== null) {
      widenedScope.push({
        bucket: "WIDENED_SCOPE",
        approvalId: orig.approvalId,
        memberKey: bestWidened.member.memberKey,
        gate: orig.gate,
        action: orig.action,
        summary: `${orig.summary} → ${formatMemberSummary(bestWidened.member)}`,
        reasons: bestWidened.reasons,
      })
    } else {
      uncoveredOriginal.push({
        bucket: "UNCOVERED_ORIGINAL",
        approvalId: orig.approvalId,
        gate: orig.gate,
        action: orig.action,
        summary: orig.summary,
        reasons: ["Not covered by any member of this bundle"],
      })
    }
  }

  // Any approval with zero extracted actions stays explicitly uncovered (fail closed).
  const seenApprovalIds = new Set(sortedOrig.map((o) => o.approvalId))
  for (const raw of replacedApprovals) {
    if (seenApprovalIds.has(raw.id)) continue
    uncoveredOriginal.push({
      bucket: "UNCOVERED_ORIGINAL",
      approvalId: raw.id,
      gate: raw.gate,
      action: "(unknown)",
      summary: raw.summary ?? `${raw.gate} request ${raw.id}`,
      reasons: ["Original request has no comparable action intent"],
    })
  }

  const addedAction: Array<ScopeDeltaEntry> = []
  for (const member of sortedMembers) {
    if (matchedMemberKeys.has(member.memberKey)) continue
    addedAction.push({
      bucket: "ADDED_ACTION",
      memberKey: member.memberKey,
      gate: member.gate,
      action: member.action,
      summary: formatMemberSummary(member),
      reasons: ["Not present in any replaced request"],
    })
  }

  const requiresEscalationConfirm = widenedScope.length > 0 || addedAction.length > 0
  const showReplacesFraming =
    replacedApprovals.length > 0 && !requiresEscalationConfirm && uncoveredOriginal.length === 0 && coveredExact.length > 0

  return {
    coveredExact,
    widenedScope,
    addedAction,
    uncoveredOriginal,
    requiresEscalationConfirm,
    showReplacesFraming,
    replacedCount: replacedApprovals.length,
  }
}
