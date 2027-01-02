/**
 * Deterministic 4-bucket ScopeDelta diff for replacement grant bundles
 * (`--replaces <id[,id...]>` / `replacesApprovalIds`).
 *
 * Compares the stored immutable `intent` of every replaced approval against
 * every member scope and limit/audience metadata of the proposed or requested
 * bundle, sorting every item into one of four buckets:
 *
 * 1. `COVERED_EXACT` — original action + targets covered strictly without widening
 * 2. `WIDENED_SCOPE` — wider/wildcard scope, dropped exclusion/constraint,
 *    multi-use grant (`uses > 1`), group/multi-agent audience, unrecognized
 *    field, or sibling member widening the same action
 * 3. `ADDED_ACTION` — new action/scope in the bundle not matching any replaced approval
 * 4. `UNCOVERED_ORIGINAL` — replaced approval action NOT covered by any bundle member
 *
 * Security invariants (fail-closed):
 * - Non-winning candidate members are NEVER suppressed; every bundle member
 *   appears explicitly in `COVERED_EXACT`, `WIDENED_SCOPE`, or `ADDED_ACTION`.
 * - Any `WIDENED_SCOPE` or `ADDED_ACTION` forces `requiresEscalationConfirm: true`
 *   and `showReplacesFraming: false`.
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
  /** Session/instance bound to the original approval (`null` = machine-wide). */
  readonly instanceId?: string | null
}

export interface BundleScopeInput {
  readonly memberKey: string
  readonly gate: string
  readonly action: string
  readonly scope: Readonly<Record<string, unknown>>
  /** Optional grant limits; `uses > 1` widens beyond a single-use approval. */
  readonly defaultLimit?: { readonly minutes: number; readonly uses: number }
  readonly maxLimit?: { readonly minutes: number; readonly uses: number }
  readonly limit?: { readonly minutes: number; readonly uses: number }
  /** Optional audience/group metadata; widening beyond the original approval's binding triggers escalation. */
  readonly allowedAgents?: ReadonlyArray<string>
  readonly audience?: "session" | "group" | "machine"
  readonly groupId?: string | null
}

interface ExtractedAction {
  readonly approvalId: string
  readonly gate: string
  readonly agentId?: string
  readonly instanceId?: string | null
  readonly action: string
  readonly targets: Readonly<Record<string, unknown>>
  readonly summary: string
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/** Boolean safety exclusions where omitting a `false` value or flipping to `true` widens scope. */
const safetyExclusionKeys = new Set(["fork", "sensitive", "forced", "tagRun"])

/** Top-level action metadata keys that are NOT target constraints on `intent.actions[i]`. */
const nonTargetActionKeys = new Set([
  "action",
  "mode",
  "rule",
  "reason",
  "operationId",
  "unknown",
  "worker",
  "checks",
  "meta",
  "note",
  "warning",
  "warnings",
  "loophole",
  "targets",
])

/** Recognized non-target structural keys on a bundle member's `scope`. */
const knownScopeMetaKeys = new Set([
  "action",
  "agentId",
  "groupId",
  "limit",
  "targets",
  "width",
  "credential",
])

/** Recognized exact target keys allowed at the top level of a bundle member's `scope`. */
const scopeTopTargetKeys = new Set([
  "repo",
  "owner",
  "account",
  "zone",
  "project",
  "app",
  "org",
  "server",
  "database",
  "bucket",
  "namespace",
  "service",
  "resource",
  "target",
  "channel",
  "product",
  "email",
  "domain",
  "currency",
  "paymentMethodId",
  "maxAmount",
  "schemaSha256",
  "region",
  "location",
  "model",
  "tool",
  "method",
  "path",
  "host",
  "id",
  "name",
])

/** Recognized boolean/string widening flags across all gates. */
const widenerFlags: ReadonlyArray<readonly [string, string]> = [
  ["wholeRepo", "Covers the entire repo instead of one target"],
  ["anyWorkflow", "Covers any workflow instead of one workflow"],
  ["anyRef", "Covers any git ref instead of one ref"],
  ["anyCommit", "Covers any commit SHA instead of the pinned commit"],
  ["anyResource", "Covers any resource instead of one resource"],
  ["anyAttachments", "Allows any attachment instead of the pinned attachments"],
  ["internalDomain", "Expands access across an internal domain"],
  ["anyRole", "Allows any IAM/access role"],
  ["anyInGroup", "Covers any item in the group"],
  ["anyOfType", "Covers any resource of that type"],
  ["keyPrefix", "Matches a key prefix instead of one exact key"],
  ["anyModel", "Allows any model instead of the pinned model"],
  ["anyRegion", "Allows any region instead of the pinned region"],
  ["anyLocation", "Allows any location instead of the pinned location"],
  ["baseModel", "Expands access to a base model family"],
  ["bypassesGovernance", "Bypasses governance controls"],
  ["anyPublic", "Allows public access beyond the original request"],
  ["conversationPostEdit", "Allows posting and editing across the conversation"],
  ["postAndEdit", "Allows both posting and editing"],
  ["broadcast", "Allows broadcast messages"],
  ["namePrefix", "Matches a name prefix instead of one exact name"],
  ["pairedDelete", "Adds paired delete capability"],
  ["uriPrefix", "Matches a URI prefix instead of one exact URI"],
  ["revokeBenefits", "Adds benefit revocation capability"],
  ["wholeAccount", "Covers the entire account instead of one resource"],
]
const widenerFlagSet = new Set(widenerFlags.map(([flag]) => flag))

/** Multi-target array keys that widen scope when holding more than one entry. */
const multiTargetArrayKeys = new Set([
  "resources",
  "workers",
  "names",
  "repos",
  "servers",
  "buckets",
  "namespaces",
  "channels",
  "products",
  "projects",
  "apps",
  "zones",
  "domains",
  "tools",
  "ids",
])

/** Exact-value gates that carry a verified deterministic comparator. */
const verifiedGates = new Set([
  "github",
  "aws",
  "azure",
  "gcp",
  "googleworkspace",
  "cloudflare",
  "railway",
  "fly",
  "hetzner",
  "slack",
  "ssbroker",
  "polar",
  "mcp",
  "llm",
  "pg",
  "ssh",
  "route",
])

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

/**
 * Extracts target constraints from an intent action across all gates,
 * including gates (Cloudflare, Fly, Railway) that place target fields directly
 * at the top level of `actions[i]` rather than inside `actions[i].targets`.
 */
const extractAskedActions = (input: ReplacedApprovalInput): ReadonlyArray<ExtractedAction> => {
  if (!isRecord(input.intent) || !Array.isArray(input.intent["actions"])) return []
  const rawActions = input.intent["actions"]
  const rawAgentId = input.intent["agentId"]
  const agentId = typeof rawAgentId === "string" && rawAgentId.trim() !== "" ? rawAgentId.trim().toLowerCase() : undefined
  const asked: Array<ExtractedAction> = []
  const fallback: Array<ExtractedAction> = []
  for (const entry of rawActions) {
    if (!isRecord(entry) || typeof entry["action"] !== "string") continue
    const action = entry["action"]
    const targets: Record<string, unknown> = {}
    // Capture nested targets first (GitHub, etc.).
    if (isRecord(entry["targets"])) {
      for (const [k, v] of Object.entries(entry["targets"])) {
        if (v !== undefined && v !== null) targets[k] = v
      }
    }
    // Capture top-level target fields (Cloudflare, Fly, Railway, etc.).
    for (const [k, v] of Object.entries(entry)) {
      if (nonTargetActionKeys.has(k) || v === undefined || v === null) continue
      if (!(k in targets)) targets[k] = v
    }
    const item: ExtractedAction = {
      approvalId: input.id,
      gate: input.gate,
      ...(agentId === undefined ? {} : { agentId }),
      ...(input.instanceId === undefined ? {} : { instanceId: input.instanceId }),
      action,
      targets,
      summary: input.summary ?? `${input.gate} ${action}${formatTargetsSummary(targets)}`,
    }
    fallback.push(item)
    if (entry["mode"] === "ask") asked.push(item)
  }
  return asked.length > 0 ? asked : fallback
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

const memberGroupIdOf = (member: BundleScopeInput): string | null => {
  if (typeof member.groupId === "string" && member.groupId !== "") return member.groupId
  const scopeGroup = member.scope["groupId"]
  if (typeof scopeGroup === "string" && scopeGroup !== "") return scopeGroup
  return null
}

const collectMemberWideningReasons = (
  member: BundleScopeInput,
  origInstanceId?: string | null,
): ReadonlyArray<string> => {
  const reasons: Array<string> = []

  // Fail closed for gates without a verified comparator.
  if (!verifiedGates.has(member.gate)) {
    reasons.push(`Gate "${member.gate}" has no verified exact-scope comparator`)
  }

  // Single-use & audience widening checks.
  const maxUses = Math.max(
    member.maxLimit?.uses ?? 1,
    member.defaultLimit?.uses ?? 1,
    member.limit?.uses ?? 1,
  )
  const scopeLimit = member.scope["limit"]
  const embeddedUses = isRecord(scopeLimit) && typeof scopeLimit["uses"] === "number" ? scopeLimit["uses"] : 1
  if (Math.max(maxUses, embeddedUses) > 1) {
    reasons.push(`Allows multiple uses (${Math.max(maxUses, embeddedUses)}) instead of a single approval`)
  }
  const memberGroupId = memberGroupIdOf(member)
  const hasGroupAudience =
    member.audience === "group" || (member.audience !== "session" && memberGroupId !== null)
  if (hasGroupAudience) {
    reasons.push("Shared across a session group instead of this single request")
  } else if (member.audience === "session") {
    if (memberGroupId === null) {
      reasons.push("Cannot verify session binding matches the original request")
    } else if (origInstanceId !== undefined && origInstanceId !== null && memberGroupId !== origInstanceId) {
      reasons.push(`Bound to a different session ("${memberGroupId}" instead of "${origInstanceId}")`)
    }
  } else if (origInstanceId !== undefined && origInstanceId !== null) {
    // Machine-wide (or unbound) grant replacing a session-bound approval widens scope across sessions.
    reasons.push("Widens a session-bound approval to a machine-wide grant")
  }
  if (member.allowedAgents !== undefined && member.allowedAgents.length > 1) {
    reasons.push(`Shared across ${member.allowedAgents.length} machines instead of one agent`)
  }

  // Width check: any width other than "exact" widens scope.
  const width = member.scope["width"]
  if (width !== undefined && width !== "exact") {
    reasons.push(`Scope width "${String(width)}" widens beyond a single exact request`)
  }

  // Explicit widening flags on scope or nested targets.
  const targets = isRecord(member.scope["targets"]) ? member.scope["targets"] : {}
  for (const [flag, message] of widenerFlags) {
    const val = flag in member.scope ? member.scope[flag] : targets[flag]
    const isStringWidener =
      typeof val === "string" &&
      val.trim() !== "" &&
      (flag === "keyPrefix" || flag === "namePrefix" || flag === "uriPrefix" || flag === "baseModel")
    if (val === true || isStringWidener) {
      reasons.push(message)
    }
  }

  // Any `*Match` flag whose value is not "exact" widens scope.
  for (const source of [member.scope, targets]) {
    for (const [k, v] of Object.entries(source)) {
      if (k.endsWith("Match") && v !== undefined && v !== null && v !== "exact") {
        reasons.push(`Condition "${k}=${String(v)}" matches beyond the original target`)
      }
      if (multiTargetArrayKeys.has(k) && Array.isArray(v) && v.length > 1) {
        reasons.push(`Multi-target list "${k}" covers ${v.length} targets`)
      }
      if (k === "zone" && v === "(unknown)") {
        reasons.push('Zone "(unknown)" applies across any zone')
      }
    }
  }

  // Fail closed on unrecognized keys on scope.
  for (const [k, v] of Object.entries(member.scope)) {
    if (v === undefined || v === null) continue
    if (knownScopeMetaKeys.has(k) || scopeTopTargetKeys.has(k) || widenerFlagSet.has(k) || multiTargetArrayKeys.has(k) || k.endsWith("Match")) {
      continue
    }
    reasons.push(`Unrecognized scope field "${k}" cannot be proven exact`)
  }

  return reasons
}

interface MatchResult {
  readonly matched: boolean
  readonly reasons: ReadonlyArray<string>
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

  const reasons: Array<string> = [...collectMemberWideningReasons(member, orig.instanceId)]
  // Cross-agent transfer check: single-machine allowedAgents or scope.agentId must match the original approval's agentId.
  if (member.allowedAgents !== undefined && member.allowedAgents.length === 1) {
    const targetAgent = member.allowedAgents[0]?.trim().toLowerCase()
    if (orig.agentId === undefined) {
      reasons.push("Cannot verify target agent matches the original request")
    } else if (targetAgent !== orig.agentId) {
      reasons.push(`Grants access to a different agent ("${targetAgent}" instead of "${orig.agentId}")`)
    }
  }
  const scopeAgentId = member.scope["agentId"]
  if (typeof scopeAgentId === "string" && scopeAgentId.trim() !== "") {
    const normalizedScopeAgent = scopeAgentId.trim().toLowerCase()
    if (orig.agentId === undefined) {
      reasons.push("Cannot verify target agent matches the original request")
    } else if (normalizedScopeAgent !== orig.agentId) {
      reasons.push(`Grants access to a different agent ("${normalizedScopeAgent}" instead of "${orig.agentId}")`)
    }
  }
  if (actionMatch.widened) {
    reasons.push(`Action pattern "${member.action}" is wider than "${orig.action}"`)
  }

  const memberTargets = memberTargetsOf(member.scope)

  // Check every target constraint pinned by the bundle member against the original.
  for (const [k, mVal] of Object.entries(memberTargets)) {
    if (safetyExclusionKeys.has(k)) {
      const oVal = orig.targets[k]
      if (mVal === true && oVal !== true) {
        reasons.push(`Enables "${k}=true" beyond original request`)
        continue
      }
      if (mVal === false && oVal === true) {
        return { matched: false, reasons: [] }
      }
      continue
    }
    if (k === "maxAmount" && member.gate === "polar") {
      const oAmt = orig.targets["maxAmount"] ?? orig.targets["amount"]
      if (typeof mVal === "number" && typeof oAmt === "number" && mVal > oAmt) {
        reasons.push(`Increases maxAmount from ${oAmt} to ${mVal}`)
        continue
      }
      if (typeof mVal === "number" && typeof oAmt === "number" && mVal === oAmt) continue
      reasons.push(`Changes maxAmount constraint`)
      continue
    }
    const oVal = orig.targets[k]
    if (oVal === undefined) {
      if (isWildcardString(mVal)) {
        reasons.push(`Wildcard "${k}=${String(mVal)}" covers unpinned targets`)
        continue
      }
      if (k === "zone") {
        reasons.push(`Adds zone="${normalizeScalar(mVal)}" beyond original constraints`)
        continue
      }
      return { matched: false, reasons: [] }
    }
    if (k === "schemaSha256" && member.gate === "mcp" && normalizeScalar(mVal) !== normalizeScalar(oVal)) {
      reasons.push("Changes pinned MCP schemaSha256")
      continue
    }
    if ((k === "currency" || k === "paymentMethodId") && member.gate === "polar" && normalizeScalar(mVal) !== normalizeScalar(oVal)) {
      reasons.push(`Changes Polar ${k} from ${normalizeScalar(oVal)} to ${normalizeScalar(mVal)}`)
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

  // Check every original pinned target and safety exclusion omitted by the bundle member.
  for (const [k, oVal] of Object.entries(orig.targets)) {
    if (k in memberTargets) continue
    if (safetyExclusionKeys.has(k)) {
      if (oVal === false) {
        reasons.push(`Drops "${k}=false" safety exclusion from original request`)
      } else if (oVal === true) {
        reasons.push(`Drops "${k}=true" constraint from original request`)
      }
      continue
    }
    if (k === "schemaSha256" && member.gate === "mcp") {
      reasons.push("Drops pinned MCP schemaSha256")
      continue
    }
    reasons.push(`Drops "${k}=${normalizeScalar(oVal)}" constraint from original request`)
  }

  return { matched: true, reasons: [...new Set(reasons)] }
}

const formatMemberSummary = (member: BundleScopeInput): string => {
  const targets = memberTargetsOf(member.scope)
  const flags: Array<string> = []
  for (const [flag] of widenerFlags) {
    if (member.scope[flag] === true) flags.push(flag)
  }
  const width = member.scope["width"]
  if (typeof width === "string" && width !== "") flags.push(width)
  const suffix = flags.length > 0 ? ` [${flags.join(", ")}]` : ""
  return `${member.gate} ${member.action}${formatTargetsSummary(targets)}${suffix}`
}

/**
 * Computes the deterministic 4-bucket `ScopeDelta` between replaced approvals
 * and a proposed or requested grant bundle. Every bundle member is explicitly
 * classified — non-winning sibling members are never dropped or shadowed.
 */
export const computeScopeDelta = (
  replacedApprovals: ReadonlyArray<ReplacedApprovalInput>,
  bundleMembers: ReadonlyArray<BundleScopeInput>,
): ScopeDelta => {
  const extracted = replacedApprovals.flatMap(extractAskedActions)
  const exactWinningMemberKeys = new Set<string>()
  const widenedRecordedMemberKeys = new Set<string>()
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
      if (cmp.reasons.length === 0) {
        if (bestExact === null) bestExact = { member }
      } else {
        if (bestWidened === null) bestWidened = { member, reasons: cmp.reasons }
      }
    }
    if (bestExact !== null) {
      exactWinningMemberKeys.add(bestExact.member.memberKey)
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
      widenedRecordedMemberKeys.add(bestWidened.member.memberKey)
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

  // Classify EVERY remaining bundle member explicitly (prevents member-shadowing bypass).
  const addedAction: Array<ScopeDeltaEntry> = []
  for (const member of sortedMembers) {
    if (exactWinningMemberKeys.has(member.memberKey) || widenedRecordedMemberKeys.has(member.memberKey)) continue
    const sameActionOrig = sortedOrig.find((o) => o.gate === member.gate && scopeActionPatternMatches(member.action, o.action).matched)
    const ownReasons = collectMemberWideningReasons(member)
    if (sameActionOrig !== undefined) {
      const cmp = compareMemberToOriginal(member, sameActionOrig)
      const reasons = [...new Set([...ownReasons, ...cmp.reasons, "Additional member covering the same action beyond the exact match"])]
      widenedScope.push({
        bucket: "WIDENED_SCOPE",
        memberKey: member.memberKey,
        gate: member.gate,
        action: member.action,
        summary: formatMemberSummary(member),
        reasons,
      })
    } else {
      addedAction.push({
        bucket: "ADDED_ACTION",
        memberKey: member.memberKey,
        gate: member.gate,
        action: member.action,
        summary: formatMemberSummary(member),
        reasons: ownReasons.length > 0 ? [...ownReasons, "Not present in any replaced request"] : ["Not present in any replaced request"],
      })
    }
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
