/**
 * Shared schemas, constants, and canonical helpers for grant bundles
 * (`docs/design/grant-bundles.md`, `decisions/grant-bundles.md`).
 *
 * Strictly generic over gate modules: names no service.
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "./authorize-request"
import { GrantLimit } from "./grant"
import { gateIdPattern } from "./gate-module"
import { canonicalJson } from "./intent"

export const bundleNamePattern = /^[a-z0-9][a-z0-9_-]{0,47}$/
export const bundleProposalIdPattern = /^bdp_[A-Za-z0-9_-]{22}$/
export const bundleActivationIdPattern = /^bda_[A-Za-z0-9_-]{22}$/
export const bundleRemovalIdPattern = /^bdr_[A-Za-z0-9_-]{22}$/
export const bundleMemberKeyPattern = /^m(0|[1-9][0-9]*)$/
export const bundleAgentIdPattern = /^[a-z0-9][a-z0-9._-]{0,63}$/

export const maxBundleMembers = 12
export const maxBundleReplacesApprovals = 15
export const approvalIdPattern = /^apr_[A-Za-z0-9_-]{16}$/
export const ReplacesApprovalId = Schema.String.check(Schema.isPattern(approvalIdPattern))
export const ReplacesApprovalIds = Schema.Array(ReplacesApprovalId).check(
  Schema.isMaxLength(maxBundleReplacesApprovals),
  Schema.makeFilter((ids: ReadonlyArray<string>) =>
    new Set(ids).size === ids.length ? undefined : "duplicate approval id in replacesApprovalIds",
  ),
)
export const maxBundleAllowedAgents = 32
export const maxBundleDescriptionLength = 200
export const maxBundleRemovalReasonLength = 200
export const maxBundleLoopholeLength = 512
export const maxBundleMemberScopeBytes = 4096
export const maxBundleChangeBytes = 64 * 1024
export const maxPendingBundleProposalsPerAgent = 10
export const maxPendingBundleActivationsPerAgent = 5
export const maxPendingBundleRemovalsPerAgent = 5
export const bundleProposalTtlMs = 24 * 60 * 60_000
export const bundleActivationTtlMs = 60 * 60_000
export const bundleRemovalTtlMs = 24 * 60 * 60_000
export const bundleTemplateCeremonyTtlMs = 30 * 60_000

const Nonce16 = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{21}[AQgw]$/))
const SafeInt1 = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))

export const BundleName = Schema.String.check(Schema.isPattern(bundleNamePattern))
export type BundleName = typeof BundleName.Type

export const BundleProposalId = Schema.String.check(Schema.isPattern(bundleProposalIdPattern))
export type BundleProposalId = typeof BundleProposalId.Type

export const BundleActivationId = Schema.String.check(Schema.isPattern(bundleActivationIdPattern))
export type BundleActivationId = typeof BundleActivationId.Type

export const BundleRemovalId = Schema.String.check(Schema.isPattern(bundleRemovalIdPattern))
export type BundleRemovalId = typeof BundleRemovalId.Type

export const BundleAgentId = Schema.String.check(Schema.isPattern(bundleAgentIdPattern))
export const BundleMemberKey = Schema.String.check(Schema.isPattern(bundleMemberKeyPattern))
export const BundleGateId = Schema.String.check(Schema.isPattern(gateIdPattern))

export const BundleDescription = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(maxBundleDescriptionLength),
)

/** Why an agent asks to remove a template: one line of 1 to 200 characters with no space at either end. */
export const BundleRemovalReason = Schema.String.check(
  Schema.makeFilter((s: string) => [...s].length <= maxBundleRemovalReasonLength, { expected: `at most ${maxBundleRemovalReasonLength} characters` }),
  Schema.isPattern(/^[^\s\p{Cc}](?:[^\p{Cc}\u2028\u2029]*[^\s\p{Cc}])?$/u),
)

export const BundleLoophole = Schema.Struct({
  risk: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(maxBundleLoopholeLength)),
  narrower: Schema.optionalKey(
    Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(maxBundleLoopholeLength)),
  ),
})
export type BundleLoophole = typeof BundleLoophole.Type

export const BundleDisposition = Schema.Literals(["mint", "already_allowed"])
export type BundleDisposition = typeof BundleDisposition.Type

export const BundleTemplateStatus = Schema.Literals(["active", "superseded", "removed"])
export type BundleTemplateStatus = typeof BundleTemplateStatus.Type

export const BundleProposalStatus = Schema.Literals(["pending", "signed", "rejected", "expired", "withdrawn"])
export type BundleProposalStatus = typeof BundleProposalStatus.Type

export const BundleActivationStatus = Schema.Literals([
  "pending",
  "active",
  "denied",
  "expired",
  "withdrawn",
  "ended",
])
export type BundleActivationStatus = typeof BundleActivationStatus.Type

export const BundleRemovalStatus = Schema.Literals(["pending", "removed", "rejected", "expired", "withdrawn"])
export type BundleRemovalStatus = typeof BundleRemovalStatus.Type

/** Member entry inside a signed `bundle.template`. */
export const BundleTemplateMember = Schema.Struct({
  memberKey: BundleMemberKey,
  gate: BundleGateId,
  action: Schema.NonEmptyString,
  scope: Schema.Record(Schema.String, Schema.Unknown),
  defaultLimit: GrantLimit,
  maxLimit: GrantLimit,
  highImpact: Schema.Boolean,
  loophole: Schema.optionalKey(BundleLoophole),
})
export type BundleTemplateMember = typeof BundleTemplateMember.Type

/** Member entry inside a signed `bundle.activate`. */
export const BundleActivationMember = Schema.Struct({
  memberKey: BundleMemberKey,
  gate: BundleGateId,
  action: Schema.NonEmptyString,
  disposition: BundleDisposition,
  scope: Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown)),
  limit: GrantLimit,
  highImpact: Schema.Boolean,
  loophole: Schema.optionalKey(BundleLoophole),
})
export type BundleActivationMember = typeof BundleActivationMember.Type

export const BundleAllowedAgents = Schema.Array(BundleAgentId).check(
  Schema.isMinLength(1),
  Schema.isMaxLength(maxBundleAllowedAgents),
)

/** Canonical RFC 8785 signed payload for `bundle.template`. */
export const BundleTemplateSignedChange = Schema.Struct({
  kind: Schema.Literal("bundle.template"),
  name: BundleName,
  version: SafeInt1,
  baseVersion: Schema.NullOr(SafeInt1),
  proposalId: BundleProposalId,
  description: Schema.NullOr(BundleDescription),
  allowedAgents: BundleAllowedAgents,
  members: Schema.Array(BundleTemplateMember).check(
    Schema.isMinLength(1),
    Schema.isMaxLength(maxBundleMembers),
  ),
  highImpact: Schema.Boolean,
  replacesApprovalIds: Schema.optionalKey(ReplacesApprovalIds),
  nonce: Nonce16,
})
export type BundleTemplateSignedChange = typeof BundleTemplateSignedChange.Type

/** Canonical RFC 8785 signed payload for `bundle.activate`. */
export const BundleActivateSignedChange = Schema.Struct({
  kind: Schema.Literal("bundle.activate"),
  version: Schema.Literal(1),
  activationId: BundleActivationId,
  templateName: BundleName,
  templateVersion: SafeInt1,
  templateDigest: Sha256Hex,
  agentId: BundleAgentId,
  groupId: Schema.NullOr(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))),
  description: Schema.NullOr(BundleDescription),
  members: Schema.Array(BundleActivationMember).check(
    Schema.isMinLength(1),
    Schema.isMaxLength(maxBundleMembers),
  ),
  highImpact: Schema.Boolean,
  replacesApprovalIds: Schema.optionalKey(ReplacesApprovalIds),
  nonce: Nonce16,
})
export type BundleActivateSignedChange = typeof BundleActivateSignedChange.Type

/** Canonical RFC 8785 signed payload for `bundle.remove`: it removes one template version and ends what it activated. */
export const BundleRemoveSignedChange = Schema.Struct({
  kind: Schema.Literal("bundle.remove"),
  version: Schema.Literal(1),
  removalId: BundleRemovalId,
  templateName: BundleName,
  templateVersion: SafeInt1,
  templateDigest: Sha256Hex,
  agentId: BundleAgentId,
  reason: BundleRemovalReason,
  nonce: Nonce16,
})
export type BundleRemoveSignedChange = typeof BundleRemoveSignedChange.Type

/** One agent-submitted member spec for `POST /v1/agent/bundles/proposals`. */
export const ProposeBundleMemberInput = Schema.Struct({
  gate: BundleGateId,
  scope: Schema.Record(Schema.String, Schema.Unknown),
  defaultLimit: Schema.optionalKey(GrantLimit),
  maxLimit: Schema.optionalKey(GrantLimit),
})
export type ProposeBundleMemberInput = typeof ProposeBundleMemberInput.Type

/** Body of `POST /v1/agent/bundles/proposals`. */
export const CreateBundleProposalRequest = Schema.Struct({
  name: BundleName,
  baseVersion: Schema.optionalKey(Schema.NullOr(SafeInt1)),
  description: Schema.optionalKey(Schema.NullOr(BundleDescription)),
  allowedAgents: Schema.optionalKey(BundleAllowedAgents),
  allowSensitive: Schema.optionalKey(Schema.Boolean),
  displayHint: Schema.optionalKey(Schema.String.check(Schema.isMaxLength(80))),
  replacesApprovalIds: Schema.optionalKey(ReplacesApprovalIds),
  members: Schema.Array(ProposeBundleMemberInput).check(
    Schema.isMinLength(1),
    Schema.isMaxLength(maxBundleMembers),
  ),
})
export type CreateBundleProposalRequest = typeof CreateBundleProposalRequest.Type

/** Body of `POST /v1/agent/bundles/{name}/requests`. */
export const RequestBundleActivationBody = Schema.Struct({
  audience: Schema.optionalKey(Schema.Literals(["group", "machine"])),
  minutes: Schema.optionalKey(SafeInt1),
  uses: Schema.optionalKey(SafeInt1),
  memberLimits: Schema.optionalKey(Schema.Record(BundleMemberKey, GrantLimit)),
  displayHint: Schema.optionalKey(Schema.String.check(Schema.isMaxLength(80))),
  replacesApprovalIds: Schema.optionalKey(ReplacesApprovalIds),
})
export type RequestBundleActivationBody = typeof RequestBundleActivationBody.Type

/** Body of `POST /v1/agent/bundles/{name}/removals`. */
export const RequestBundleRemovalBody = Schema.Struct({
  reason: BundleRemovalReason,
  displayHint: Schema.optionalKey(Schema.String.check(Schema.isMaxLength(80))),
})
export type RequestBundleRemovalBody = typeof RequestBundleRemovalBody.Type

/** Structured policy-floor violation reported to CLI and API callers. */
export const BundleFloorViolation = Schema.Struct({
  gate: Schema.String,
  action: Schema.String,
  code: Schema.String,
  message: Schema.String,
})
export type BundleFloorViolation = typeof BundleFloorViolation.Type

/** Bounds a loophole string safely to `maxBundleLoopholeLength` UTF-16 code units without splitting surrogates. */
export const boundLoopholeText = (value: string): string => {
  const trimmed = value.trim()
  if (trimmed.length === 0) return "—"
  if (trimmed.length <= maxBundleLoopholeLength) return trimmed
  const cut = trimmed.slice(0, maxBundleLoopholeLength - 1)
  const last = cut.charCodeAt(cut.length - 1)
  return `${last >= 0xd800 && last <= 0xdbff ? cut.slice(0, -1) : cut}…`
}

/** Canonicalizes a `BundleLoophole` from a gate module's `Loophole`, or `undefined`. */
export const toBundleLoophole = (
  loophole: { readonly risk: string; readonly narrower?: string } | undefined,
): BundleLoophole | undefined => {
  if (loophole === undefined) return undefined
  return loophole.narrower === undefined
    ? { risk: boundLoopholeText(loophole.risk) }
    : { risk: boundLoopholeText(loophole.risk), narrower: boundLoopholeText(loophole.narrower) }
}

/** Normalizes, lowercases, deduplicates, and sorts explicit allowed machine names. */
export const normalizeAllowedAgents = (agents: ReadonlyArray<string>): Result.Result<ReadonlyArray<string>, string> => {
  const out = new Set<string>()
  for (const raw of agents) {
    const id = raw.trim().toLowerCase()
    if (id === "all" || id === "any" || id === "*") {
      return Result.fail("allowedAgents cannot use wildcard values ('all', 'any', '*'); list explicit machine names")
    }
    if (!bundleAgentIdPattern.test(id)) {
      return Result.fail(`Invalid machine name in allowedAgents: ${raw}`)
    }
    out.add(id)
  }
  const sorted = [...out].toSorted()
  if (sorted.length === 0 || sorted.length > maxBundleAllowedAgents) {
    return Result.fail(`allowedAgents must list 1 to ${maxBundleAllowedAgents} machine names`)
  }
  return Result.succeed(sorted)
}

/** Canonical sorting key for deduplicating and ordering bundle members. */
export const bundleMemberSortKey = (member: {
  readonly gate: string
  readonly action: string
  readonly scope: Record<string, unknown>
}): Result.Result<string, string> => {
  const encoded = canonicalJson(member.scope)
  if (Result.isFailure(encoded)) return Result.fail(`Member scope is not canonical JSON: ${encoded.failure.message}`)
  return Result.succeed(`${member.gate}\n${member.action}\n${encoded.success}`)
}

/**
 * Sorts members canonically by `(gate, action, canonicalJson(scope))`, rejects
 * duplicates, and assigns deterministic `memberKey` values (`m0`..`m11`).
 */
export const canonicalizeBundleMembers = <
  T extends { readonly gate: string; readonly action: string; readonly scope: Record<string, unknown> },
>(
  members: ReadonlyArray<T>,
): Result.Result<ReadonlyArray<Omit<T, "memberKey"> & { readonly memberKey: string }>, string> => {
  if (members.length === 0 || members.length > maxBundleMembers) {
    return Result.fail(`A grant bundle must contain 1 to ${maxBundleMembers} members`)
  }
  const keyed: Array<{ readonly sortKey: string; readonly member: T }> = []
  for (const member of members) {
    const sortKey = bundleMemberSortKey(member)
    if (Result.isFailure(sortKey)) return Result.fail(sortKey.failure)
    keyed.push({ sortKey: sortKey.success, member })
  }
  keyed.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0))
  for (let i = 1; i < keyed.length; i++) {
    if (keyed[i]?.sortKey === keyed[i - 1]?.sortKey) {
      const dup = keyed[i]?.member
      return Result.fail(`Duplicate bundle member: ${dup?.gate ?? "?"} ${dup?.action ?? "?"}`)
    }
  }
  return Result.succeed(keyed.map(({ member }, index) => ({ ...member, memberKey: `m${index}` })))
}

/** Computes a template diff summary between an optional prior member list and next member list. */
export const diffBundleMembers = (
  baseMembers: ReadonlyArray<BundleTemplateMember> | null,
  nextMembers: ReadonlyArray<BundleTemplateMember>,
  baseAgents: ReadonlyArray<string> | null,
  nextAgents: ReadonlyArray<string>,
): {
  readonly loosens: boolean
  readonly addedCount: number
  readonly removedCount: number
  readonly changedCount: number
} => {
  if (baseMembers === null || baseAgents === null) {
    return { loosens: true, addedCount: nextMembers.length, removedCount: 0, changedCount: 0 }
  }
  const mapOf = (list: ReadonlyArray<BundleTemplateMember>) => {
    const map = new Map<string, BundleTemplateMember>()
    for (const m of list) {
      const k = Result.getOrUndefined(bundleMemberSortKey(m))
      if (k !== undefined) map.set(k, m)
    }
    return map
  }
  const before = mapOf(baseMembers)
  const after = mapOf(nextMembers)
  let addedCount = 0
  let removedCount = 0
  let changedCount = 0
  let loosens = nextAgents.some((a) => !baseAgents.includes(a))
  for (const [key, m] of after) {
    const prev = before.get(key)
    if (prev === undefined) {
      addedCount += 1
      loosens = true
      continue
    }
    const limitsChanged =
      prev.defaultLimit.minutes !== m.defaultLimit.minutes ||
      prev.defaultLimit.uses !== m.defaultLimit.uses ||
      prev.maxLimit.minutes !== m.maxLimit.minutes ||
      prev.maxLimit.uses !== m.maxLimit.uses
    const flagsChanged = prev.highImpact !== m.highImpact || JSON.stringify(prev.loophole ?? null) !== JSON.stringify(m.loophole ?? null)
    if (limitsChanged || flagsChanged) {
      changedCount += 1
      if (m.maxLimit.minutes > prev.maxLimit.minutes || m.maxLimit.uses > prev.maxLimit.uses) loosens = true
    }
  }
  for (const key of before.keys()) {
    if (!after.has(key)) removedCount += 1
  }
  return { loosens, addedCount, removedCount, changedCount }
}
