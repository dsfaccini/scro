/**
 * Shared schemas and constants for passkey-approved, one-off, frozen-snapshot
 * audit exports (`decisions/audit-export.md`).
 */
import { Schema } from "effect"

export const auditExportIdPattern = /^exp_[A-Za-z0-9_-]{22}$/
export const AuditExportId = Schema.String.check(Schema.isPattern(auditExportIdPattern))

/** Closed enum of record kinds an agent may ever request or receive. */
export const auditExportKinds = ["decisions", "approvals", "grants", "blocks", "policy"] as const
export const AuditExportKind = Schema.Literals(auditExportKinds)
export type AuditExportKind = typeof AuditExportKind.Type

export const AuditExportStatus = Schema.Literals([
  "pending",
  "approved",
  "denied",
  "collected",
  "expired",
  "withdrawn",
])
export type AuditExportStatus = typeof AuditExportStatus.Type

export const auditExportPendingCap = 5
export const auditExportPendingTtlMs = 60 * 60 * 1000
export const auditExportCollectTtlMs = 15 * 60 * 1000
export const auditExportMaxRowsPerPage = 500
export const auditExportMaxBytesPerPage = 1024 * 1024
export const auditExportMaxReasonLength = 500
export const auditExportMaxWaitSeconds = 60

/** Maps each exportable kind to the exact `audit.kind` values it covers. */
export const auditKindPrefixes: Readonly<Record<AuditExportKind, ReadonlyArray<string>>> = {
  decisions: ["decision"],
  approvals: ["approval."],
  grants: ["grant."],
  blocks: ["agent.block", "agent.unblock", "instance.block", "instance.unblock", "branch.freeze", "branch.unfreeze", "branch.unfreeze_ask"],
  policy: ["policy."],
}

/** Permanently excluded prefixes (human security-ops events). */
export const excludedAuditPrefixes: ReadonlyArray<string> = [
  "session.",
  "push.",
  "recovery.",
  "passkey.",
  "vault.",
  "audit_export.",
]

export const AuditExportAgents = Schema.Union([
  Schema.Literal("all"),
  Schema.Array(Schema.NonEmptyString).check(Schema.isMinLength(1), Schema.isMaxLength(100)),
])
export type AuditExportAgents = typeof AuditExportAgents.Type

export const AuditExportGates = Schema.Union([
  Schema.Literal("all"),
  Schema.Array(Schema.NonEmptyString).check(Schema.isMinLength(1), Schema.isMaxLength(64)),
])
export type AuditExportGates = typeof AuditExportGates.Type

export const AuditExportKinds = Schema.Array(AuditExportKind).check(Schema.isMinLength(1), Schema.isMaxLength(auditExportKinds.length))

/** Agent's suggested request hints stored in `audit_exports.requested_scope`. */
export const AuditExportRequestedScope = Schema.Struct({
  agents: Schema.Union([Schema.Literal("self"), Schema.Literal("all"), Schema.Array(Schema.NonEmptyString).check(Schema.isMinLength(1), Schema.isMaxLength(100))]),
  gates: AuditExportGates,
  kinds: AuditExportKinds,
  since: Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  until: Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  afterApprovalId: Schema.optionalKey(Schema.String),
  reason: Schema.NonEmptyString.check(Schema.isMaxLength(auditExportMaxReasonLength)),
})
export type AuditExportRequestedScope = typeof AuditExportRequestedScope.Type

/** Canonical editable scope passed to `audit_export.begin` by the vault page. */
export const AuditExportEditableScope = Schema.Struct({
  agents: AuditExportAgents,
  gates: AuditExportGates,
  kinds: AuditExportKinds,
  since: Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  until: Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  includeDenyReasons: Schema.Boolean,
})
export type AuditExportEditableScope = typeof AuditExportEditableScope.Type

/** Canonical JSON signed by the passkey in `audit.export`. */
export const AuditExportSignedChange = Schema.Struct({
  kind: Schema.Literal("audit.export"),
  version: Schema.Literal(1),
  exportId: AuditExportId,
  requestingAgentId: Schema.NonEmptyString,
  requestingInstanceId: Schema.NullOr(Schema.NonEmptyString),
  agents: AuditExportAgents,
  gates: AuditExportGates,
  kinds: AuditExportKinds,
  since: Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  until: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  includeDenyReasons: Schema.Boolean,
  snapshotAuditId: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  nonce: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{21}[AQgw]$/)),
})
export type AuditExportSignedChange = typeof AuditExportSignedChange.Type

/** Body of `POST /v1/agent/audit-exports`. */
export const CreateAuditExportRequest = Schema.Struct({
  since: Schema.optionalKey(Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)))),
  until: Schema.optionalKey(Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)))),
  afterApprovalId: Schema.optionalKey(Schema.String),
  gates: Schema.optionalKey(AuditExportGates),
  kinds: Schema.optionalKey(AuditExportKinds),
  allMachines: Schema.optionalKey(Schema.Boolean),
  displayHint: Schema.optionalKey(Schema.String.check(Schema.isMaxLength(80))),
  reason: Schema.NonEmptyString.check(Schema.isMaxLength(auditExportMaxReasonLength)),
})
export type CreateAuditExportRequest = typeof CreateAuditExportRequest.Type

/** Reply of `POST /v1/agent/audit-exports`. */
export const AuditExportCreated = Schema.Struct({
  id: AuditExportId,
  status: Schema.Literal("pending"),
  url: Schema.String,
  expiresAt: Schema.Int,
})
export type AuditExportCreated = typeof AuditExportCreated.Type

/** Reply of `GET /v1/agent/audit-exports/:id[?wait=N]` and `POST .../withdraw`. */
export const AuditExportStatusReply = Schema.Struct({
  id: AuditExportId,
  status: AuditExportStatus,
  url: Schema.String,
  createdAt: Schema.Int,
  deadline: Schema.Int,
  decidedAt: Schema.NullOr(Schema.Int),
  collectedAt: Schema.NullOr(Schema.Int),
  collectedRows: Schema.NullOr(Schema.Int),
  snapshotAt: Schema.NullOr(Schema.Int),
  approvedScope: Schema.NullOr(
    Schema.Struct({
      agents: AuditExportAgents,
      gates: AuditExportGates,
      kinds: AuditExportKinds,
      since: Schema.NullOr(Schema.Int),
      until: Schema.Int,
      includeDenyReasons: Schema.Boolean,
    }),
  ),
  message: Schema.String,
})
export type AuditExportStatusReply = typeof AuditExportStatusReply.Type

/** Untrusted external text wrapper on exported rows. */
export const AuditExportUntrusted = Schema.Struct({
  displayHint: Schema.optionalKey(Schema.String),
  title: Schema.optionalKey(Schema.String),
})

/** One allowlisted exported record. */
export const AuditExportRow = Schema.Struct({
  id: Schema.Int,
  at: Schema.Int,
  kind: Schema.String,
  gate: Schema.NullOr(Schema.String),
  agentId: Schema.NullOr(Schema.String),
  instanceId: Schema.optionalKey(Schema.String),
  approvalId: Schema.optionalKey(Schema.String),
  grantId: Schema.optionalKey(Schema.String),
  decision: Schema.optionalKey(Schema.String),
  actions: Schema.optionalKey(Schema.Array(Schema.Unknown)),
  reason: Schema.optionalKey(Schema.String),
  denyReason: Schema.optionalKey(Schema.String),
  method: Schema.optionalKey(Schema.String),
  path: Schema.optionalKey(Schema.String),
  outcome: Schema.optionalKey(Schema.String),
  grantReach: Schema.optionalKey(Schema.String),
  used: Schema.optionalKey(Schema.Int),
  uses: Schema.optionalKey(Schema.Int),
  endedReason: Schema.optionalKey(Schema.String),
  policyVersion: Schema.optionalKey(Schema.Int),
  untrusted: Schema.optionalKey(AuditExportUntrusted),
})
export type AuditExportRow = typeof AuditExportRow.Type

/** Reply of `GET /v1/agent/audit-exports/:id/data`. */
export const AuditExportPage = Schema.Struct({
  exportId: AuditExportId,
  snapshotAt: Schema.Int,
  rows: Schema.Array(AuditExportRow),
  next: Schema.NullOr(Schema.String),
  collected: Schema.Boolean,
})
export type AuditExportPage = typeof AuditExportPage.Type

/** Normalizes a string array to sorted unique lowercase entries. */
export const normalizeStringSet = (values: ReadonlyArray<string>): ReadonlyArray<string> =>
  [...new Set(values.map((v) => v.trim().toLowerCase()).filter((v) => v.length > 0))].toSorted()

/** Normalizes a kinds array to sorted unique entries in canonical order. */
export const normalizeExportKinds = (values: ReadonlyArray<AuditExportKind>): ReadonlyArray<AuditExportKind> => {
  const seen = new Set(values)
  return auditExportKinds.filter((k) => seen.has(k))
}
