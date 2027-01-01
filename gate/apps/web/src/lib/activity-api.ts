import { SecretFinding } from "@scro/core/github"
import { Schema } from "effect"
import { EndReason } from "./now-api"

// Request and response bodies of the activity page's API. The server decodes
// requests and the browser decodes responses with these schemas.

/**
 * A yes for a while that ended (C226): what the agent was allowed, when it
 * ended and why: `ran-out` at its time, `used-up` once its uses were spent,
 * or an `EndReason`.
 */
export const EndedYes = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  approvalId: Schema.NullOr(Schema.String),
  bundleActivationId: Schema.optionalKey(Schema.NullOr(Schema.String)),
  agentId: Schema.String,
  /** Group scope (`grants.group_id`) when group-scoped; `null` for machine-wide grants. */
  groupId: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** What the agent was allowed, after "may". */
  reach: Schema.String,
  ended: Schema.Union([Schema.Literals(["ran-out", "used-up"]), EndReason]),
  endedAt: Schema.Number,
  used: Schema.Number,
  uses: Schema.Number,
})
export type EndedYes = typeof EndedYes.Type

/**
 * How an approval ended, or where it stands:
 *
 * - `waiting`: pending, the agent's request is held on it now.
 * - `stopped-waiting`: pending, the agent stopped waiting; approving lets one retry through.
 * - `approved-unused`: approved after the agent stopped waiting; its next retry goes through once.
 * - `approved-used`: approved, and the agent's request went through.
 * - `approved-never-retried`: approved after the agent stopped waiting, and no retry matched it before it expired.
 * - `approved-ended`: approved, then ended before the agent sent it: by the person, a block (C226), or a wider yes (C243).
 * - `denied`: the person denied it.
 * - `denied-by-block`: denied when the person blocked the agent.
 * - `expired`: nobody decided it within the hour.
 * - `expired-by-restart`: scro restarted before the person decided, so the
 *   proxy process no longer had the request (the restart check).
 * - `expired-by-start-over`: the vault started over before the person decided.
 * - `expired-by-upgrade`: scro was upgraded before the person decided.
 * - `settled-by-grant`, `settled-by-policy`: a grant or a policy version the
 *   person signed for another request let it through (approval-options §6.7).
 * - `withdrawn`: the agent withdrew the approval request before sending it.
 */
export const ApprovalOutcome = Schema.Literals([
  "waiting",
  "stopped-waiting",
  "approved-unused",
  "approved-used",
  "approved-never-retried",
  "approved-ended",
  "denied",
  "denied-by-block",
  "expired",
  "expired-by-restart",
  "expired-by-start-over",
  "expired-by-upgrade",
  "settled-by-grant",
  "settled-by-policy",
  "withdrawn",
])
export type ApprovalOutcome = typeof ApprovalOutcome.Type

export const HistoryItem = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  agentId: Schema.String,
  instanceId: Schema.optionalKey(Schema.NullOr(Schema.String)),
  displayHint: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Action and target, from `intentSummary`. Never agent-written text. */
  summary: Schema.String,
  /** The PR title from GitHub when the agent asked; a contributor or the agent may have written it. */
  title: Schema.NullOr(Schema.String),
  outcome: ApprovalOutcome,
  /** The approval created a grant. */
  granted: Schema.Boolean,
  createdAt: Schema.Number,
  /** When it was approved, denied, used or expired; `null` while pending. */
  decidedAt: Schema.NullOr(Schema.Number),
})
export type HistoryItem = typeof HistoryItem.Type

/** Grouped outcome filter for `GET /api/history/requests`. */
export const HistoryOutcomeFilter = Schema.Literals(["all", "waiting", "approved", "denied", "expired", "settled", "withdrawn"])
export type HistoryOutcomeFilter = typeof HistoryOutcomeFilter.Type

/** Reason filter for `GET /api/history/ended`. */
export const EndedReasonFilter = Schema.Union([Schema.Literals(["all", "ran-out", "used-up"]), EndReason])
export type EndedReasonFilter = typeof EndedReasonFilter.Type

/** `GET /api/history/requests`: paginated, filterable approvals across every gate. */
export const HistoryRequestsReply = Schema.Struct({
  items: Schema.Array(HistoryItem),
  agents: Schema.Array(Schema.String),
  gates: Schema.Array(Schema.String),
  /** Compound cursor `<createdAt>:<id>` for the next older page; `null` when there is none. */
  next: Schema.NullOr(Schema.String),
})
export type HistoryRequestsReply = typeof HistoryRequestsReply.Type

/** `GET /api/history/ended`: paginated, filterable ended grants across every gate. */
export const HistoryEndedReply = Schema.Struct({
  items: Schema.Array(EndedYes),
  agents: Schema.Array(Schema.String),
  gates: Schema.Array(Schema.String),
  /** Compound cursor `<endedAt>:<id>` for the next older page; `null` when there is none. */
  next: Schema.NullOr(Schema.String),
})
export type HistoryEndedReply = typeof HistoryEndedReply.Type

/** `GET /api/activity`, the History page: what was asked and how it ended, and what ended and why. Nothing in force (C226, R1). */
export const ActivityReply = Schema.Struct({
  /** The newest approvals, decided or not. */
  history: Schema.Array(HistoryItem),
  /** The yeses for a while that ended, the most recently ended first. */
  ended: Schema.Array(EndedYes),
})
export type ActivityReply = typeof ActivityReply.Type

/** What the audit log shows: every record, or one kind of them. */
export const AuditFilter = Schema.Literals(["all", "denied", "allowed", "approvals", "grants", "blocks", "sessions"])
export type AuditFilter = typeof AuditFilter.Type

export const AuditItem = Schema.Struct({
  id: Schema.Number,
  at: Schema.Number,
  kind: Schema.String,
  gate: Schema.optionalKey(Schema.NullOr(Schema.String)),
  agentId: Schema.NullOr(Schema.String),
  approvalId: Schema.NullOr(Schema.String),
  /** The record in one line, from what scro stored; never a body, header value or query string. */
  text: Schema.String,
  /** The agent's unverified label, apart from `text`; render it boxed as untrusted text. */
  displayHint: Schema.optionalKey(Schema.String),
})
export type AuditItem = typeof AuditItem.Type

export const AuditReply = Schema.Struct({
  entries: Schema.Array(AuditItem),
  /** Every agent the log names, for the filter. */
  agents: Schema.Array(Schema.String),
  /** Every gate the log names, for the filter. */
  gates: Schema.optionalKey(Schema.Array(Schema.String)),
  /** Pass as `before` for the next older page; `null` when there is none. */
  next: Schema.NullOr(Schema.Number),
})
export type AuditReply = typeof AuditReply.Type

export const AuditChainEntry = Schema.Struct({
  id: Schema.Number,
  seq: Schema.Number,
  at: Schema.Number,
  kind: Schema.String,
  gate: Schema.NullOr(Schema.String),
  agentId: Schema.NullOr(Schema.String),
  prevHash: Schema.String,
  entryHash: Schema.String,
  principalId: Schema.optionalKey(Schema.String),
  workspaceId: Schema.optionalKey(Schema.String),
})
export type AuditChainEntry = typeof AuditChainEntry.Type

export const AuditChainReply = Schema.Struct({
  ok: Schema.Boolean,
  checkedCount: Schema.Number,
  latestSeq: Schema.NullOr(Schema.Number),
  tipHash: Schema.optionalKey(Schema.NullOr(Schema.String)),
  brokenSeq: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  brokenId: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  reason: Schema.optionalKey(Schema.String),
  recent: Schema.Array(AuditChainEntry),
})
export type AuditChainReply = typeof AuditChainReply.Type

export const ActionExecutionItem = Schema.Struct({
  actionId: Schema.String,
  requestId: Schema.String,
  gate: Schema.String,
  agentId: Schema.String,
  targetId: Schema.String,
  targetRevision: Schema.Number,
  operationId: Schema.String,
  requestedRole: Schema.String,
  resourceRef: Schema.String,
  policyVersion: Schema.Number,
  opSha256: Schema.String,
  sqlRevision: Schema.String,
  approvalId: Schema.NullOr(Schema.String),
  state: Schema.String,
  rowCount: Schema.NullOr(Schema.Number),
  resultBytes: Schema.NullOr(Schema.Number),
  durationMs: Schema.NullOr(Schema.Number),
  refusalReason: Schema.NullOr(Schema.String),
  authorizedAt: Schema.Number,
  settledAt: Schema.NullOr(Schema.Number),
})
export type ActionExecutionItem = typeof ActionExecutionItem.Type

export const ActionExecutionsReply = Schema.Struct({
  items: Schema.Array(ActionExecutionItem),
})
export type ActionExecutionsReply = typeof ActionExecutionsReply.Type

export const GrantIdRequest = Schema.Struct({ grantId: Schema.String })

/**
 * One subject of the workflow scan (spar-07 H9): a repo, with the unguarded
 * secrets scro found in its workflow files, or a listed owner whose repos
 * it could not list. `failure` says what scro could not read.
 */
export const WorkflowScanSubject = Schema.Struct({
  subject: Schema.String,
  scannedAt: Schema.Number,
  findings: Schema.Array(SecretFinding),
  failure: Schema.NullOr(Schema.String),
})
export type WorkflowScanSubject = typeof WorkflowScanSubject.Type

/** `GET /api/workflow-scan`: the last scan of each subject, newest first, and whether a scan is running. */
export const WorkflowScanReply = Schema.Struct({
  /** When the last subject was scanned; `null` before the first scan. */
  scannedAt: Schema.NullOr(Schema.Number),
  running: Schema.Boolean,
  subjects: Schema.Array(WorkflowScanSubject),
})
export type WorkflowScanReply = typeof WorkflowScanReply.Type

/** `POST /api/workflow-scan`: whether this request started a scan; `false` when one was running. */
export const WorkflowScanStarted = Schema.Struct({ started: Schema.Boolean })
