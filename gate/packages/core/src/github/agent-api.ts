/**
 * The agent API (D33): `/v1/agent/*` on scro. An agent reaches it only
 * through the proxy process's agent host, which signs the agent id onto every call.
 * The web app decodes requests and the CLI decodes replies with these schemas.
 *
 * Every error reply is `{ error }` with a 4xx or 5xx status.
 */
import { Schema } from "effect"
import { ActionName, ConditionKey, GrantCap } from "./actions"
import { ExpireReason } from "../approval"
import { Sha256Hex } from "../authorize-request"
import { RuleLoophole } from "../gate-agent-api"
import { ShadowWarning } from "../shadow"
import { RepoName, Targets } from "./classified-action"
import { Mode } from "../mode"
import { Policy } from "./policy"
import { ConditionToken, EditGuide, ProposalChange, ProposalState } from "./proposal"
import { LookupAttempt } from "./resolver"

export const agentPaths = {
  whoami: "/v1/agent/whoami",
  actions: "/v1/agent/actions",
  policy: "/v1/agent/policy",
  can: "/v1/agent/can",
  proposals: "/v1/agent/proposals",
  /** `GET` lists; `GET {approvals}/{id}` reads one; `POST {approvals}/{id}/withdraw` withdraws one. */
  approvals: "/v1/agent/approvals",
  /** `GET` lists active timed grants covering the calling agent/session. */
  grants: "/v1/agent/grants",
  /** `GET` lists active blocks, standing denies, and frozen branches covering the calling agent/session. */
  blocks: "/v1/agent/blocks",
  unfreezeRequests: "/v1/agent/unfreeze-requests",
  /** `POST` requests an export; `GET /{id}` polls; `POST /{id}/withdraw` cancels; `GET /{id}/data` collects. */
  auditExports: "/v1/agent/audit-exports",
  /** `POST` authorizes a local stdio MCP JSON-RPC frame through the `mcp` gate. */
  mcpAuthorize: "/v1/agent/mcp/authorize",
  /** `POST` stages a short-lived creation-time agent note token (`ntk_...`) for non-forwarder proxy CONNECT. */
  notesStage: "/v1/agent/notes/stage",
  /** Grant bundle proposals, templates, activation requests, and self-revoke (`docs/design/grant-bundles.md`). */
  bundles: "/v1/agent/bundles",
} as const

export const AgentError = Schema.Struct({ error: Schema.String })

/** A policy version number, `null` for the default policy before the first signed version. */
const PolicyVersion = Schema.NullOr(Schema.Int)

/** Where the GitHub gate's default/read lookup credential comes from. */
export const WhoamiGithubLookupSource = Schema.Literals([
  "policy.readCredential",
  "config",
  "vault",
  "none",
])
export type WhoamiGithubLookupSource = typeof WhoamiGithubLookupSource.Type

export const WhoamiGithubLookups = Schema.Struct({
  from: WhoamiGithubLookupSource,
  credential: Schema.NullOr(Schema.String),
  /** Whether the vault holds `credential` with the GitHub gate; `null` when none or when the vault read failed. */
  held: Schema.NullOr(Schema.Boolean),
})
export type WhoamiGithubLookups = typeof WhoamiGithubLookups.Type

export const WhoamiGithubCredential = Schema.Struct({
  owner: Schema.String,
  credential: Schema.String,
  /** Whether the vault holds `credential` with the GitHub gate; `null` when the vault read failed. */
  held: Schema.NullOr(Schema.Boolean),
})
export type WhoamiGithubCredential = typeof WhoamiGithubCredential.Type

export const WhoamiGithub = Schema.Struct({
  lookups: WhoamiGithubLookups,
  credentials: Schema.Array(WhoamiGithubCredential),
  /** GitHub credential ids the calling token offers, from the signed agent call. */
  tokenCredentials: Schema.optionalKey(Schema.Array(Schema.String)),
})
export type WhoamiGithub = typeof WhoamiGithub.Type

/** `GET /v1/agent/whoami`. */
export const Whoami = Schema.Struct({
  agentId: Schema.String,
  policyVersion: PolicyVersion,
  /** Current policy version per policy-bearing gate (`null` when still on the built-in default policy). */
  policyVersions: Schema.optionalKey(Schema.Record(Schema.String, PolicyVersion)),
  /** Where the person approves, on the approver device. */
  origin: Schema.String,
  /** The person's "deny all" on this agent, while it is in force: its end and what it means. */
  block: Schema.optionalKey(Schema.Struct({ until: Schema.Number, message: Schema.String })),
  /** The person's block on the calling instance alone, while it is in force: its end and what it means. */
  instanceBlock: Schema.optionalKey(Schema.Struct({ until: Schema.Number, message: Schema.String })),
  /** GitHub gate lookup credential and owner credential map status. */
  github: Schema.optionalKey(WhoamiGithub),
  /** Maximum characters permitted for creation-time agent notes (`0` disables notes). */
  agentNoteMaxChars: Schema.optionalKey(Schema.Int),
  /** Default `Ask agent` reply timeout in seconds. */
  defaultReplyTimeoutSeconds: Schema.optionalKey(Schema.Int),
  /** Organization maximum `Ask agent` reply timeout in seconds. */
  orgMaxReplyTimeoutSeconds: Schema.optionalKey(Schema.Int),
})
export type Whoami = typeof Whoami.Type

/**
 * An action's mode on a plain target (D103): locked, one mode where owners do
 * not apply, or the mode on each listed owner's repos and on everyone else's.
 * `other` is what scro answers there: `deny` when the credential map has no
 * token for an owner the policy does not list, with `otherWithToken` the mode
 * the rules give once a token covers that owner.
 */
export const ActionModes = Schema.Union([
  Schema.TaggedStruct("Locked", {}),
  Schema.TaggedStruct("Anywhere", { mode: Mode }),
  Schema.TaggedStruct("ByOwner", {
    listed: Schema.Array(Schema.Struct({ owner: Schema.String, mode: Mode })),
    other: Mode,
    otherWithToken: Schema.optionalKey(Mode),
  }),
])
export type ActionModes = typeof ActionModes.Type

export const ActionView = Schema.Struct({
  name: ActionName,
  description: Schema.String,
  locked: Schema.Boolean,
  /**
   * Allowing it in a proposal shows in red under "Only you can make this change"
   * and requires the person's confirmation before signing; `git.push` only on
   * the default branch and `release/*`.
   */
  highImpact: Schema.Boolean,
  /** The cap in force: the built-in cap, tightened by the policy. */
  grantCap: GrantCap,
  /** The cap a `SetGrantCap` edit may not exceed (owner may raise up to 24 h ceiling on policy page). */
  builtInGrantCap: GrantCap,
  /** One-sentence reason recorded beside `grantCap`. */
  capReason: Schema.optionalKey(Schema.String),
  conditions: Schema.Array(ConditionKey),
  modes: ActionModes,
})
export type ActionView = typeof ActionView.Type

/**
 * `GET /v1/agent/actions`: every action, and what an agent needs to write a
 * proposal: one example of each edit kind and the condition values that are
 * not patterns.
 */
export const ActionsReply = Schema.Struct({
  policyVersion: PolicyVersion,
  actions: Schema.Array(ActionView),
  edits: Schema.Array(EditGuide),
  conditionTokens: Schema.Array(ConditionToken),
})
export type ActionsReply = typeof ActionsReply.Type

export { RuleLoophole }

/** `GET /v1/agent/policy`: the policy in force and its rules' loophole and shadow warnings. */
export const PolicyReply = Schema.Struct({
  version: PolicyVersion,
  signedAt: Schema.NullOr(Schema.Number),
  policy: Policy,
  loopholes: Schema.Array(RuleLoophole),
  shadowWarnings: Schema.optionalKey(Schema.Array(ShadowWarning)),
})
export type PolicyReply = typeof PolicyReply.Type

/** Ask about one action on given targets. */
export const CanAction = Schema.TaggedStruct("Action", {
  action: ActionName,
  /** The operation id, for `write.other` only. */
  operation: Schema.optionalKey(Schema.NonEmptyString),
  targets: Targets,
})
export type CanAction = typeof CanAction.Type

/** Ask about one HTTP request, the way the proxy process would send it to the authorizer. */
export const CanRequest = Schema.TaggedStruct("Request", {
  method: Schema.NonEmptyString,
  /** The full GitHub URL. */
  url: Schema.NonEmptyString,
  /** Lower-case names. */
  headers: Schema.Record(Schema.String, Schema.String),
  /** The body's first 64 KiB, base64url without padding. */
  bodyBase64: Schema.String,
  bodyTruncated: Schema.Boolean,
  /** SHA-256 of the full body. */
  bodySha256: Sha256Hex,
})
export type CanRequest = typeof CanRequest.Type

/** `POST /v1/agent/can`: a dry run. It never creates an approval or spends a grant. */
export const CanQuery = Schema.Union([CanAction, CanRequest])
export type CanQuery = typeof CanQuery.Type

export const CanActionAnswer = Schema.Struct({
  action: ActionName,
  operation: Schema.optionalKey(Schema.NonEmptyString),
  targets: Targets,
  mode: Mode,
  /** Why the action gets its mode. */
  reason: Schema.String,
})
export type CanActionAnswer = typeof CanActionAnswer.Type

export const CanLookup = Schema.Struct({
  lookup: Schema.String,
  key: Schema.String,
  status: Schema.Literals(["failed", "skipped"]),
  reason: Schema.optionalKey(Schema.Literals(["not-found", "unavailable"])),
  detail: Schema.optionalKey(Schema.String),
  attempts: Schema.optionalKey(Schema.Array(LookupAttempt)),
  next: Schema.optionalKey(Schema.String),
})
export type CanLookup = typeof CanLookup.Type

export const CanAnswer = Schema.Struct({
  mode: Mode,
  /**
   * What decided: the person's block on this agent, the classifier (it could
   * not classify the request), the policy, the credential map (no token fits
   * the request), a frozen branch the request would move (D176), a grant that
   * covers every `ask` action, an approval of this exact request a retry
   * would use, or the person's deny of this request, worded any way, which
   * stands for an hour.
   */
  decidedBy: Schema.Literals(["block", "classifier", "policy", "credential", "freeze", "grant", "approval", "denial"]),
  /** One line on what the agent can do next. */
  message: Schema.String,
  actions: Schema.Array(CanActionAnswer),
  /** Structured lookup failures or skips during the dry run. */
  lookups: Schema.optionalKey(Schema.Array(CanLookup)),
  /** Extra note for the agent, e.g. when action-form `can` skips lookups a real request makes. */
  note: Schema.optionalKey(Schema.String),
})
export type CanAnswer = typeof CanAnswer.Type

/** The longest proposal reason, in UTF-16 code units: agent prose the person reads on the proposal page. */
export const maxProposalReasonLength = 2000

/**
 * `POST /v1/agent/proposals` to GitHub's policy. A proposal to another
 * gate's policy adds `gate` and carries that gate module's edits.
 */
export const ProposeRequest = Schema.Struct({
  edits: ProposalChange,
  reason: Schema.String.check(Schema.isMaxLength(maxProposalReasonLength)),
})
export type ProposeRequest = typeof ProposeRequest.Type

/**
 * The 201 reply to a proposal. `url` is the page where the person reviews it.
 * `noEffect` has a line for each edit without which the policy would decide
 * every request the same, which the page shows the person too.
 */
export const ProposalCreated = Schema.Struct({
  id: Schema.String,
  base: PolicyVersion,
  url: Schema.String,
  noEffect: Schema.Array(Schema.String),
  shadowWarnings: Schema.optionalKey(Schema.Array(ShadowWarning)),
})
export type ProposalCreated = typeof ProposalCreated.Type

export const AgentProposal = Schema.Struct({
  id: Schema.String,
  /** The gate whose policy it changes. */
  gate: Schema.String,
  /** The reason the agent gave, invisible characters stripped. */
  reason: Schema.String,
  state: ProposalState,
  /** Open, but made against a policy version that is no longer in force. */
  stale: Schema.Boolean,
  url: Schema.String,
})
export type AgentProposal = typeof AgentProposal.Type

/** `GET /v1/agent/proposals[?gate=…]`: the calling agent's proposals, newest first. */
export const AgentProposals = Schema.Struct({
  policyVersion: PolicyVersion,
  /** Present when filtered to a single gate with `?gate=…`. */
  gate: Schema.optionalKey(Schema.String),
  proposals: Schema.Array(AgentProposal),
})
export type AgentProposals = typeof AgentProposals.Type

export const AgentApprovalStatus = Schema.Literals(["pending", "approved", "denied", "expired", "withdrawn", "consumed"])
export type AgentApprovalStatus = typeof AgentApprovalStatus.Type

/** The longest `wait` an approval read takes, in seconds; under the proxy process's 120 s authorizer timeout. */
export const maxApprovalWaitSeconds = 60

/** One action of an approval as the agent reads it, any gate's: its targets are that gate's. */
export const AgentApprovalAction = Schema.Struct({
  action: Schema.String,
  operation: Schema.optionalKey(Schema.String),
  mode: Mode,
  targets: Schema.Record(Schema.String, Schema.Unknown),
})

export const AgentApproval = Schema.Struct({
  id: Schema.String,
  /** The gate whose request it is. */
  gate: Schema.String,
  status: AgentApprovalStatus,
  /** The actions that need the person, with their targets, in one line. */
  summary: Schema.String,
  /** The request's actions with their modes, as the person sees them. */
  actions: Schema.Array(AgentApprovalAction),
  createdAt: Schema.Int,
  /** When a pending approval expires, or when an approved one stops letting the retry through. */
  deadline: Schema.NullOr(Schema.Int),
  /** The grant the person created with the approval, if any: the gate module's grant scope. */
  grant: Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown)),
  /** The page where the person approves or denies it. */
  url: Schema.String,
  /** One line on what the agent can do next. */
  message: Schema.String,
  /** What the person told the agent when they denied it, if anything. */
  denyReason: Schema.optionalKey(Schema.String),
  /**
   * Why an expired approval ended before its deadline: `restart`, scro
   * restarted before the person decided, so the agent sends the same request
   * again, which asks again. `scro wait` exits 4 for it.
   */
  expiredBy: Schema.optionalKey(ExpireReason),
  /** Orthogonal turn state for in-flight `Ask agent` communication. */
  turn_state: Schema.optionalKey(Schema.Literals(["waiting_for_person", "waiting_for_agent", "replied", "timed_out"])),
  /** Latest human question text when present. */
  question: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Latest agent reply text when present. */
  reply: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Whether the request accepts interactive `Ask agent` questions (`replyTimeout > 0`). */
  interactive: Schema.optionalKey(Schema.Boolean),
  /** Other pending approval ids in the same `(agentId, instanceId)` session. */
  sessionPendingIds: Schema.optionalKey(Schema.Array(Schema.String)),
  /** Remaining seconds while an unconsumed `approved` row is still valid. */
  remainingApprovedSeconds: Schema.optionalKey(Schema.Int),
  /** Whether the agent has re-armed a wait immediately after replying. */
  retryNow: Schema.optionalKey(Schema.Boolean),
  /** Optional creation-time agent note attached to the approval. */
  agentNote: Schema.optionalKey(Schema.NullOr(Schema.String)),
  /** Number of `Ask agent` turns used so far on this item (max 3). */
  turnCount: Schema.optionalKey(Schema.Int),
  /** Deadline in unix ms for the current `waiting_for_agent` turn. */
  turnDeadline: Schema.optionalKey(Schema.NullOr(Schema.Number)),
  /** Timestamp in unix ms when the latest question was delivered to the agent. */
  questionDeliveredAt: Schema.optionalKey(Schema.NullOr(Schema.Number)),
})
export type AgentApproval = typeof AgentApproval.Type

/** `GET /v1/agent/approvals[?status=…&gate=…&since=…&until=…&before=…&limit=…]`: the calling agent's approvals, newest first. */
export const AgentApprovals = Schema.Struct({
  approvals: Schema.Array(AgentApproval),
  next: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
export type AgentApprovals = typeof AgentApprovals.Type

/** One active timed grant covering the calling agent/session. */
export const AgentGrant = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  action: Schema.String,
  /** Human-readable description of what the grant covers (after "may"). */
  reach: Schema.String,
  /** Optional session group or run id when scoped narrower than the whole machine. */
  groupId: Schema.optionalKey(Schema.String),
  createdAt: Schema.Int,
  expiresAt: Schema.Int,
  used: Schema.Int,
  uses: Schema.Int,
  /** The gate module's grant scope. */
  scope: Schema.Record(Schema.String, Schema.Unknown),
})
export type AgentGrant = typeof AgentGrant.Type

/** `GET /v1/agent/grants[?gate=…]`: active timed grants covering the calling agent/session, soonest-expiring first. */
export const AgentGrants = Schema.Struct({
  grants: Schema.Array(AgentGrant),
})
export type AgentGrants = typeof AgentGrants.Type

/** An active machine or instance block affecting the calling agent. */
export const AgentBlockInfo = Schema.Struct({
  until: Schema.Number,
  message: Schema.String,
})
export type AgentBlockInfo = typeof AgentBlockInfo.Type

/** One active standing deny (1-hour denial) scoped to the calling agent and session. */
export const AgentStandingDeny = Schema.Struct({
  approvalId: Schema.String,
  gate: Schema.String,
  summary: Schema.String,
  until: Schema.Number,
  denyReason: Schema.optionalKey(Schema.String),
})
export type AgentStandingDeny = typeof AgentStandingDeny.Type

/** One frozen GitHub head branch triggered by the calling machine. */
export const AgentFrozenBranch = Schema.Struct({
  repo: Schema.String,
  branch: Schema.String,
  prRepo: Schema.String,
  pr: Schema.Int,
  headSha: Schema.String,
  command: Schema.optionalKey(Schema.String),
  label: Schema.optionalKey(Schema.String),
  frozenAt: Schema.Number,
  unfreezeAsked: Schema.Boolean,
})
export type AgentFrozenBranch = typeof AgentFrozenBranch.Type

/** `GET /v1/agent/blocks`: active blocks, standing denies, and frozen branches covering the calling agent/session. */
export const AgentBlocksReply = Schema.Struct({
  block: Schema.NullOr(AgentBlockInfo),
  instanceBlock: Schema.NullOr(AgentBlockInfo),
  standingDenies: Schema.Array(AgentStandingDeny),
  frozenBranches: Schema.Array(AgentFrozenBranch),
})
export type AgentBlocksReply = typeof AgentBlocksReply.Type

/** `POST /v1/agent/unfreeze-requests`: ask the person to unfreeze the head branch of the PR `repo#pr`. */
export const UnfreezeRequest = Schema.Struct({ repo: RepoName, pr: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)) })
export type UnfreezeRequest = typeof UnfreezeRequest.Type

/**
 * The answer: `201` for a new ask, which notifies the person; `200` when the
 * freeze was asked about already, which notifies no one again.
 */
export const UnfreezeRequested = Schema.Struct({
  /** The repo the head branch lives in, and the branch. */
  repo: Schema.String,
  branch: Schema.String,
  askedAt: Schema.Number,
  /** The agent that asked first. */
  askedBy: Schema.String,
  message: Schema.String,
})
export type UnfreezeRequested = typeof UnfreezeRequested.Type
