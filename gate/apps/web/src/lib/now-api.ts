import { Schema } from "effect"
import { FrozenBranchSummary } from "./approval-api"

// The Now page's read (docs/design/in-force-now.md, C226): what holds until a
// time beyond the policy, each row with the one button that ends it. What
// waits for the person is the waiting list (`waiting-api.ts`). The server
// encodes and the browser decodes these.

/**
 * Why a yes ended before its time: `person`, End on the Now page; `agent`,
 * self-revoked by the calling agent via `scro bundle revoke`; `block`,
 * the person blocked the agent; `instance-block`, the person blocked the
 * agent instance that asked; `replaced`, a wider yes of the same agent
 * contains it; `policy`, a policy version allows its request, so the policy
 * decides it now; `forbidden`, a policy version denies its request or caps
 * it below its time or uses; `start-over`, the vault started over; `upgrade`,
 * scro was upgraded to a version whose Fly or AWS review the person had not
 * seen it with.
 */
export const EndReason = Schema.Literals(["person", "agent", "block", "instance-block", "replaced", "policy", "forbidden", "start-over", "upgrade"])
export type EndReason = typeof EndReason.Type

const Loophole = Schema.Struct({
  action: Schema.String,
  loophole: Schema.Struct({ risk: Schema.String, narrower: Schema.optionalKey(Schema.String) }),
})

/**
 * A yes in force: a grant (`until`), or an approved request the agent has not
 * sent yet (`once`). `reach` is what the agent may do, after "may": `push to
 * main of acme/web`. `used` and `uses` are a grant's; `onHold` says what holds
 * it back, such as a frozen branch.
 */
export const NowYes = Schema.Struct({
  kind: Schema.Literals(["until", "once"]),
  /** The grant's id, or the approval's for `once`. */
  id: Schema.String,
  gate: Schema.String,
  agentId: Schema.String,
  /** Optional forwarder/JWT group id when the grant is scoped to one session, group or run. */
  groupId: Schema.optionalKey(Schema.String),
  reach: Schema.String,
  until: Schema.Number,
  /** The approval the yes came from. */
  approvalId: Schema.String,
  action: Schema.String,
  stillAsks: Schema.Array(Schema.String),
  used: Schema.NullOr(Schema.Int),
  uses: Schema.NullOr(Schema.Int),
  loopholes: Schema.Array(Loophole),
  onHold: Schema.NullOr(Schema.String),
})
export type NowYes = typeof NowYes.Type

/** A no in force: an agent block, a deny that stands for an hour, a frozen branch, or a lock the person made. */
export const NowNo = Schema.Union([
  Schema.Struct({ kind: Schema.Literal("block"), agentId: Schema.String, until: Schema.Number }),
  Schema.Struct({ kind: Schema.Literal("instance-block"), instanceId: Schema.String, agentId: Schema.String, until: Schema.Number }),
  Schema.Struct({
    kind: Schema.Literal("deny"),
    /** The denied approval. */
    approvalId: Schema.String,
    agentId: Schema.String,
    /** What the request does, after the agent: `push to fix of ada/web`. */
    reach: Schema.String,
    until: Schema.Number,
  }),
  /** A frozen branch no agent asked to unfreeze: an asked one waits for the person (C253). */
  Schema.Struct({ kind: Schema.Literal("freeze"), freeze: FrozenBranchSummary }),
  /** The vault locked with a passkey or on the VM: every agent's requests fail until an unlock. A lock the person did not make waits for them instead. */
  Schema.Struct({ kind: Schema.Literal("lock"), lockedBy: Schema.Literals(["passkey", "local"]), since: Schema.Number }),
])
export type NowNo = typeof NowNo.Type

/** One member row inside an active `NowBundle` card. */
export const NowBundleMember = Schema.Struct({
  memberKey: Schema.String,
  gate: Schema.String,
  action: Schema.String,
  reach: Schema.String,
  until: Schema.Number,
  used: Schema.NullOr(Schema.Int),
  uses: Schema.NullOr(Schema.Int),
  status: Schema.Literals(["active", "ended", "already_allowed"]),
  endedReason: Schema.optionalKey(Schema.String),
  onHold: Schema.NullOr(Schema.String),
})
export type NowBundleMember = typeof NowBundleMember.Type

/** An active grant bundle activation on the Now page (`docs/design/grant-bundles.md`). */
export const NowBundle = Schema.Struct({
  kind: Schema.Literal("bundle"),
  id: Schema.String,
  activationId: Schema.String,
  templateName: Schema.String,
  templateVersion: Schema.Int,
  agentId: Schema.String,
  groupId: Schema.optionalKey(Schema.String),
  until: Schema.Number,
  activeCount: Schema.Int,
  onHold: Schema.NullOr(Schema.String),
  members: Schema.Array(NowBundleMember),
})
export type NowBundle = typeof NowBundle.Type

export const NowAllowed = Schema.Union([NowYes, NowBundle])
export type NowAllowed = typeof NowAllowed.Type

/** `GET /api/now`. */
export const NowReply = Schema.Struct({
  allowed: Schema.Array(NowAllowed),
  blocked: Schema.Array(NowNo),
  vaultUrl: Schema.NullOr(Schema.String),
  /** Whether the person ever approved a request (the overview's backup passkey ask). */
  approvedOnce: Schema.Boolean,
})
export type NowReply = typeof NowReply.Type

/** `POST /api/approvals/end` and `/api/approvals/ask-again`. */
export const ApprovalIdRequest = Schema.Struct({ approvalId: Schema.String })
