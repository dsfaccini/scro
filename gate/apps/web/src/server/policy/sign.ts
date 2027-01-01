/**
 * Signing a policy version of any served gate (gate D60, D75, C74), on the
 * vault page through the relay (`vault/policy.ts`): what the passkey signs,
 * the baseline a version is reviewed against, when it needs the loosening
 * confirm, and storing the signed version. Each gate numbers its own
 * versions.
 */
import {
  applyEditSubsetWith,
  type GateTypes,
  nextVersion,
  type PolicyChangePresentation,
  type PolicySummary,
  proposalTransition,
} from "@scro/core"
import { Clock, Effect, Option, Result } from "effect"
import { SqlClient } from "effect/sql"
import type { Signer } from "../assertion"
import type { ServedGate } from "../authorize/served-gate"
import { ApiError } from "../http"
import { vaultError } from "../vault/http"
import type { DraftProposal, ProposalEvidence } from "./drafts"
import { canonicalPolicy } from "./store"
import { endForPolicy, policyEnds } from "../approvals/policy-ends"
import { recordEndorsed } from "../approvals/observed-values"
import { refuseHeldVersion } from "../approvals/standing-denies"
import { settleWaiting } from "../approvals/settle"
import { ApprovalSignals } from "../approvals/signals"
import { SilentSettlementEmitter } from "../notify/silent-settlement"

/**
 * What a passkey signs to make `policy` the next version of a gate's policy
 * (D60 digest): the version it replaces, the whole new policy, and the
 * proposal it applies, if any, with the indexes of the proposal's edits the
 * person accepted. It names its gate when the gate's `changeNamesGate` says
 * so, so a signature never reads as another gate's version.
 */
export type PolicyChange = (
  | {
      readonly kind: "policy.version"
      readonly base: number | null
      readonly policy: unknown
      readonly proposal: null
      readonly nonce: string
    }
  | {
      readonly kind: "policy.version"
      readonly base: number | null
      readonly policy: unknown
      readonly proposal: string
      readonly edits: ReadonlyArray<number>
      /** What the gate verified for the edits, checked again before the version is stored. */
      readonly evidence?: ProposalEvidence["signed"]
      readonly nonce: string
    }
) & { readonly gate?: string }

/** The change `policyBegin` signs for `gate`. */
export const policyChange = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: { readonly base: number | null; readonly policy: T["policy"]; readonly proposal: DraftProposal | null; readonly nonce: string },
): PolicyChange => {
  const { base, policy, proposal, nonce } = input
  const named = gate.policyPages.changeNamesGate ? { gate: gate.module.id } : {}
  return proposal === null
    ? { kind: "policy.version", ...named, base, policy, proposal: null, nonce }
    : { kind: "policy.version", ...named, base, policy, proposal: proposal.id, edits: proposal.edits, ...(proposal.evidence === undefined ? {} : { evidence: proposal.evidence.signed }), nonce }
}

export const stalePolicy = new ApiError({
  status: 409,
  message: "The policy changed since this was made. Reload to see the policy in force.",
})

export const staleProposal = new ApiError({
  status: 409,
  message: "A newer policy version is in force. Rebase this proposal or reject it.",
})

export const closedProposal = new ApiError({ status: 409, message: "This proposal is already applied, rejected, or withdrawn" })

/**
 * What a change is compared with to tell whether it loosens: the gate's
 * policy in force, except for the person's first version, which is compared
 * with the defaults it adopts (the gate's `firstBaseline`). A proposal
 * always compares with the policy in force: an agent's edits adopt nothing.
 */
export const reviewBaseline = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  inForce: { readonly version: number | null; readonly policy: T["policy"] },
  draft: T["policy"],
  proposal: boolean,
) =>
  inForce.version === null && !proposal
    ? { policy: gate.policyPages.firstBaseline(draft), beyondDefaults: true }
    : { policy: inForce.policy, beyondDefaults: false }

/**
 * `next` against its baseline: the render model's summary, the gate's
 * effective diff, the loosenings that need a loophole warning, and the rules
 * that carry their own. All unsigned.
 */
export const policyReview = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  inForce: { readonly version: number | null; readonly policy: T["policy"] },
  next: T["policy"],
  proposal: boolean,
): { readonly summary: PolicySummary } & Pick<PolicyChangePresentation, "loopholes" | "ruleWarnings"> => {
  const baseline = reviewBaseline(gate, inForce, next, proposal)
  const { summary, loopholes, ruleWarnings } = gate.module.present.policyChange(baseline.policy, next)
  return { summary: { ...summary, baseline: baseline.beyondDefaults ? "adopted_defaults" : "in_force" }, loopholes, ruleWarnings }
}

/** The render model's summary of `next` against its baseline: the gate's effective diff, unsigned. */
export const policySummary = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  inForce: { readonly version: number | null; readonly policy: T["policy"] },
  next: T["policy"],
  proposal: boolean,
): PolicySummary => policyReview(gate, inForce, next, proposal).summary

/**
 * Whether signing `next` needs the loosening confirm: it loosens anything
 * beyond its baseline or is too large to compare (gate D76, D258), or it is
 * the first version, whose baseline only the gate's unsigned comparison
 * vouches for (C17).
 */
export const needsLooseningConfirm = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  inForce: { readonly version: number | null; readonly policy: T["policy"] },
  next: T["policy"],
  proposal: boolean,
): boolean => {
  if (inForce.version === null) return true
  const summary = policySummary(gate, inForce, next, proposal)
  return summary.loosens || summary.too_large
}

const staleBase = (proposal: DraftProposal | null) =>
  proposal === null
    ? vaultError("stale_policy", "The policy changed since this draft was made. Open the policy page again.")
    : vaultError("stale_proposal", "A newer policy version is in force. Rebase this proposal or reject it.")

export const closedProposalError = vaultError("closed_proposal", "This proposal is already applied, rejected, or withdrawn.")

/**
 * Moves a proposal to applied as `version`, naming the accepted edits when not
 * all. Fails unless the proposal is open, based on `base`, and its accepted
 * edits applied to `inForce`, the policy at `base`, make exactly `policy`.
 */
const applyProposal = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  signed: DraftProposal,
  base: number | null,
  inForce: T["policy"],
  policy: T["policy"],
) =>
  Effect.gen(function* () {
    const store = yield* gate.proposals
    const found = yield* store.find(signed.id)
    if (Option.isNone(found)) return yield* closedProposalError
    const proposal = found.value
    const accepted = applyEditSubsetWith(gate.policyPages.applyEdits, inForce, proposal.edits, signed.edits)
    if (Result.isFailure(accepted) || (yield* canonicalPolicy(accepted.success)) !== (yield* canonicalPolicy(policy))) {
      return yield* staleBase(signed)
    }
    const at = yield* Clock.currentTimeMillis
    const next = yield* Effect.fromResult(
      proposalTransition(proposal.state, {
        _tag: "Apply",
        at,
        current: base,
        ...(signed.all ? {} : { edits: signed.edits }),
      }),
    ).pipe(Effect.mapError((error) => (error._tag === "StaleProposal" ? staleBase(signed) : closedProposalError)))
    const updated = yield* store.update(signed.id, next, proposal.policy)
    if (!updated) return yield* closedProposalError
  })

/** Fails with `stale_policy` or `stale_proposal` unless `base` is the gate's version in force. */
export const checkBase = <T extends GateTypes, R>(gate: ServedGate<T, R>, base: number | null, proposal: DraftProposal | null) =>
  Effect.gen(function* () {
    const inForce = yield* (yield* gate.policies).current
    if (inForce.version !== base) return yield* staleBase(proposal)
    return inForce
  })

/**
 * Read-only preflight mirroring `storePolicyVersion`'s domain checks (`checkBase`,
 * `refuseHeldVersion`, and proposal edit-subset / transition validation) without writing.
 */
export const validatePolicyVersion = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: {
    readonly base: number | null
    readonly policy: T["policy"]
    readonly proposal: DraftProposal | null
  },
) =>
  Effect.gen(function* () {
    const inForce = yield* checkBase(gate, input.base, input.proposal)
    yield* refuseHeldVersion(gate, input.policy)
    if (input.proposal !== null) {
      const found = yield* (yield* gate.proposals).find(input.proposal.id)
      if (Option.isNone(found)) return yield* closedProposalError
      const proposal = found.value
      if (proposal.state._tag === "Withdrawn") {
        return yield* vaultError("closed_proposal", "The agent withdrew this proposal. Nothing to sign.")
      }
      const accepted = applyEditSubsetWith(gate.policyPages.applyEdits, inForce.policy, proposal.edits, input.proposal.edits)
      if (Result.isFailure(accepted) || (yield* canonicalPolicy(accepted.success)) !== (yield* canonicalPolicy(input.policy))) {
        return yield* staleBase(input.proposal)
      }
      const at = yield* Clock.currentTimeMillis
      yield* Effect.fromResult(
        proposalTransition(proposal.state, {
          _tag: "Apply",
          at,
          current: input.base,
          ...(input.proposal.all ? {} : { edits: input.proposal.edits }),
        }),
      ).pipe(Effect.mapError((error) => (error._tag === "StaleProposal" ? staleBase(input.proposal) : closedProposalError)))
    }
  })

/**
 * Stores the signed policy as the gate's next version, in one transaction
 * that rechecks the version in force and, for a proposal, moves it to
 * applied.
 */
export const storePolicyVersion = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: {
    readonly change: string
    readonly base: number | null
    readonly policy: T["policy"]
    readonly proposal: DraftProposal | null
    readonly signer: Signer
    readonly signature: string
    /** When provided by an enclosing recovery transaction, collect approval IDs instead of waking before outer commit. */
    readonly deferWakes?: Set<string> | undefined
    /** Optional in-transaction callback executed inside `sql.withTransaction` before commit/wake. */
    readonly beforeCommitInTx?: ((version: number, now: number) => Effect.Effect<void, never, SqlClient.SqlClient>) | undefined
  },
) =>
  Effect.gen(function* () {
    const store = yield* gate.policies
    const sql = yield* SqlClient.SqlClient
    const version = nextVersion(input.base)
    const committed = yield* Effect.gen(function* () {
      const inForce = yield* checkBase(gate, input.base, input.proposal)
      // A deny that stands for an hour wins over the version (C273).
      yield* refuseHeldVersion(gate, input.policy)
      yield* store.append({ version, policy: input.policy, change: input.change, signer: input.signer, signature: input.signature })
      yield* recordEndorsed(gate, { at: yield* Clock.currentTimeMillis, policy: { next: input.policy, before: inForce.policy } })
      if (input.proposal !== null) yield* applyProposal(gate, input.proposal, input.base, inForce.policy, input.policy)
      // Every agent's waiting request the version allows goes through by it (approval-options §6.7).
      const settled = yield* settleWaiting(gate, { agentId: null, policy: input.policy, grants: [], by: { _tag: "Version", version } })
      // The yeses it makes pointless or no longer permits end, and the denies of requests it allows (in-force-now §4.4).
      const now = yield* Clock.currentTimeMillis
      yield* endForPolicy(gate, yield* policyEnds(gate, { policy: input.policy, now }), { version, now })
      if (input.beforeCommitInTx !== undefined) {
        yield* input.beforeCommitInTx(version, now)
      }
      return { settled, settledAtMs: now }
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
    if (input.deferWakes !== undefined) {
      for (const id of committed.settled) input.deferWakes.add(id)
    } else {
      const signals = yield* ApprovalSignals
      for (const id of committed.settled) yield* signals.wake(id)
      if (committed.settled.length > 0) {
        const emitterOpt = yield* Effect.serviceOption(SilentSettlementEmitter)
        if (Option.isSome(emitterOpt)) {
          const decidedAtMs = String(Math.trunc(committed.settledAtMs))
          yield* emitterOpt.value.emitDecisions(
            committed.settled.map((sid) => ({
              approval_id: sid,
              state: "settled_policy" as const,
              decided_at_ms: decidedAtMs,
            })),
          )
        }
      }
    }
    return version
  })
