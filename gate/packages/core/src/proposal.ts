/**
 * Proposals (D8), generic over a gate module's policy and edits: a policy
 * change an agent suggests. It takes effect only when a person signs it on
 * the approver device.
 *
 * An agent proposes edits, not a whole policy, so a proposal can be rebased:
 * the same edits applied to a newer policy version. An edit that no longer
 * applies is a conflict; a rebase keeps the edits that still apply, and
 * leaves only reject when none does. The person may accept a subset of the
 * edits that apply (`applyEditSubsetWith`); the applied state names it. The
 * gate module defines its edits and applies them (`ApplyEdits`).
 *
 * The lifecycle:
 *
 * ```
 * open ──apply──▶ applied
 *  │ ▲
 *  │ └─rebase─┘
 *  ├──reject───▶ rejected
 *  └──withdraw─▶ withdrawn
 * ```
 *
 * `base` is the policy version the edits were applied to, `null` for the
 * default policy before the first signed version. `Apply` carries the version
 * in force; a proposal whose base is older fails with `StaleProposal`, so a
 * proposal is never applied over a version its diff did not show.
 */
import { Result, Schema } from "effect"
import { IllegalTransition } from "./approval"

/** An edit that does not apply to the policy, or edits whose result is not a valid policy. */
export class EditConflict extends Schema.TaggedError<EditConflict>()("EditConflict", {
  /** Index of the edit that failed, or `null` when the resulting policy is invalid. */
  edit: Schema.NullOr(Schema.Int),
  message: Schema.String,
}) {}

/** A gate module's edit application: the policy `edits` make of `policy`, or the conflict. */
export type ApplyEdits<P, E> = (policy: P, edits: ReadonlyArray<E>) => Result.Result<P, EditConflict>

/**
 * The edits at `chosen` (indexes into `edits`, ascending, each once) applied
 * in order to `policy`. A conflict names the edit by its index in `edits`.
 */
export const applyEditSubsetWith = <P, E>(
  applyEdits: ApplyEdits<P, E>,
  policy: P,
  edits: ReadonlyArray<E>,
  chosen: ReadonlyArray<number>,
): Result.Result<P, EditConflict> => {
  if (chosen.some((index, i) => index < 0 || index >= edits.length || (i > 0 && index <= (chosen[i - 1] ?? -1)))) {
    return Result.fail(new EditConflict({ edit: null, message: "the chosen edits must be distinct indexes of the proposal's edits, in order" }))
  }
  return Result.mapError(
    applyEdits(
      policy,
      chosen.flatMap((index) => {
        const edit = edits[index]
        return edit === undefined ? [] : [edit]
      }),
    ),
    (conflict) =>
      conflict.edit === null ? conflict : new EditConflict({ edit: chosen[conflict.edit] ?? null, message: conflict.message }),
  )
}

/** What a proposal's edits do to one policy version: the edits that apply in order, and why each other one does not. */
export interface ApplicableEditsOf<P> {
  /** Indexes of the edits that apply, in order. */
  readonly applied: ReadonlyArray<number>
  /** The policy those edits make. */
  readonly policy: P
  readonly conflicts: ReadonlyArray<{ readonly edit: number; readonly message: string }>
}

/**
 * Applies each edit in order, skipping each one that does not apply to the
 * policy made so far, as a rebase does. `applied` is empty when none applies.
 */
export const applicableEditsWith = <P, E>(
  applyEdits: ApplyEdits<P, E>,
  policy: P,
  edits: ReadonlyArray<E>,
): ApplicableEditsOf<P> => {
  let current = policy
  const applied: Array<number> = []
  const conflicts: Array<{ readonly edit: number; readonly message: string }> = []
  for (const [index, edit] of edits.entries()) {
    const next = applyEdits(current, [edit])
    if (Result.isSuccess(next)) {
      current = next.success
      applied.push(index)
    } else {
      conflicts.push({ edit: index, message: next.failure.message })
    }
  }
  return { applied, policy: current, conflicts }
}

const Millis = Schema.Int
const Version = Schema.NullOr(Schema.Int)

export const ProposalOpen = Schema.TaggedStruct("Open", { createdAt: Millis, base: Version })
export const ProposalApplied = Schema.TaggedStruct("Applied", {
  createdAt: Millis,
  appliedAt: Millis,
  /** The policy version the signature created. */
  version: Schema.Int,
  /** The indexes of the edits the person accepted, when not all of them. */
  edits: Schema.optionalKey(Schema.Array(Schema.Int)),
})
/** The longest reason the person can give the agent when they reject a proposal. */
export const maxRejectReasonLength = 500

export const ProposalRejected = Schema.TaggedStruct("Rejected", {
  createdAt: Millis,
  rejectedAt: Millis,
  /** What the person told the agent, invisible characters stripped; the agent reads it. */
  reason: Schema.optionalKey(Schema.String),
})

export const ProposalWithdrawn = Schema.TaggedStruct("Withdrawn", {
  createdAt: Millis,
  withdrawnAt: Millis,
})

export const ProposalState = Schema.Union([ProposalOpen, ProposalApplied, ProposalRejected, ProposalWithdrawn])
export type ProposalState = typeof ProposalState.Type

export const ProposalEvent = Schema.Union([
  /** The edits were applied again to version `base`. */
  Schema.TaggedStruct("Rebase", { base: Version }),
  /**
   * A passkey signed the proposal while `current` was the version in force;
   * `edits` names the edits it accepted when not all of them.
   */
  Schema.TaggedStruct("Apply", { at: Millis, current: Version, edits: Schema.optionalKey(Schema.Array(Schema.Int)) }),
  Schema.TaggedStruct("Reject", { at: Millis, reason: Schema.optionalKey(Schema.String) }),
  Schema.TaggedStruct("Withdraw", { at: Millis }),
])
export type ProposalEvent = typeof ProposalEvent.Type

/** The proposal was made against a version that is no longer the one in force. */
export class StaleProposal extends Schema.TaggedError<StaleProposal>()("StaleProposal", {
  base: Version,
  current: Version,
}) {}

/** The version a signature creates on top of `current`. */
export const nextVersion = (current: number | null): number => (current ?? 0) + 1

export const proposalTransition = (
  state: ProposalState,
  event: ProposalEvent,
): Result.Result<ProposalState, IllegalTransition | StaleProposal> => {
  if (state._tag !== "Open") {
    return Result.fail(new IllegalTransition({ from: state._tag, event: event._tag }))
  }
  switch (event._tag) {
    case "Rebase":
      return Result.succeed({ ...state, base: event.base })
    case "Apply":
      return state.base === event.current
        ? Result.succeed({
            _tag: "Applied",
            createdAt: state.createdAt,
            appliedAt: event.at,
            version: nextVersion(event.current),
            ...(event.edits === undefined ? {} : { edits: event.edits }),
          })
        : Result.fail(new StaleProposal({ base: state.base, current: event.current }))
    case "Reject":
      return Result.succeed({
        _tag: "Rejected",
        createdAt: state.createdAt,
        rejectedAt: event.at,
        ...(event.reason === undefined ? {} : { reason: event.reason }),
      })
    case "Withdraw":
      return Result.succeed({
        _tag: "Withdrawn",
        createdAt: state.createdAt,
        withdrawnAt: event.at,
      })
  }
}
