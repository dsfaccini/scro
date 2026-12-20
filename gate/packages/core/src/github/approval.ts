/**
 * The approval lifecycle (D27) for GitHub's grant scope: the generic state
 * machine and fingerprint of `../approval.ts`, with `GrantScope` as the grant
 * an approval carries.
 */
import {
  type ApprovalEventOf,
  type ApprovalStateOf,
  approvalSchemas,
  approvalDeadline as genericApprovalDeadline,
  pending as genericPending,
  transition as genericTransition,
} from "../approval"
import { GrantScope } from "./grant"

export {
  approvedTtlMs,
  authorizeRequestFingerprint,
  callFingerprint,
  DeadlinePassed,
  type FingerprintInput,
  IllegalTransition,
  pendingTtlMs,
  requestFingerprint,
} from "../approval"

export const { Pending, Approved, Denied, Expired, Settled, Withdrawn, Consumed, ApprovalState, ApprovalEvent } = approvalSchemas(GrantScope)
export type ApprovalState = typeof ApprovalState.Type
export type ApprovalEvent = typeof ApprovalEvent.Type

export const pending = (createdAt: number): ApprovalState => genericPending<GrantScope>(createdAt)

/** When the state expires on its own, or `undefined` for a final state. */
export const approvalDeadline = (state: ApprovalState): number | undefined => genericApprovalDeadline(state)

export const transition = (state: ApprovalState, event: ApprovalEvent) =>
  genericTransition<GrantScope>(state, event)

/** The generic types, bound to GitHub's grant scope. */
export type GithubApprovalState = ApprovalStateOf<GrantScope>
export type GithubApprovalEvent = ApprovalEventOf<GrantScope>
