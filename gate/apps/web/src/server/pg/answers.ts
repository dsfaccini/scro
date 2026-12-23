import type { AuthorizeRequest, DeniedRequest, DenyShape, Unclassified } from "@scro/core"
import type { PgCallAction } from "@scro/core/pg"

export const pgActionText = (action: PgCallAction): string =>
  `${action.action} ${action.targetId}/${action.operationId}`

export const pgUnclassifiedStatus = (_failure: Unclassified): number => 400

export const pgUnclassifiedMessage = (_call: AuthorizeRequest, failure: Unclassified): string =>
  `scro: ${failure.message}`

export const pgPolicyDenyMessage = (): string =>
  "scro: denied PostgreSQL operation: the policy denies it"

export const pgDenyAnswer = (
  _request: DeniedRequest,
  deny: { readonly status: number; readonly message: string; readonly pendingApproval: boolean },
): DenyShape => ({
  decision: "deny",
  status: deny.status,
  content_type: "application/json",
  body: JSON.stringify({ error: deny.message, pending_approval: deny.pendingApproval }),
})
