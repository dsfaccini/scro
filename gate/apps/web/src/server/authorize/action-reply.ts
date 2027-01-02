/** What every `action.v1` path answers with. */
import { type ActionV1Decision, actionV1DecisionSchema } from "@scro/core"
import type { SqlClient } from "effect/sql"

/** How long the proxy process may take from an allow to its outcome report. */
export const dispatchWindowMs = 60_000

export const denyDecision = (
  actionId: string,
  requestId: string,
  status: number,
  reason: string,
  message: string,
  extra: { readonly pendingApproval?: boolean; readonly approvalId?: string; readonly approvalUrl?: string } = {},
): ActionV1Decision => ({
  schema: actionV1DecisionSchema,
  decision: "deny",
  action_id: actionId,
  request_id: requestId,
  status,
  reason,
  message,
  ...(extra.pendingApproval ? { pending_approval: true } : {}),
  ...(extra.approvalId === undefined ? {} : { approval_id: extra.approvalId }),
  ...(extra.approvalUrl === undefined ? {} : { approval_url: extra.approvalUrl }),
})

/** The stored state of an approved approval once `at` consumed it, in SQL: `Approved` keeps when it was asked, approved and with what grant. */
export const consumedState = (sql: SqlClient.SqlClient, at: number) =>
  sql`json_remove(json_set(state, '$._tag', 'Consumed', '$.consumedAt', ${at}), '$.extendedUntil')`
