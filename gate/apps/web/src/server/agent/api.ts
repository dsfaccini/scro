/**
 * The one entry point for `/v1/agent/*` (D33). The route `src/routes/v1/agent/$.ts`
 * sends every method and path here, so no agent endpoint can skip the
 * signature check: a call whose signature does not verify gets 401 before
 * any routing. A verified call then spends the agent's rate limit
 * (`rate-limit.ts`); past it the answer is 429.
 */
import { agentPaths } from "@scro/core/github"
import { Effect } from "effect"
import { ApiError, respond } from "../http"
import type { GateFence } from "../fence"
import type { AppServices } from "../runtime"
import { getApproval, listApprovals, withdrawApproval } from "./approvals"
import { createAuditExport, getAuditExport, getAuditExportData, withdrawAuditExport } from "./audit-exports"
import { can, getPolicy, listActions, listProposals, propose, whoami } from "./handlers"
import { authorizeStdioMcp } from "./mcp-authorize"
import { AgentRateLimits } from "./rate-limit"
import { type AgentCall, AgentSignatures } from "./signature"
import { requestUnfreeze } from "./unfreeze-requests"

type AgentHandler = (call: AgentCall) => Effect.Effect<Response, ApiError, Exclude<AppServices, GateFence>>

const routes: ReadonlyMap<string, { readonly GET?: AgentHandler; readonly POST?: AgentHandler }> = new Map([
  [agentPaths.whoami, { GET: whoami }],
  [agentPaths.actions, { GET: listActions }],
  [agentPaths.policy, { GET: getPolicy }],
  [agentPaths.can, { POST: can }],
  [agentPaths.proposals, { GET: listProposals, POST: propose }],
  [agentPaths.approvals, { GET: listApprovals }],
  [agentPaths.unfreezeRequests, { POST: requestUnfreeze }],
  [agentPaths.auditExports, { POST: createAuditExport }],
  [agentPaths.mcpAuthorize, { POST: authorizeStdioMcp }],
])

/** `/v1/agent/approvals/{id}`: one approval. */
const approvalPath = new RegExp(`^${agentPaths.approvals}/([A-Za-z0-9_-]{1,64})$`)
/** `/v1/agent/approvals/{id}/withdraw`: withdraw one approval. */
const withdrawPath = new RegExp(`^${agentPaths.approvals}/([A-Za-z0-9_-]{1,64})/withdraw$`)
/** `/v1/agent/audit-exports/{id}`: one audit export status. */
const auditExportPath = new RegExp(`^${agentPaths.auditExports}/(exp_[A-Za-z0-9_-]{22})$`)
/** `/v1/agent/audit-exports/{id}/withdraw`: withdraw one audit export. */
const auditExportWithdrawPath = new RegExp(`^${agentPaths.auditExports}/(exp_[A-Za-z0-9_-]{22})/withdraw$`)
/** `/v1/agent/audit-exports/{id}/data`: collect one page of an approved export snapshot. */
const auditExportDataPath = new RegExp(`^${agentPaths.auditExports}/(exp_[A-Za-z0-9_-]{22})/data$`)

const lookup = (pathname: string) => {
  const approval = approvalPath.exec(pathname)?.[1]
  if (approval !== undefined) return { GET: (call: AgentCall) => getApproval(call, approval) }
  const withdraw = withdrawPath.exec(pathname)?.[1]
  if (withdraw !== undefined) return { POST: (call: AgentCall) => withdrawApproval(call, withdraw) }
  const exportId = auditExportPath.exec(pathname)?.[1]
  if (exportId !== undefined) return { GET: (call: AgentCall) => getAuditExport(call, exportId) }
  const exportWithdraw = auditExportWithdrawPath.exec(pathname)?.[1]
  if (exportWithdraw !== undefined) return { POST: (call: AgentCall) => withdrawAuditExport(call, exportWithdraw) }
  const exportData = auditExportDataPath.exec(pathname)?.[1]
  if (exportData !== undefined) return { GET: (call: AgentCall) => getAuditExportData(call, exportData) }
  return routes.get(pathname)
}

export const agentApi = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const call = yield* (yield* AgentSignatures).verify(request)
      const limits = yield* AgentRateLimits
      yield* limits.take(call.agentId, "call")
      if (call.url.pathname === agentPaths.can) yield* limits.take(call.agentId, "can")
      const methods = lookup(call.url.pathname)
      if (methods === undefined) return yield* new ApiError({ status: 404, message: "No such agent endpoint" })
      const handler = call.method === "GET" ? methods.GET : call.method === "POST" ? methods.POST : undefined
      if (handler === undefined) return yield* new ApiError({ status: 405, message: "Method not allowed" })
      return yield* handler(call)
    }),
  )
