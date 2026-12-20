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
import { can, getPolicy, listActions, listProposals, propose, whoami } from "./handlers"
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
])

/** `/v1/agent/approvals/{id}`: one approval. */
const approvalPath = new RegExp(`^${agentPaths.approvals}/([A-Za-z0-9_-]{1,64})$`)
/** `/v1/agent/approvals/{id}/withdraw`: withdraw one approval. */
const withdrawPath = new RegExp(`^${agentPaths.approvals}/([A-Za-z0-9_-]{1,64})/withdraw$`)

const lookup = (pathname: string) => {
  const approval = approvalPath.exec(pathname)?.[1]
  if (approval !== undefined) return { GET: (call: AgentCall) => getApproval(call, approval) }
  const withdraw = withdrawPath.exec(pathname)?.[1]
  if (withdraw !== undefined) return { POST: (call: AgentCall) => withdrawApproval(call, withdraw) }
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
