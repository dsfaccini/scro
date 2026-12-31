/**
 * The one entry point for `/v1/agent/*` (D33). The route `src/routes/v1/agent/$.ts`
 * sends every method and path here, so no agent endpoint can skip the
 * signature check: a call whose signature does not verify gets 401 before
 * any routing. A verified call then spends the agent's rate limit
 * (`rate-limit.ts`); past it the answer is 429.
 */
import { agentPaths } from "@scro/core/github"
import { type AgentRoute, releaseVersion } from "@scro/core/telemetry"
import { Effect } from "effect"
import { ApiError, respond } from "../http"
import type { GateFence } from "../fence"
import type { AppServices } from "../runtime"
import { getApproval, listApprovals, withdrawApproval } from "./approvals"
import { createAuditExport, getAuditExport, getAuditExportData, withdrawAuditExport } from "./audit-exports"
import {
  createBundleProposal,
  getBundle,
  getBundleActivation,
  getBundleProposal,
  getBundleRemoval,
  listBundles,
  requestBundleActivation,
  requestBundleRemoval,
  revokeBundleActivation,
  withdrawBundleActivation,
  withdrawBundleProposal,
  withdrawBundleRemoval,
} from "./bundles"
import { can, getPolicy, listActions, listBlocks, listGrants, listProposals, propose, whoami, withdrawProposal } from "./handlers"
import { authorizeStdioMcp } from "./mcp-authorize"
import { AgentRateLimits } from "./rate-limit"
import { type AgentCall, AgentSignatures } from "./signature"
import { countUsage } from "../telemetry/usage"
import { requestUnfreeze } from "./unfreeze-requests"

type AgentHandler = (call: AgentCall) => Effect.Effect<Response, ApiError, Exclude<AppServices, GateFence>>

const routes: ReadonlyMap<string, { readonly GET?: AgentHandler; readonly POST?: AgentHandler }> = new Map([
  [agentPaths.whoami, { GET: whoami }],
  [agentPaths.actions, { GET: listActions }],
  [agentPaths.policy, { GET: getPolicy }],
  [agentPaths.can, { POST: can }],
  [agentPaths.proposals, { GET: listProposals, POST: propose }],
  [agentPaths.approvals, { GET: listApprovals }],
  [agentPaths.grants, { GET: listGrants }],
  [agentPaths.blocks, { GET: listBlocks }],
  [agentPaths.unfreezeRequests, { POST: requestUnfreeze }],
  [agentPaths.auditExports, { POST: createAuditExport }],
  [agentPaths.mcpAuthorize, { POST: authorizeStdioMcp }],
  [agentPaths.bundles, { GET: listBundles }],
  [`${agentPaths.bundles}/proposals`, { POST: createBundleProposal }],
])

/** `/v1/agent/proposals/{id}/withdraw`: withdraw one open proposal. */
const proposalWithdrawPath = new RegExp(`^${agentPaths.proposals}/([A-Za-z0-9_-]{1,64})/withdraw$`)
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
const bundleProposalPath = new RegExp(`^${agentPaths.bundles}/proposals/(bdp_[A-Za-z0-9_-]{22})$`)
const bundleProposalWithdrawPath = new RegExp(`^${agentPaths.bundles}/proposals/(bdp_[A-Za-z0-9_-]{22})/withdraw$`)
const bundleActivationPath = new RegExp(`^${agentPaths.bundles}/activations/(bda_[A-Za-z0-9_-]{22})$`)
const bundleActivationWithdrawPath = new RegExp(`^${agentPaths.bundles}/activations/(bda_[A-Za-z0-9_-]{22})/withdraw$`)
const bundleActivationRevokePath = new RegExp(`^${agentPaths.bundles}/activations/(bda_[A-Za-z0-9_-]{22})/revoke$`)
const bundleRemovalPath = new RegExp(`^${agentPaths.bundles}/removals/(bdr_[A-Za-z0-9_-]{22})$`)
const bundleRemovalWithdrawPath = new RegExp(`^${agentPaths.bundles}/removals/(bdr_[A-Za-z0-9_-]{22})/withdraw$`)
const bundleRemovalsPath = new RegExp(`^${agentPaths.bundles}/([a-z0-9][a-z0-9_-]{0,47})/removals$`)
const bundleRequestPath = new RegExp(`^${agentPaths.bundles}/([a-z0-9][a-z0-9_-]{0,47})/requests$`)
const bundleItemPath = new RegExp(`^${agentPaths.bundles}/([A-Za-z0-9_-]{1,64})$`)

const lookup = (pathname: string) => {
  const proposalWithdraw = proposalWithdrawPath.exec(pathname)?.[1]
  if (proposalWithdraw !== undefined) return { POST: (call: AgentCall) => withdrawProposal(call, proposalWithdraw) }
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
  const bdpId = bundleProposalPath.exec(pathname)?.[1]
  if (bdpId !== undefined) return { GET: (call: AgentCall) => getBundleProposal(call, bdpId) }
  const bdpWithdraw = bundleProposalWithdrawPath.exec(pathname)?.[1]
  if (bdpWithdraw !== undefined) return { POST: (call: AgentCall) => withdrawBundleProposal(call, bdpWithdraw) }
  const bdaId = bundleActivationPath.exec(pathname)?.[1]
  if (bdaId !== undefined) return { GET: (call: AgentCall) => getBundleActivation(call, bdaId) }
  const bdaWithdraw = bundleActivationWithdrawPath.exec(pathname)?.[1]
  if (bdaWithdraw !== undefined) return { POST: (call: AgentCall) => withdrawBundleActivation(call, bdaWithdraw) }
  const bdaRevoke = bundleActivationRevokePath.exec(pathname)?.[1]
  if (bdaRevoke !== undefined) return { POST: (call: AgentCall) => revokeBundleActivation(call, bdaRevoke) }
  const bdrId = bundleRemovalPath.exec(pathname)?.[1]
  if (bdrId !== undefined) return { GET: (call: AgentCall) => getBundleRemoval(call, bdrId) }
  const bdrWithdraw = bundleRemovalWithdrawPath.exec(pathname)?.[1]
  if (bdrWithdraw !== undefined) return { POST: (call: AgentCall) => withdrawBundleRemoval(call, bdrWithdraw) }
  const bundleRemovalName = bundleRemovalsPath.exec(pathname)?.[1]
  if (bundleRemovalName !== undefined) return { POST: (call: AgentCall) => requestBundleRemoval(call, bundleRemovalName) }
  const bundleReqName = bundleRequestPath.exec(pathname)?.[1]
  if (bundleReqName !== undefined) return { POST: (call: AgentCall) => requestBundleActivation(call, bundleReqName) }
  const exact = routes.get(pathname)
  if (exact !== undefined) return exact
  const bundleNameOrId = bundleItemPath.exec(pathname)?.[1]
  if (bundleNameOrId !== undefined) return { GET: (call: AgentCall) => getBundle(call, bundleNameOrId) }
  return undefined
}

/** The route a call that `lookup` serves counts under in telemetry. */
export const agentRouteOf = (method: string, pathname: string): AgentRoute => {
  if (pathname === agentPaths.bundles || pathname.startsWith(`${agentPaths.bundles}/`)) return "bundles"
  if (proposalWithdrawPath.test(pathname)) return "proposals.withdraw"
  if (withdrawPath.test(pathname)) return "approvals.withdraw"
  if (approvalPath.test(pathname)) return "approval"
  if (auditExportWithdrawPath.test(pathname)) return "audit_exports.withdraw"
  if (auditExportDataPath.test(pathname)) return "audit_exports.data"
  if (auditExportPath.test(pathname)) return "audit_exports.get"
  switch (pathname) {
    case agentPaths.actions:
      return "actions"
    case agentPaths.policy:
      return "policy"
    case agentPaths.can:
      return "can"
    case agentPaths.proposals:
      return method === "GET" ? "proposals.list" : "proposals.create"
    case agentPaths.approvals:
      return "approvals.list"
    case agentPaths.grants:
      return "grants"
    case agentPaths.blocks:
      return "blocks"
    case agentPaths.unfreezeRequests:
      return "unfreeze_requests.create"
    case agentPaths.auditExports:
      return "audit_exports.create"
    case agentPaths.mcpAuthorize:
      return "mcp.authorize"
    default:
      return "whoami"
  }
}

/** The release a `scro-cli/<version>` user agent names, or `other`; `undefined` for a caller that is not the CLI. */
export const cliVersionOf = (userAgent: string | null): string | undefined => {
  const version = /^scro-cli\/(\S+)$/.exec(userAgent ?? "")?.[1]
  if (version === undefined) return undefined
  return releaseVersion.test(`v${version}`) ? `v${version}` : "other"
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
      yield* countUsage("agent_api", agentRouteOf(call.method, call.url.pathname))
      const cliVersion = cliVersionOf(request.headers.get("user-agent"))
      if (cliVersion !== undefined) yield* countUsage("cli_versions", cliVersion)
      return yield* handler(call)
    }),
  )
