/**
 * The MCP gate as the gate process serves it.
 */
import type { GateModule } from "@scro/core"
import {
  buildMcpIntent,
  classifyMcp,
  coveringMcpGrants,
  gatherMcpIntent,
  mcpCredentialChoice,
  mcpDefaultPolicy,
  mcpGateId,
  type McpGateTypes,
  mcpHosts,
  mcpIntentMatchesCredential,
  mcpIntentSignedActions,
  mcpIntentSubject,
  mcpIntentSummary,
  mcpPolicyRules,
  mcpPresenter,
  mcpRecheckDifference,
  mcpRetryRequest,
  mcpStandingDenyKey,
  mcpTargetKinds,
} from "@scro/core/mcp"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { mcpActionText, mcpDenyAnswer, mcpPolicyDenyMessage, mcpUnclassifiedMessage, mcpUnclassifiedStatus } from "./answers"
import { mcpApprovalPages, mcpPolicyPages, mcpStores } from "./pages"

export const mcpModule: GateModule<McpGateTypes> = {
  id: mcpGateId,
  hosts: mcpHosts,
  targetKeys: mcpTargetKinds,
  rules: mcpPolicyRules,
  defaultPolicy: mcpDefaultPolicy,
  // Stays under the 60 s default MCP tool timeout in coding agent harnesses.
  holdMillis: 50_000,
  retryRequest: mcpRetryRequest,
  classify: (call) => classifyMcp(call),
  unclassified: (call, failure) => ({ status: mcpUnclassifiedStatus(failure), message: mcpUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(mcpPolicyDenyMessage(decision)),
  describe: mcpActionText,
  denyAnswer: mcpDenyAnswer,
  chooseCredential: (call) => mcpCredentialChoice(call.credential_ids),
  coveringGrants: coveringMcpGrants,
  gatherIntent: gatherMcpIntent,
  buildIntent: buildMcpIntent,
  intentSubject: mcpIntentSubject,
  intentSummary: mcpIntentSummary,
  intentMatchesCredential: mcpIntentMatchesCredential,
  signedActions: mcpIntentSignedActions,
  recheck: mcpRecheckDifference,
  standingDenyKey: mcpStandingDenyKey,
  present: mcpPresenter,
}

export const mcpGate: ServedGate<McpGateTypes, GateServices> = {
  module: mcpModule,
  withLookups: (effect) => effect,
  ...mcpStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* mcpStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* mcpStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* mcpStores.approvals, { gate: "mcp" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* mcpStores.approvals, record, reason, "mcp")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: mcpModule.holdMillis,
        summary: mcpIntentSummary(record.intent),
        view: mcpPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: mcpApprovalPages,
  policyPages: mcpPolicyPages,
}
