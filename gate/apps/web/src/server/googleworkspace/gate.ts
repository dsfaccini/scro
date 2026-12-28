/**
 * The Google Workspace gate as the gate process serves it: the gate module
 * of `@scro/core/googleworkspace`, with Google's deny shape, which the
 * Google Cloud gate writes (`../gcp/answers.ts`), its resolver over the
 * read-through fetch (`read-through.ts`), and its stores and page hooks
 * (`pages.ts`).
 */
import type { GateModule } from "@scro/core"
import {
  buildWorkspaceIntent,
  classifyWorkspaceCall,
  coveringWorkspaceGrants,
  gatherWorkspaceIntent,
  type WorkspaceAction,
  workspaceActionText,
  workspaceAgentSummary,
  workspaceCredentialChoice,
  workspaceDefaultPolicy,
  type WorkspaceGateTypes,
  workspaceHosts,
  workspaceIntentMatchesCredential,
  workspaceIntentSignedActions,
  workspaceIntentSubject,
  workspaceIntentSummary,
  workspaceModuleRules,
  workspacePolicyDenyMessage,
  workspacePresenter,
  workspaceRecheckDifference,
  workspaceRetryRequest,
  type WorkspaceSignedAction,
  workspaceSignedAction,
  workspaceStandingDenyKey,
  workspaceTargetKinds,
  workspaceUnclassifiedMessage,
} from "@scro/core/googleworkspace"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { gcpDenyAnswer } from "../gcp/answers"
import { ApprovalNotices } from "../notify/approval-notices"
import { workspaceApprovalPages, workspaceGateId, workspacePolicyPages, workspaceStores } from "./pages"
import { withWorkspaceLookups } from "./read-through"

const signed = (action: WorkspaceSignedAction | WorkspaceAction): WorkspaceSignedAction => ("method" in action ? workspaceSignedAction(action) : action)

export const workspaceModule: GateModule<WorkspaceGateTypes> = {
  id: workspaceGateId,
  hosts: workspaceHosts,
  targetKeys: workspaceTargetKinds,
  rules: workspaceModuleRules,
  defaultPolicy: workspaceDefaultPolicy,
  // As the Google Cloud gate: past the hold the agent gets SCRO_APPROVAL_PENDING and sends the request again once the
  // person approved. Google's clients retry no 403 of that shape, so no message goes out twice.
  holdMillis: 90_000,
  retryRequest: workspaceRetryRequest,
  classify: (call, policy) => Effect.map(classifyWorkspaceCall(call, policy), ({ url, actions }) => ({ url, actions })),
  unclassified: (call, failure) => ({ status: 403, message: workspaceUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(workspacePolicyDenyMessage(decision)),
  describe: workspaceActionText,
  denyAnswer: gcpDenyAnswer,
  chooseCredential: (call) => workspaceCredentialChoice(call.credential_ids),
  coveringGrants: coveringWorkspaceGrants,
  gatherIntent: gatherWorkspaceIntent,
  buildIntent: buildWorkspaceIntent,
  intentSubject: workspaceIntentSubject,
  intentSummary: workspaceIntentSummary,
  agentSummary: workspaceAgentSummary,
  intentMatchesCredential: workspaceIntentMatchesCredential,
  signedActions: workspaceIntentSignedActions,
  recheck: (before, fresh) => workspaceRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => workspaceStandingDenyKey(agentId, actions.map(workspaceSignedAction)),
  present: workspacePresenter,
}

export const workspaceGate: ServedGate<WorkspaceGateTypes, GateServices> = {
  module: workspaceModule,
  withLookups: withWorkspaceLookups,
  ...workspaceStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* workspaceStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* workspaceStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* workspaceStores.approvals, { gate: workspaceGateId })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* workspaceStores.approvals, record, reason, workspaceGateId)
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: workspaceModule.holdMillis,
        summary: workspaceIntentSummary(record.intent),
        view: workspacePresenter.approval(record.intent),
      })
    }),
  // The Google Workspace gate freezes nothing: an `allow` goes out as it is.
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: workspaceApprovalPages,
  policyPages: workspacePolicyPages,
}
