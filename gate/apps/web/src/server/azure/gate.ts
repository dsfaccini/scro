/**
 * The Azure gate as the gate process serves it: the gate module of
 * `@scro/core/azure`, with its deny shapes (`answers.ts`), its resolver over
 * the read-through fetch (`read-through.ts`), and its stores and page hooks
 * (`pages.ts`).
 */
import type { GateModule } from "@scro/core"
import {
  buildAzureIntent,
  classifyAzure,
  coveringAzureGrants,
  gatherAzureIntent,
  azureCredentialChoice,
  azureDefaultPolicy,
  type AzureGateTypes,
  azureArmHost,
  azureIntentMatchesCredential,
  azureIntentSignedActions,
  azureIntentSubject,
  azureIntentSummary,
  azurePolicyRules,
  azurePresenter,
  azureRecheckDifference,
  azureRetryRequest,
  type AzureSignedAction,
  azureSignedAction,
  azureStandingDenyKey,
  azureTargetKinds,
  type AzureAction,
} from "@scro/core/azure"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { azureActionText, azureDenyAnswer, azurePolicyDenyMessage, azureUnclassifiedMessage } from "./answers"
import { azureApprovalPages, azureGateId, azurePolicyPages, azureStores } from "./pages"
import { withAzureLookups } from "./read-through"

const signed = (action: AzureSignedAction | AzureAction): AzureSignedAction => ("rbacOperation" in action ? azureSignedAction(action) : action)

export const azureModule: GateModule<AzureGateTypes> = {
  id: azureGateId,
  // A Key Vault's host, `{vault}.vault.azure.net`, is matched by the classifier.
  hosts: [azureArmHost],
  targetKeys: azureTargetKinds,
  rules: azurePolicyRules,
  defaultPolicy: azureDefaultPolicy,
  // Azure's SDKs wait 300 s for an answer, so an ask holds as GitHub's does. Past the hold the agent gets the ask
  // refusal, ScroApprovalPending, and sends the request again once the person approved.
  holdMillis: 90_000,
  retryRequest: azureRetryRequest,
  classify: (call) => Effect.map(classifyAzure(call), ({ url, actions }) => ({ url, actions })),
  unclassified: (call, failure) => ({ status: 403, message: azureUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(azurePolicyDenyMessage(decision)),
  describe: azureActionText,
  // `az` names each assignment with a fresh GUID, so a plain retry is another request and asks again.
  askNotes: (decision) =>
    decision.actions.some(({ action, mode }) => mode === "ask" && action.action === "access.grant")
      ? ["Send the same request again with the same assignment name: az role assignment create takes it as --name <guid>."]
      : [],
  denyAnswer: azureDenyAnswer,
  chooseCredential: (call) => azureCredentialChoice(call.credential_ids),
  coveringGrants: coveringAzureGrants,
  gatherIntent: gatherAzureIntent,
  buildIntent: buildAzureIntent,
  intentSubject: azureIntentSubject,
  intentSummary: azureIntentSummary,
  intentMatchesCredential: azureIntentMatchesCredential,
  signedActions: azureIntentSignedActions,
  recheck: (before, fresh) => azureRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => azureStandingDenyKey(agentId, actions.map(azureSignedAction)),
  present: azurePresenter,
}

export const azureGate: ServedGate<AzureGateTypes, GateServices> = {
  module: azureModule,
  withLookups: withAzureLookups,
  ...azureStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* azureStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* azureStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* azureStores.approvals, { gate: "azure" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* azureStores.approvals, record, reason, "azure")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: azureModule.holdMillis,
        summary: azureIntentSummary(record.intent),
        view: azurePresenter.approval(record.intent),
      })
    }),
  // The Azure gate freezes nothing: an `allow` goes out as it is.
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: azureApprovalPages,
  policyPages: azurePolicyPages,
}
