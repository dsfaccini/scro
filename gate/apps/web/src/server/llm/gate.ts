/**
 * The opt-in shared direct LLM gate (`llm`) as the gate process serves it
 * (`decisions/llm-gate.md`). It makes zero external lookups.
 */
import type { GateModule } from "@scro/core"
import {
  buildLlmIntent,
  classifyLlmCall,
  coveringLlmGrants,
  gatherLlmIntent,
  type LlmCallAction,
  llmCredentialChoice,
  llmDefaultPolicy,
  type LlmGateTypes,
  llmHosts,
  llmIntentMatchesCredential,
  llmIntentSignedActions,
  llmIntentSubject,
  llmIntentSummary,
  llmPolicyRules,
  llmPresenter,
  llmRecheckDifference,
  llmRetryRequest,
  type LlmSignedAction,
  llmSignedAction,
  llmStandingDenyKey,
  llmTargetKinds,
} from "@scro/core/llm"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { llmActionText, llmDenyAnswer, llmPolicyDenyMessage, llmUnclassifiedMessage } from "./answers"
import { llmApprovalPages, llmGateId, llmPolicyPages, llmStores } from "./pages"

const signed = (action: LlmSignedAction | LlmCallAction): LlmSignedAction =>
  "targets" in action ? llmSignedAction(action) : action

export const llmModule: GateModule<LlmGateTypes> = {
  id: llmGateId,
  hosts: llmHosts,
  targetKeys: llmTargetKinds,
  rules: llmPolicyRules,
  defaultPolicy: llmDefaultPolicy,
  holdMillis: 90_000,
  retryRequest: llmRetryRequest,
  classify: (call) =>
    Result.match(classifyLlmCall(call), {
      onFailure: (failure) => Effect.fail(failure),
      onSuccess: ({ url, actions }) => Effect.succeed({ url, actions }),
    }),
  unclassified: (call, failure) => ({ status: 403, message: llmUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(llmPolicyDenyMessage(decision)),
  describe: llmActionText,
  denyAnswer: llmDenyAnswer,
  chooseCredential: (call) => llmCredentialChoice(call.credential_ids),
  coveringGrants: coveringLlmGrants,
  gatherIntent: gatherLlmIntent,
  buildIntent: buildLlmIntent,
  intentSubject: llmIntentSubject,
  intentSummary: llmIntentSummary,
  intentMatchesCredential: llmIntentMatchesCredential,
  signedActions: llmIntentSignedActions,
  recheck: (before, fresh) => llmRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => llmStandingDenyKey(agentId, actions.map(llmSignedAction)),
  present: llmPresenter,
}

export const llmGate: ServedGate<LlmGateTypes, GateServices> = {
  module: llmModule,
  withLookups: (effect) => effect,
  ...llmStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* llmStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* llmStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* llmStores.approvals, { gate: llmGateId })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* llmStores.approvals, record, reason, llmGateId)
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: llmModule.holdMillis,
        summary: llmIntentSummary(record.intent),
        view: llmPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: llmApprovalPages,
  policyPages: llmPolicyPages,
}
