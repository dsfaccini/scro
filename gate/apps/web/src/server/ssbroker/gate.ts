/** The message broker admin gate as the gate process serves it. */
import type { GateModule } from "@scro/core"
import {
  buildSsbrokerIntent,
  classifySsbroker,
  coveringSsbrokerGrants,
  gatherSsbrokerIntent,
  ssbrokerCredentialChoice,
  ssbrokerDefaultPolicy,
  ssbrokerGateId,
  type SsbrokerGateTypes,
  ssbrokerHosts,
  ssbrokerIntentMatchesCredential,
  ssbrokerIntentSignedActions,
  ssbrokerIntentSubject,
  ssbrokerIntentSummary,
  ssbrokerPolicyRules,
  ssbrokerPresenter,
  ssbrokerRecheckDifference,
  ssbrokerStandingDenyKey,
  ssbrokerTargetKinds,
} from "@scro/core/ssbroker"
import { Clock, Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { ssbrokerActionText, ssbrokerDenyAnswer, ssbrokerPolicyDenyMessage } from "./answers"
import { ssbrokerApprovalPages, ssbrokerPolicyPages, ssbrokerStores } from "./pages"

export const ssbrokerModule: GateModule<SsbrokerGateTypes> = {
  id: ssbrokerGateId,
  hosts: ssbrokerHosts,
  targetKeys: ssbrokerTargetKinds,
  rules: ssbrokerPolicyRules,
  defaultPolicy: ssbrokerDefaultPolicy,
  // session-syncer's admin client gives up after 100 s.
  holdMillis: 90_000,
  retryRequest: () => undefined,
  classify: (call) => classifySsbroker(call),
  unclassified: (_call, failure) => ({ status: 403, message: `scro: ${failure.message}` }),
  policyDenied: (decision) => Effect.succeed(ssbrokerPolicyDenyMessage(decision)),
  describe: ssbrokerActionText,
  denyAnswer: ssbrokerDenyAnswer,
  chooseCredential: (call) => ssbrokerCredentialChoice(call.credential_ids),
  coveringGrants: coveringSsbrokerGrants,
  gatherIntent: (_call, decision) => Effect.map(Clock.currentTimeMillis, (now) => gatherSsbrokerIntent(decision, now)),
  buildIntent: buildSsbrokerIntent,
  intentSubject: ssbrokerIntentSubject,
  intentSummary: ssbrokerIntentSummary,
  intentMatchesCredential: ssbrokerIntentMatchesCredential,
  signedActions: ssbrokerIntentSignedActions,
  recheck: ssbrokerRecheckDifference,
  standingDenyKey: ssbrokerStandingDenyKey,
  present: ssbrokerPresenter,
}

export const ssbrokerGate: ServedGate<SsbrokerGateTypes, GateServices> = {
  module: ssbrokerModule,
  withLookups: (effect) => effect,
  ...ssbrokerStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* ssbrokerStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* ssbrokerStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* ssbrokerStores.approvals, { gate: ssbrokerGateId })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* ssbrokerStores.approvals, record, reason, ssbrokerGateId)
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: ssbrokerModule.holdMillis,
        summary: ssbrokerIntentSummary(record.intent),
        view: ssbrokerPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: ssbrokerApprovalPages,
  policyPages: ssbrokerPolicyPages,
}
