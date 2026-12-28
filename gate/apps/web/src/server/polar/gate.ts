/** The Polar gate as the gate process serves it. */
import type { GateModule } from "@scro/core"
import {
  buildPolarIntent,
  classifyPolar,
  coveringPolarGrants,
  describePolar,
  gatherPolarIntent,
  polarCredentialChoice,
  polarDefaultPolicy,
  polarGateId,
  type PolarGateTypes,
  polarHosts,
  polarIntentMatchesCredential,
  polarIntentSignedActions,
  polarIntentSubject,
  polarAgentSummary,
  polarIntentSummary,
  polarNoticeTitle,
  polarPolicyRules,
  polarPresenter,
  polarRecheckDifference,
  polarStandingDenyKey,
  polarTargetKinds,
} from "@scro/core/polar"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { polarDenyAnswer, polarPolicyDenyMessage, polarUnclassifiedMessage } from "./answers"
import { polarApprovalPages, polarPolicyPages, polarStores } from "./pages"
import { withPolarLookups } from "./read-through"

export const polarModule: GateModule<PolarGateTypes> = {
  id: polarGateId,
  hosts: polarHosts,
  targetKeys: polarTargetKinds,
  rules: polarPolicyRules,
  defaultPolicy: polarDefaultPolicy,
  holdMillis: 90_000,
  retryRequest: () => undefined,
  classify: (call) => classifyPolar(call),
  unclassified: (_call, failure) => ({ status: 403, message: polarUnclassifiedMessage(failure) }),
  policyDenied: (decision) => Effect.succeed(polarPolicyDenyMessage(decision)),
  describe: describePolar,
  denyAnswer: polarDenyAnswer,
  chooseCredential: (call) => polarCredentialChoice(call.credential_ids),
  coveringGrants: coveringPolarGrants,
  gatherIntent: gatherPolarIntent,
  buildIntent: buildPolarIntent,
  intentSubject: polarIntentSubject,
  intentSummary: polarIntentSummary,
  agentSummary: polarAgentSummary,
  intentMatchesCredential: polarIntentMatchesCredential,
  signedActions: polarIntentSignedActions,
  recheck: polarRecheckDifference,
  standingDenyKey: polarStandingDenyKey,
  present: polarPresenter,
}

export const polarGate: ServedGate<PolarGateTypes, GateServices> = {
  module: polarModule,
  withLookups: withPolarLookups,
  ...polarStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* polarStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* polarStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* polarStores.approvals, { gate: polarGateId })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* polarStores.approvals, record, reason, polarGateId)
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: polarModule.holdMillis,
        // A notification passes through a push service, so it names ids, never a customer.
        summary: polarAgentSummary(record.intent),
        view: [{ title: polarNoticeTitle(record.intent), items: [] }],
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: polarApprovalPages,
  policyPages: polarPolicyPages,
}
