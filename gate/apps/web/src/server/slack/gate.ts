/** The Slack gate as the gate process serves it. */
import type { GateModule } from "@scro/core"
import {
  buildSlackIntent,
  classifySlack,
  coveringSlackGrants,
  describeSlack,
  gatherSlackIntent,
  slackCredentialChoice,
  slackDefaultPolicy,
  slackGateId,
  type SlackGateTypes,
  slackHosts,
  slackIntentMatchesCredential,
  slackIntentSignedActions,
  slackIntentSubject,
  slackAgentSummary,
  slackIntentSummary,
  slackPolicyRules,
  slackPresenter,
  slackRecheckDifference,
  slackRetryRequest,
  slackStandingDenyKey,
  slackTargetKinds,
} from "@scro/core/slack"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { slackAskNotes, slackDenyAnswer, slackPolicyDenyMessage, slackUnclassifiedMessage } from "./answers"
import { slackApprovalPages, slackPolicyPages, slackStores } from "./pages"
import { withFreshSlackLookups, withSlackLookups } from "./read-through"

export const slackModule: GateModule<SlackGateTypes> = {
  id: slackGateId,
  hosts: slackHosts,
  targetKeys: slackTargetKinds,
  rules: slackPolicyRules,
  defaultPolicy: slackDefaultPolicy,
  // Slack's Python SDK gives up after 30 s.
  holdMillis: 25_000,
  retryRequest: slackRetryRequest,
  classify: (call) => classifySlack(call),
  unclassified: (_call, failure) => ({ status: 403, message: slackUnclassifiedMessage(failure) }),
  policyDenied: (decision) => Effect.succeed(slackPolicyDenyMessage(decision)),
  describe: describeSlack,
  denyAnswer: slackDenyAnswer,
  chooseCredential: (call) => slackCredentialChoice(call.credential_ids),
  askNotes: slackAskNotes,
  coveringGrants: coveringSlackGrants,
  gatherIntent: gatherSlackIntent,
  buildIntent: buildSlackIntent,
  intentSubject: slackIntentSubject,
  intentSummary: slackIntentSummary,
  agentSummary: slackAgentSummary,
  intentMatchesCredential: slackIntentMatchesCredential,
  signedActions: slackIntentSignedActions,
  recheck: slackRecheckDifference,
  standingDenyKey: slackStandingDenyKey,
  present: slackPresenter,
}

export const slackGate: ServedGate<SlackGateTypes, GateServices> = {
  module: slackModule,
  withLookups: withSlackLookups,
  withFreshLookups: withFreshSlackLookups,
  ...slackStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* slackStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* slackStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* slackStores.approvals, { gate: slackGateId })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* slackStores.approvals, record, reason, slackGateId)
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: slackModule.holdMillis,
        summary: slackIntentSummary(record.intent),
        view: slackPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: slackApprovalPages,
  policyPages: slackPolicyPages,
}
