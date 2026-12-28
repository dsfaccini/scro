/**
 * The Railway gate as the gate process serves it (`docs/design/railway.md`
 * §7, §8): the gate module of `@scro/core/railway`, with its deny shapes
 * (`answers.ts`), its resolver over the read-through fetch
 * (`read-through.ts`), and its stores and page hooks (`pages.ts`).
 */
import type { GateModule } from "@scro/core"
import {
  buildRailwayIntent,
  classifyRailwayWithLookups,
  coveringRailwayGrants,
  gatherRailwayIntent,
  type RailwayCallAction,
  railwayCredentialChoice,
  railwayDefaultPolicy,
  type RailwayGateTypes,
  railwayHost,
  railwayIntentMatchesCredential,
  railwayIntentSignedActions,
  railwayIntentSubject,
  railwayIntentSummary,
  railwayPolicyRules,
  railwayPresenter,
  railwayRecheckDifference,
  railwayRetryRequest,
  type RailwaySignedAction,
  railwaySignedAction,
  railwayStandingDenyKey,
  railwayTargetKinds,
  railwayGrantCapFor,
  railwayTeardownCreate,
  railwayTeardownTarget,
} from "@scro/core/railway"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { railwayActionText, railwayDenyAnswer, railwayPolicyDenyMessage, railwayUnclassifiedMessage } from "./answers"
import { railwayApprovalPages, railwayGateId, railwayPolicyPages, railwayStores } from "./pages"
import { withRailwayLookups } from "./read-through"

const signed = (action: RailwaySignedAction | RailwayCallAction): RailwaySignedAction => ("field" in action ? railwaySignedAction(action) : action)

export const railwayModule: GateModule<RailwayGateTypes> = {
  id: railwayGateId,
  hosts: [railwayHost],
  targetKeys: railwayTargetKinds,
  rules: railwayPolicyRules,
  defaultPolicy: railwayDefaultPolicy,
  // §7.3: an agent harness gives a command 120 s, and some commands ask twice, so an ask holds 50 s; past it the agent
  // gets the ask refusal, runs scro wait, and sends the request again.
  holdMillis: 50_000,
  retryRequest: railwayRetryRequest,
  classify: (call) => classifyRailwayWithLookups(call),
  unclassified: (call, failure) => ({ status: 403, message: railwayUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(railwayPolicyDenyMessage(decision)),
  describe: railwayActionText,
  denyAnswer: railwayDenyAnswer,
  chooseCredential: (call) => railwayCredentialChoice(call.credential_ids),
  coveringGrants: coveringRailwayGrants,
  gatherIntent: (call, decision) => gatherRailwayIntent(call, decision),
  buildIntent: buildRailwayIntent,
  intentSubject: railwayIntentSubject,
  intentSummary: railwayIntentSummary,
  intentMatchesCredential: railwayIntentMatchesCredential,
  signedActions: railwayIntentSignedActions,
  recheck: (before, fresh) => railwayRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => railwayStandingDenyKey(agentId, actions.map(railwaySignedAction)),
  present: railwayPresenter,
}

export const railwayGate: ServedGate<RailwayGateTypes, GateServices> = {
  module: railwayModule,
  withLookups: withRailwayLookups,
  ...railwayStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* railwayStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* railwayStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* railwayStores.approvals, { gate: "railway" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* railwayStores.approvals, record, reason, "railway")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: railwayModule.holdMillis,
        summary: railwayIntentSummary(record.intent),
        view: railwayPresenter.approval(record.intent),
      })
    }),
  // The Railway gate freezes nothing: an `allow` goes out as it is.
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  teardown: {
    created: railwayTeardownCreate,
    target: railwayTeardownTarget,
    cap: (policy, { action }) => railwayGrantCapFor(policy, action),
  },
  pages: railwayApprovalPages,
  policyPages: railwayPolicyPages,
}
