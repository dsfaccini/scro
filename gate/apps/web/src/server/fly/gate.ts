/**
 * The Fly gate as the gate process serves it
 * (`docs/design/fly.md` §6): the gate module of `@scro/core/fly`,
 * with its deny shapes (`answers.ts`), its resolver over the read-through
 * fetch (`read-through.ts`), and its stores and page hooks (`pages.ts`).
 */
import type { GateModule } from "@scro/core"
import {
  buildFlyIntent,
  type FlyCallAction,
  flyCredentialChoice,
  flyDefaultPolicy,
  type FlyGateTypes,
  flyHosts,
  flyIntentMatchesCredential,
  flyIntentSignedActions,
  flyIntentSubject,
  flyIntentSummary,
  flyPolicyRules,
  flyPresenter,
  flyRecheckDifference,
  flyRetryRequest,
  type FlySignedAction,
  flySignedAction,
  flyStandingDenyKey,
  flyTargetKinds,
  classifyFlyWithLookups,
  coveringFlyGrants,
  gatherFlyIntent,
  flyGrantCapFor,
  flyTeardownCreate,
  flyTeardownTarget,
} from "@scro/core/fly"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { flyActionText, flyDenyAnswer, flyPolicyDenyMessage, flyUnclassifiedMessage } from "./answers"
import { flyApprovalPages, flyGateId, flyPolicyPages, flyStores } from "./pages"
import { withFlyLookups } from "./read-through"

const signed = (action: FlySignedAction | FlyCallAction): FlySignedAction =>
  "operationId" in action ? flySignedAction(action) : action

export const flyModule: GateModule<FlyGateTypes> = {
  id: flyGateId,
  hosts: flyHosts,
  targetKeys: flyTargetKinds,
  rules: flyPolicyRules,
  defaultPolicy: flyDefaultPolicy,
  // §5.3: flyctl's API clients set no timeout, so an ask holds 90 s, GitHub's; past it the agent gets the ask
  // refusal, runs scro wait, and sends the request again.
  holdMillis: 90_000,
  retryRequest: flyRetryRequest,
  // §7: the registry's blob uploads are stream routes; the classifier refuses a streamed call on any other route.
  streamedBodies: true,
  classify: (call) => Effect.map(classifyFlyWithLookups(call), ({ url, actions }) => ({ url, actions })),
  unclassified: (call, failure) => ({ status: 403, message: flyUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(flyPolicyDenyMessage(decision)),
  describe: flyActionText,
  denyAnswer: flyDenyAnswer,
  chooseCredential: (call) => flyCredentialChoice(call.credential_ids),
  coveringGrants: coveringFlyGrants,
  gatherIntent: (call, decision) => gatherFlyIntent(call, decision),
  buildIntent: buildFlyIntent,
  intentSubject: flyIntentSubject,
  intentSummary: flyIntentSummary,
  intentMatchesCredential: flyIntentMatchesCredential,
  signedActions: flyIntentSignedActions,
  recheck: (before, fresh) => flyRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => flyStandingDenyKey(agentId, actions.map(flySignedAction)),
  present: flyPresenter,
}

export const flyGate: ServedGate<FlyGateTypes, GateServices> = {
  module: flyModule,
  withLookups: withFlyLookups,
  ...flyStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* flyStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* flyStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* flyStores.approvals, { gate: "fly" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* flyStores.approvals, record, reason, "fly")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: flyModule.holdMillis,
        summary: flyIntentSummary(record.intent),
        view: flyPresenter.approval(record.intent),
      })
    }),
  // The Fly gate freezes nothing: an `allow` goes out as it is.
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  teardown: {
    created: flyTeardownCreate,
    target: flyTeardownTarget,
    cap: (policy, { action }) => flyGrantCapFor(policy, action),
  },
  pages: flyApprovalPages,
  policyPages: flyPolicyPages,
}
