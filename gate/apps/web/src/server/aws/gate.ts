/**
 * The AWS gate as the gate process serves it (`gate/docs/design/aws-gate.md`;
 * 5b step 10): the AWS gate module of `@scro/core/aws`, with its deny shapes
 * (`answers.ts`), its resolver over the read-through fetch
 * (`read-through.ts`), and its stores and page hooks (`pages.ts`).
 */
import type { GateModule } from "@scro/core"
import {
  type AwsCallAction,
  type AwsGateTypes,
  awsCredentialChoice,
  awsDefaultPolicy,
  awsIntentMatchesCredential,
  awsIntentSignedActions,
  awsIntentSubject,
  awsIntentSummary,
  awsPolicyRules,
  awsPresenter,
  awsRecheckDifference,
  awsRetryRequest,
  type AwsSignedAction,
  awsSignedAction,
  awsStandingDenyKey,
  awsTargetKinds,
  awsUnapprovable,
  buildAwsIntent,
  classifyAwsWithLookups,
  coveringAwsGrants,
  gatherAwsIntent,
} from "@scro/core/aws"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { awsPolicyForCall } from "./account-checks"
import { awsActionText, awsPolicyDenyMessage, awsUnclassifiedMessage, denyAnswer } from "./answers"
import { awsApprovalPages, awsGateId, awsPolicyPages, awsStores } from "./pages"
import { withAwsLookups } from "./read-through"

const signed = (action: AwsSignedAction | AwsCallAction): AwsSignedAction => ("call" in action ? awsSignedAction(action) : action)

export const awsModule: GateModule<AwsGateTypes> = {
  id: awsGateId,
  // The classifier places a call by its `signing` and URL, on the proxy process's sigv4 host table (§1).
  hosts: [],
  targetKeys: awsTargetKinds,
  rules: awsPolicyRules,
  defaultPolicy: awsDefaultPolicy,
  // scro.md §5: an AWS ask answers its refusal at once; the approval lets a retry through.
  holdMillis: 0,
  retryRequest: awsRetryRequest,
  classify: classifyAwsWithLookups,
  unclassified: (call, failure) => ({ status: 403, message: awsUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(awsPolicyDenyMessage(decision)),
  describe: awsActionText,
  denyAnswer,
  chooseCredential: (call, _classified, policy) => awsCredentialChoice(policy, call.credential_ids, call.credential_stamps),
  coveringGrants: coveringAwsGrants,
  gatherIntent: gatherAwsIntent,
  buildIntent: buildAwsIntent,
  intentSubject: awsIntentSubject,
  intentSummary: awsIntentSummary,
  intentMatchesCredential: awsIntentMatchesCredential,
  signedActions: awsIntentSignedActions,
  recheck: (before, fresh) => awsRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => awsStandingDenyKey(agentId, actions.map(awsSignedAction)),
  present: awsPresenter,
}

export const awsGate: ServedGate<AwsGateTypes, GateServices> = {
  module: awsModule,
  withLookups: withAwsLookups,
  ...awsStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* awsStores.policies).current).policy
  }),
  policyFor: awsPolicyForCall,
  unapprovable: (_call, credential) =>
    Effect.gen(function* () {
      if (credential.account !== undefined) return undefined
      const { policy } = yield* (yield* awsStores.policies).current
      const mapped = policy.credentials?.find((c) => c.credential === credential.id)?.account
      return awsUnapprovable(credential, mapped)
    }),
  signed: Effect.gen(function* () {
    return (yield* (yield* awsStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* awsStores.approvals, { gate: "aws" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* awsStores.approvals, record, reason, "aws")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: awsModule.holdMillis,
        summary: awsIntentSummary(record.intent),
        view: awsPresenter.approval(record.intent),
      })
    }),
  // The AWS gate freezes nothing: an `allow` goes out as it is.
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: awsApprovalPages,
  policyPages: awsPolicyPages,
}
