/**
 * The Cloudflare gate as the gate process serves it
 * (`docs/design/cloudflare.md` §8): the gate module of `@scro/core/cloudflare`,
 * with its deny shapes (`answers.ts`), its resolver over the read-through
 * fetch (`read-through.ts`), and its stores and page hooks (`pages.ts`).
 */
import type { GateModule } from "@scro/core"
import {
  buildCloudflareIntent,
  type CloudflareCallAction,
  cloudflareCredentialChoice,
  cloudflareDefaultPolicy,
  type CloudflareGateTypes,
  cloudflareHost,
  cloudflareIntentMatchesCredential,
  cloudflareIntentSignedActions,
  cloudflareIntentSubject,
  cloudflareIntentSummary,
  cloudflarePolicyRules,
  cloudflarePresenter,
  cloudflareRecheckDifference,
  cloudflareRetryRequest,
  type CloudflareSignedAction,
  cloudflareSignedAction,
  cloudflareStandingDenyKey,
  cloudflareTargetKinds,
  classifyCloudflareWithLookups,
  coveringCloudflareGrants,
  gatherCloudflareIntent,
  cloudflareGrantCapFor,
  cloudflareTeardownCreate,
  cloudflareTeardownTarget,
  cloudflareWorkerDimension,
} from "@scro/core/cloudflare"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { cloudflareActionText, cloudflareDenyAnswer, cloudflarePolicyDenyMessage, cloudflareUnclassifiedMessage } from "./answers"
import { cloudflareApprovalPages, cloudflareGateId, cloudflarePolicyPages, cloudflareStores } from "./pages"
import { withCloudflareLookups } from "./read-through"

const signed = (action: CloudflareSignedAction | CloudflareCallAction): CloudflareSignedAction =>
  "operationId" in action ? cloudflareSignedAction(action) : action

export const cloudflareModule: GateModule<CloudflareGateTypes> = {
  id: cloudflareGateId,
  hosts: [cloudflareHost],
  targetKeys: cloudflareTargetKinds,
  rules: cloudflarePolicyRules,
  observableDimensions: [cloudflareWorkerDimension],
  defaultPolicy: cloudflareDefaultPolicy,
  // §7.5: `cf` aborts an API call after 60 s, so an ask holds 50 s; past it the agent gets the ask refusal,
  // runs scro wait, and sends the request again.
  holdMillis: 50_000,
  // Only an R2 object put or part on an S3 host streams (§7.8); the classifier refuses any other streamed call.
  streamedBodies: true,
  retryRequest: cloudflareRetryRequest,
  classify: (call) => classifyCloudflareWithLookups(call),
  unclassified: (call, failure) => ({ status: 403, message: cloudflareUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(cloudflarePolicyDenyMessage(decision)),
  describe: cloudflareActionText,
  denyAnswer: cloudflareDenyAnswer,
  chooseCredential: (call) => cloudflareCredentialChoice(call.credential_ids),
  coveringGrants: coveringCloudflareGrants,
  gatherIntent: (call, decision) => gatherCloudflareIntent(call, decision),
  buildIntent: buildCloudflareIntent,
  intentSubject: cloudflareIntentSubject,
  intentSummary: cloudflareIntentSummary,
  intentMatchesCredential: cloudflareIntentMatchesCredential,
  signedActions: cloudflareIntentSignedActions,
  recheck: (before, fresh) => cloudflareRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => cloudflareStandingDenyKey(agentId, actions.map(cloudflareSignedAction)),
  present: cloudflarePresenter,
}

export const cloudflareGate: ServedGate<CloudflareGateTypes, GateServices> = {
  module: cloudflareModule,
  withLookups: withCloudflareLookups,
  ...cloudflareStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* cloudflareStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* cloudflareStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* cloudflareStores.approvals, { gate: "cloudflare" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* cloudflareStores.approvals, record, reason, "cloudflare")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: cloudflareModule.holdMillis,
        summary: cloudflareIntentSummary(record.intent),
        view: cloudflarePresenter.approval(record.intent),
      })
    }),
  // The Cloudflare gate freezes nothing: an `allow` goes out as it is.
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  teardown: {
    created: cloudflareTeardownCreate,
    target: cloudflareTeardownTarget,
    cap: (policy, { action }) => cloudflareGrantCapFor(policy, action),
  },
  pages: cloudflareApprovalPages,
  policyPages: cloudflarePolicyPages,
}
