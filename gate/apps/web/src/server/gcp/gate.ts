/**
 * The Google Cloud gate as the gate process serves it
 * (`docs/design/google-cloud.md` §4): the gate module of `@scro/core/gcp`,
 * with its deny shapes (`answers.ts`) and its stores and page hooks
 * (`pages.ts`). It looks nothing up on Google, so it has no resolver.
 */
import type { GateModule } from "@scro/core"
import {
  buildGcpIntent,
  classifyGcpCall,
  coveringGcpGrants,
  gatherGcpIntent,
  gcpCredentialChoice,
  gcpDefaultPolicy,
  type GcpGateTypes,
  gcpHosts,
  gcpIntentMatchesCredential,
  gcpIntentSignedActions,
  gcpIntentSubject,
  gcpIntentSummary,
  gcpPolicyRules,
  gcpPresenter,
  gcpRecheckDifference,
  gcpRetryRequest,
  type GcpSignedAction,
  gcpSignedAction,
  gcpStandingDenyKey,
  gcpTargetKinds,
  type GcpAction,
} from "@scro/core/gcp"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { gcpActionText, gcpDenyAnswer, gcpPolicyDenyMessage, gcpUnclassifiedMessage } from "./answers"
import { gcpApprovalPages, gcpGateId, gcpPolicyPages, gcpStores } from "./pages"

const signed = (action: GcpSignedAction | GcpAction): GcpSignedAction => ("method" in action ? gcpSignedAction(action) : action)

export const gcpModule: GateModule<GcpGateTypes> = {
  id: gcpGateId,
  // The regional Vertex AI hosts, `{l}-aiplatform.googleapis.com`, are matched by the classifier (`gcpHost`).
  hosts: gcpHosts,
  targetKeys: gcpTargetKinds,
  rules: gcpPolicyRules,
  defaultPolicy: gcpDefaultPolicy,
  // The design review: google-genai sets no timeout, Anthropic's client waits 600 s and gcloud 300 s, so an ask
  // holds as GitHub's does, and a cassette-recording run passes after one approval. Past the hold the agent gets the
  // ask refusal, SCRO_APPROVAL_PENDING, and sends the request again once the person approved.
  holdMillis: 90_000,
  retryRequest: gcpRetryRequest,
  classify: (call) =>
    Result.match(classifyGcpCall(call), {
      onFailure: (failure) => Effect.fail(failure),
      onSuccess: ({ url, actions }) => Effect.succeed({ url, actions }),
    }),
  unclassified: (call, failure) => ({ status: 403, message: gcpUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(gcpPolicyDenyMessage(decision)),
  describe: gcpActionText,
  denyAnswer: gcpDenyAnswer,
  chooseCredential: (call) => gcpCredentialChoice(call.credential_ids),
  coveringGrants: coveringGcpGrants,
  gatherIntent: gatherGcpIntent,
  buildIntent: buildGcpIntent,
  intentSubject: gcpIntentSubject,
  intentSummary: gcpIntentSummary,
  intentMatchesCredential: gcpIntentMatchesCredential,
  signedActions: gcpIntentSignedActions,
  recheck: (before, fresh) => gcpRecheckDifference(before.map(signed), fresh),
  standingDenyKey: (agentId, actions) => gcpStandingDenyKey(agentId, actions.map(gcpSignedAction)),
  present: gcpPresenter,
}

export const gcpGate: ServedGate<GcpGateTypes, GateServices> = {
  module: gcpModule,
  withLookups: (effect) => effect,
  ...gcpStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* gcpStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* gcpStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* gcpStores.approvals, { gate: "gcp" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* gcpStores.approvals, record, reason, "gcp")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: gcpModule.holdMillis,
        summary: gcpIntentSummary(record.intent),
        view: gcpPresenter.approval(record.intent),
      })
    }),
  // The Google Cloud gate freezes nothing: an `allow` goes out as it is.
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: gcpApprovalPages,
  policyPages: gcpPolicyPages,
}
