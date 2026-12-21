/**
 * The Hetzner Cloud gate as the gate process serves it.
 */
import type { GateModule } from "@scro/core"
import {
  buildHetznerIntent,
  classifyHetznerWithLookups,
  coveringHetznerGrants,
  gatherHetznerIntent,
  hetznerCredentialChoice,
  hetznerDefaultPolicy,
  hetznerGateId,
  type HetznerGateTypes,
  hetznerHosts,
  hetznerIntentMatchesCredential,
  hetznerIntentSignedActions,
  hetznerIntentSubject,
  hetznerIntentSummary,
  hetznerPolicyRules,
  hetznerPresenter,
  hetznerRecheckDifference,
  hetznerStandingDenyKey,
  hetznerTargetKinds,
} from "@scro/core/hetzner"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { hetznerActionText, hetznerDenyAnswer, hetznerPolicyDenyMessage, hetznerUnclassifiedMessage } from "./answers"
import { hetznerApprovalPages, hetznerPolicyPages, hetznerStores } from "./pages"
import { withHetznerLookups } from "./read-through"

export const hetznerModule: GateModule<HetznerGateTypes> = {
  id: hetznerGateId,
  hosts: hetznerHosts,
  targetKeys: hetznerTargetKinds,
  rules: hetznerPolicyRules,
  defaultPolicy: hetznerDefaultPolicy,
  holdMillis: 90_000,
  retryRequest: () => undefined,
  classify: (call) => classifyHetznerWithLookups(call),
  unclassified: (call, failure) => ({ status: 403, message: hetznerUnclassifiedMessage(call, failure) }),
  policyDenied: (decision) => Effect.succeed(hetznerPolicyDenyMessage(decision)),
  describe: hetznerActionText,
  denyAnswer: hetznerDenyAnswer,
  chooseCredential: (call) => hetznerCredentialChoice(call.credential_ids),
  coveringGrants: coveringHetznerGrants,
  gatherIntent: gatherHetznerIntent,
  buildIntent: buildHetznerIntent,
  intentSubject: hetznerIntentSubject,
  intentSummary: hetznerIntentSummary,
  intentMatchesCredential: hetznerIntentMatchesCredential,
  signedActions: hetznerIntentSignedActions,
  recheck: hetznerRecheckDifference,
  standingDenyKey: hetznerStandingDenyKey,
  present: hetznerPresenter,
}

export const hetznerGate: ServedGate<HetznerGateTypes, GateServices> = {
  module: hetznerModule,
  withLookups: withHetznerLookups,
  ...hetznerStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* hetznerStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* hetznerStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* hetznerStores.approvals, { gate: "hetzner" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* hetznerStores.approvals, record, reason, "hetzner")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        summary: hetznerIntentSummary(record.intent),
        view: hetznerPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: hetznerApprovalPages,
  policyPages: hetznerPolicyPages,
}
