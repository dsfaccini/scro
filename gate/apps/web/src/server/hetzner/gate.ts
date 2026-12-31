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
  hetznerGrantCapFor,
  hetznerTeardownCreate,
  hetznerTeardownTarget,
} from "@scro/core/hetzner"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { hetznerActionText, hetznerDenyAnswer, hetznerPolicyDenyMessage, hetznerUnclassifiedMessage } from "./answers"
import { hetznerApprovalPages, hetznerPolicyPages, hetznerStores } from "./pages"
import { withHetznerLookups } from "./read-through"
import { consumeTrackedHetznerDelete, recordPendingHetznerCreate } from "./tracked-servers"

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
        holdMillis: hetznerModule.holdMillis,
        summary: hetznerIntentSummary(record.intent),
        view: hetznerPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  onAllow: ({ call, decision, credential, approvalId, grantIds, now, policyVersion }) => {
    const first = decision.actions[0]?.action
    if (first === undefined) return Effect.void
    return recordPendingHetznerCreate({
      requestId: call.request_id,
      agentId: call.agent_id,
      instanceId: call.instance_id,
      credentialId: credential.id,
      action: first,
      approvalId,
      grantIds,
      now,
      policyVersion,
    })
  },
  hasPairedGrantCandidate: (decision) =>
    decision.actions.length === 1 &&
    decision.actions[0]?.action.action === "server.delete" &&
    decision.actions[0]?.action.lookupFailed === undefined &&
    decision.actions[0]?.action.serverId !== undefined,
  tryPairedGrant: ({ call, policy, decision, now }) => {
    const first = decision.actions[0]?.action
    const [credentialId] = call.credential_ids
    if (first === undefined || credentialId === undefined || call.credential_ids.length !== 1) return Effect.succeedNone
    return consumeTrackedHetznerDelete({
      policy,
      agentId: call.agent_id,
      instanceId: call.instance_id,
      credentialId,
      deleteRequestId: call.request_id,
      action: first,
      now,
    })
  },
  teardown: {
    created: hetznerTeardownCreate,
    target: hetznerTeardownTarget,
    cap: (policy, { action }) => hetznerGrantCapFor(policy, action),
  },
  pages: hetznerApprovalPages,
  policyPages: hetznerPolicyPages,
}
