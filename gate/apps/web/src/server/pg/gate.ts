/**
 * The `pg` gate as the gate process serves it (non-HTTP `action.v1`).
 */
import type { GateModule } from "@scro/core"
import {
  buildPgIntentFromAction,
  classifyPgHttp,
  coveringPgGrants,
  gatherPgIntent,
  pgActionNames,
  pgCredentialChoice,
  pgDefaultPolicy,
  pgGateId,
  type PgGateTypes,
  pgHosts,
  pgIntentMatchesCredential,
  pgIntentSignedActions,
  pgIntentSubject,
  pgIntentSummary,
  pgPolicyRules,
  pgPresenter,
  pgRecheckSigned,
  pgStandingDenyKeyFor,
  pgTargetKinds,
} from "@scro/core/pg"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { pgActionText, pgDenyAnswer, pgPolicyDenyMessage, pgUnclassifiedMessage, pgUnclassifiedStatus } from "./answers"
import { pgApprovalPages, pgPolicyPages, pgStores } from "./pages"

export const pgModule: GateModule<PgGateTypes> = {
  id: pgGateId,
  hosts: pgHosts,
  targetKeys: pgTargetKinds,
  rules: pgPolicyRules,
  defaultPolicy: pgDefaultPolicy,
  holdMillis: 50_000,
  retryRequest: () => undefined,
  classify: classifyPgHttp,
  unclassified: (_call, failure) => ({ status: pgUnclassifiedStatus(failure), message: pgUnclassifiedMessage(_call, failure) }),
  policyDenied: () => Effect.succeed(pgPolicyDenyMessage()),
  describe: pgActionText,
  denyAnswer: pgDenyAnswer,
  chooseCredential: (call) => pgCredentialChoice(call.credential_ids),
  coveringGrants: (policy, decision, grants, request) => coveringPgGrants(policy, decision, grants, request),
  gatherIntent: gatherPgIntent,
  buildIntent: (input) => {
    const first = input.decision.actions[0]?.action
    if (first === undefined) {
      throw new Error("pg intent requires at least one action")
    }
    return buildPgIntentFromAction({
      agentId: input.call.agent_id,
      ...(input.call.instance_id === undefined ? {} : { instanceId: input.call.instance_id }),
      ...(input.call.display_hint === undefined ? {} : { displayHint: input.call.display_hint }),
      requestId: input.call.request_id,
      url: input.url,
      bodyHmac: input.bodyHmac,
      action: first,
      credential: input.credential,
    })
  },
  intentSubject: pgIntentSubject,
  intentSummary: pgIntentSummary,
  intentMatchesCredential: pgIntentMatchesCredential,
  signedActions: pgIntentSignedActions,
  recheck: pgRecheckSigned,
  standingDenyKey: pgStandingDenyKeyFor,
  present: pgPresenter,
}

export { pgActionNames }

export const pgGate: ServedGate<PgGateTypes, GateServices> = {
  module: pgModule,
  withLookups: (effect) => effect,
  ...pgStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* pgStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* pgStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* pgStores.approvals, { gate: pgGateId })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* pgStores.approvals, record, reason, pgGateId)
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: pgModule.holdMillis,
        summary: pgIntentSummary(record.intent),
        view: pgPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: pgApprovalPages,
  policyPages: pgPolicyPages,
}
