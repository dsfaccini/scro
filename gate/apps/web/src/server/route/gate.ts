/**
 * The generic `"route"` gate as the gate process serves it
 * (`docs/design/credential-prompts.md` §6):
 * holds matching ask-rule requests for 90 s, looks up known resources via
 * read-through fetch, opens a "This request only" approval (no grant, no Stop
 * asking), and notifies the person.
 */
import { approvalSchemas, EditConflict, fact, sentence, titleSentence } from "@scro/core"
import {
  parseRouteIntent,
  routeApprovalContext,
  routeDefaultPolicy,
  RouteEdit,
  routeGateId,
  type RouteGateTypes,
  RouteGrantScope,
  routeIntentSummary,
  routeModule,
  RoutePolicy,
  routePresenter,
} from "@scro/core/route"
import { Effect, Result, Schema } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages, ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { withRouteLookups } from "./read-through"

const stateJson = Schema.fromJsonString(approvalSchemas(RouteGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(RoutePolicy)
const editsSchema = Schema.Array(RouteEdit)
const editsJson = Schema.fromJsonString(editsSchema)

export const routeStores = {
  approvals: makeApprovalStore(routeGateId, { intent: parseRouteIntent, state: stateJson }),
  grants: makeGrantStore(routeGateId, Schema.fromJsonString(RouteGrantScope)),
  policies: makePolicyStore(routeGateId, policyJson, routeDefaultPolicy),
  proposals: makeProposalStore(routeGateId, { policy: policyJson, edits: editsJson }),
}

const routeApprovalPages: ApprovalPages<RouteGateTypes, GateServices> = {
  parseIntent: parseRouteIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(RouteGrantScope),
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: () => null,
  checkedGrant: () => Result.fail("Ask rules approve one request at a time; no grant is offered."),
  approvalContext: (_policy, intent) => routeApprovalContext(intent),
  noGrantReason: () => "Ask rules approve one request at a time",
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: () => "one request",
  grantContains: () => false,
  grantReach: () => "this request only",
  requestSentence: (intent) => {
    const summary = routeIntentSummary(intent)
    return /^[A-Z]+ /.test(summary) ? sentence`send ${fact(summary)}` : titleSentence(summary)
  },
  requestReach: (intent) => routeIntentSummary(intent),
  letsThrough: () => false,
  policyEnds: () => null,
  notCoveredBy: () => null,
  options: () => null,
  stopAsking: () => undefined,
}

const routePolicyPages: PolicyPages<RouteGateTypes> = {
  policySchema: RoutePolicy,
  policyJson,
  editsSchema,
  editsJson,
  applyEdits: () => Result.fail(new EditConflict({ edit: 0, message: "the generic gate has no policy; edit ask rules on the credential in the vault" })),
  lowerDesiredPolicy: () => Result.fail("the generic gate has no policy; edit ask rules on the credential in the vault"),
  editText: () => "none",
  agentGuide: { highImpact: () => false, edits: [] },
  ruleLoopholes: () => [],
  changeNamesGate: true,
  firstBaseline: () => routeDefaultPolicy,
  comparer: () => ({
    review: () => ({ loosens: false, json: { unchanged: true, loosens: false, lines: [] } }),
    agentIssue: () => undefined,
    noEffect: () => [],
  }),
}

export const routeGate: ServedGate<RouteGateTypes, GateServices> = {
  module: routeModule,
  hasPolicy: false,
  withLookups: withRouteLookups,
  ...routeStores,
  policy: Effect.succeed(routeDefaultPolicy),
  signed: Effect.succeed(true),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* routeStores.approvals, { gate: "route" })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* routeStores.approvals, record, reason, "route")
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: routeModule.holdMillis,
        summary: routeIntentSummary(record.intent),
        view: routePresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: routeApprovalPages,
  policyPages: routePolicyPages,
}
