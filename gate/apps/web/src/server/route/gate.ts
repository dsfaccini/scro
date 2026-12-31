/**
 * The generic `"route"` gate as the gate process serves it
 * (`docs/design/credential-prompts.md` §6):
 * holds matching ask-rule requests for 90 s, looks up known resources via
 * read-through fetch, opens an approval that may offer a timed grant
 * (C-route-grants) and never Stop asking, and notifies the person.
 */
import { approvalSchemas, choice, EditConflict, type GrantError, revealInvisible, type Sentence, sentence, titleSentence } from "@scro/core"
import {
  checkedRouteGrant,
  parseRouteIntent,
  routeActionMeta,
  routeApprovalContext,
  routeAskedAction,
  routeDefaultPolicy,
  RouteEdit,
  routeGateId,
  type RouteGateTypes,
  routeGrantContains,
  routeGrantOffer,
  routeGrantPlace,
  routeGrantReach,
  RouteGrantScope,
  RouteGrantWidth,
  type RouteIntent,
  routeIntentBodyHmac,
  routeIntentSummary,
  routeLetsThrough,
  routeModule,
  routeNoGrantReason,
  routeOfferedScope,
  RoutePolicy,
  routePolicyEnds,
  routePresenter,
} from "@scro/core/route"
import { Effect, Result, Schema } from "effect"
import type { ApprovalOptions } from "../../lib/approval-api"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages, ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"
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

const isWidth = Schema.is(RouteGrantWidth)

/** The approval sentence of a request or a grant: `send DELETE to api.example.com/v2/instances/*`. */
const routeSentence = (method: string, place: string): Sentence => sentence`${choice("does", `send ${method}`)} to ${choice("place", place)}`

const options = (policy: RoutePolicy, intent: RouteIntent): ApprovalOptions | null =>
  gateApprovalOptions({
    agentId: intent.agentId,
    action: "route.call",
    offer: routeGrantOffer(policy, intent),
    grantDurations: undefined,
    capReason: routeActionMeta.capReason,
    width: (width) => {
      const scope = isWidth(width) ? routeOfferedScope(policy, intent, width) : undefined
      if (scope === undefined) return undefined
      const place = routeGrantPlace(scope)
      return {
        chip: scope.width === "exact" ? "This exact request" : place,
        reach: routeGrantReach(scope),
        parts: routeSentence(scope.method, place),
        ...(scope.bodyHmac === undefined ? {} : { scopeDetail: "Only with this same body." }),
        cap: scope.limit,
      }
    },
    // Every approval of the generic gate opens with this request only.
    preselected: undefined,
    drafts: [],
  })

const routeApprovalPages: ApprovalPages<RouteGateTypes, GateServices> = {
  parseIntent: parseRouteIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(RouteGrantScope),
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: routeGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = routeAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: RouteGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedRouteGrant(
            policy,
            { agentId: intent.agentId, instanceId: "instanceId" in intent ? intent.instanceId : undefined, action, bodyHmac: routeIntentBodyHmac(intent) },
            scope,
            text,
          ),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: (_policy, intent) => routeApprovalContext(intent),
  noGrantReason: (policy, intent) => routeNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: routeGrantReach,
  grantContains: routeGrantContains,
  grantReach: routeGrantReach,
  requestSentence: (intent) => {
    const targets = routeAskedAction(intent)?.targets
    const summary = routeIntentSummary(intent)
    const [, method, place] = /^([A-Z]+) (\S+)$/.exec(summary) ?? []
    if (method === undefined || place === undefined) return titleSentence(summary)
    return routeSentence(method, revealInvisible(targets?.query === undefined ? place : `${place}?${targets.query}`))
  },
  requestReach: (intent) => routeIntentSummary(intent),
  letsThrough: routeLetsThrough,
  policyEnds: routePolicyEnds,
  notCoveredBy: () => null,
  options,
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
