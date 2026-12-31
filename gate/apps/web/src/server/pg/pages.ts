/**
 * Stores and page hooks for the `pg` gate.
 */
import { approvalSchemas, choice, fact, type GrantError, sentence, titleSentence } from "@scro/core"
import {
  applyPgEdits,
  checkedPgGrant,
  isPgProductionEnvironment,
  lowerPgDesiredPolicy,
  parsePgIntent,
  pgActions,
  pgApprovalContext,
  pgDefaultPolicy,
  pgGateId,
  type PgGateTypes,
  pgGrantContains,
  pgGrantOffer,
  pgGrantReach,
  PgGrantScope,
  pgGrantText,
  pgIntentSummary,
  pgLetsThrough,
  pgNoGrantReason,
  PgPolicy,
  pgPolicyChangeLines,
  pgPolicyChangePresentation,
  PgPolicyEdit,
  pgPolicyEnds,
} from "@scro/core/pg"
import { Effect, Result, Schema } from "effect"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

const PgProposalChange = Schema.Array(PgPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const stateJson = Schema.fromJsonString(approvalSchemas(PgGrantScope).ApprovalState)
const grantJson = Schema.fromJsonString(PgGrantScope)
const policyJson = Schema.fromJsonString(PgPolicy)
const editsJson = Schema.fromJsonString(PgProposalChange)

export const pgStores = {
  approvals: makeApprovalStore(pgGateId, { intent: parsePgIntent, state: stateJson }),
  grants: makeGrantStore(pgGateId, grantJson),
  policies: makePolicyStore(pgGateId, policyJson, pgDefaultPolicy),
  proposals: makeProposalStore(pgGateId, { policy: policyJson, edits: editsJson }),
}

export const pgApprovalPages: ApprovalPages<PgGateTypes, GateServices> = {
  targetChips: (intent) => {
    const first = intent.actions[0]
    if (first === undefined) return []
    const env = first.environment
    const resource =
      first.resourceType !== "" && first.resourceId !== ""
        ? `${first.resourceType}:${first.resourceId}`
        : first.resourceId !== ""
          ? first.resourceId
          : first.resourceType
    return [
      ...(env === undefined || env === ""
        ? []
        : [{ label: "Environment", text: env, tone: isPgProductionEnvironment(env) ? ("warning" as const) : ("plain" as const) }]),
      { label: "Target", text: `${first.targetId}@rev${first.targetRevision}`, tone: "a" as const },
      { label: "Operation", text: first.operationId, tone: "b" as const },
      ...(resource === "" ? [] : [{ label: "Resource", text: resource, tone: "c" as const }]),
    ]
  },
  parseIntent: parsePgIntent,
  stateJson,
  grantScopeJson: grantJson,
  intentTitle: (intent) => intent.actions[0]?.displayEffect ?? null,
  intentChanges: () => [],
  grantOffer: (policy, intent) => pgGrantOffer(policy, intent),
  checkedGrant: (policy, intent, text) => {
    const first = intent.actions[0]
    if (first === undefined) return Result.fail("This approval cannot create a grant.")
    if (first.action === "pg.mutation") {
      return Result.fail("PostgreSQL mutations are single-use only and cannot create grants.")
    }
    return checkedGrantWith({
      text,
      scope: PgGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedPgGrant(
            policy,
            {
              agentId: intent.agentId,
              instanceId: intent.instanceId,
              action: first,
            },
            scope,
            text,
          ),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: pgApprovalContext,
  noGrantReason: (policy, intent) => pgNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: pgGrantText,
  grantContains: pgGrantContains,
  grantReach: pgGrantReach,
  requestSentence: (intent) => titleSentence(pgIntentSummary(intent)),
  requestReach: (intent) => pgIntentSummary(intent),
  letsThrough: pgLetsThrough,
  policyEnds: pgPolicyEnds,
  notCoveredBy: () => null,
  options: (policy, intent) => {
    const first = intent.actions[0]
    if (first === undefined) return null
    const offer = pgGrantOffer(policy, intent)
    return gateApprovalOptions({
      agentId: intent.agentId,
      action: first.action,
      offer,
      grantDurations: policy.grantDurations,
      capReason: pgActions[first.action].capReason,
      width: (width) =>
        width === "operation"
          ? {
              chip: first.operationId,
              reach: `run ${first.operationId} on ${first.targetId}`,
              parts: sentence`${choice("operation", `run ${first.operationId}`)} on ${fact(first.targetId)}`,
            }
          : undefined,
      preselected: undefined,
      drafts: [],
    })
  },
  stopAsking: () => undefined,
}

export const pgPolicyPages: PolicyPages<PgGateTypes> = {
  policySchema: PgPolicy,
  agentGuide: { highImpact: () => true, edits: [] },
  policyJson,
  editsSchema: PgProposalChange,
  editsJson,
  applyEdits: applyPgEdits,
  lowerDesiredPolicy: lowerPgDesiredPolicy,
  editText: (edit) =>
    edit._tag === "PinTarget"
      ? `Pin ${edit.target.targetId}@rev${edit.target.targetRevision}`
      : `Unpin ${edit.targetId}`,
  ruleLoopholes: () => [],
  changeNamesGate: true,
  firstBaseline: () => pgDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const presentation = pgPolicyChangePresentation(baseline, next)
      const lines = pgPolicyChangeLines(baseline, next)
      return {
        loosens: presentation.summary.loosens,
        json: {
          loosens: presentation.summary.loosens,
          tooLarge: false,
          lines: lines.map((line) => ({ text: line.text, loosens: line.loosens, loopholes: [] })),
          ruleWarnings: [],
        },
      }
    },
    agentIssue: () => undefined,
    noEffect: () => [],
  }),
}
