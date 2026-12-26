/**
 * Stores and page hooks for the `pg` gate.
 */
import { approvalSchemas, titleSentence } from "@scro/core"
import {
  applyPgEdits,
  lowerPgDesiredPolicy,
  parsePgIntent,
  pgDefaultPolicy,
  pgGateId,
  type PgGateTypes,
  pgIntentSummary,
  PgPolicy,
  PgPolicyEdit,
  pgPolicyChangePresentation,
} from "@scro/core/pg"
import { Effect, Result, Schema } from "effect"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"

const PgGrantScopeSchema = Schema.Struct({
  agentId: Schema.String,
  groupId: Schema.optionalKey(Schema.String),
  action: Schema.Literal("pg.read"),
  targetId: Schema.String,
  operationId: Schema.String,
  limit: Schema.Struct({
    minutes: Schema.Int,
    uses: Schema.Int,
  }),
})
const PgProposalChange = Schema.Array(PgPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const stateJson = Schema.fromJsonString(approvalSchemas(PgGrantScopeSchema).ApprovalState)
const grantJson = Schema.fromJsonString(PgGrantScopeSchema)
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
    return [
      { label: "Target", text: `${first.targetId}@rev${first.targetRevision}`, tone: "a" },
      { label: "Operation", text: first.operationId, tone: "b" },
    ]
  },
  parseIntent: parsePgIntent,
  stateJson,
  grantScopeJson: grantJson,
  intentTitle: (intent) => intent.actions[0]?.displayEffect ?? null,
  intentChanges: () => [],
  grantOffer: () => null,
  checkedGrant: () => Result.fail("PostgreSQL mutations are single-use only and cannot create grants."),
  approvalContext: () => [],
  noGrantReason: () => "pg.mutation gets no grant: each execution needs its own passkey tap",
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: (scope) => `${scope.action} on ${scope.targetId}/${scope.operationId}`,
  grantContains: (outer, inner) =>
    outer.targetId === inner.targetId && outer.operationId === inner.operationId,
  grantReach: (scope) => `run ${scope.operationId} on ${scope.targetId}`,
  requestSentence: (intent) => titleSentence(pgIntentSummary(intent)),
  requestReach: (intent) => pgIntentSummary(intent),
  letsThrough: () => false,
  policyEnds: () => null,
  notCoveredBy: () => null,
  options: () => null,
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
      return {
        loosens: presentation.summary.loosens,
        json: {
          loosens: presentation.summary.loosens,
          tooLarge: false,
          lines: presentation.summary.loosening.map((text) => ({ text, loosens: true, loopholes: [] })),
          ruleWarnings: [],
        },
      }
    },
    agentIssue: () => undefined,
    noEffect: () => [],
  }),
}
