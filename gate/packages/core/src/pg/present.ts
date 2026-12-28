/**
 * 3-slot phone approval card presentation, grant offers, and context for the `pg` gate.
 */
import { Result } from "effect"
import type { GatePresenter, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup, isCloudJobInstance } from "../grant"
import { canonicalJson } from "../intent"
import {
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  renderBounds,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { letsThroughWith, policyEndsWith } from "../stop-asking"
import {
  coveringPgGrants,
  type PgGrant,
  pgGrantCapFor,
  pgGrantReach,
  type PgGrantScope,
  pgGrantScopeOf,
} from "./grant"
import type { PgGateTypes } from "./index"
import { type PgIntent, pgIntentCallAction } from "./intent"
import { evaluatePgAction, type PgPolicy, pgPolicyChangePresentation } from "./policy"

const digestFactKeys = new Set([
  "pg:contract_digest",
  "pg:op_digest",
  "pg:tls_ca",
  "pg:idem_digest",
])

export const isPgProductionEnvironment = (env: string | undefined): boolean =>
  env !== undefined && /^prod(?:uction)?$/i.test(env.trim())

const grantView = (intent: object, scope: PgGrantScope): GrantPresentation => ({
  label: boundText(`${pgGrantReach(scope).charAt(0).toUpperCase()}${pgGrantReach(scope).slice(1)}`, renderBounds.label),
  tone: "info",
  items: [
    { label: "Action", ref: "/action", style: "code" },
    { label: "Target", ref: "/targetId", style: "code" },
    { label: "Operation", ref: "/operationId", style: "code" },
    ...(scope.groupId === undefined ? [] : [{ label: isCloudJobInstance(scope.groupId) ? "Run" : "Session group", ref: "/groupId", style: "code" } satisfies ViewItem]),
    { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
    { label: "Minutes", ref: "/limit/minutes", style: "plain" },
    { label: "Uses", ref: "/limit/uses", style: "plain" },
  ],
})

export const pgPresenter: GatePresenter<PgGateTypes> = {
  approval: (intent): ReadonlyArray<ViewSection> => {
    const first = intent.actions[0]
    const title = first?.displayEffect ?? "PostgreSQL operation"
    const primary: Array<ViewItem> = []
    const digests: Array<ViewItem> = []
    intent.facts.forEach((f, i) => {
      const item: ViewItem =
        f.key === "pg:args"
          ? { label: f.label, ref: `/facts/${i}/value`, style: "document" }
          : { label: f.label, ref: `/facts/${i}/value`, style: f.code ? "code" : "plain" }
      if (digestFactKeys.has(f.key)) digests.push(item)
      else primary.push(item)
    })
    const sections: Array<ViewSection> = [{ title, items: primary }]
    if (digests.length > 0) {
      sections.push({ title: "More fields", items: digests })
    }
    return sections
  },
  grant: (intent, _width, scope) => grantView(intent, scope),
  policyChange: pgPolicyChangePresentation,
  changes: {},
}

export const pgGrantOffer = (policy: PgPolicy, intent: PgIntent): GrantOffer | null => {
  const first = intent.actions[0]
  if (first === undefined || first.action !== "pg.read") return null
  const cap = pgGrantCapFor(policy, "pg.read")
  if (cap === "none") return null
  const scope = pgGrantScopeOf({ agentId: intent.agentId, action: first, limit: cap })
  if (scope === undefined) return null
  const { limit: _limit, ...withoutLimit } = scope
  const text = canonicalJson(withoutLimit)
  if (Result.isFailure(text)) return null
  const shown = grantView(intent, scope)
  const group = grantOfferGroup(intent.instanceId)
  return {
    action: "pg.read",
    cap,
    choices: [{ width: "operation", label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }],
    chosen: null,
    ...(group === undefined ? {} : { group }),
  }
}

export const pgNoGrantReason = (policy: PgPolicy, intent: PgIntent): string | undefined => {
  const first = intent.actions[0]
  if (first === undefined) return undefined
  if (first.action === "pg.mutation") {
    return "pg.mutation gets no grant: each execution needs its own passkey tap"
  }
  if (pgGrantCapFor(policy, "pg.read") === "none") {
    return "pg.read gets no grant: each execution needs its own approval"
  }
  return undefined
}

export const pgApprovalContext = (
  policy: PgPolicy,
  intent: PgIntent,
  offer: GrantOffer | null,
): ReadonlyArray<ContextLine> => {
  const lines: Array<ContextLine> = []
  const first = intent.actions[0]
  if (first !== undefined && isPgProductionEnvironment(first.environment)) {
    const db = first.endpointHostPortDb
    lines.push(
      contextLine(
        "Environment",
        db !== undefined && db !== ""
          ? `Targets production database (${db}).`
          : "Targets production database.",
        "warning",
      ),
    )
  }
  const reason = offer === null ? pgNoGrantReason(policy, intent) : undefined
  if (reason !== undefined) {
    lines.push(contextLine("No grant", `${reason}.`, "info"))
  }
  return lines.slice(0, renderBounds.context)
}

const storedPgDecision = (policy: PgPolicy, intent: PgIntent) => {
  const call = pgIntentCallAction(intent)
  if (call === undefined) return undefined
  const evaluated = evaluatePgAction(policy, call)
  return {
    call,
    decision: {
      mode: evaluated.mode,
      actions: [{ action: call, mode: evaluated.mode, because: { _tag: "Rules" as const, rules: [] } }],
    },
  }
}

export const pgLetsThrough = (
  policy: PgPolicy,
  intent: PgIntent,
  grants: ReadonlyArray<PgGrant>,
  now: number,
): boolean => {
  const stored = storedPgDecision(policy, intent)
  if (stored === undefined) return false
  return letsThroughWith(
    stored.decision.mode,
    () =>
      coveringPgGrants(policy, stored.decision, grants, {
        agentId: intent.agentId,
        instanceId: intent.instanceId,
        now,
      }) !== undefined,
  )
}

export const pgPolicyEnds = (
  policy: PgPolicy,
  intent: PgIntent,
  grant: PgGrant | null,
  now: number,
): "policy" | "forbidden" | null => {
  const stored = storedPgDecision(policy, intent)
  if (stored === undefined) return null
  return policyEndsWith(
    stored.decision.mode,
    grant === null
      ? null
      : () =>
          coveringPgGrants(policy, stored.decision, [grant], {
            agentId: intent.agentId,
            instanceId: intent.instanceId,
            now,
          }) !== undefined,
  )
}
