/**
 * The Polar gate's policy, diff and proposal edits.
 *
 * A rule is `{action, customer?, product?, benefit?, when?: {agent?}, mode}`.
 * It names a customer, product or benefit by its Polar id, never by a name or
 * an email address, so no personal data enters a policy. An entitlement whose
 * customer or benefit Polar cannot answer fails closed: an `allow` that names
 * one does not match, an `ask` or `deny` does.
 *
 * An `allow` of `subscription.pause` leaves out a resume, which charges the
 * customer: a resume always asks.
 */
import { Result, Schema } from "effect"
import { CredentialId } from "../credential"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import type { CredentialChoiceOf, PolicyChangePresentation } from "../gate-module"
import { capWithin, GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { agentDimension, makeShadowChecker } from "../shadow"
import { Mode } from "../mode"
import { Glob } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternMatches,
  actionPatternSchema,
  type DecisionOf,
  evaluateActionWorkWith,
  evaluateWith,
  grantCapForWith,
  grantCapsIssue,
  lockedRuleIssue,
  type Loophole,
  loopholesOf,
  match,
  noMatch,
  type PolicyRules,
  raisedGrantCapIssue,
} from "../policy"
import { EditConflict } from "../proposal"
import { boundText, renderBounds } from "../render-model"
import { isPolarHighImpact, polarActionNames, type PolarActionName, polarActions, type PolarScopeKey, polarScopeKeys } from "./actions"
import type { PolarCallAction, PolarTargetKind, PolarTargets } from "./classify"

export const PolarActionNameSchema = Schema.Literals(polarActionNames)
const otherAction = "read"
export const PolarActionPattern = actionPatternSchema(polarActionNames, otherAction)

export const PolarId = Schema.String.check(
  Schema.isPattern(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, { message: "expected a Polar id, a lower-case UUID, never a name or an email address" }),
)

const meta = (action: PolarActionName) => polarActions[action]

/** Why a rule for one action names a target scro does not read for it, so it would never match. */
const scopeIssue = (rule: { readonly action: string } & { readonly [K in PolarScopeKey]?: string }): string | undefined => {
  const name = polarActionNames.find((action) => action === rule.action)
  if (name === undefined || meta(name).locked) return undefined
  const unread = polarScopeKeys.find((key) => rule[key] !== undefined && !meta(name).scopes.includes(key))
  return unread === undefined ? undefined : `a rule for ${name} cannot name a ${unread}`
}

export const PolarRule = Schema.Struct({
  action: PolarActionPattern,
  customer: Schema.optionalKey(PolarId),
  product: Schema.optionalKey(PolarId),
  benefit: Schema.optionalKey(PolarId),
  when: Schema.optionalKey(Schema.Struct({ agent: Schema.optionalKey(Glob) })),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(polarActionNames, meta, rule) ?? scopeIssue(rule)))
export type PolarRule = typeof PolarRule.Type

export const PolarGrantCapOverride = Schema.Struct({ action: PolarActionNameSchema, cap: GrantCap })

export const PolarPolicy = Schema.Struct({
  rules: Schema.Array(PolarRule),
  grantCaps: Schema.Array(PolarGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type PolarPolicy = typeof PolarPolicy.Type

export const polarDefaultPolicy: PolarPolicy = {
  rules: polarActionNames.map((action): PolarRule => ({ action, mode: polarActions[action].defaultMode })),
  grantCaps: [],
}

export const PolarCredential = Schema.Struct({ id: CredentialId })
export type PolarCredential = typeof PolarCredential.Type

export const polarCredentialChoice = (candidates: ReadonlyArray<string>): CredentialChoiceOf<PolarCredential> => {
  const [only, second] = candidates
  return only !== undefined && second === undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : { _tag: "Refused", message: `scro: several Polar credentials fit this call (${candidates.join(", ")}). Send one credential's placeholder as the token.` }
}

// ---------------------------------------------------------------- matching

type Fit = "yes" | "no" | "doubt"

const targetFit = (key: PolarScopeKey, wanted: string | undefined, { action, targets }: PolarCallAction): Fit => {
  if (wanted === undefined || wanted === targets[key]) return "yes"
  if (targets[key] !== undefined || !meta(action).scopes.includes(key)) return "no"
  // Polar has no read that says whose seat, credits or benefit grant an id names. Any other action without the target has none.
  return action.startsWith("entitlement.") ? "doubt" : "no"
}

const rank = (value: string | undefined): number => (value === undefined ? -1 : 0)

export const polarPolicyRules: PolicyRules<PolarCallAction, PolarRule, PolarPolicy, PolarTargetKind> = {
  actionNames: polarActionNames,
  meta,
  otherAction,
  scopeRank: (rule) => rank(rule.customer),
  conditionRanks: (rule) => [rank(rule.product), rank(rule.benefit)],
  matchRule: (_policy, rule, action) => {
    if (rule.mode === "allow" && action.targets.resumes === true) return noMatch
    const fits = polarScopeKeys.map((key) => targetFit(key, rule[key], action))
    return fits.includes("no") || (rule.mode === "allow" && fits.includes("doubt")) ? noMatch : match
  },
}

export type PolarActionDecision = ActionDecisionOf<PolarCallAction, PolarTargetKind>
export type PolarDecision = DecisionOf<PolarCallAction, PolarTargetKind>

export const evaluatePolar = (policy: PolarPolicy, request: { readonly agentId: string; readonly actions: ReadonlyArray<PolarCallAction> }): PolarDecision =>
  evaluateWith(polarPolicyRules, policy, request)

export const polarGrantCapFor = (policy: Pick<PolarPolicy, "grantCaps">, action: PolarActionName): GrantCap => grantCapForWith(meta, policy, action)

// ---------------------------------------------------------------- words

const scopeText = (rule: PolarRule): string => {
  const parts = [
    ...polarScopeKeys.flatMap((key) => (rule[key] === undefined ? [] : [`${key} ${rule[key]}`])),
    ...(rule.when?.agent === undefined ? [] : [`machine ${rule.when.agent}`]),
  ]
  return parts.length === 0 ? "" : ` on ${revealInvisible(parts.join(", "))}`
}

const matchesAction = (rule: PolarRule, action: PolarActionName): boolean => actionPatternMatches(otherAction, rule.action, action, undefined)

export const polarRuleText = (rule: PolarRule): string =>
  `${rule.mode} ${revealInvisible(rule.action)}${scopeText(rule) || " anywhere"}${rule.mode === "allow" && matchesAction(rule, "subscription.pause") ? ", except resuming, which charges" : ""}`

/** What an action does, after "may". */
export const polarActionReach: Readonly<Record<PolarActionName, string>> = {
  read: "read Polar data",
  "catalog.create": "create catalog items",
  "checkout.write": "create and edit checkouts",
  "order.draft": "draft orders",
  "usage.ingest": "send usage events",
  "customer.create": "create customers and assign seats",
  "refund.create": "refund orders",
  "order.charge": "charge saved payment methods",
  "dispute.accept": "accept disputes",
  "subscription.cancel": "cancel subscriptions",
  "subscription.pause": "pause subscriptions",
  "subscription.revoke": "end subscriptions now",
  "subscription.change": "change subscriptions",
  "subscription.annotate": "change subscription metadata",
  "customer.update": "change customers",
  "customer.delete": "delete customers",
  "entitlement.grant": "give benefits and credits",
  "entitlement.revoke": "take away benefits and credits",
  "catalog.change": "change and delete catalog items",
  "catalog.publish": "publish the catalog",
  "discount.write": "change discounts",
  "organization.write": "change the organization",
  "webhook.read": "read webhook endpoints",
  "webhook.write": "change webhook endpoints",
  "customer_session.create": "sign in as a customer",
  "token.mint": "create access tokens",
  "payout.write": "withdraw money",
}

/** What a "From now on" rule lets every machine do, after "may"; `names` are the targets as the person knows them. */
export const polarRuleReach = (rule: PolarRule, names: { readonly [K in PolarScopeKey]?: string | undefined } = {}): string => {
  const action = polarActionNames.find((name) => name === rule.action)
  const does = action === undefined ? `do ${rule.action}` : polarActionReach[action]
  const on = polarScopeKeys.flatMap((key) => (rule[key] === undefined ? [] : [names[key] ?? `${key} ${rule[key]}`]))
  return revealInvisible(on.length === 0 ? does : `${does} for ${on.join(", ")}`)
}

// ---------------------------------------------------------------- diff

export interface PolarModeChange {
  readonly action: PolarActionName
  /** The requests it changes, in words; empty for all of them. */
  readonly where: string
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
  /** It already is what the action's `narrower` advice asks for. */
  readonly narrow: boolean
}

export interface PolarGrantCapChange {
  readonly action: PolarActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface PolarPolicyDiff {
  readonly modes: ReadonlyArray<PolarModeChange>
  readonly grantCaps: ReadonlyArray<PolarGrantCapChange>
  /** The policies name too many distinct facts to compare every combination. */
  readonly tooLarge: boolean
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

/** The most rule matches one comparison may do. */
const diffWorkLimit = 2_000_000

/** One value of one dimension: how it reads, and what it sets on a sampled request. */
interface Sample {
  readonly text: string
  readonly agent?: string
  readonly targets?: Partial<PolarTargets>
  /** It stands for the values no rule names. */
  readonly rest?: true
}

const distinct = <A>(values: ReadonlyArray<A | undefined>): ReadonlyArray<A> => [...new Set(values.filter((value) => value !== undefined))]

/** An agent name `pattern` matches and no narrower one of `patterns` does. */
const agentSample = (pattern: string, patterns: ReadonlyArray<string>): string => {
  if (!pattern.endsWith("*")) return pattern
  const prefix = pattern.slice(0, -1)
  const next = [..."abcdefghijklmnopqrstuvwxyz0123456789-_"].find((c) => !patterns.some((p) => p.toLowerCase().startsWith((prefix + c).toLowerCase())))
  return `${prefix}${next ?? "~"}`
}

const otherId = "00000000-0000-4000-8000-000000000000"

/** The values of each fact that the rules tell apart, and one that stands for the rest. */
const dimensions = (rules: ReadonlyArray<PolarRule>, action: PolarActionName): ReadonlyArray<ReadonlyArray<Sample>> => {
  const agents = distinct(rules.map((rule) => rule.when?.agent)).filter((agent) => agent !== "*")
  const named = <A>(values: ReadonlyArray<A>, sample: (value: A) => Sample, rest: ReadonlyArray<Sample>): ReadonlyArray<Sample> => (values.length === 0 ? [{ text: "" }] : [...values.map(sample), ...rest.map((r) => ({ ...r, rest: true as const }))])
  return [
    ...polarScopeKeys.map((key) =>
      named(meta(action).scopes.includes(key) ? distinct(rules.map((rule) => rule[key])) : [], (id) => ({ text: `${key} ${id}`, targets: { [key]: id } }), [
        { text: `other ${key}s`, targets: { [key]: otherId } },
        ...(action.startsWith("entitlement.") ? [{ text: `an unknown ${key}`, targets: {} }] : []),
      ]),
    ),
    action === "subscription.pause" && rules.some((rule) => rule.mode === "allow") ? [{ text: "pausing" }, { text: "resuming", targets: { resumes: true } }] : [{ text: "" }],
    named(agents, (agent) => ({ text: `machine ${agent}`, agent: agentSample(agent, agents) }), [{ text: "other machines" }]),
  ]
}

interface Cell {
  readonly at: ReadonlyArray<number>
  readonly before: Mode
  readonly after: Mode
}

/** Drops each dimension whose values all decide alike, so a change reads as the rule that made it. */
const collapse = (cells: ReadonlyArray<Cell>, size: number): { readonly cells: ReadonlyArray<Cell>; readonly kept: ReadonlyArray<number> } => {
  const kept: Array<number> = []
  let current = cells
  for (let d = 0; d < size; d++) {
    const groups = new Map<string, Cell>()
    let alike = true
    for (const cell of current) {
      const key = cell.at.filter((_, i) => i !== d).join()
      const first = groups.get(key)
      if (first === undefined) groups.set(key, cell)
      else if (first.before !== cell.before || first.after !== cell.after) alike = false
    }
    if (alike) current = [...groups.values()]
    else kept.push(d)
  }
  return { cells: current, kept }
}

/** Whether an allow of only these requests already is what the action's `narrower` advice asks for. */
const isNarrow = (action: PolarActionName, at: { readonly [K in PolarScopeKey]?: string | undefined }): boolean =>
  meta(action).scopes.some((key) => at[key] !== undefined) && action !== "refund.create" && action !== "order.charge" && action !== "subscription.revoke"

const riskOf = (loophole: Loophole, narrow: boolean): Loophole => (narrow ? { risk: loophole.risk } : loophole)

export const polarPolicyDiff = (before: PolarPolicy, after: PolarPolicy): PolarPolicyDiff => {
  const rules = [...before.rules, ...after.rules]
  const modes: Array<PolarModeChange> = []
  let work = 0
  let tooLarge = false
  for (const action of polarActionNames) {
    if (meta(action).locked) continue
    const relevant = rules.filter((rule) => matchesAction(rule, action))
    const axes = dimensions(relevant, action)
    const total = axes.reduce((n, samples) => n * samples.length, 1)
    if (work + total * rules.length > diffWorkLimit) {
      tooLarge = true
      break
    }
    const cells = Array.from({ length: total }, (_, index): Cell => {
      let rest = index
      const at = axes.map((samples) => {
        const i = rest % samples.length
        rest = Math.floor(rest / samples.length)
        return i
      })
      const chosen = at.flatMap((i, d) => axes[d]?.[i] ?? [])
      const targets = chosen.reduce<PolarTargets>((all, sample) => ({ ...all, ...sample.targets }), { credential: "", route: "" })
      const call: PolarCallAction = { action, targets, unresolved: [] }
      const agent = chosen.find((sample) => sample.agent !== undefined)?.agent ?? "~other"
      const b = evaluateActionWorkWith(polarPolicyRules, before, agent, call)
      const n = evaluateActionWorkWith(polarPolicyRules, after, agent, call)
      work += b.work + n.work
      return { at, before: b.decision.mode, after: n.decision.mode }
    })
    const { cells: distinctCells, kept } = collapse(cells, axes.length)
    for (const cell of distinctCells) {
      if (cell.before === cell.after) continue
      const chosen = kept.flatMap((d) => axes[d]?.[cell.at[d] ?? 0] ?? [])
      modes.push({
        action,
        where: chosen.map((sample) => sample.text).filter((text) => text !== "").join(", "),
        before: cell.before,
        after: cell.after,
        loosens: strictness[cell.after] < strictness[cell.before],
        narrow: isNarrow(action, chosen.reduce<Partial<PolarTargets>>((all, sample) => (sample.rest === true ? all : { ...all, ...sample.targets }), {})),
      })
    }
  }
  modes.sort((x, y) => Number(y.loosens) - Number(x.loosens))
  const grantCaps = polarActionNames.flatMap((action): ReadonlyArray<PolarGrantCapChange> => {
    const b = polarGrantCapFor(before, action)
    const n = polarGrantCapFor(after, action)
    return capWithin(b, n) && capWithin(n, b) ? [] : [{ action, before: b, after: n, loosens: !capWithin(n, b) }]
  })
  return { modes: tooLarge ? [] : modes, grantCaps, tooLarge }
}

/** A comparison too large to make counts as a loosening. */
export const polarDiffLoosens = (diff: PolarPolicyDiff): boolean => diff.tooLarge || diff.modes.some((m) => m.loosens) || diff.grantCaps.some((g) => g.loosens)

const formatCap = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

const modeChangeText = (m: PolarModeChange): string => `${m.action}${m.where === "" ? "" : ` on ${m.where}`}`

export interface PolarChangeLine {
  readonly text: string
  readonly loosens: boolean
  readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }>
}

/** The diff as review lines, loosening first; a loosening to `allow` carries its action's loophole warning. */
export const polarChangeLines = (diff: PolarPolicyDiff): ReadonlyArray<PolarChangeLine> =>
  [
    ...diff.modes.map((m): PolarChangeLine => ({
      text: `${modeChangeText(m)}: ${m.before} → ${m.after}`,
      loosens: m.loosens,
      loopholes: m.loosens && m.after === "allow" ? loopholesOf(polarPolicyRules, m.action).map(({ action, loophole }) => ({ action, loophole: riskOf(loophole, m.narrow) })) : [],
    })),
    ...diff.grantCaps.map((g): PolarChangeLine => ({ text: `grant cap for ${g.action}: ${formatCap(g.before)} → ${formatCap(g.after)}`, loosens: g.loosens, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

export type PolarProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

export const polarAgentProposalIssue = (before: PolarPolicy, after: PolarPolicy): PolarProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(polarActionNames, meta, before, after)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const diff = polarPolicyDiff(before, after)
  if (diff.tooLarge) return { _tag: "TooLarge" }
  const loosened = diff.modes.find((m) => m.loosens && m.after === "allow" && isPolarHighImpact(m.action))
  return loosened === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${modeChangeText(loosened)} would become allow` }
}

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

/** The loophole warnings beside `rule`: none for a rule that already is what the warning advises. */
export const polarRuleLoopholes = (rule: PolarRule): ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> =>
  rule.mode !== "allow"
    ? []
    : loopholesOf(polarPolicyRules, rule.action).filter(({ action }) => {
        const name = polarActionNames.find((known) => known === action)
        return name === undefined || !isNarrow(name, rule)
      })

/** Each allow rule `after` adds that widens nothing but whose action carries a loophole warning. */
export const polarRuleWarnings = (
  before: PolarPolicy,
  after: PolarPolicy,
  diff: PolarPolicyDiff = polarPolicyDiff(before, after),
): ReadonlyArray<{ readonly change: string; readonly loophole: Loophole }> => {
  const warned = new Set<string>(diff.modes.filter((m) => m.loosens && m.after === "allow").map((m) => m.action))
  return after.rules
    .filter((rule) => !before.rules.some((had) => sameJson(had, rule)))
    .flatMap((rule) =>
      polarRuleLoopholes(rule)
        .filter(({ action }) => !warned.has(action))
        .map(({ action, loophole }) => ({ change: `${action} (${polarRuleText(rule)})`, loophole })),
    )
}

export const polarPolicyChangePresentation = (before: PolarPolicy, after: PolarPolicy): PolicyChangePresentation => {
  const diff = polarPolicyDiff(before, after)
  const lines = polarChangeLines(diff)
  const loosening = lines.filter((line) => line.loosens).map((line) => boundText(line.text, renderBounds.text))
  const shown = loosening.slice(0, renderBounds.loosening)
  return {
    summary: {
      loosens: polarDiffLoosens(diff),
      too_large: diff.tooLarge,
      loosening: shown,
      loosening_omitted: loosening.length - shown.length,
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.modes.flatMap((m) => {
      const { loophole } = meta(m.action)
      return m.loosens && m.after === "allow" && loophole !== undefined ? [{ change: modeChangeText(m), loophole: riskOf(loophole, m.narrow) }] : []
    }),
    ruleWarnings: polarRuleWarnings(before, after, diff),
  }
}

// ---------------------------------------------------------------- proposals

export const PolarPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: PolarRule }),
  Schema.TaggedStruct("RemoveRule", { rule: PolarRule }),
  Schema.TaggedStruct("SetGrantCap", { override: PolarGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: PolarActionNameSchema }),
])
export type PolarPolicyEdit = typeof PolarPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=polar`; a test checks that each one decodes. */
export const polarEditGuide: ReadonlyArray<GateEditGuideOf<PolarPolicyEdit>> = ruleEditGuide<PolarPolicyEdit>({
  gate: "polar",
  scope: "customer, product and benefit are Polar ids, never names or email addresses. An allow rule for subscription.pause leaves out resuming, which charges the customer",
  addRule: { _tag: "AddRule", rule: { action: "subscription.cancel", product: "3fa85f64-5717-4562-b3fc-2c963f66afa6", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "usage.ingest", mode: "allow" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "subscription.change", cap: { minutes: 15, uses: 5 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "subscription.change" },
})

export const PolarProposalChange = Schema.Array(PolarPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

export const applyPolarEdits = (policy: PolarPolicy, edits: ReadonlyArray<PolarPolicyEdit>): Result.Result<PolarPolicy, EditConflict> => {
  const rules = [...policy.rules]
  let grantCaps = [...policy.grantCaps]
  for (const [index, edit] of edits.entries()) {
    const conflict = (message: string) => Result.fail(new EditConflict({ edit: index, message }))
    switch (edit._tag) {
      case "AddRule":
        if (rules.some((rule) => sameJson(rule, edit.rule))) return conflict("the rule is already in the policy")
        rules.push(edit.rule)
        break
      case "RemoveRule": {
        const i = rules.findIndex((rule) => sameJson(rule, edit.rule))
        if (i < 0) return conflict("the rule is not in the policy")
        rules.splice(i, 1)
        break
      }
      case "SetGrantCap":
        grantCaps = [...grantCaps.filter((o) => o.action !== edit.override.action), edit.override]
        break
      case "RemoveGrantCap": {
        const i = grantCaps.findIndex((o) => o.action === edit.action)
        if (i < 0) return conflict(`the grant cap override for ${edit.action} is not in the policy`)
        grantCaps.splice(i, 1)
        break
      }
    }
  }
  return Result.mapError(Schema.decodeUnknownResult(PolarPolicy)({ ...policy, rules, grantCaps }), (error) => new EditConflict({ edit: null, message: error.message }))
}

export const polarEditText = (edit: PolarPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${polarRuleText(edit.rule)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${formatCap(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The indexes of the edits after which every request is decided as before them. */
export const polarEditsWithoutEffect = (policy: PolarPolicy, edits: ReadonlyArray<PolarPolicyEdit>): ReadonlyArray<number> => {
  const without: Array<number> = []
  let current = policy
  for (const [index, edit] of edits.entries()) {
    const next = applyPolarEdits(current, [edit])
    if (Result.isFailure(next)) continue
    const diff = polarPolicyDiff(current, next.success)
    if (!diff.tooLarge && diff.modes.length === 0 && diff.grantCaps.length === 0) without.push(index)
    current = next.success
  }
  return without
}

const polarShadows = makeShadowChecker(
  polarPolicyRules,
  [
    { field: "customer", read: (r) => r.customer, rankIndex: 1, starCoversUndefined: false },
    agentDimension<PolarRule>(),
    { field: "product", read: (r) => r.product, rankIndex: 3, starCoversUndefined: false },
    { field: "benefit", read: (r) => r.benefit, rankIndex: 4, starCoversUndefined: false },
  ],
  polarRuleText,
)

export const polarShadowWarnings = polarShadows.shadowWarnings
export const polarShadowedAddedRules = polarShadows.shadowedAddedRules
