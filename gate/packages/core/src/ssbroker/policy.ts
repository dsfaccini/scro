/**
 * The broker gate's policy, diff and proposal edits.
 *
 * A rule is `{action, broker?, host?, tier?, when?: {agent?}, mode}`: `broker`
 * is a glob on the broker's admin host, `host` a glob on the enrolled
 * machine's host id, and `tier` one tier. Doubt fails closed: where a request
 * reaches a target it does not name, such as the tier of a revoked machine, an
 * `allow` that names that target does not match, and an `ask` or `deny` does.
 * An `allow` covers a controller only when it names the tier.
 */
import { Result, Schema } from "effect"
import { CredentialId } from "../credential"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import type { PolicyChangePresentation } from "../gate-module"
import { capWithin, GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { Glob, globMatches, globRank } from "../pattern"
import {
  type ActionDecisionOf,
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
  type RuleMatchOf,
} from "../policy"
import { EditConflict } from "../proposal"
import { boundText, renderBounds } from "../render-model"
import { agentDimension, makeShadowChecker } from "../shadow"
import { isSsbrokerHighImpact, type SsbrokerActionName, ssbrokerActionNames, ssbrokerActions } from "./actions"
import { type SsbrokerCallAction, type SsbrokerTargetKind, SsbrokerTier, ssbrokerTiers, ssbrokerUnnamedTargets } from "./classify"

export const SsbrokerActionNameSchema = Schema.Literals(ssbrokerActionNames)
export const SsbrokerActionPattern = actionPatternSchema(ssbrokerActionNames, "broker.read")
export const SsbrokerConditions = Schema.Struct({ agent: Schema.optionalKey(Glob) })
export type SsbrokerConditions = typeof SsbrokerConditions.Type

const meta = (action: SsbrokerActionName) => ssbrokerActions[action]

export const SsbrokerRule = Schema.Struct({
  action: SsbrokerActionPattern,
  /** A broker's admin host; absent: any broker. */
  broker: Schema.optionalKey(Glob),
  /** An enrolled machine's host id; absent: any machine. */
  host: Schema.optionalKey(Glob),
  /** An enrolled machine's tier; absent: any tier, except that an `allow` leaves out controllers. */
  tier: Schema.optionalKey(SsbrokerTier),
  when: Schema.optionalKey(SsbrokerConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(ssbrokerActionNames, meta, rule)))
export type SsbrokerRule = typeof SsbrokerRule.Type

export const SsbrokerGrantCapOverride = Schema.Struct({ action: SsbrokerActionNameSchema, cap: GrantCap })

export const SsbrokerPolicy = Schema.Struct({
  rules: Schema.Array(SsbrokerRule),
  grantCaps: Schema.Array(SsbrokerGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type SsbrokerPolicy = typeof SsbrokerPolicy.Type

export const ssbrokerDefaultPolicy: SsbrokerPolicy = {
  rules: ssbrokerActionNames.map((name): SsbrokerRule => ({ action: name, mode: ssbrokerActions[name].defaultMode })),
  grantCaps: [],
}

export const SsbrokerCredential = Schema.Struct({ id: CredentialId })
export type SsbrokerCredential = typeof SsbrokerCredential.Type

export type SsbrokerCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: SsbrokerCredential }
  | { readonly _tag: "Refused"; readonly message: string }

export const ssbrokerCredentialChoice = (candidates: ReadonlyArray<string>): SsbrokerCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several message broker credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential as the token.`,
      }
}

const targetMatches = (action: SsbrokerCallAction, kind: SsbrokerTargetKind, pattern: string | undefined, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (action.unnamed.includes(kind)) return mode !== "allow"
  const value = action.targets[kind]
  return value !== undefined && globMatches(pattern, value)
}

const matchRule = (_policy: SsbrokerPolicy, rule: SsbrokerRule, action: SsbrokerCallAction): RuleMatchOf<SsbrokerTargetKind> => {
  if (rule.mode === "allow" && action.targets.tier === "controller" && rule.tier !== "controller") return noMatch
  return targetMatches(action, "broker", rule.broker, rule.mode) &&
    targetMatches(action, "host", rule.host, rule.mode) &&
    targetMatches(action, "tier", rule.tier, rule.mode)
    ? match
    : noMatch
}

const rank = (pattern: string | undefined) => (pattern === undefined ? -1 : globRank(pattern))

export const ssbrokerPolicyRules: PolicyRules<SsbrokerCallAction, SsbrokerRule, SsbrokerPolicy, SsbrokerTargetKind> = {
  actionNames: ssbrokerActionNames,
  meta,
  otherAction: "broker.read",
  scopeRank: (rule) => rank(rule.host),
  conditionRanks: (rule) => [rank(rule.broker), rank(rule.tier)],
  matchRule,
}

export type SsbrokerActionDecision = ActionDecisionOf<SsbrokerCallAction, SsbrokerTargetKind>
export type SsbrokerDecision = DecisionOf<SsbrokerCallAction, SsbrokerTargetKind>

export const evaluateSsbroker = (
  policy: SsbrokerPolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<SsbrokerCallAction> },
): SsbrokerDecision => evaluateWith(ssbrokerPolicyRules, policy, request)

export const ssbrokerGrantCapFor = (policy: Pick<SsbrokerPolicy, "grantCaps">, action: SsbrokerActionName): GrantCap =>
  grantCapForWith(meta, policy, action)

// --- Rule text and diff ------------------------------------------------------

export interface SsbrokerWhere {
  readonly host?: string | undefined
  readonly tier?: string | undefined
  readonly broker?: string | undefined
  readonly agent?: string | undefined
}

const whereText = (where: SsbrokerWhere): string => {
  const parts = [
    ...(where.host === undefined ? [] : [`machine ${where.host}`]),
    ...(where.tier === undefined ? [] : [`tier ${where.tier}`]),
    ...(where.broker === undefined ? [] : [`broker ${where.broker}`]),
    ...(where.agent === undefined ? [] : [`asked from ${where.agent}`]),
  ]
  return revealInvisible(parts.join(", "))
}

const ruleWhere = (rule: SsbrokerRule): string => whereText({ ...rule, agent: rule.when?.agent })

export const ssbrokerRuleText = (rule: SsbrokerRule): string => {
  const where = ruleWhere(rule)
  return `${rule.mode} ${revealInvisible(rule.action)}${where === "" ? "" : ` on ${where}`}`
}

/** What a stop-asking rule lets every agent do, after "may". */
export const ssbrokerRuleReach = (rule: SsbrokerRule): string => {
  const at = rule.broker === undefined ? "" : ` on ${rule.broker}`
  if (rule.host !== undefined && rule.action === "broker.machine.enroll") {
    return revealInvisible(`enroll ${rule.host}${rule.tier === undefined ? "" : ` as ${rule.tier}`}${at}, with any keys, projects and expiry`)
  }
  if (rule.host !== undefined && rule.action === "broker.machine.revoke") return revealInvisible(`revoke ${rule.host}${at}`)
  const where = ruleWhere(rule)
  return revealInvisible(`do ${rule.action}${where === "" ? "" : ` on ${where}`}`)
}

export interface SsbrokerModeChange {
  readonly action: SsbrokerActionName
  /** The sample's targets, each absent where the change reaches the ones no rule names. */
  readonly where: SsbrokerWhere
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface SsbrokerGrantCapChange {
  readonly action: SsbrokerActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface SsbrokerPolicyDiff {
  readonly modes: ReadonlyArray<SsbrokerModeChange>
  /** The mode comparison ran past `maxSsbrokerDiffWork`: `modes` is empty and the change counts as loosening. */
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<SsbrokerGrantCapChange>
}

/** The most rule evaluations one comparison spends. */
export const maxSsbrokerDiffWork = 250_000

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }
const sampleChars = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz/"]
/** Value no valid `Glob` rule (other than `*` or absent) can match, since `Glob` rejects `\p{C}`. */
const unmatchedSentinel = "\u0000other"

interface Sample {
  readonly label: string | undefined
  readonly value: string
}

/** A value that starts with `prefix` and matches no pattern in `patterns` that does not match every such value. */
const distinguishing = (prefix: string, patterns: ReadonlyArray<string>): string | undefined => {
  const exact = new Set(patterns.filter((p) => !p.endsWith("*")))
  const next = new Set(
    patterns.flatMap((p) => {
      const text = p.endsWith("*") ? p.slice(0, -1) : p
      return text.length > prefix.length && text.startsWith(prefix) ? [text.charAt(prefix.length)] : []
    }),
  )
  const c = sampleChars.find((ch) => !next.has(ch) && !exact.has(prefix + ch))
  return c === undefined ? undefined : prefix + c
}

/** One sound sample for each pattern the rules name, plus one no `Glob` rule can match; `undefined` when exhausted. */
const samplesOf = (patterns: ReadonlyArray<string | undefined>, caseInsensitive = false): ReadonlyArray<Sample> | undefined => {
  const named = [...new Set(patterns.flatMap((p) => (p === undefined || p === "*" ? [] : [caseInsensitive ? p.toLowerCase() : p])))]
  const samples: Array<Sample> = []
  for (const p of named) {
    if (!p.endsWith("*")) {
      samples.push({ label: p, value: p })
      continue
    }
    const value = distinguishing(p.slice(0, -1), named)
    if (value === undefined) return undefined
    samples.push({ label: p, value })
  }
  samples.push({ label: undefined, value: unmatchedSentinel })
  return samples
}

const anySample: ReadonlyArray<Sample | undefined> = [undefined]

const sampleCall = (action: SsbrokerActionName, broker: Sample, host: Sample | undefined, tier: Sample | undefined): SsbrokerCallAction => ({
  action,
  targets: {
    broker: broker.value,
    ...(host === undefined ? {} : { host: host.value }),
    ...(tier === undefined ? {} : { tier: tier.value }),
  },
  unresolved: [],
  unnamed: ssbrokerUnnamedTargets(action),
  broker: broker.value,
  unshown: [],
})

const diffModes = (before: SsbrokerPolicy, after: SsbrokerPolicy, work: number): ReadonlyArray<SsbrokerModeChange> | undefined => {
  const rules = [...before.rules, ...after.rules]
  const brokers = samplesOf(rules.map((r) => r.broker))
  const hosts = samplesOf(rules.map((r) => r.host))
  const agents = samplesOf(
    rules.map((r) => r.when?.agent),
    true,
  )
  if (brokers === undefined || hosts === undefined || agents === undefined) return undefined
  const tiers = ssbrokerTiers.map((tier): Sample => ({ label: tier, value: tier }))
  const hostSets = hosts.length * (tiers.length + 1) + 3
  if (brokers.length * agents.length * hostSets * Math.max(1, rules.length) > work) return undefined
  const modes: Array<SsbrokerModeChange> = []
  for (const action of ssbrokerActionNames) {
    const named = action === "broker.machine.enroll" || action === "broker.machine.revoke"
    for (const broker of brokers) {
      for (const host of named ? hosts : anySample) {
        for (const tier of action === "broker.machine.enroll" ? tiers : anySample) {
          for (const agent of agents) {
            const call = sampleCall(action, broker, host, tier)
            const b = evaluateActionWorkWith(ssbrokerPolicyRules, before, agent.value, call).decision.mode
            const n = evaluateActionWorkWith(ssbrokerPolicyRules, after, agent.value, call).decision.mode
            if (b === n) continue
            modes.push({
              action,
              where: { host: host?.label, tier: tier?.label, broker: broker.label, agent: agent.label },
              before: b,
              after: n,
              loosens: strictness[n] < strictness[b],
            })
          }
        }
      }
    }
  }
  return modes.toSorted((x, y) => Number(y.loosens) - Number(x.loosens))
}

export const ssbrokerPolicyDiff = (before: SsbrokerPolicy, after: SsbrokerPolicy, work: number = maxSsbrokerDiffWork): SsbrokerPolicyDiff => {
  const modes = diffModes(before, after, work)
  return {
    modes: modes ?? [],
    tooLargeToCompare: modes === undefined,
    grantCaps: ssbrokerActionNames.flatMap((action) => {
      const b = ssbrokerGrantCapFor(before, action)
      const n = ssbrokerGrantCapFor(after, action)
      return capText(b) === capText(n) ? [] : [{ action, before: b, after: n, loosens: !capWithin(n, b) }]
    }),
  }
}

export const ssbrokerDiffLoosens = (diff: SsbrokerPolicyDiff): boolean =>
  diff.tooLargeToCompare || [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

const changeName = (change: SsbrokerModeChange): string => {
  const where = whereText(change.where)
  return `${change.action}${where === "" ? "" : ` on ${where}`}`
}

/** The diff as review lines, loosening first; a loosening to `allow` carries its action's loophole warning. */
export const ssbrokerChangeLines = (
  diff: SsbrokerPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((m) => ({
      text: `${changeName(m)}: ${m.before} → ${m.after}`,
      loosens: m.loosens,
      loopholes: m.loosens && m.after === "allow" ? loopholesOf(ssbrokerPolicyRules, m.action) : [],
    })),
    ...diff.grantCaps.map((g) => ({ text: `grant cap for ${g.action}: ${capText(g.before)} → ${capText(g.after)}`, loosens: g.loosens, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

export const ssbrokerAgentProposalIssue = (
  before: SsbrokerPolicy,
  after: SsbrokerPolicy,
): { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string } | { readonly _tag: "TooLarge" } | undefined => {
  const raisedCap = raisedGrantCapIssue(ssbrokerActionNames, meta, before, after)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const diff = ssbrokerPolicyDiff(before, after)
  if (diff.tooLargeToCompare) return { _tag: "TooLarge" }
  const allowed = diff.modes.find((m) => m.after === "allow" && isSsbrokerHighImpact(m.action))
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${changeName(allowed)} would become allow` }
}

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

/**
 * Each allow rule `after` adds whose action carries a loophole warning that
 * no change line shows, because the rule widens nothing or the change is too
 * large to compare.
 */
export const ssbrokerRuleWarnings = (
  before: SsbrokerPolicy,
  after: SsbrokerPolicy,
  diff: SsbrokerPolicyDiff = ssbrokerPolicyDiff(before, after),
): ReadonlyArray<{ readonly change: string; readonly loophole: Loophole }> => {
  const warned = new Set(diff.modes.filter((m) => m.after === "allow").map((m) => m.action))
  return after.rules
    .filter((rule) => rule.mode === "allow" && !before.rules.some((had) => sameJson(had, rule)))
    .flatMap((rule) =>
      loopholesOf(ssbrokerPolicyRules, rule.action)
        .filter(({ action }) => !warned.has(action))
        .map(({ action, loophole }) => ({ change: `${action} (${ssbrokerRuleText(rule)})`, loophole })),
    )
}

export const ssbrokerPolicyChangePresentation = (before: SsbrokerPolicy, after: SsbrokerPolicy): PolicyChangePresentation => {
  const diff = ssbrokerPolicyDiff(before, after)
  const lines = ssbrokerChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const shown = loosening.slice(0, renderBounds.loosening).map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: ssbrokerDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: shown,
      loosening_omitted: loosening.length - shown.length,
      tightening_count: lines.length - loosening.length,
    },
    loopholes: loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: ssbrokerRuleWarnings(before, after, diff),
  }
}

// --- Proposals ---------------------------------------------------------------

export const SsbrokerPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: SsbrokerRule }),
  Schema.TaggedStruct("RemoveRule", { rule: SsbrokerRule }),
  Schema.TaggedStruct("SetGrantCap", { override: SsbrokerGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: SsbrokerActionNameSchema }),
])
export type SsbrokerPolicyEdit = typeof SsbrokerPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=ssbroker`. */
export const ssbrokerEditGuide: ReadonlyArray<GateEditGuideOf<SsbrokerPolicyEdit>> = ruleEditGuide<SsbrokerPolicyEdit>({
  gate: "ssbroker",
  scope: `broker is a broker's admin host and host a machine's host id, each an exact value, prefix* or *; tier is one of ${ssbrokerTiers.join(", ")}, and an allow covers a controller only when it names that tier`,
  addRule: { _tag: "AddRule", rule: { action: "broker.machine.enroll", host: "ci-*", tier: "ephemeral", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "broker.machine.revoke", host: "ci-*", mode: "allow" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "broker.machine.enroll", cap: { minutes: 15, uses: 5 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "broker.machine.enroll" },
})

export const SsbrokerProposalChange = Schema.Array(SsbrokerPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

export const applySsbrokerEdits = (policy: SsbrokerPolicy, edits: ReadonlyArray<SsbrokerPolicyEdit>): Result.Result<SsbrokerPolicy, EditConflict> => {
  const rules = [...policy.rules]
  let grantCaps = [...policy.grantCaps]
  for (const [index, edit] of edits.entries()) {
    switch (edit._tag) {
      case "AddRule":
        if (rules.some((r) => sameJson(r, edit.rule))) {
          return Result.fail(new EditConflict({ edit: index, message: "the rule is already in the policy" }))
        }
        rules.push(edit.rule)
        break
      case "RemoveRule": {
        const i = rules.findIndex((r) => sameJson(r, edit.rule))
        if (i < 0) return Result.fail(new EditConflict({ edit: index, message: "the rule is not in the policy" }))
        rules.splice(i, 1)
        break
      }
      case "SetGrantCap":
        grantCaps = [...grantCaps.filter((o) => o.action !== edit.override.action), edit.override]
        break
      case "RemoveGrantCap": {
        if (!grantCaps.some((o) => o.action === edit.action)) {
          return Result.fail(new EditConflict({ edit: index, message: `the grant cap override for ${edit.action} is not in the policy` }))
        }
        grantCaps = grantCaps.filter((o) => o.action !== edit.action)
        break
      }
    }
  }
  return Result.mapError(
    Schema.decodeUnknownResult(SsbrokerPolicy)({ ...policy, rules, grantCaps }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

export const ssbrokerEditText = (edit: SsbrokerPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${ssbrokerRuleText(edit.rule)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${capText(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

export const ssbrokerEditsWithoutEffect = (policy: SsbrokerPolicy, edits: ReadonlyArray<SsbrokerPolicyEdit>): ReadonlyArray<number> => {
  const out: Array<number> = []
  let current = policy
  for (const [index, edit] of edits.entries()) {
    const next = applySsbrokerEdits(current, [edit])
    if (Result.isFailure(next)) continue
    const diff = ssbrokerPolicyDiff(current, next.success)
    if (!diff.tooLargeToCompare && diff.modes.length === 0 && diff.grantCaps.length === 0) out.push(index)
    current = next.success
  }
  return out
}

const shadows = makeShadowChecker(
  ssbrokerPolicyRules,
  [
    { field: "host", read: (r) => r.host, rankIndex: 1 },
    agentDimension<SsbrokerRule>(),
    { field: "broker", read: (r) => r.broker, rankIndex: 3 },
    { field: "tier", read: (r) => r.tier, rankIndex: 4, starCoversUndefined: false },
  ],
  ssbrokerRuleText,
)

export const ssbrokerShadowWarnings = shadows.shadowWarnings
export const ssbrokerShadowedAddedRules = shadows.shadowedAddedRules
