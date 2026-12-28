/**
 * The Hetzner Cloud gate's policy, diff and proposal edits.
 *
 * A rule is `{action, server?, when?: {agent?}, mode}` where `server` is a
 * server-name glob (exact or trailing `*`, such as `bltest-*`). Doubt fails
 * closed: an unresolved server name matches only `*` in `allow`, and always
 * matches in `ask` or `deny`.
 */
import { Result, Schema } from "effect"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import { CredentialId } from "../credential"
import type { PolicyChangePresentation } from "../gate-module"
import { capWithin, GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { agentDimension, makeShadowChecker } from "../shadow"
import { Mode } from "../mode"
import { Glob, globMatches, globRank, sampleGlobCells } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternMatches,
  actionPatternSchema,
  type DecisionOf,
  evaluateActionWorkWith,
  evaluateWith,
  grantCapForWith,
  grantCapsIssue,
  raisedGrantCapIssue,
  lockedRuleIssue,
  type Loophole,
  loopholesOf,
  match,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { EditConflict } from "../proposal"
import { boundText, renderBounds } from "../render-model"
import { type HetznerActionName, hetznerActionNames, hetznerActions, isHetznerHighImpact } from "./actions"
import type { HetznerCallAction, HetznerTargetKind } from "./classify"

export const HetznerActionNameSchema = Schema.Literals(hetznerActionNames)
export const HetznerActionPattern = actionPatternSchema(hetznerActionNames, "api.call")
export const HetznerConditions = Schema.Struct({ agent: Schema.optionalKey(Glob) })
export type HetznerConditions = typeof HetznerConditions.Type

const meta = (action: HetznerActionName) => hetznerActions[action]

export const HetznerRule = Schema.Struct({
  action: HetznerActionPattern,
  /** Server name glob (exact or `prefix*`); absent: any server. */
  server: Schema.optionalKey(Glob),
  when: Schema.optionalKey(HetznerConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(hetznerActionNames, meta, rule)))
export type HetznerRule = typeof HetznerRule.Type

export const HetznerGrantCapOverride = Schema.Struct({ action: HetznerActionNameSchema, cap: GrantCap })

export const HetznerPolicy = Schema.Struct({
  rules: Schema.Array(HetznerRule),
  grantCaps: Schema.Array(HetznerGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type HetznerPolicy = typeof HetznerPolicy.Type

export const hetznerDefaultPolicy: HetznerPolicy = {
  rules: hetznerActionNames.map((name): HetznerRule => ({ action: name, mode: hetznerActions[name].defaultMode })),
  grantCaps: [],
}

export const HetznerCredential = Schema.Struct({ id: CredentialId })
export type HetznerCredential = typeof HetznerCredential.Type

export type HetznerCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: HetznerCredential }
  | { readonly _tag: "Refused"; readonly message: string }

export const hetznerCredentialChoice = (candidates: ReadonlyArray<string>): HetznerCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several Hetzner Cloud credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential as the token.`,
      }
}

const serverMatches = (pattern: string | undefined, server: string | undefined, doubt: boolean, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (doubt) return mode !== "allow"
  if (server === undefined || server === "") return false
  return globMatches(pattern, server)
}

const matchRule = (_policy: HetznerPolicy, rule: HetznerRule, action: HetznerCallAction): RuleMatchOf<HetznerTargetKind> => {
  const doubt = action.unresolved.includes("server") || action.server === undefined
  if (!serverMatches(rule.server, action.server, doubt, rule.mode)) return noMatch
  return match
}

const rank = (p: string | undefined) => (p === undefined ? -1 : globRank(p))

export const hetznerPolicyRules: PolicyRules<HetznerCallAction, HetznerRule, HetznerPolicy, HetznerTargetKind> = {
  actionNames: hetznerActionNames,
  meta,
  otherAction: "api.call",
  scopeRank: (rule) => rank(rule.server),
  conditionRanks: () => [],
  matchRule,
}

export type HetznerActionDecision = ActionDecisionOf<HetznerCallAction, HetznerTargetKind>
export type HetznerDecision = DecisionOf<HetznerCallAction, HetznerTargetKind>

export const evaluateHetzner = (
  policy: HetznerPolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<HetznerCallAction> },
): HetznerDecision => evaluateWith(hetznerPolicyRules, policy, request)

export const hetznerGrantCapFor = (policy: Pick<HetznerPolicy, "grantCaps">, action: HetznerActionName): GrantCap =>
  grantCapForWith(meta, policy, action)

export const hetznerRuleSpecificity = (rule: HetznerRule) => specificityWith(hetznerPolicyRules, rule)

// --- Rule text & diff --------------------------------------------------------

const scopeText = (rule: HetznerRule): string => {
  const parts = [
    ...(rule.server === undefined ? [] : [`server ${rule.server}`]),
    ...(rule.when?.agent === undefined ? [] : [`machine ${rule.when.agent}`]),
  ]
  return parts.length === 0 ? "any server" : revealInvisible(parts.join(", "))
}

export const hetznerRuleText = (rule: HetznerRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

/** What a stop-asking rule lets every agent do, after "may". */
export const hetznerRuleReach = (rule: HetznerRule): string => {
  if (rule.action === "server.create" && rule.server !== undefined) {
    return revealInvisible(
      rule.server.endsWith("*")
        ? `create Hetzner servers named ${rule.server} with any request body`
        : `create Hetzner server ${rule.server} with any request body`,
    )
  }
  if (rule.action === "server.delete" && rule.server !== undefined) {
    return revealInvisible(
      rule.server.endsWith("*")
        ? `delete Hetzner servers named ${rule.server}`
        : `delete Hetzner server ${rule.server}`,
    )
  }
  return revealInvisible(`do ${rule.action} on ${scopeText(rule)}`)
}

export interface HetznerModeChange {
  readonly action: HetznerActionName
  readonly server: string
  readonly agent: string
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface HetznerGrantCapChange {
  readonly action: HetznerActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export const maxHetznerDiffWork = 250_000

export interface HetznerPolicyDiff {
  readonly modes: ReadonlyArray<HetznerModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<HetznerGrantCapChange>
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

const ruleKey = (rule: HetznerRule): string => Result.getOrElse(canonicalJson(rule), () => JSON.stringify(rule))

const ruleCounts = (rules: ReadonlyArray<HetznerRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const rulesDiffer = (a: ReadonlyArray<HetznerRule>, b: ReadonlyArray<HetznerRule>): boolean => {
  const ca = ruleCounts(a)
  const cb = ruleCounts(b)
  if (ca.size !== cb.size) return true
  for (const [k, n] of ca) {
    if (cb.get(k) !== n) return true
  }
  return false
}

export const hetznerPolicyDiff = (
  before: HetznerPolicy,
  after: HetznerPolicy,
  work: number = maxHetznerDiffWork,
): HetznerPolicyDiff => {
  const grantCaps: Array<HetznerGrantCapChange> = []
  for (const action of hetznerActionNames) {
    const b = hetznerGrantCapFor(before, action)
    const n = hetznerGrantCapFor(after, action)
    const same = b === n || (b !== "none" && n !== "none" && b.minutes === n.minutes && b.uses === n.uses)
    if (!same) {
      grantCaps.push({ action, before: b, after: n, loosens: !capWithin(n, b) })
    }
  }

  let left = work
  const modes: Array<HetznerModeChange> = []
  const seenModes = new Set<string>()
  let tooLargeToCompare = false

  outer: for (const action of hetznerActionNames) {
    const matches = (r: HetznerRule) =>
      actionPatternMatches("api.call", r.action, action, undefined) ||
      (action === "api.call" && r.action.startsWith("api.call:"))
    const was = before.rules.filter(matches)
    const now = after.rules.filter(matches)
    if (!rulesDiffer(was, now)) continue
    const relevant = [...was, ...now]
    const sampledServers = sampleGlobCells(relevant.flatMap((r) => (r.server === undefined ? [] : [r.server])))
    const agents = sampleGlobCells(
      relevant.flatMap((r) => (r.when?.agent === undefined ? [] : [r.when.agent])),
      { caseFold: true },
    )
    if (sampledServers === undefined || agents === undefined) {
      tooLargeToCompare = true
      break outer
    }
    const hasUnresolvedServer = action === "server.delete" || action === "server.rename"
    const servers: ReadonlyArray<{ readonly label: string; readonly value: string; readonly isOther?: true; readonly isUnresolved?: true }> =
      hasUnresolvedServer && relevant.some((r) => r.server !== undefined && r.server !== "*")
        ? [...sampledServers, { label: "(unresolved)", value: "", isUnresolved: true }]
        : action === "api.call" && !relevant.some((r) => r.server !== undefined && r.server !== "*")
          ? [{ label: "(other)", value: "", isOther: true }]
          : sampledServers
    const distinctOps =
      action === "api.call"
        ? [...new Set(relevant.flatMap((r) => (r.action.startsWith("api.call:") ? [r.action.slice("api.call:".length)] : [])))]
        : []
    const ops: ReadonlyArray<{ readonly label: string; readonly value: string | undefined }> = [
      { label: distinctOps.length > 0 ? "(other)" : "(any)", value: undefined },
      ...distinctOps.map((op) => ({ label: op, value: op })),
    ]
    for (const s of servers) {
      for (const a of agents) {
        for (const op of ops) {
          left -= 1
          if (left < 0) {
            tooLargeToCompare = true
            break outer
          }
          const call: HetznerCallAction = {
            action,
            ...(op.value === undefined ? {} : { operation: op.value }),
            targets: s.isOther === true || s.isUnresolved === true ? {} : { server: s.value },
            // Real lookup-failed Hetzner actions carry `unresolved: []` and `server: undefined`,
            // which hits `serverMatches`'s doubt branch instead of short-circuiting to deny.
            unresolved: [],
            ...(s.isUnresolved === true ? {} : { server: s.value }),
          }
          const b = evaluateActionWorkWith(hetznerPolicyRules, before, a.value, call)
          const n = evaluateActionWorkWith(hetznerPolicyRules, after, a.value, call)
          left -= b.work + n.work
          if (left < 0) {
            tooLargeToCompare = true
            break outer
          }
          if (b.decision.mode !== n.decision.mode) {
            const server = op.value !== undefined ? `${action}:${op.value}` : s.label
            const key = `${action}\0${server}\0${a.label}\0${b.decision.mode}\0${n.decision.mode}`
            if (!seenModes.has(key)) {
              seenModes.add(key)
              modes.push({
                action,
                server,
                agent: a.label,
                before: b.decision.mode,
                after: n.decision.mode,
                loosens: strictness[n.decision.mode] < strictness[b.decision.mode],
              })
            }
          }
        }
      }
    }
  }
  if (tooLargeToCompare) return { modes: [], tooLargeToCompare: true, grantCaps }
  modes.sort((x, y) => Number(y.loosens) - Number(x.loosens))
  return { modes, tooLargeToCompare: false, grantCaps }
}

export const hetznerDiffLoosens = (diff: HetznerPolicyDiff): boolean =>
  diff.tooLargeToCompare || diff.modes.some((m) => m.loosens) || diff.grantCaps.some((g) => g.loosens)

const formatCap = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

const serverLabelText = (server: string): string =>
  server === "(other)"
    ? "other servers"
    : server === "(unresolved)"
      ? "unresolved servers"
      : server.startsWith("api.call:")
        ? server
        : `server ${server}`

/** The diff as review lines, loosening first; a loosening to `allow` carries its action's loophole warning. */
export const hetznerChangeLines = (
  diff: HetznerPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((m) => {
      const where = [serverLabelText(m.server), ...(m.agent === "(other)" ? [] : [`machine ${m.agent}`])].join(", ")
      return {
        text: `${m.action} on ${where}: ${m.before} → ${m.after}`,
        loosens: m.loosens,
        loopholes: m.loosens && m.after === "allow" ? loopholesOf(hetznerPolicyRules, m.action) : [],
      }
    }),
    ...diff.grantCaps.map((g) => ({
      text: `grant cap for ${g.action}: ${formatCap(g.before)} → ${formatCap(g.after)}`,
      loosens: g.loosens,
      loopholes: [],
    })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

export type HetznerAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

export const hetznerAgentProposalIssue = (
  before: HetznerPolicy,
  after: HetznerPolicy,
  work: number = maxHetznerDiffWork,
): HetznerAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(hetznerActionNames, meta, before, after)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const diff = hetznerPolicyDiff(before, after, work)
  if (diff.tooLargeToCompare) return { _tag: "TooLarge" }
  for (const m of diff.modes) {
    if (m.loosens && m.after === "allow" && isHetznerHighImpact(m.action)) {
      return {
        _tag: "HighImpact",
        kind: "allow",
        change: `${m.action} on ${serverLabelText(m.server)} would become allow`,
      }
    }
  }
  return undefined
}

/**
 * Each allow rule `after` adds that widens nothing but whose action carries a
 * loophole warning: the rule in a few words and the warning. An action the
 * diff makes `allow` already shows its warning on its change line.
 */
export const hetznerRuleWarnings = (
  before: HetznerPolicy,
  after: HetznerPolicy,
  diff: HetznerPolicyDiff = hetznerPolicyDiff(before, after),
): ReadonlyArray<{ readonly change: string; readonly loophole: Loophole }> => {
  if (diff.tooLargeToCompare) return []
  const warned = new Set(diff.modes.filter((m) => m.loosens && m.after === "allow").map((m) => m.action))
  return after.rules
    .filter((rule) => rule.mode === "allow" && !before.rules.some((had) => sameJson(had, rule)))
    .flatMap((rule) =>
      loopholesOf(hetznerPolicyRules, rule.action)
        .filter(({ action }) => !warned.has(action))
        .map(({ action, loophole }) => ({ change: `${action} (${hetznerRuleText(rule)})`, loophole })),
    )
}

export const hetznerPolicyChangePresentation = (
  before: HetznerPolicy,
  after: HetznerPolicy,
  work: number = maxHetznerDiffWork,
): PolicyChangePresentation => {
  const diff = hetznerPolicyDiff(before, after, work)
  const lines = hetznerChangeLines(diff)
  const looseningLines = lines.filter((l) => l.loosens).map((l) => boundText(l.text, renderBounds.text))
  const tighteningCount = lines.filter((l) => !l.loosens).length
  const shown = looseningLines.slice(0, renderBounds.loosening)
  const loopholes: Array<{ readonly change: string; readonly loophole: Loophole }> = diff.tooLargeToCompare
    ? after.rules
        .filter((rule) => rule.mode === "allow" && !before.rules.some((had) => sameJson(had, rule)))
        .flatMap((rule) =>
          loopholesOf(hetznerPolicyRules, rule.action).map(({ loophole }) => ({
            change: `${rule.action}: allow`,
            loophole,
          })),
        )
    : diff.modes.flatMap((m) => {
        if (!m.loosens || m.after !== "allow") return []
        const lp = hetznerActions[m.action].loophole
        return lp === undefined ? [] : [{ change: `${m.action} on ${m.server}`, loophole: lp }]
      })
  return {
    summary: {
      loosens: hetznerDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: shown,
      loosening_omitted: Math.max(0, looseningLines.length - shown.length),
      tightening_count: tighteningCount,
    },
    loopholes,
    ruleWarnings: hetznerRuleWarnings(before, after, diff),
  }
}

// --- Proposals ---------------------------------------------------------------

export const HetznerPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: HetznerRule }),
  Schema.TaggedStruct("RemoveRule", { rule: HetznerRule }),
  Schema.TaggedStruct("SetGrantCap", { override: HetznerGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: HetznerActionNameSchema }),
])
export type HetznerPolicyEdit = typeof HetznerPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=hetzner`; a test checks that each one decodes. */
export const hetznerEditGuide: ReadonlyArray<GateEditGuideOf<HetznerPolicyEdit>> = ruleEditGuide<HetznerPolicyEdit>({
  gate: "hetzner",
  scope: "server is a server name: an exact value, prefix* or *",
  addRule: { _tag: "AddRule", rule: { action: "server.delete", server: "ci-*", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "server.create", server: "ci-*", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "server.delete", cap: { minutes: 15, uses: 5 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "server.delete" },
})

export const HetznerProposalChange = Schema.Array(HetznerPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

export const applyHetznerEdits = (policy: HetznerPolicy, edits: ReadonlyArray<HetznerPolicyEdit>): Result.Result<HetznerPolicy, EditConflict> => {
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
        const i = grantCaps.findIndex((o) => o.action === edit.action)
        if (i < 0) {
          return Result.fail(new EditConflict({ edit: index, message: `the grant cap override for ${edit.action} is not in the policy` }))
        }
        grantCaps.splice(i, 1)
        break
      }
    }
  }
  return Result.mapError(
    Schema.decodeUnknownResult(HetznerPolicy)({ ...policy, rules, grantCaps }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

export const hetznerEditText = (edit: HetznerPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${hetznerRuleText(edit.rule)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${formatCap(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

export const hetznerEditsWithoutEffect = (policy: HetznerPolicy, edits: ReadonlyArray<HetznerPolicyEdit>): ReadonlyArray<number> => {
  const out: Array<number> = []
  let current = policy
  for (const [index, edit] of edits.entries()) {
    const next = applyHetznerEdits(current, [edit])
    if (Result.isFailure(next)) continue
    const diff = hetznerPolicyDiff(current, next.success)
    if (!diff.tooLargeToCompare && diff.modes.length === 0 && diff.grantCaps.length === 0) out.push(index)
    current = next.success
  }
  return out
}

const hetznerShadows = makeShadowChecker(
  hetznerPolicyRules,
  [{ field: "server", read: (r) => r.server, rankIndex: 1 }, agentDimension<HetznerRule>()],
  hetznerRuleText,
)

export const hetznerShadowWarnings = hetznerShadows.shadowWarnings
export const hetznerShadowedAddedRules = hetznerShadows.shadowedAddedRules
