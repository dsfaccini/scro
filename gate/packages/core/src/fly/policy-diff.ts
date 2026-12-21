/**
 * The effective difference between two Fly policies: every (action,
 * cell) whose mode changes, loosening first, plus the grant caps. It is what
 * the policy page's review and the vault page's policy ceremony show, with
 * the loophole warnings of each loosening that makes an action carrying one
 * `allow`.
 *
 * As the Google Cloud diff does (`../gcp/policy-diff.ts`), it evaluates both
 * policies on sampled facts (`flyFactsRules`) rather than comparing
 * rule text. Per dimension a pattern is exact or `prefix*`, so one sample per
 * pattern covers every value: the exact value; for `prefix*`, the prefix plus
 * a character no longer pattern has there; `(other)`, a value no pattern
 * names; `(unknown)`, a value the facts cannot tell; `(none)`, a target the
 * action does not name.
 *
 * Each action is compared only where a rule one policy has and the other
 * lacks can match. The comparison stops at `maxFlyDiffWork`; a diff
 * that would take more is `tooLargeToCompare` and counts as loosening.
 */
import { raisedGrantCapIssue } from "../policy"
import { capWithin, type GrantCap } from "../grant"
import type { PolicyChangePresentation } from "../gate-module"
import { revealInvisible } from "../intent-schema"
import type { Mode } from "../mode"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { type FlyActionName, flyActionNames, flyActions, isFlyHighImpact } from "./actions"
import {
  type FlyFactKey,
  type FlyFactsAction,
  flyFactsRules,
  flyGrantCapFor,
  flyOtherAction,
  flyPolicyRules,
  type FlyPolicy,
  type FlyRule,
  type FlyRuleFacts,
} from "./policy"

export const maxFlyDiffWork = 250_000

export type FlyDiffDimension = "agent" | "org" | "app" | "resource"

export interface FlyModeChange {
  readonly action: string
  readonly where: Readonly<Partial<Record<FlyDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface FlyGrantCapChange {
  readonly action: FlyActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface FlyPolicyDiff {
  readonly modes: ReadonlyArray<FlyModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<FlyGrantCapChange>
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }
const other = "(other)"
const unknown = "(unknown)"
const none = "(none)"

/** One sample of one dimension: a value, doubt, or none. */
interface Cell {
  readonly label: string
  readonly value: { readonly _tag: "Value"; readonly value: string } | { readonly _tag: "Unknown" } | { readonly _tag: "None" }
}

const valueCell = (label: string, value: string): Cell => ({ label, value: { _tag: "Value", value } })
const unknownCell: Cell = { label: unknown, value: { _tag: "Unknown" } }
const noneCell: Cell = { label: none, value: { _tag: "None" } }

const sampleChars = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz/ABCDEFGHIJKLMNOPQRSTUVWXYZ"]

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

const globCells = (patterns: ReadonlyArray<string>): ReadonlyArray<Cell> | undefined => {
  const named = [...new Set(patterns.filter((p) => p !== "*"))]
  const cells: Array<Cell> = []
  for (const p of named) {
    if (!p.endsWith("*")) {
      cells.push(valueCell(p, p))
      continue
    }
    const value = distinguishing(p.slice(0, -1), named)
    if (value === undefined) return undefined
    cells.push(valueCell(p, value))
  }
  const rest = distinguishing("", named)
  return rest === undefined ? undefined : [...cells, valueCell(other, rest)]
}

interface Dimension {
  readonly name: FlyDiffDimension
  readonly cells: ReadonlyArray<Cell>
}

const read = (rule: FlyRule, name: FlyDiffDimension): string | undefined => {
  switch (name) {
    case "agent":
      return rule.when?.agent?.toLowerCase()
    case "org":
    case "app":
    case "resource":
      return rule[name]
  }
}

const patternsOf = (rules: ReadonlyArray<FlyRule>, name: FlyDiffDimension): ReadonlyArray<string> =>
  rules.flatMap((rule) => {
    const p = read(rule, name)
    return p === undefined || p === "*" ? [] : [p]
  })

const dimensions = (rules: ReadonlyArray<FlyRule>): ReadonlyArray<Dimension> | undefined => {
  const dims: Array<Dimension> = []
  for (const name of ["agent", "org", "app", "resource"] satisfies ReadonlyArray<FlyDiffDimension>) {
    const patterns = patternsOf(rules, name)
    if (patterns.length === 0) continue
    const cells = globCells(patterns)
    if (cells === undefined) return undefined
    dims.push({ name, cells: name === "agent" ? cells : [...cells, unknownCell, noneCell] })
  }
  return dims
}

const sampleFacts = (dims: ReadonlyArray<Dimension>, cells: ReadonlyArray<Cell>): { readonly agentId: string; readonly facts: FlyRuleFacts } => {
  let agentId = "agent"
  const values: Record<"org" | "app" | "resource", ReadonlyArray<string>> = {
    org: ["sample-org"],
    app: ["sample-app"],
    resource: ["sample/resource"],
  }
  const doubt: Array<FlyFactKey> = []
  dims.forEach((dim, i) => {
    const cell = cells[i]
    if (cell === undefined) return
    const { value } = cell
    if (dim.name === "agent") {
      if (value._tag === "Value") agentId = value.value
      return
    }
    if (value._tag === "Value") values[dim.name] = [value.value]
    else if (value._tag === "Unknown") doubt.push(dim.name)
    else values[dim.name] = []
  })
  return { agentId, facts: { org: values.org, app: values.app, resource: values.resource, unknown: doubt } }
}

/** Whether `rule`'s pattern on `dim` can match `cell`: doubt and none stay possible. */
const compatible = (rule: FlyRule, dim: Dimension, cell: Cell): boolean => {
  const pattern = read(rule, dim.name)
  if (pattern === undefined || pattern === "*" || cell.value._tag !== "Value") return true
  return pattern.endsWith("*") ? cell.value.value.startsWith(pattern.slice(0, -1)) : cell.value.value === pattern
}

const otherName: FlyActionName = "write.other"

const subjects = (rules: ReadonlyArray<FlyRule>): ReadonlyArray<{ readonly action: FlyActionName; readonly operation?: string; readonly label: string }> => {
  const operations = [
    ...new Set(rules.flatMap((r) => (r.action.startsWith(`${flyOtherAction}:`) ? [r.action.slice(flyOtherAction.length + 1)] : []))),
  ].sort()
  return [
    ...flyActionNames
      .filter((name) => !flyActions[name].locked)
      .map((action) => (action === flyOtherAction ? { action, operation: "", label: action } : { action, label: action })),
    ...operations.map((operation) => ({ action: otherName, operation, label: `${flyOtherAction}:${operation}` })),
  ]
}

const ruleKey = (rule: FlyRule): string => JSON.stringify(rule)

const counts = (rules: ReadonlyArray<FlyRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const changedRules = (a: ReadonlyArray<FlyRule>, b: ReadonlyArray<FlyRule>): ReadonlyArray<FlyRule> => {
  const ca = counts(a)
  const cb = counts(b)
  return [...a, ...b].filter((r, i, all) => ca.get(ruleKey(r)) !== cb.get(ruleKey(r)) && all.findIndex((x) => ruleKey(x) === ruleKey(r)) === i)
}

export const diffFlyModes = (
  before: FlyPolicy,
  after: FlyPolicy,
  work: number = maxFlyDiffWork,
): ReadonlyArray<FlyModeChange> | undefined => {
  let left = work
  const changes = new Map<string, FlyModeChange>()
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: FlyRule) => actionPatternMatches(flyOtherAction, r.action, subject.action, subject.operation)
    const was = before.rules.filter(matches)
    const now = after.rules.filter(matches)
    const changed = changedRules(was, now)
    if (changed.length === 0) continue
    const dims = dimensions([...was, ...now])
    if (dims === undefined) return undefined
    const seen = new Set<string>()
    for (const rule of changed) {
      let combos: ReadonlyArray<ReadonlyArray<Cell>> = [[]]
      for (const dim of dims) {
        const cells = dim.cells.filter((cell) => compatible(rule, dim, cell))
        combos = combos.flatMap((combo) => cells.map((cell) => [...combo, cell]))
        left -= combos.length
        if (left < 0) return undefined
      }
      for (const combo of combos) {
        const key = combo.map((c) => c.label).join("\u0000")
        if (seen.has(key)) continue
        seen.add(key)
        const sample = sampleFacts(dims, combo)
        const action: FlyFactsAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          unresolved: [],
          facts: sample.facts,
        }
        const b = evaluateActionWorkWith(flyFactsRules, before, sample.agentId, action)
        const a = evaluateActionWorkWith(flyFactsRules, after, sample.agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        const where: Partial<Record<FlyDiffDimension, string>> = {}
        dims.forEach((dim, i) => {
          const cell = combo[i]
          if (cell !== undefined) where[dim.name] = cell.label
        })
        const change: FlyModeChange = {
          action: subject.label,
          where,
          before: b.decision.mode,
          after: a.decision.mode,
          loosens: strictness[a.decision.mode] < strictness[b.decision.mode],
        }
        changes.set(JSON.stringify(change), change)
      }
    }
  }
  return [...changes.values()].toSorted((x, y) => Number(y.loosens) - Number(x.loosens))
}

export const diffFlyGrantCaps = (before: FlyPolicy, after: FlyPolicy): ReadonlyArray<FlyGrantCapChange> =>
  flyActionNames.flatMap((action) => {
    const b = flyGrantCapFor(before, action)
    const a = flyGrantCapFor(after, action)
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

export const flyPolicyDiff = (before: FlyPolicy, after: FlyPolicy, work: number = maxFlyDiffWork): FlyPolicyDiff => {
  const modes = diffFlyModes(before, after, work)
  return { modes: modes ?? [], tooLargeToCompare: modes === undefined, grantCaps: diffFlyGrantCaps(before, after) }
}

export const flyDiffLoosens = (diff: FlyPolicyDiff): boolean =>
  diff.tooLargeToCompare || [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

const dimensionWords: ReadonlyArray<readonly [FlyDiffDimension, string]> = [
  ["agent", "agent"],
  ["org", "org"],
  ["app", "app"],
  ["resource", "resource"],
]

/** `machine.write (app you-proxy): ask → allow`. */
export const flyModeChangeText = (change: FlyModeChange): string => {
  const where = dimensionWords.flatMap(([dim, word]) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${word} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}: ${change.before} → ${change.after}`
}

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const flyChangeLines = (
  diff: FlyPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((c) => ({
      text: flyModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(flyPolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({ text: `${c.action} grant cap: ${capText(c.before)} → ${capText(c.after)}`, loosens: c.loosens, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

const addedRules = (baseline: FlyPolicy, next: FlyPolicy): ReadonlyArray<FlyRule> => {
  const had = counts(baseline.rules)
  return next.rules.filter((r) => {
    const n = had.get(ruleKey(r)) ?? 0
    if (n > 0) had.set(ruleKey(r), n - 1)
    return n === 0
  })
}

export const flyPolicyChange = (baseline: FlyPolicy, next: FlyPolicy): PolicyChangePresentation => {
  const diff = flyPolicyDiff(baseline, next)
  const lines = flyChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: flyDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? addedRules(baseline, next)
          .filter((rule) => rule.mode === "allow")
          .flatMap((rule) => loopholesOf(flyPolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: [],
  }
}

export type FlyAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

/**
 * Flags a raised grant cap (`grant-cap`, owner-only), a high-impact action
 * (§8.5, H), a `deny` row or a locked one becoming `allow` from `inForce` to
 * `proposed`, or `TooLarge` past the diff budget.
 */
export const flyAgentProposalIssue = (
  inForce: FlyPolicy,
  proposed: FlyPolicy,
  work: number = maxFlyDiffWork,
): FlyAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(flyActionNames, (name) => flyActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffFlyModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const name = (label: string): FlyActionName | undefined => flyActionNames.find((n) => n === label || label.startsWith(`${n}:`))
  const allowed = modes.find((c) => {
    const action = name(c.action)
    return c.after === "allow" && action !== undefined && isFlyHighImpact(action)
  })
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${flyModeChangeText(allowed)} would become allow` }
}
