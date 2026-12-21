/**
 * The effective difference between two Railway policies: every (action,
 * cell) whose mode changes, loosening first, plus the grant caps. It is what
 * the policy page's review and the vault page's policy ceremony show, with
 * the loophole warnings of each loosening that makes an action carrying one
 * `allow`.
 *
 * As the Cloudflare diff does (`../cloudflare/policy-diff.ts`), it
 * evaluates both policies on sampled facts (`railwayFactsRules`) rather than
 * comparing rule text. Per dimension a pattern is exact or `prefix*`, so one
 * sample per pattern covers every value: the exact value; for `prefix*`, the
 * prefix plus a character no longer pattern has there; `(other)`, a value no
 * pattern names; `(unknown)`, a target the lookups cannot name; `(none)`, a
 * target the action does not act within; and for an environment or a
 * service, `(every)`, an action on every one.
 *
 * Each action is compared only where a rule one policy has and the other
 * lacks can match. The comparison stops at `maxRailwayDiffWork`; a diff that
 * would take more is `tooLargeToCompare` and counts as loosening.
 */
import { raisedGrantCapIssue } from "../policy"
import { capWithin, type GrantCap } from "../grant"
import type { PolicyChangePresentation } from "../gate-module"
import { revealInvisible } from "../intent-schema"
import type { Mode } from "../mode"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { isRailwayHighImpact, type RailwayActionName, railwayActionNames, railwayActions } from "./actions"
import {
  type RailwayFactKey,
  type RailwayFactsAction,
  railwayFactsRules,
  railwayGrantCapFor,
  railwayOtherAction,
  railwayPolicyRules,
  type RailwayPolicy,
  type RailwayRule,
  type RailwayRuleFacts,
} from "./policy"

export const maxRailwayDiffWork = 250_000

export type RailwayDiffDimension = "agent" | RailwayFactKey

export interface RailwayModeChange {
  readonly action: string
  readonly where: Readonly<Partial<Record<RailwayDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface RailwayGrantCapChange {
  readonly action: RailwayActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface RailwayPolicyDiff {
  readonly modes: ReadonlyArray<RailwayModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<RailwayGrantCapChange>
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

/** One sample of one dimension: the fact's value, `undefined` for doubt. */
interface Cell {
  readonly label: string
  readonly value: string | undefined
}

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
      cells.push({ label: p, value: p })
      continue
    }
    const value = distinguishing(p.slice(0, -1), named)
    if (value === undefined) return undefined
    cells.push({ label: p, value })
  }
  const rest = distinguishing("", named)
  return rest === undefined ? undefined : [...cells, { label: "(other)", value: rest }]
}

interface Dimension {
  readonly name: RailwayDiffDimension
  readonly cells: ReadonlyArray<Cell>
}

const read = (rule: RailwayRule, name: RailwayDiffDimension): string | undefined => (name === "agent" ? rule.when?.agent?.toLowerCase() : rule[name])

const patternsOf = (rules: ReadonlyArray<RailwayRule>, name: RailwayDiffDimension): ReadonlyArray<string> =>
  rules.flatMap((rule) => {
    const p = read(rule, name)
    return p === undefined || p === "*" ? [] : [p]
  })

const dimensionNames: ReadonlyArray<RailwayDiffDimension> = ["agent", "workspace", "project", "environment", "service", "resource"]

const dimensions = (rules: ReadonlyArray<RailwayRule>): ReadonlyArray<Dimension> | undefined => {
  const dims: Array<Dimension> = []
  for (const name of dimensionNames) {
    const patterns = patternsOf(rules, name)
    if (patterns.length === 0) continue
    const cells = globCells(patterns)
    if (cells === undefined) return undefined
    const every: ReadonlyArray<Cell> = name === "environment" || name === "service" ? [{ label: "(every)", value: "*" }] : []
    dims.push({ name, cells: name === "agent" ? cells : [...cells, { label: "(unknown)", value: undefined }, { label: "(none)", value: "" }, ...every] })
  }
  return dims
}

const sampleFacts = (dims: ReadonlyArray<Dimension>, cells: ReadonlyArray<Cell>): { readonly agentId: string; readonly facts: RailwayRuleFacts } => {
  let agentId = "agent"
  const facts: Record<RailwayFactKey, string | undefined> = {
    workspace: "sample-workspace",
    project: "sample-project",
    environment: "sample-environment",
    service: "sample-service",
    resource: "sample/resource",
  }
  dims.forEach((dim, i) => {
    const cell = cells[i]
    if (cell === undefined) return
    if (dim.name === "agent") agentId = cell.value ?? agentId
    else facts[dim.name] = cell.value
  })
  return { agentId, facts }
}

/** Whether `rule`'s pattern on `dim` can match `cell`: doubt, none and every stay possible. */
const compatible = (rule: RailwayRule, dim: Dimension, cell: Cell): boolean => {
  const pattern = read(rule, dim.name)
  if (pattern === undefined || pattern === "*" || cell.value === undefined || cell.value === "" || cell.value === "*") return true
  return pattern.endsWith("*") ? cell.value.startsWith(pattern.slice(0, -1)) : cell.value === pattern
}

const otherName: RailwayActionName = "write.other"

const subjects = (rules: ReadonlyArray<RailwayRule>): ReadonlyArray<{ readonly action: RailwayActionName; readonly operation?: string; readonly label: string }> => {
  const operations = [...new Set(rules.flatMap((r) => (r.action.startsWith(`${railwayOtherAction}:`) ? [r.action.slice(railwayOtherAction.length + 1)] : [])))].sort()
  return [
    ...railwayActionNames
      .filter((name) => !railwayActions[name].locked)
      .map((action) => (action === railwayOtherAction ? { action, operation: "", label: action } : { action, label: action })),
    ...operations.map((operation) => ({ action: otherName, operation, label: `${railwayOtherAction}:${operation}` })),
  ]
}

const ruleKey = (rule: RailwayRule): string => JSON.stringify(rule)

const counts = (rules: ReadonlyArray<RailwayRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const changedRules = (a: ReadonlyArray<RailwayRule>, b: ReadonlyArray<RailwayRule>): ReadonlyArray<RailwayRule> => {
  const ca = counts(a)
  const cb = counts(b)
  return [...a, ...b].filter((r, i, all) => ca.get(ruleKey(r)) !== cb.get(ruleKey(r)) && all.findIndex((x) => ruleKey(x) === ruleKey(r)) === i)
}

export const diffRailwayModes = (before: RailwayPolicy, after: RailwayPolicy, work: number = maxRailwayDiffWork): ReadonlyArray<RailwayModeChange> | undefined => {
  let left = work
  const changes = new Map<string, RailwayModeChange>()
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: RailwayRule) => actionPatternMatches(railwayOtherAction, r.action, subject.action, subject.operation)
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
        const action: RailwayFactsAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          unresolved: [],
          facts: sample.facts,
        }
        const b = evaluateActionWorkWith(railwayFactsRules, before, sample.agentId, action)
        const a = evaluateActionWorkWith(railwayFactsRules, after, sample.agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        const where: Partial<Record<RailwayDiffDimension, string>> = {}
        dims.forEach((dim, i) => {
          const cell = combo[i]
          if (cell !== undefined) where[dim.name] = cell.label
        })
        const change: RailwayModeChange = {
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

export const diffRailwayGrantCaps = (before: RailwayPolicy, after: RailwayPolicy): ReadonlyArray<RailwayGrantCapChange> =>
  railwayActionNames.flatMap((action) => {
    const b = railwayGrantCapFor(before, action)
    const a = railwayGrantCapFor(after, action)
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

export const railwayPolicyDiff = (before: RailwayPolicy, after: RailwayPolicy, work: number = maxRailwayDiffWork): RailwayPolicyDiff => {
  const modes = diffRailwayModes(before, after, work)
  return { modes: modes ?? [], tooLargeToCompare: modes === undefined, grantCaps: diffRailwayGrantCaps(before, after) }
}

export const railwayDiffLoosens = (diff: RailwayPolicyDiff): boolean => diff.tooLargeToCompare || [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

/** `variable.write (environment 0b1c…, service (every)): ask → allow`. */
export const railwayModeChangeText = (change: RailwayModeChange): string => {
  const where = dimensionNames.flatMap((dim) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${dim} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}: ${change.before} → ${change.after}`
}

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const railwayChangeLines = (
  diff: RailwayPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((c) => ({
      text: railwayModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(railwayPolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({ text: `${c.action} grant cap: ${capText(c.before)} → ${capText(c.after)}`, loosens: c.loosens, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

const addedRules = (baseline: RailwayPolicy, next: RailwayPolicy): ReadonlyArray<RailwayRule> => {
  const had = counts(baseline.rules)
  return next.rules.filter((r) => {
    const n = had.get(ruleKey(r)) ?? 0
    if (n > 0) had.set(ruleKey(r), n - 1)
    return n === 0
  })
}

export const railwayPolicyChange = (baseline: RailwayPolicy, next: RailwayPolicy): PolicyChangePresentation => {
  const diff = railwayPolicyDiff(baseline, next)
  const lines = railwayChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: railwayDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? addedRules(baseline, next)
          .filter((rule) => rule.mode === "allow")
          .flatMap((rule) => loopholesOf(railwayPolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: [],
  }
}

export type RailwayAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

/**
 * Flags a raised grant cap (`grant-cap`, owner-only), a high-impact action
 * (§8.5, H), a `deny` row or a locked one becoming `allow` from `inForce` to
 * `proposed`, or `TooLarge` past the diff budget.
 */
export const railwayAgentProposalIssue = (inForce: RailwayPolicy, proposed: RailwayPolicy, work: number = maxRailwayDiffWork): RailwayAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(railwayActionNames, (name) => railwayActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffRailwayModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const name = (label: string): RailwayActionName | undefined => railwayActionNames.find((n) => n === label || label.startsWith(`${n}:`))
  const allowed = modes.find((c) => {
    const action = name(c.action)
    return c.after === "allow" && action !== undefined && isRailwayHighImpact(action)
  })
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${railwayModeChangeText(allowed)} would become allow` }
}
