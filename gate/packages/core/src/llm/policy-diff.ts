/**
 * Effective diff between two direct LLM policies (`decisions/llm-gate.md`),
 * folding `payloadVisibility` reduction (`full -> summary -> redacted`,
 * `loosens: true`) into `llmDiffLoosens`.
 */
import type { PolicyChangePresentation } from "../gate-module"
import { capWithin, type GrantCap } from "../grant"
import { revealInvisible } from "../intent-schema"
import { normalizePayloadVisibility, type PayloadVisibility, payloadVisibilityLoosens } from "../llm-payload"
import type { Mode } from "../mode"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf, raisedGrantCapIssue } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { isLlmHighImpact, type LlmActionName, llmActionNames, llmActions } from "./actions"
import { type LlmProvider, llmProviders } from "./model"
import {
  type LlmFactsAction,
  llmFactsRules,
  llmGrantCapFor,
  llmOtherAction,
  llmPayloadVisibilityOf,
  type LlmPolicy,
  llmPolicyRules,
  type LlmRule,
} from "./policy"

export const maxLlmDiffWork = 250_000

export type LlmDiffDimension = "agent" | "provider" | "model"

export interface LlmModeChange {
  readonly action: string
  readonly where: Readonly<Partial<Record<LlmDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface LlmGrantCapChange {
  readonly action: LlmActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface LlmVisibilityChange {
  readonly before: PayloadVisibility
  readonly after: PayloadVisibility
  readonly loosens: boolean
}

export interface LlmPolicyDiff {
  readonly modes: ReadonlyArray<LlmModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<LlmGrantCapChange>
  readonly visibility: LlmVisibilityChange | null
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }
const other = "(other)"
const unknown = "(unknown)"

interface Cell {
  readonly label: string
  readonly value: { readonly _tag: "Value"; readonly value: string } | { readonly _tag: "Unknown" }
}

const valueCell = (label: string, value: string): Cell => ({ label, value: { _tag: "Value", value } })
const unknownCell: Cell = { label: unknown, value: { _tag: "Unknown" } }

const sampleChars = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz/ABCDEFGHIJKLMNOPQRSTUVWXYZ"]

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
  readonly name: LlmDiffDimension
  readonly cells: ReadonlyArray<Cell>
}

const read = (rule: LlmRule, name: LlmDiffDimension): string | undefined => {
  switch (name) {
    case "agent":
      return rule.when?.agent?.toLowerCase()
    case "provider":
      return rule.provider
    case "model":
      return rule.model
  }
}

const patternsOf = (rules: ReadonlyArray<LlmRule>, name: LlmDiffDimension): ReadonlyArray<string> =>
  rules.flatMap((rule) => {
    const p = read(rule, name)
    return p === undefined || p === "*" ? [] : [p]
  })

const dimensions = (rules: ReadonlyArray<LlmRule>): ReadonlyArray<Dimension> | undefined => {
  const dims: Array<Dimension> = []
  for (const name of ["agent", "provider", "model"] satisfies ReadonlyArray<LlmDiffDimension>) {
    const patterns = patternsOf(rules, name)
    if (patterns.length === 0) continue
    if (name === "provider") {
      dims.push({ name, cells: llmProviders.map((p) => valueCell(p, p)) })
      continue
    }
    const cells = globCells(patterns)
    if (cells === undefined) return undefined
    dims.push({ name, cells: name === "model" ? [...cells, unknownCell] : cells })
  }
  return dims
}

const compatible = (rule: LlmRule, dim: Dimension, cell: Cell): boolean => {
  const pattern = read(rule, dim.name)
  if (pattern === undefined || pattern === "*" || cell.value._tag !== "Value") return true
  return pattern.endsWith("*") ? cell.value.value.startsWith(pattern.slice(0, -1)) : cell.value.value === pattern
}

const otherName: LlmActionName = "llm.other"

const subjects = (rules: ReadonlyArray<LlmRule>): ReadonlyArray<{ readonly action: LlmActionName; readonly operation?: string; readonly label: string }> => {
  const operations = [
    ...new Set(rules.flatMap((r) => (r.action.startsWith(`${llmOtherAction}:`) ? [r.action.slice(llmOtherAction.length + 1)] : []))),
  ].sort()
  return [
    ...llmActionNames
      .filter((name) => !llmActions[name].locked)
      .map((action) => (action === llmOtherAction ? { action, operation: "", label: action } : { action, label: action })),
    ...operations.map((operation) => ({ action: otherName, operation, label: `${llmOtherAction}:${operation}` })),
  ]
}

const ruleKey = (rule: LlmRule): string => JSON.stringify(rule)

const counts = (rules: ReadonlyArray<LlmRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const changedRules = (a: ReadonlyArray<LlmRule>, b: ReadonlyArray<LlmRule>): ReadonlyArray<LlmRule> => {
  const ca = counts(a)
  const cb = counts(b)
  return [...a, ...b].filter((r, i, all) => ca.get(ruleKey(r)) !== cb.get(ruleKey(r)) && all.findIndex((x) => ruleKey(x) === ruleKey(r)) === i)
}

export const diffLlmModes = (
  before: LlmPolicy,
  after: LlmPolicy,
  work: number = maxLlmDiffWork,
): ReadonlyArray<LlmModeChange> | undefined => {
  let left = work
  const changes = new Map<string, LlmModeChange>()
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: LlmRule) => actionPatternMatches(llmOtherAction, r.action, subject.action, subject.operation)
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
        let agentId = "agent"
        let provider: LlmProvider = "openai"
        let model: string | undefined = "sample-model"
        let unknownModel = false
        const where: Partial<Record<LlmDiffDimension, string>> = {}
        dims.forEach((dim, i) => {
          const cell = combo[i]
          if (cell === undefined) return
          where[dim.name] = cell.label
          if (dim.name === "agent" && cell.value._tag === "Value") agentId = cell.value.value
          if (dim.name === "provider" && cell.value._tag === "Value") {
            const p = llmProviders.find((cand) => cand === cell.label)
            if (p !== undefined) provider = p
          }
          if (dim.name === "model") {
            if (cell.value._tag === "Unknown") {
              model = undefined
              unknownModel = true
            } else {
              model = cell.value.value
            }
          }
        })
        const action: LlmFactsAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          unresolved: [],
          facts: { provider, model, unknownModel },
        }
        const b = evaluateActionWorkWith(llmFactsRules, before, agentId, action)
        const a = evaluateActionWorkWith(llmFactsRules, after, agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        const change: LlmModeChange = {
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

export const diffLlmGrantCaps = (before: LlmPolicy, after: LlmPolicy): ReadonlyArray<LlmGrantCapChange> =>
  llmActionNames.flatMap((action) => {
    const b = llmGrantCapFor(before, action)
    const a = llmGrantCapFor(after, action)
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

export const diffLlmVisibility = (before: LlmPolicy, after: LlmPolicy): LlmVisibilityChange | null => {
  const b = llmPayloadVisibilityOf(before)
  const a = llmPayloadVisibilityOf(after)
  if (normalizePayloadVisibility(b, "llm") === normalizePayloadVisibility(a, "llm")) return null
  return { before: b, after: a, loosens: payloadVisibilityLoosens(b, a, "llm") }
}

export const llmPolicyDiff = (before: LlmPolicy, after: LlmPolicy, work: number = maxLlmDiffWork): LlmPolicyDiff => {
  const modes = diffLlmModes(before, after, work)
  return {
    modes: modes ?? [],
    tooLargeToCompare: modes === undefined,
    grantCaps: diffLlmGrantCaps(before, after),
    visibility: diffLlmVisibility(before, after),
  }
}

export const llmDiffLoosens = (diff: LlmPolicyDiff): boolean =>
  diff.tooLargeToCompare ||
  (diff.visibility?.loosens ?? false) ||
  [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

const dimensionWords: ReadonlyArray<readonly [LlmDiffDimension, string]> = [
  ["agent", "agent"],
  ["provider", "provider"],
  ["model", "model"],
]

export const llmModeChangeText = (change: LlmModeChange): string => {
  const where = dimensionWords.flatMap(([dim, word]) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${word} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}: ${change.before} → ${change.after}`
}

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const llmChangeLines = (
  diff: LlmPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...(diff.visibility === null
      ? []
      : [
          {
            text: `payloadVisibility: ${diff.visibility.before} → ${diff.visibility.after}${diff.visibility.loosens ? " (approvers see less request text)" : ""}`,
            loosens: diff.visibility.loosens,
            loopholes: [],
          },
        ]),
    ...diff.modes.map((c) => ({
      text: llmModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(llmPolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({
      text: `${c.action} grant cap: ${capText(c.before)} → ${capText(c.after)}`,
      loosens: c.loosens,
      loopholes: [],
    })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

const addedRules = (baseline: LlmPolicy, next: LlmPolicy): ReadonlyArray<LlmRule> => {
  const had = counts(baseline.rules)
  return next.rules.filter((r) => {
    const n = had.get(ruleKey(r)) ?? 0
    if (n > 0) had.set(ruleKey(r), n - 1)
    return n === 0
  })
}

export const llmPolicyChange = (baseline: LlmPolicy, next: LlmPolicy): PolicyChangePresentation => {
  const diff = llmPolicyDiff(baseline, next)
  const lines = llmChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: llmDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? addedRules(baseline, next)
          .filter((rule) => rule.mode === "allow")
          .flatMap((rule) => loopholesOf(llmPolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: [],
  }
}

export type LlmAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

export const llmAgentProposalIssue = (
  inForce: LlmPolicy,
  proposed: LlmPolicy,
  work: number = maxLlmDiffWork,
): LlmAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(llmActionNames, (name) => llmActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffLlmModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const name = (label: string): LlmActionName | undefined => llmActionNames.find((n) => n === label || label.startsWith(`${n}:`))
  const allowed = modes.find((c) => {
    const action = name(c.action)
    return c.after === "allow" && action !== undefined && isLlmHighImpact(action)
  })
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${llmModeChangeText(allowed)} would become allow` }
}
