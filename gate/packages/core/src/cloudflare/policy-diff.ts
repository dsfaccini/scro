/**
 * The effective difference between two Cloudflare policies: every (action,
 * cell) whose mode changes, loosening first, plus the grant caps. It is what
 * the policy page's review and the vault page's policy ceremony show, with
 * the loophole warnings of each loosening that makes an action carrying one
 * `allow`.
 *
 * As the Google Cloud diff does (`../gcp/policy-diff.ts`), it evaluates both
 * policies on sampled facts (`cloudflareFactsRules`) rather than comparing
 * rule text. Per dimension a pattern is exact or `prefix*`, so one sample per
 * pattern covers every value: the exact value; for `prefix*`, the prefix plus
 * a character no longer pattern has there; `(other)`, a value no pattern
 * names; `(unknown)`, a value the facts cannot tell; `(none)`, a target or a
 * condition the action does not name. `secretBindings` samples `true` and
 * `false`. A sampled action names one value per dimension, so a DNS write by
 * id's two names compare as each one alone.
 *
 * Each action is compared only where a rule one policy has and the other
 * lacks can match. The comparison stops at `maxCloudflareDiffWork`; a diff
 * that would take more is `tooLargeToCompare` and counts as loosening.
 */
import { raisedGrantCapIssue } from "../policy"
import { capWithin, type GrantCap } from "../grant"
import type { PolicyChangePresentation } from "../gate-module"
import { revealInvisible } from "../intent-schema"
import type { Mode } from "../mode"
import { globMatches } from "../pattern"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { type CloudflareActionName, cloudflareActionNames, cloudflareActions, type CloudflareConditionKey, isCloudflareHighImpact } from "./actions"
import {
  type CloudflareFactKey,
  type CloudflareFactsAction,
  cloudflareFactsRules,
  cloudflareGrantCapFor,
  cloudflareOtherAction,
  cloudflarePolicyRules,
  type CloudflarePolicy,
  type CloudflareRule,
  type CloudflareRuleFacts,
} from "./policy"

export const maxCloudflareDiffWork = 250_000

export type CloudflareDiffDimension = "agent" | "account" | "zone" | "resource" | "recordType" | "secretBindings"

export interface CloudflareModeChange {
  readonly action: string
  readonly where: Readonly<Partial<Record<CloudflareDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface CloudflareGrantCapChange {
  readonly action: CloudflareActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface CloudflarePolicyDiff {
  readonly modes: ReadonlyArray<CloudflareModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<CloudflareGrantCapChange>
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
  readonly name: CloudflareDiffDimension
  readonly cells: ReadonlyArray<Cell>
}

const read = (rule: CloudflareRule, name: CloudflareDiffDimension): string | undefined => {
  switch (name) {
    case "agent":
      return rule.when?.agent?.toLowerCase()
    case "account":
    case "zone":
    case "resource":
      return rule[name]
    case "recordType":
      return rule.when?.recordType
    case "secretBindings":
      return rule.when?.secretBindings === undefined ? undefined : String(rule.when.secretBindings)
  }
}

const patternsOf = (rules: ReadonlyArray<CloudflareRule>, name: CloudflareDiffDimension): ReadonlyArray<string> =>
  rules.flatMap((rule) => {
    const p = read(rule, name)
    return p === undefined || p === "*" ? [] : [p]
  })

const dimensions = (rules: ReadonlyArray<CloudflareRule>): ReadonlyArray<Dimension> | undefined => {
  const dims: Array<Dimension> = []
  for (const name of ["agent", "account", "zone", "resource", "recordType"] satisfies ReadonlyArray<CloudflareDiffDimension>) {
    const patterns = patternsOf(rules, name)
    if (patterns.length === 0) continue
    const cells = globCells(patterns)
    if (cells === undefined) return undefined
    dims.push({ name, cells: name === "agent" ? cells : [...cells, unknownCell, noneCell] })
  }
  if (patternsOf(rules, "secretBindings").length > 0) {
    dims.push({ name: "secretBindings", cells: [valueCell("true", "true"), valueCell("false", "false"), unknownCell, noneCell] })
  }
  return dims
}

/**
 * Evaluates `policy` directly over every cell for `subjects` with `account`
 * pinned to `[account]` and all remaining dimensions (`agent`, `zone`,
 * `resource`, `recordType`, `secretBindings`) sampled from rules matching each
 * subject on `account`. Returns `true` only if every evaluated cell returns
 * `decision.mode === "allow"`; fails closed to `false` on work-budget
 * exhaustion or unsampleable globs.
 */
export const cloudflareAllCellsAllowOnAccount = (
  policy: CloudflarePolicy,
  account: string,
  targetSubjects: ReadonlyArray<{ readonly action: CloudflareActionName; readonly operation?: string }>,
  work: number = maxCloudflareDiffWork,
): boolean => {
  let left = work
  for (const subject of targetSubjects) {
    const relevant = policy.rules.filter(
      (r) =>
        actionPatternMatches(cloudflareOtherAction, r.action, subject.action, subject.operation) &&
        (r.account === undefined || r.account === "*" || globMatches(r.account, account)),
    )
    const dims: Array<Dimension> = []
    for (const name of ["agent", "zone", "resource", "recordType"] satisfies ReadonlyArray<CloudflareDiffDimension>) {
      const patterns = patternsOf(relevant, name)
      if (patterns.length === 0) continue
      const cells = globCells(patterns)
      if (cells === undefined) return false
      dims.push({ name, cells: name === "agent" ? cells : [...cells, unknownCell, noneCell] })
    }
    if (patternsOf(relevant, "secretBindings").length > 0) {
      dims.push({ name: "secretBindings", cells: [valueCell("true", "true"), valueCell("false", "false"), unknownCell, noneCell] })
    }
    let combos: ReadonlyArray<ReadonlyArray<Cell>> = [[]]
    for (const dim of dims) {
      if (combos.length * dim.cells.length > left) return false
      combos = combos.flatMap((combo) => dim.cells.map((cell) => [...combo, cell]))
      left -= combos.length
      if (left < 0) return false
    }
    for (const combo of combos) {
      const sample = sampleFacts(dims, combo)
      const action: CloudflareFactsAction = {
        action: subject.action,
        ...(subject.operation === undefined ? {} : { operation: subject.operation }),
        unresolved: [],
        facts: { ...sample.facts, account: [account] },
      }
      const result = evaluateActionWorkWith(cloudflareFactsRules, policy, sample.agentId, action)
      left -= result.work
      if (left < 0) return false
      if (result.decision.mode !== "allow") return false
    }
  }
  return true
}

const sampleFacts = (dims: ReadonlyArray<Dimension>, cells: ReadonlyArray<Cell>): { readonly agentId: string; readonly facts: CloudflareRuleFacts } => {
  let agentId = "agent"
  const values: Record<"account" | "zone" | "resource" | "recordType", ReadonlyArray<string>> = {
    account: ["0123456789abcdef0123456789abcdef"],
    zone: ["sample.example"],
    resource: ["sample/resource"],
    recordType: ["A"],
  }
  let secretBindings: boolean | undefined = false
  const doubt: Array<CloudflareFactKey> = []
  const names = new Set<CloudflareConditionKey>(["recordType", "secretBindings"])
  dims.forEach((dim, i) => {
    const cell = cells[i]
    if (cell === undefined) return
    const { value } = cell
    if (dim.name === "agent") {
      if (value._tag === "Value") agentId = value.value
      return
    }
    if (dim.name === "secretBindings") {
      if (value._tag === "Value") secretBindings = value.value === "true"
      else if (value._tag === "None") names.delete("secretBindings")
      else {
        secretBindings = undefined
        doubt.push("secretBindings")
      }
      return
    }
    if (value._tag === "Value") values[dim.name] = [value.value]
    else if (value._tag === "Unknown") doubt.push(dim.name)
    else if (dim.name === "recordType") names.delete("recordType")
    else values[dim.name] = []
  })
  return {
    agentId,
    facts: {
      account: values.account,
      zone: values.zone,
      resources: values.resource,
      recordTypes: names.has("recordType") ? values.recordType : [],
      secretBindings,
      unknown: doubt,
      names: [...names],
    },
  }
}

/** Whether `rule`'s pattern on `dim` can match `cell`: doubt and none stay possible. */
const compatible = (rule: CloudflareRule, dim: Dimension, cell: Cell): boolean => {
  const pattern = read(rule, dim.name)
  if (pattern === undefined || pattern === "*" || cell.value._tag !== "Value") return true
  return pattern.endsWith("*") ? cell.value.value.startsWith(pattern.slice(0, -1)) : cell.value.value === pattern
}

const otherName: CloudflareActionName = "write.other"

const subjects = (rules: ReadonlyArray<CloudflareRule>): ReadonlyArray<{ readonly action: CloudflareActionName; readonly operation?: string; readonly label: string }> => {
  const operations = [
    ...new Set(rules.flatMap((r) => (r.action.startsWith(`${cloudflareOtherAction}:`) ? [r.action.slice(cloudflareOtherAction.length + 1)] : []))),
  ].sort()
  return [
    ...cloudflareActionNames
      .filter((name) => !cloudflareActions[name].locked)
      .map((action) => (action === cloudflareOtherAction ? { action, operation: "", label: action } : { action, label: action })),
    ...operations.map((operation) => ({ action: otherName, operation, label: `${cloudflareOtherAction}:${operation}` })),
  ]
}

const ruleKey = (rule: CloudflareRule): string => JSON.stringify(rule)

const counts = (rules: ReadonlyArray<CloudflareRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const changedRules = (a: ReadonlyArray<CloudflareRule>, b: ReadonlyArray<CloudflareRule>): ReadonlyArray<CloudflareRule> => {
  const ca = counts(a)
  const cb = counts(b)
  return [...a, ...b].filter((r, i, all) => ca.get(ruleKey(r)) !== cb.get(ruleKey(r)) && all.findIndex((x) => ruleKey(x) === ruleKey(r)) === i)
}

export const diffCloudflareModes = (
  before: CloudflarePolicy,
  after: CloudflarePolicy,
  work: number = maxCloudflareDiffWork,
): ReadonlyArray<CloudflareModeChange> | undefined => {
  let left = work
  const changes = new Map<string, CloudflareModeChange>()
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: CloudflareRule) => actionPatternMatches(cloudflareOtherAction, r.action, subject.action, subject.operation)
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
        const action: CloudflareFactsAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          unresolved: [],
          facts: sample.facts,
        }
        const b = evaluateActionWorkWith(cloudflareFactsRules, before, sample.agentId, action)
        const a = evaluateActionWorkWith(cloudflareFactsRules, after, sample.agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        const where: Partial<Record<CloudflareDiffDimension, string>> = {}
        dims.forEach((dim, i) => {
          const cell = combo[i]
          if (cell !== undefined) where[dim.name] = cell.label
        })
        const change: CloudflareModeChange = {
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

export const diffCloudflareGrantCaps = (before: CloudflarePolicy, after: CloudflarePolicy): ReadonlyArray<CloudflareGrantCapChange> =>
  cloudflareActionNames.flatMap((action) => {
    const b = cloudflareGrantCapFor(before, action)
    const a = cloudflareGrantCapFor(after, action)
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

export const cloudflarePolicyDiff = (before: CloudflarePolicy, after: CloudflarePolicy, work: number = maxCloudflareDiffWork): CloudflarePolicyDiff => {
  const modes = diffCloudflareModes(before, after, work)
  return { modes: modes ?? [], tooLargeToCompare: modes === undefined, grantCaps: diffCloudflareGrantCaps(before, after) }
}

export const cloudflareDiffLoosens = (diff: CloudflarePolicyDiff): boolean =>
  diff.tooLargeToCompare || [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

const dimensionWords: ReadonlyArray<readonly [CloudflareDiffDimension, string]> = [
  ["agent", "agent"],
  ["account", "account"],
  ["zone", "zone"],
  ["resource", "resource"],
  ["recordType", "record type"],
  ["secretBindings", "secret bindings"],
]

/** `dns.record_write (zone example.com, record type MX): ask → allow`. */
export const cloudflareModeChangeText = (change: CloudflareModeChange): string => {
  const where = dimensionWords.flatMap(([dim, word]) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${word} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}: ${change.before} → ${change.after}`
}

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const cloudflareChangeLines = (
  diff: CloudflarePolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((c) => ({
      text: cloudflareModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(cloudflarePolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({ text: `${c.action} grant cap: ${capText(c.before)} → ${capText(c.after)}`, loosens: c.loosens, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

const addedRules = (baseline: CloudflarePolicy, next: CloudflarePolicy): ReadonlyArray<CloudflareRule> => {
  const had = counts(baseline.rules)
  return next.rules.filter((r) => {
    const n = had.get(ruleKey(r)) ?? 0
    if (n > 0) had.set(ruleKey(r), n - 1)
    return n === 0
  })
}

export const cloudflarePolicyChange = (baseline: CloudflarePolicy, next: CloudflarePolicy): PolicyChangePresentation => {
  const diff = cloudflarePolicyDiff(baseline, next)
  const lines = cloudflareChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: cloudflareDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? addedRules(baseline, next)
          .filter((rule) => rule.mode === "allow")
          .flatMap((rule) => loopholesOf(cloudflarePolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: [],
  }
}

export type CloudflareAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

/**
 * Flags a raised grant cap (`grant-cap`, owner-only), a high-impact action
 * (§8.5, H), a `deny` row or a locked one becoming `allow` from `inForce` to
 * `proposed`, or `TooLarge` past the diff budget.
 */
export const cloudflareAgentProposalIssue = (
  inForce: CloudflarePolicy,
  proposed: CloudflarePolicy,
  work: number = maxCloudflareDiffWork,
): CloudflareAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(cloudflareActionNames, (name) => cloudflareActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffCloudflareModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const name = (label: string): CloudflareActionName | undefined => cloudflareActionNames.find((n) => n === label || label.startsWith(`${n}:`))
  const allowed = modes.find((c) => {
    const action = name(c.action)
    return c.after === "allow" && action !== undefined && isCloudflareHighImpact(action)
  })
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${cloudflareModeChangeText(allowed)} would become allow` }
}
